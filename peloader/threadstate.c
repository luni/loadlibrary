//
// Per-thread Windows thread state: thread environment blocks, thread local
// storage and static TLS templates.
//
// Windows keeps the TEB in fs (x86) or gs (x64). glibc uses the opposite
// segment register for its own thread local storage on both architectures,
// so every emulated thread can install its own TEB without conflicting with
// the host runtime.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//

#include <sys/types.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <asm/prctl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <pthread.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "threadstate.h"
#include "log.h"

/* Verify the TEB layout matches the real Windows offsets that guest code
 * accesses through the segment register. */
#ifdef __x86_64__
_Static_assert(offsetof(TEB, ThreadLocalStoragePointer) == 0x58,
               "TEB.ThreadLocalStoragePointer must be at 0x58");
_Static_assert(offsetof(TEB, ProcessEnvironmentBlock) == 0x60,
               "TEB.ProcessEnvironmentBlock must be at 0x60");
_Static_assert(offsetof(TEB, LastErrorValue) == 0x68,
               "TEB.LastErrorValue must be at 0x68");
#else
_Static_assert(offsetof(TEB, ThreadLocalStoragePointer) == 0x2c,
               "TEB.ThreadLocalStoragePointer must be at 0x2c");
_Static_assert(offsetof(TEB, ProcessEnvironmentBlock) == 0x30,
               "TEB.ProcessEnvironmentBlock must be at 0x30");
_Static_assert(offsetof(TEB, LastErrorValue) == 0x34,
               "TEB.LastErrorValue must be at 0x34");
#endif

PFLS_CALLBACK_FUNCTION FlsCallbacks[WIN32_TLS_SLOT_COUNT] = {0};

static ULONG TlsBitmapData[32];
static RTL_BITMAP TlsBitmap = {
    .SizeOfBitMap = sizeof(TlsBitmapData) * CHAR_BIT,
    .Buffer = (PVOID) &TlsBitmapData[0],
};

// RTL_USER_PROCESS_PARAMETERS, the CRT reads flags from it. An empty one
// is fine, but it must exist.
static uint8_t ProcessParameters[0x400];

// The PEB is process-wide and shared by all threads.
static PEB ProcessEnvironmentBlock = {
    .TlsBitmap          = &TlsBitmap,
    .ProcessParameters  = ProcessParameters,
};

/* Static TLS templates registered at link time, one per image that has a
 * .tls section. */
#define MAX_STATIC_TLS_TEMPLATES 64

struct static_tls_template {
    DWORD slot;
    const void *raw_data;
    size_t data_size;
    size_t zero_fill;
    PVOID *callbacks;
    PVOID image_base;
    size_t image_size;
};

static struct static_tls_template tls_templates[MAX_STATIC_TLS_TEMPLATES];
static unsigned num_tls_templates;

/* The PEB TLS bitmap doubles as the index allocator, exactly like on
 * Windows: set bits are in use, freed indexes are handed out again. Static
 * TLS slots are allocated at link time before any guest code runs, dynamic
 * slots afterwards. */
static pthread_mutex_t tls_bitmap_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Per-thread copies of static TLS data are tracked in a linked list so they
 * can be released even if guest code overwrote the slot value. */
struct tls_copy {
    struct tls_copy *next;
    /* payload follows */
};

/* The main thread uses static storage, created threads use heap storage. */
static struct win32_threadstate main_thread_state;
static bool main_thread_installed;
static __thread struct win32_threadstate *current_state;
static __thread DWORD fallback_last_error;
static uintptr_t fallback_slots[WIN32_TLS_SLOT_COUNT];

DWORD win32_tls_allocate_index(void)
{
    DWORD index = TLS_OUT_OF_INDEXES_WIN32;
    unsigned i;

    pthread_mutex_lock(&tls_bitmap_mutex);
    for (i = 0; i < WIN32_TLS_SLOT_COUNT; i++) {
        ULONG word = i / (sizeof(ULONG) * CHAR_BIT);
        ULONG bit = 1UL << (i % (sizeof(ULONG) * CHAR_BIT));

        if (!(TlsBitmapData[word] & bit)) {
            TlsBitmapData[word] |= bit;
            index = i;
            break;
        }
    }
    pthread_mutex_unlock(&tls_bitmap_mutex);
    return index;
}

bool win32_tls_free_index(DWORD index)
{
    ULONG word;
    ULONG bit;

    if (index >= WIN32_TLS_SLOT_COUNT)
        return false;

    word = index / (sizeof(ULONG) * CHAR_BIT);
    bit = 1UL << (index % (sizeof(ULONG) * CHAR_BIT));

    pthread_mutex_lock(&tls_bitmap_mutex);
    if (!(TlsBitmapData[word] & bit)) {
        pthread_mutex_unlock(&tls_bitmap_mutex);
        return false;
    }
    TlsBitmapData[word] &= ~bit;
    pthread_mutex_unlock(&tls_bitmap_mutex);
    return true;
}

uintptr_t *win32_tls_slots(void)
{
    if (current_state)
        return current_state->slots;
    /* Before the main thread state is installed there is no per-thread
     * storage yet; use process-global storage so early users keep working. */
    if (!main_thread_installed)
        return fallback_slots;
    return main_thread_state.slots;
}

DWORD *win32_last_error_slot(void)
{
    if (current_state)
        return &current_state->teb.LastErrorValue;
    return &fallback_last_error;
}

/* Zero-filled retirement storage: before a thread state is released the
 * segment register is pointed here, so the host code running afterwards can
 * never dereference the freed TEB through fs/gs. Any guest access after
 * teardown reads zeros rather than recycled heap memory. */
static TEB dead_teb;

static bool install_teb_segment(struct win32_threadstate *state)
{
#ifdef __x86_64__
    return syscall(__NR_arch_prctl, ARCH_SET_GS, &state->teb) == 0;
#else
    struct user_desc tebdescriptor = {
        .entry_number       = state->teb_segment_entry,
        .base_addr          = (uintptr_t) &state->teb,
        .limit              = sizeof(TEB),
        .seg_32bit          = 1,
        .contents           = 0,
        .read_exec_only     = 0,
        .limit_in_pages     = 0,
        .seg_not_present    = 0,
        .useable            = 1,
    };

    if (syscall(__NR_set_thread_area, &tebdescriptor) != 0)
        return false;

    state->teb_segment_entry = tebdescriptor.entry_number;
    asm volatile("mov %[segment], %%fs" :: [segment] "r"(tebdescriptor.entry_number * 8 + 3));
    return true;
#endif
}

/* Point the segment register at storage that outlives the thread state, so
 * it can be freed safely. On x86 the already allocated GDT entry is reused,
 * which also keeps the fs selector valid. */
static void retire_teb_segment(struct win32_threadstate *state)
{
#ifdef __x86_64__
    syscall(__NR_arch_prctl, ARCH_SET_GS, &dead_teb);
#else
    struct user_desc tebdescriptor = {
        .entry_number       = state->teb_segment_entry,
        .base_addr          = (uintptr_t) &dead_teb,
        .limit              = sizeof(TEB),
        .seg_32bit          = 1,
        .contents           = 0,
        .read_exec_only     = 0,
        .limit_in_pages     = 0,
        .seg_not_present    = 0,
        .useable            = 1,
    };

    syscall(__NR_set_thread_area, &tebdescriptor);
#endif
}

static void threadstate_init(struct win32_threadstate *state)
{
    state->teb.Tib.Self = &state->teb.Tib;
    state->teb.ThreadLocalStoragePointer = state->slots;
    state->teb.ProcessEnvironmentBlock = &ProcessEnvironmentBlock;
#ifndef __x86_64__
    state->teb_segment_entry = -1; /* let the kernel allocate a GDT entry */
#endif
}

/* Copy the registered static TLS templates into the slots of this thread. */
static bool populate_static_tls(struct win32_threadstate *state)
{
    unsigned i;

    for (i = 0; i < num_tls_templates; i++) {
        struct static_tls_template *tpl = &tls_templates[i];
        struct tls_copy *copy;

        if (tpl->slot >= WIN32_TLS_SLOT_COUNT)
            continue;
        if (state->slots[tpl->slot])
            continue;

        /* zero_fill comes from the image; on 32 bit hosts the addition
         * could wrap and allocate less than the copy expects. */
        if (tpl->data_size + tpl->zero_fill < tpl->data_size ||
            sizeof(struct tls_copy) + tpl->data_size + tpl->zero_fill <
                tpl->data_size + tpl->zero_fill)
            return false;

        copy = calloc(1, sizeof(struct tls_copy) + tpl->data_size + tpl->zero_fill);
        if (!copy)
            return false;

        memcpy(copy + 1, tpl->raw_data, tpl->data_size);
        copy->next = state->tls_copies;
        state->tls_copies = copy;
        state->slots[tpl->slot] = (uintptr_t) (copy + 1);
    }
    return true;
}

static void free_static_tls_copies(struct win32_threadstate *state)
{
    struct tls_copy *copy = state->tls_copies;

    while (copy) {
        struct tls_copy *next = copy->next;
        free(copy);
        copy = next;
    }
    state->tls_copies = NULL;
}

/* len bytes at ptr must lie inside the image, checked in wide arithmetic
 * because all inputs come from the untrusted TLS directory. */
static bool tls_range_in_image(const void *image, size_t image_size,
                               const void *ptr, size_t len)
{
    uintptr_t base = (uintptr_t) image;
    uintptr_t offset = (uintptr_t) ptr - base;

    if ((uintptr_t) ptr < base)
        return false;
    return offset <= image_size && len <= image_size - offset;
}

static void run_tls_callbacks(PVOID image_base, size_t image_size,
                              PVOID *callbacks, DWORD reason)
{
    if (!callbacks)
        return;

    /* The NULL-terminated array is scanned at every thread attach and
     * detach, so every entry read must stay inside the image; the
     * registration validates only the first one. */
    while (tls_range_in_image(image_base, image_size, callbacks,
                              sizeof(uintptr_t)) && *callbacks) {
        void (WINAPI *callback)(PVOID, DWORD, PVOID) = (void *) *callbacks;
        callback(image_base, reason, NULL);
        callbacks++;
    }
}

static void run_all_tls_callbacks(DWORD reason)
{
    unsigned i;

    for (i = 0; i < num_tls_templates; i++)
        run_tls_callbacks(tls_templates[i].image_base,
                          tls_templates[i].image_size,
                          tls_templates[i].callbacks, reason);
}

/* Run the FLS callbacks for all slots this thread still uses. */
static void run_fls_callbacks(uintptr_t *slots)
{
    unsigned i;

    for (i = 0; i < WIN32_TLS_SLOT_COUNT; i++) {
        if (FlsCallbacks[i] && slots[i]) {
            FlsCallbacks[i]((PVOID) slots[i]);
            slots[i] = 0;
        }
    }
}

void win32_tls_register_template(PIMAGE_TLS_DIRECTORY directory, PVOID image_base,
                                 size_t image_size)
{
    struct static_tls_template *tpl;
    DWORD slot;

    if (!directory || num_tls_templates >= MAX_STATIC_TLS_TEMPLATES)
        return;

    /* The raw data is copied into every thread later on, and the index is
     * written through AddressOfIndex, so all of these pointers must be
     * validated before use: a corrupt directory would otherwise write the
     * slot number into arbitrary memory and copy arbitrary memory into
     * every thread. */
    if ((uintptr_t) directory->RawDataEnd < (uintptr_t) directory->RawDataStart ||
        !tls_range_in_image(image_base, image_size,
                            (const void *) directory->RawDataStart,
                            (uintptr_t) directory->RawDataEnd -
                            (uintptr_t) directory->RawDataStart) ||
        (directory->AddressOfIndex &&
         !tls_range_in_image(image_base, image_size,
                             (const void *) directory->AddressOfIndex,
                             sizeof(DWORD))) ||
        (directory->AddressOfCallbacks &&
         !tls_range_in_image(image_base, image_size,
                             (const void *) directory->AddressOfCallbacks,
                             sizeof(uintptr_t)))) {
        l_error("TLS directory outside image, skipping");
        return;
    }

    slot = win32_tls_allocate_index();
    if (slot == TLS_OUT_OF_INDEXES_WIN32)
        return;

    /* Tell the image which slot the loader assigned, this is what the
     * generated code reads when it accesses __declspec(thread) data. */
    if (directory->AddressOfIndex)
        *directory->AddressOfIndex = slot;

    tpl = &tls_templates[num_tls_templates++];
    tpl->slot = slot;
    tpl->raw_data = (const void *) directory->RawDataStart;
    tpl->data_size = (size_t) ((char *) directory->RawDataEnd -
                               (char *) directory->RawDataStart);
    tpl->zero_fill = directory->SizeOfZeroFill;
    tpl->callbacks = (PVOID *) directory->AddressOfCallbacks;
    tpl->image_base = image_base;
    tpl->image_size = image_size;

    l_debug("registered static TLS template for slot %u, %zu bytes",
            slot, tpl->data_size);
}

void win32_tls_link_complete(void)
{
    if (!main_thread_installed)
        return;

    populate_static_tls(&main_thread_state);
    run_all_tls_callbacks(DLL_PROCESS_ATTACH);
}

bool setup_nt_threadinfo(PEXCEPTION_HANDLER ExceptionHandler)
{
    if (!main_thread_installed) {
        threadstate_init(&main_thread_state);

        if (!install_teb_segment(&main_thread_state)) {
            int error = errno;
            l_error("Failed to set the thread area. Error: %u", error);
            return false;
        }
        main_thread_installed = true;
        current_state = &main_thread_state;
    }

    if (ExceptionHandler) {
        if (main_thread_state.teb.Tib.ExceptionList) {
            DebugLog("Resetting ThreadInfo.ExceptionList");
        }
        main_thread_state.exception_frame.handler = ExceptionHandler;
        main_thread_state.exception_frame.prev    = NULL;
        main_thread_state.teb.Tib.ExceptionList   = &main_thread_state.exception_frame;
    }

    return true;
}

bool win32_threadstate_attach(void)
{
    struct win32_threadstate *state = calloc(1, sizeof *state);

    if (!state)
        return false;

    threadstate_init(state);

    if (!install_teb_segment(state)) {
        free(state);
        return false;
    }
    current_state = state;

    if (!populate_static_tls(state)) {
        free_static_tls_copies(state);
        current_state = NULL;
        retire_teb_segment(state);
        free(state);
        return false;
    }

    /* Windows notifies modules in two phases at thread startup: the TLS
     * callbacks first, then the DllMain of every DLL with
     * DLL_THREAD_ATTACH. */
    run_all_tls_callbacks(DLL_THREAD_ATTACH);
    pe_dll_thread_notify(DLL_THREAD_ATTACH);
    return true;
}

void win32_threadstate_detach(void)
{
    struct win32_threadstate *state = current_state;

    if (!state || state == &main_thread_state)
        return;

    /* The DllMain detach notifications may still use TLS and FLS, so they
     * run first here, mirroring the attach order in reverse. The segment
     * register is then pointed at static retirement storage before the
     * state is freed, because the thread keeps executing host code during
     * the pthread teardown and fs/gs must never reference the released
     * memory again. */
    pe_dll_thread_notify(DLL_THREAD_DETACH);
    run_all_tls_callbacks(DLL_THREAD_DETACH);
    run_fls_callbacks(state->slots);
    free_static_tls_copies(state);
    current_state = NULL;
    retire_teb_segment(state);
    free(state);
}
