#ifndef LOADLIBRARY_THREADSTATE_H
#define LOADLIBRARY_THREADSTATE_H

#include <stdint.h>
#include <stdbool.h>

#include "winnt_types.h"
#include "pe_linker.h"

#define WIN32_TLS_SLOT_COUNT 1024
#define TLS_OUT_OF_INDEXES_WIN32 0xFFFFFFFFu

struct win32_threadstate {
    TEB teb;
    EXCEPTION_FRAME exception_frame;
    uintptr_t slots[WIN32_TLS_SLOT_COUNT];
    void *tls_copies;
};

/* FLS callbacks are process-wide per slot. */
extern PFLS_CALLBACK_FUNCTION FlsCallbacks[WIN32_TLS_SLOT_COUNT];

/* Register the static TLS template of one image at link time. The directory
 * fields are already relocated virtual addresses. */
void win32_tls_register_template(PIMAGE_TLS_DIRECTORY directory, PVOID image_base);

/* Populate the static TLS copies of the current thread and invoke TLS
 * callbacks with DLL_PROCESS_ATTACH. Called once linking has completed. */
void win32_tls_link_complete(void);

/* Setup/teardown for threads created through CreateThread(). Attach installs
 * a fresh TEB, copies the static TLS templates and runs TLS callbacks with
 * DLL_THREAD_ATTACH. Detach runs the detach callbacks and FLS callbacks and
 * releases all per-thread memory. */
bool win32_threadstate_attach(void);
void win32_threadstate_detach(void);

/* TLS slots of the calling thread (never NULL). */
uintptr_t *win32_tls_slots(void);

/* Allocate a process-wide TLS index. Indices are never recycled, matching
 * the previous behaviour of TlsAlloc(). */
DWORD win32_tls_allocate_index(void);

/* Storage for the last-error code of the calling thread. */
DWORD *win32_last_error_slot(void);

#endif
