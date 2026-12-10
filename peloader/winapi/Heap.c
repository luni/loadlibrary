#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <stdlib.h>
#include <assert.h>
#include <malloc.h>
#include <sys/mman.h>
#include <unistd.h>
#include <pthread.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "Heap.h"

#define HEAP_ZERO_MEMORY 8

struct guard_allocation {
    void *user;
    void *base;
    size_t total_size;
    size_t user_size;
    struct guard_allocation *next;
};

static struct guard_allocation *guard_allocations;
static pthread_mutex_t guard_mutex = PTHREAD_MUTEX_INITIALIZER;

static bool heap_guard_enabled(void)
{
    static int enabled = -1;
    const char *value;

    if (enabled >= 0)
        return enabled != 0;
    value = getenv("QAAC_HEAP_GUARD");
    enabled = value && *value && strcmp(value, "0") != 0;
    return enabled != 0;
}

bool win32_heap_guard_enabled(void)
{
    return heap_guard_enabled();
}

static size_t page_round_up(size_t size, size_t page_size)
{
    return (size + page_size - 1) & ~(page_size - 1);
}

static void *guard_allocate(size_t size)
{
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    size_t rounded_size;
    size_t accessible_size;
    size_t total_size;
    unsigned char *base;
    unsigned char *guard;
    unsigned char *user;
    struct guard_allocation *allocation;

    if (!size)
        size = 1;
    if (size > SIZE_MAX - 3 * page_size - 15)
        return NULL;
    rounded_size = (size + 15) & ~(size_t)15;
    accessible_size = page_round_up(rounded_size, page_size);
    total_size = accessible_size + page_size;

    base = mmap(NULL, total_size, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return NULL;
    guard = base + accessible_size;
    if (mprotect(guard, page_size, PROT_NONE) != 0) {
        munmap(base, total_size);
        return NULL;
    }

    user = guard - rounded_size;
    allocation = malloc(sizeof *allocation);
    if (!allocation) {
        munmap(base, total_size);
        return NULL;
    }
    allocation->user = user;
    allocation->base = base;
    allocation->total_size = total_size;
    allocation->user_size = size;

    pthread_mutex_lock(&guard_mutex);
    allocation->next = guard_allocations;
    guard_allocations = allocation;
    pthread_mutex_unlock(&guard_mutex);
    return user;
}

static struct guard_allocation *guard_remove(void *ptr)
{
    struct guard_allocation **link = &guard_allocations;
    struct guard_allocation *allocation;

    pthread_mutex_lock(&guard_mutex);
    while (*link) {
        if ((*link)->user == ptr) {
            allocation = *link;
            *link = allocation->next;
            pthread_mutex_unlock(&guard_mutex);
            return allocation;
        }
        link = &(*link)->next;
    }
    pthread_mutex_unlock(&guard_mutex);
    return NULL;
}

static bool guard_free(void *ptr)
{
    struct guard_allocation *allocation;

    if (!ptr)
        return false;
    allocation = guard_remove(ptr);
    if (!allocation)
        return false;
    munmap(allocation->base, allocation->total_size);
    free(allocation);
    return true;
}

static size_t guard_size(void *ptr)
{
    struct guard_allocation *allocation;
    size_t result = 0;

    pthread_mutex_lock(&guard_mutex);
    for (allocation = guard_allocations; allocation; allocation = allocation->next) {
        if (allocation->user == ptr) {
            result = allocation->user_size;
            break;
        }
    }
    pthread_mutex_unlock(&guard_mutex);
    return result;
}

static void *guard_reallocate(void *ptr, size_t size)
{
    size_t old_size;
    void *replacement;

    if (!ptr)
        return guard_allocate(size);
    old_size = guard_size(ptr);
    if (!old_size)
        return NULL;
    replacement = guard_allocate(size);
    if (!replacement)
        return NULL;
    memcpy(replacement, ptr, old_size < size ? old_size : size);
    guard_free(ptr);
    return replacement;
}

void *win32_heap_guard_virtual_allocate(size_t size, bool executable)
{
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    size_t accessible_size;
    size_t total_size;
    unsigned char *base;
    unsigned char *user;
    struct guard_allocation *allocation;

    if (!size)
        size = 1;
    if (size > SIZE_MAX - 3 * page_size)
        return NULL;
    accessible_size = page_round_up(size, page_size);
    total_size = accessible_size + 2 * page_size;

    base = mmap(NULL, total_size,
                PROT_READ | PROT_WRITE | (executable ? PROT_EXEC : 0),
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return NULL;
    if (mprotect(base, page_size, PROT_NONE) != 0 ||
        mprotect(base + page_size + accessible_size, page_size, PROT_NONE) != 0) {
        munmap(base, total_size);
        return NULL;
    }

    user = base + page_size;
    allocation = malloc(sizeof *allocation);
    if (!allocation) {
        munmap(base, total_size);
        return NULL;
    }
    allocation->user = user;
    allocation->base = base;
    allocation->total_size = total_size;
    allocation->user_size = size;

    pthread_mutex_lock(&guard_mutex);
    allocation->next = guard_allocations;
    guard_allocations = allocation;
    pthread_mutex_unlock(&guard_mutex);
    return user;
}

bool win32_heap_guard_virtual_free(void *ptr)
{
    return guard_free(ptr);
}

STATIC HANDLE WINAPI GetProcessHeap(void) {
    DebugLog("called");
    return (HANDLE) 'HEAP';
}

STATIC HANDLE WINAPI HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize) {
    DebugLog("%#x, %zu, %zu", flOptions, dwInitialSize, dwMaximumSize);
    return (HANDLE) 'HEAP';
}

PVOID WINAPI HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes) {
    PVOID Buffer;

    //DebugLog("%p, %#x, %u", hHeap, dwFlags, dwBytes);

    if (heap_guard_enabled()) {
        return guard_allocate(dwBytes);
    }
    if (dwFlags & HEAP_ZERO_MEMORY) {
        Buffer = calloc(dwBytes, 1);
    } else {
        Buffer = malloc(dwBytes);
    }

    return Buffer;
}

BOOL WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, PVOID lpMem) {
    //DebugLog("%p, %#x, %p", hHeap, dwFlags, lpMem);

    if (heap_guard_enabled() && guard_free(lpMem))
        return TRUE;
    free(lpMem);

    return TRUE;
}

STATIC BOOL WINAPI RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress) {
    DebugLog("%p, %#x, %p", HeapHandle, Flags, BaseAddress);

    if (heap_guard_enabled() && guard_free(BaseAddress))
        return TRUE;
    free(BaseAddress);

    return TRUE;
}

STATIC SIZE_T WINAPI HeapSize(HANDLE hHeap, DWORD dwFlags, PVOID lpMem) {
    DebugLog("called");
    if (heap_guard_enabled()) {
        SIZE_T size = guard_size(lpMem);
        if (size)
            return size;
    }
    return malloc_usable_size(lpMem);
}

STATIC PVOID WINAPI HeapReAlloc(HANDLE hHeap, DWORD dwFlags, PVOID lpMem, SIZE_T dwBytes) {
    DebugLog("called");
    if (heap_guard_enabled()) {
        if (!lpMem || guard_size(lpMem))
            return guard_reallocate(lpMem, dwBytes);
    }
    return realloc(lpMem, dwBytes);
}

STATIC PVOID WINAPI LocalAlloc(UINT uFlags, SIZE_T uBytes) {
    PVOID Buffer = heap_guard_enabled() ? guard_allocate(uBytes) : malloc(uBytes);
    assert(uFlags == 0);

    DebugLog("%#x, %zu => %p", uFlags, uBytes, Buffer);

    return Buffer;
}

STATIC PVOID WINAPI LocalFree(PVOID hMem) {
    DebugLog("%p", hMem);
    if (!(heap_guard_enabled() && guard_free(hMem)))
        free(hMem);
    return NULL;
}

STATIC PVOID WINAPI RtlCreateHeap(ULONG Flags,
                                  PVOID HeapBase,
                                  SIZE_T ReserveSize,
                                  SIZE_T CommitSize,
                                  PVOID Lock,
                                  PVOID Parameters) {
    DebugLog("%#x, %p, %#zx, %#zx, %p, %p",
            Flags,
            HeapBase,
            ReserveSize,
            CommitSize,
            Lock,
            Parameters);

    return (HANDLE) 'HEAP';
}

STATIC PVOID WINAPI RtlAllocateHeap(PVOID HeapHandle,
                                    ULONG Flags,
                                    SIZE_T Size) {
    DebugLog("%p, %#x, %zu", HeapHandle, Flags, Size);

    if (heap_guard_enabled())
        return guard_allocate(Size);
    return (Flags & HEAP_ZERO_MEMORY) ? calloc(Size, 1) : malloc(Size);
}

STATIC NTSTATUS WINAPI RtlSetHeapInformation(PVOID Heap,
                                             HEAP_INFORMATION_CLASS HeapInformationClass,
                                             PVOID HeapInformation,
                                             SIZE_T HeapInformationLength) {
    DebugLog("%p, %zu", Heap, HeapInformationLength);
    return 0;
}

STATIC BOOL WINAPI HeapSetInformation(HANDLE HeapHandle,
                                      HEAP_INFORMATION_CLASS HeapInformationClass,
                                      PVOID HeapInformation,
                                      SIZE_T HeapInformationLength)
{
    DebugLog("%p, %d", HeapHandle, HeapInformationClass);
    return TRUE;
}

STATIC BOOL WINAPI HeapQueryInformation(HANDLE HeapHandle,
                                        HEAP_INFORMATION_CLASS HeapInformationClass,
                                        PVOID HeapInformation,
                                        SIZE_T HeapInformationLength,
                                        SIZE_T *ReturnLength)
{
    DebugLog("%p, %d", HeapHandle, HeapInformationClass);
    if (ReturnLength)
        *ReturnLength = 0;
    return TRUE;
}

STATIC BOOL WINAPI HeapValidate(HANDLE hHeap, DWORD dwFlags, PVOID lpMem)
{
    return TRUE;
}

STATIC BOOL WINAPI HeapDestroy(HANDLE hHeap)
{
    return TRUE;
}

STATIC SIZE_T WINAPI HeapCompact(HANDLE hHeap, DWORD dwFlags)
{
    return 0;
}

STATIC PVOID WINAPI GlobalAlloc(UINT uFlags, SIZE_T uBytes)
{
    PVOID Buffer = heap_guard_enabled() ? guard_allocate(uBytes) : malloc(uBytes);
    assert(uFlags == 0);

    DebugLog("%#x, %zu => %p", uFlags, uBytes, Buffer);

    return Buffer;
}

STATIC PVOID WINAPI GlobalFree(PVOID hMem) {
    DebugLog("%p", hMem);
    if (!(heap_guard_enabled() && guard_free(hMem)))
        free(hMem);
    return NULL;
}

DECLARE_CRT_EXPORT("HeapCreate", HeapCreate);

DECLARE_CRT_EXPORT("GetProcessHeap", GetProcessHeap);

DECLARE_CRT_EXPORT("HeapAlloc", HeapAlloc);

DECLARE_CRT_EXPORT("HeapFree", HeapFree);

DECLARE_CRT_EXPORT("RtlFreeHeap", RtlFreeHeap);

DECLARE_CRT_EXPORT("RtlSetHeapInformation", RtlSetHeapInformation);
DECLARE_CRT_EXPORT("HeapSetInformation", HeapSetInformation);
DECLARE_CRT_EXPORT("HeapQueryInformation", HeapQueryInformation);
DECLARE_CRT_EXPORT("HeapValidate", HeapValidate);
DECLARE_CRT_EXPORT("HeapDestroy", HeapDestroy);
DECLARE_CRT_EXPORT("HeapCompact", HeapCompact);
DECLARE_CRT_EXPORT("HeapSize", HeapSize);

DECLARE_CRT_EXPORT("HeapReAlloc", HeapReAlloc);

DECLARE_CRT_EXPORT("LocalAlloc", LocalAlloc);

DECLARE_CRT_EXPORT("LocalFree", LocalFree);

DECLARE_CRT_EXPORT("RtlCreateHeap", RtlCreateHeap);

DECLARE_CRT_EXPORT("RtlAllocateHeap", RtlAllocateHeap);

DECLARE_CRT_EXPORT("GlobalAlloc", GlobalAlloc);

DECLARE_CRT_EXPORT("GlobalFree", GlobalFree);
