#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <stdlib.h>
#include <assert.h>
#include <pthread.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"

typedef struct _win32_slist_entry_compat {
    struct _win32_slist_entry_compat *next;
} win32_slist_entry_compat;

#ifdef __x86_64__
/* The x64 SLIST_HEADER is a 16-byte union whose HeaderX64 member packs the
 * depth and sequence into the first qword and the 16-byte-aligned next
 * pointer (low four bits zero) into bits 4-63 of the second qword. The
 * bitfield layout below is little-endian, matching both Windows and the
 * x86-64 host. */
typedef union _win32_slist_header_compat {
    struct {
        uint64_t alignment;
        uint64_t region;
    };
    struct {
        uint64_t depth:16;
        uint64_t sequence:48;
        uint64_t reserved:4;
        uint64_t nextentry:60;
    } x64;
} win32_slist_header_compat;

static inline win32_slist_entry_compat *slist_next(win32_slist_header_compat *head)
{
    return (win32_slist_entry_compat *)(uintptr_t)(head->x64.nextentry << 4);
}

static inline void slist_set_next(win32_slist_header_compat *head,
                                  win32_slist_entry_compat *entry)
{
    head->x64.nextentry = (uint64_t)(uintptr_t)entry >> 4;
}

static inline uint16_t slist_depth(win32_slist_header_compat *head)
{
    return head->x64.depth;
}

static inline void slist_depth_inc(win32_slist_header_compat *head)
{
    head->x64.depth++;
}

static inline void slist_depth_dec(win32_slist_header_compat *head)
{
    if (head->x64.depth)
        head->x64.depth--;
}

static inline void slist_depth_clear(win32_slist_header_compat *head)
{
    head->x64.depth = 0;
}

static inline void slist_sequence_inc(win32_slist_header_compat *head)
{
    head->x64.sequence++;
}
#else
/* The x86 SLIST_HEADER is 8 bytes: the next pointer followed by the depth
 * and sequence counters. */
typedef struct _win32_slist_header_compat {
    win32_slist_entry_compat *next;
    uint16_t depth;
    uint16_t sequence;
} win32_slist_header_compat;

static inline win32_slist_entry_compat *slist_next(win32_slist_header_compat *head)
{
    return head->next;
}

static inline void slist_set_next(win32_slist_header_compat *head,
                                  win32_slist_entry_compat *entry)
{
    head->next = entry;
}

static inline uint16_t slist_depth(win32_slist_header_compat *head)
{
    return head->depth;
}

static inline void slist_depth_inc(win32_slist_header_compat *head)
{
    head->depth++;
}

static inline void slist_depth_dec(win32_slist_header_compat *head)
{
    if (head->depth)
        head->depth--;
}

static inline void slist_depth_clear(win32_slist_header_compat *head)
{
    head->depth = 0;
}

static inline void slist_sequence_inc(win32_slist_header_compat *head)
{
    head->sequence++;
}
#endif

#ifdef __x86_64__
_Static_assert(sizeof(win32_slist_header_compat) == 16,
               "x64 SLIST_HEADER must be 16 bytes");
#else
_Static_assert(sizeof(win32_slist_header_compat) == 8,
               "x86 SLIST_HEADER must be 8 bytes");
#endif

static pthread_mutex_t slist_mutex = PTHREAD_MUTEX_INITIALIZER;

STATIC VOID WINAPI InitializeSListHead(PVOID ListHead) {
    DebugLog("%p", ListHead);
    memset(ListHead, 0, sizeof(win32_slist_header_compat));
}

STATIC PVOID WINAPI InterlockedPushEntrySList(PVOID ListHead, PVOID ListEntry) {
    win32_slist_header_compat *head = ListHead;
    win32_slist_entry_compat *entry = ListEntry;
    win32_slist_entry_compat *first;

    DebugLog("%p, %p", ListHead, ListEntry);
    if (!head || !entry)
        return NULL;

    pthread_mutex_lock(&slist_mutex);
    first = slist_next(head);
    entry->next = first;
    slist_set_next(head, entry);
    slist_depth_inc(head);
    slist_sequence_inc(head);
    pthread_mutex_unlock(&slist_mutex);
    return first;
}

STATIC PVOID WINAPI InterlockedPopEntrySList(PVOID ListHead) {
    win32_slist_header_compat *head = ListHead;
    win32_slist_entry_compat *entry;

    DebugLog("%p", ListHead);
    if (!head)
        return NULL;

    pthread_mutex_lock(&slist_mutex);
    entry = slist_next(head);
    if (entry) {
        slist_set_next(head, entry->next);
        slist_depth_dec(head);
        slist_sequence_inc(head);
    }
    pthread_mutex_unlock(&slist_mutex);
    return entry;
}

STATIC PVOID WINAPI InterlockedFlushSList(PVOID ListHead) {
    win32_slist_header_compat *head = ListHead;
    win32_slist_entry_compat *entry;

    DebugLog("%p", ListHead);
    if (!head)
        return NULL;

    pthread_mutex_lock(&slist_mutex);
    entry = slist_next(head);
    slist_set_next(head, NULL);
    slist_depth_clear(head);
    slist_sequence_inc(head);
    pthread_mutex_unlock(&slist_mutex);
    return entry;
}

STATIC WORD WINAPI QueryDepthSList(PVOID ListHead) {
    win32_slist_header_compat *head = ListHead;
    WORD depth;

    DebugLog("%p", ListHead);
    if (!head)
        return 0;
    pthread_mutex_lock(&slist_mutex);
    depth = slist_depth(head);
    pthread_mutex_unlock(&slist_mutex);
    return depth;
}

DECLARE_CRT_EXPORT("InitializeSListHead", InitializeSListHead);
DECLARE_CRT_EXPORT("InterlockedPushEntrySList", InterlockedPushEntrySList);
DECLARE_CRT_EXPORT("InterlockedPopEntrySList", InterlockedPopEntrySList);
DECLARE_CRT_EXPORT("InterlockedFlushSList", InterlockedFlushSList);
DECLARE_CRT_EXPORT("QueryDepthSList", QueryDepthSList);
