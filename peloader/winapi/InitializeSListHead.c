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
typedef struct _win32_slist_header_compat {
    win32_slist_entry_compat *next;
    uint16_t depth;
    uint16_t sequence;
    uint32_t reserved;
} win32_slist_header_compat;
#else
typedef struct _win32_slist_header_compat {
    win32_slist_entry_compat *next;
    uint16_t depth;
    uint16_t sequence;
} win32_slist_header_compat;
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
    first = head->next;
    entry->next = first;
    head->next = entry;
    head->depth++;
    head->sequence++;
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
    entry = head->next;
    if (entry) {
        head->next = entry->next;
        if (head->depth)
            head->depth--;
        head->sequence++;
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
    entry = head->next;
    head->next = NULL;
    head->depth = 0;
    head->sequence++;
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
    depth = head->depth;
    pthread_mutex_unlock(&slist_mutex);
    return depth;
}

DECLARE_CRT_EXPORT("InitializeSListHead", InitializeSListHead);
DECLARE_CRT_EXPORT("InterlockedPushEntrySList", InterlockedPushEntrySList);
DECLARE_CRT_EXPORT("InterlockedPopEntrySList", InterlockedPopEntrySList);
DECLARE_CRT_EXPORT("InterlockedFlushSList", InterlockedFlushSList);
DECLARE_CRT_EXPORT("QueryDepthSList", QueryDepthSList);
