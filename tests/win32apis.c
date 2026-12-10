// Host-side tests for Win32 API correctness: SLIST layout, locale string
// semantics, shell path handling and registry behavior.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <search.h>

#include "winnt_types.h"
#include "winapi_abi.h"

extern struct hsearch_data crtexports;

#define CP_UTF8 65001
#define LOCALE_SNAME 0x005c
#define GEO_ISO2 4

typedef struct _cpinfo {
    UINT MaxCharSize;
    BYTE DefaultChar[2];
    BYTE LeadByte[12];
} CPINFO, *LPCPINFO;

typedef BOOL (WINAPI *getcpinfo_t)(UINT, LPCPINFO);
typedef int (WINAPI *getlocaleinfow_t)(DWORD, DWORD, PWCHAR, int);
typedef int (WINAPI *getlocaleinfoa_t)(DWORD, DWORD, LPSTR, int);
typedef int (WINAPI *getgeoinfo_t)(DWORD, DWORD, PWCHAR, int, WORD);
typedef int (WINAPI *getuserdeflocale_t)(PWCHAR, int);
typedef VOID (WINAPI *initslist_t)(PVOID);
typedef PVOID (WINAPI *pushslist_t)(PVOID, PVOID);
typedef PVOID (WINAPI *popslist_t)(PVOID);
typedef PVOID (WINAPI *flushslist_t)(PVOID);
typedef WORD (WINAPI *querydepth_t)(PVOID);
typedef LONG (WINAPI *shfoldersubdir_t)(PVOID, int, HANDLE, DWORD, LPCWSTR, PWCHAR);
typedef LONG (WINAPI *regcreatekeyex_t)(HANDLE, PVOID, DWORD, PVOID, DWORD, PVOID, PVOID, PVOID, PDWORD);
typedef DWORD (WINAPI *reggetvalue_t)(PVOID, LPCSTR, LPCSTR, DWORD, LPDWORD, PVOID, LPDWORD);

static void *lookup(const char *name)
{
    ENTRY e = { (char *)name, NULL }, *ep = NULL;
    hsearch_r(e, FIND, &ep, &crtexports);
    return ep ? ep->data : NULL;
}

#define CHECK(x) do {                                               \
        if (!(x)) {                                                 \
                printf("FAIL %d: %s\n", __LINE__, #x);              \
                fails++;                                            \
        }                                                           \
} while (0)

static int fails;

static void wide_copy(PWCHAR out, const char *in)
{
    while ((*out++ = (unsigned char)*in++))
        ;
}

static int wide_equal(PWCHAR a, const char *b)
{
    while (*a && *b) {
        if (*a != (unsigned char)*b)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void test_cpinfo(void)
{
    getcpinfo_t GetCPInfo = lookup("GetCPInfo");
    CPINFO info;

    CHECK(GetCPInfo != NULL);
    if (!GetCPInfo)
        return;

    memset(&info, 0, sizeof info);
    CHECK(GetCPInfo(CP_UTF8, &info));
    CHECK(info.MaxCharSize == 4);

    memset(&info, 0, sizeof info);
    CHECK(GetCPInfo(1252, &info));
    CHECK(info.MaxCharSize == 1);
}

static void test_locale_lengths(void)
{
    getlocaleinfow_t GetLocaleInfoW = lookup("GetLocaleInfoW");
    getlocaleinfoa_t GetLocaleInfoA = lookup("GetLocaleInfoA");
    getgeoinfo_t GetGeoInfoW = lookup("GetGeoInfoW");
    getuserdeflocale_t GetUserDefaultLocaleName = lookup("GetUserDefaultLocaleName");
    WCHAR wide[64];
    char narrow[64];
    int required;
    int result;

    CHECK(GetLocaleInfoW && GetLocaleInfoA && GetGeoInfoW && GetUserDefaultLocaleName);
    if (!GetLocaleInfoW || !GetLocaleInfoA || !GetGeoInfoW || !GetUserDefaultLocaleName)
        return;

    /* LOCALE_SNAME is "en-US" in the default environment: 5 characters.
     * The success return counts the terminating null. */
    required = GetLocaleInfoW(0x0409, LOCALE_SNAME, NULL, 0);
    CHECK(required == 6);
    memset(wide, 0, sizeof wide);
    result = GetLocaleInfoW(0x0409, LOCALE_SNAME, wide, 64);
    CHECK(result == required);
    CHECK(wide_equal(wide, "en-US"));

    /* A buffer one character too small must fail without writing. */
    result = GetLocaleInfoW(0x0409, LOCALE_SNAME, wide, 5);
    CHECK(result == 0);

    required = GetLocaleInfoA(0x0409, LOCALE_SNAME, NULL, 0);
    CHECK(required == 6);
    memset(narrow, 0, sizeof narrow);
    result = GetLocaleInfoA(0x0409, LOCALE_SNAME, narrow, 64);
    CHECK(result == 6);
    CHECK(!strcmp(narrow, "en-US"));

    /* GetGeoInfoW GEO_ISO2 is a two letter country code plus null. */
    required = GetGeoInfoW(244, GEO_ISO2, NULL, 0, 0);
    CHECK(required == 3);
    memset(wide, 0, sizeof wide);
    result = GetGeoInfoW(244, GEO_ISO2, wide, 64, 0);
    CHECK(result == required);
    CHECK(wide[0] != 0 && wide[1] != 0 && wide[2] == 0);

    /* GetUserDefaultLocaleName equally counts the terminating null. */
    required = GetUserDefaultLocaleName(NULL, 0);
    CHECK(required == 6);
    memset(wide, 0, sizeof wide);
    result = GetUserDefaultLocaleName(wide, 64);
    CHECK(result == required);
}

static void test_slist(void)
{
    initslist_t InitializeSListHead = lookup("InitializeSListHead");
    pushslist_t InterlockedPushEntrySList = lookup("InterlockedPushEntrySList");
    popslist_t InterlockedPopEntrySList = lookup("InterlockedPopEntrySList");
    flushslist_t InterlockedFlushSList = lookup("InterlockedFlushSList");
    querydepth_t QueryDepthSList = lookup("QueryDepthSList");

    struct entry {
        struct entry *next;
    } __attribute__((aligned(16)));

    static struct entry entries[3] __attribute__((aligned(16)));
#ifdef __x86_64__
    static unsigned char head[16] __attribute__((aligned(16)));
#else
    static unsigned char head[8] __attribute__((aligned(8)));
#endif

    CHECK(InitializeSListHead && InterlockedPushEntrySList &&
          InterlockedPopEntrySList && InterlockedFlushSList && QueryDepthSList);
    if (!InitializeSListHead || !InterlockedPushEntrySList ||
        !InterlockedPopEntrySList || !InterlockedFlushSList || !QueryDepthSList)
        return;

    memset(head, 0xaa, sizeof head);
    InitializeSListHead(head);
    for (size_t i = 0; i < sizeof head; i++)
        CHECK(head[i] == 0);

    CHECK(QueryDepthSList(head) == 0);
    CHECK(InterlockedPushEntrySList(head, &entries[0]) == NULL);
    CHECK(QueryDepthSList(head) == 1);
    CHECK(InterlockedPushEntrySList(head, &entries[1]) == &entries[0]);
    CHECK(QueryDepthSList(head) == 2);

#ifdef __x86_64__
    {
        /* Windows HeaderX64 layout: depth in bits 0-15 of the first qword,
         * sequence in bits 16-63, the 16-byte-aligned next pointer in the
         * second qword. Two pushes mean depth 2 and sequence 2. */
        uint64_t first_qword;
        uint64_t second_qword;
        memcpy(&first_qword, head, 8);
        memcpy(&second_qword, head + 8, 8);
        CHECK((first_qword & 0xffff) == 2);
        CHECK(((first_qword >> 16) & 0xffffffffffffULL) == 2);
        CHECK(second_qword == (uint64_t)(uintptr_t)&entries[1]);
    }
#else
    {
        /* x86 layout: next pointer, then depth and sequence. */
        uint32_t next;
        uint16_t depth;
        uint16_t sequence;
        memcpy(&next, head, 4);
        memcpy(&depth, head + 4, 2);
        memcpy(&sequence, head + 6, 2);
        CHECK(next == (uint32_t)(uintptr_t)&entries[1]);
        CHECK(depth == 2);
        CHECK(sequence == 2);
    }
#endif

    CHECK(InterlockedPopEntrySList(head) == &entries[1]);
    CHECK(QueryDepthSList(head) == 1);
    CHECK(InterlockedPopEntrySList(head) == &entries[0]);
    CHECK(QueryDepthSList(head) == 0);
    CHECK(InterlockedPopEntrySList(head) == NULL);

    CHECK(InterlockedPushEntrySList(head, &entries[2]) == NULL);
    CHECK(InterlockedFlushSList(head) == &entries[2]);
    CHECK(QueryDepthSList(head) == 0);
    CHECK(InterlockedFlushSList(head) == NULL);
}

static void test_shell_folder_subdir(void)
{
    shfoldersubdir_t SHGetFolderPathAndSubDirW = lookup("SHGetFolderPathAndSubDirW");
    WCHAR buffer[260 + 8];
    WCHAR subdir[320];
    LONG result;
    size_t i;

    CHECK(SHGetFolderPathAndSubDirW != NULL);
    if (!SHGetFolderPathAndSubDirW)
        return;

    /* Normal append: CSIDL_APPDATA plus a short subdirectory. */
    memset(buffer, 0, sizeof buffer);
    {
        WCHAR shortsub[16];
        wide_copy(shortsub, "Test");
        result = SHGetFolderPathAndSubDirW(NULL, 0x1a, NULL, 0, shortsub, buffer);
        CHECK(result == 0);
        CHECK(wide_equal(buffer, "C:\\Users\\Default\\AppData\\Roaming\\Test"));
    }

    /* An overlong subdirectory must fail with an empty result and must not
     * touch memory beyond the MAX_PATH buffer. */
    for (i = 0; i < 300; i++)
        subdir[i] = 'a';
    subdir[300] = 0;

    memset(buffer, 0, sizeof buffer);
    for (i = 260; i < 260 + 8; i++)
        buffer[i] = 0xdead;
    result = SHGetFolderPathAndSubDirW(NULL, 0x1a, NULL, 0, subdir, buffer);
    CHECK(result != 0);
    CHECK(buffer[0] == 0);
    for (i = 260; i < 260 + 8; i++)
        CHECK(buffer[i] == 0xdead);
}

static void test_registry(void)
{
    regcreatekeyex_t RegCreateKeyExW = lookup("RegCreateKeyExW");
    reggetvalue_t RegGetValueA = lookup("RegGetValueA");
    HANDLE key = NULL;
    DWORD disposition = 0;
    char buffer[64];
    DWORD size;
    DWORD result;

    CHECK(RegCreateKeyExW && RegGetValueA);
    if (!RegCreateKeyExW || !RegGetValueA)
        return;

    result = RegCreateKeyExW((HANDLE)0x80000001, NULL, 0, NULL, 0, NULL, NULL,
                             &key, &disposition);
    CHECK(result == 0);
    CHECK(key != NULL);
    CHECK(disposition == 1);
    CHECK(RegCreateKeyExW((HANDLE)0x80000001, NULL, 0, NULL, 0, NULL, NULL,
                          NULL, NULL) != 0);

    /* ProductName is 28 characters, 29 bytes with the terminator. A buffer
     * of exactly 28 bytes must not be written to. */
    memset(buffer, 0x41, sizeof buffer);
    size = 28;
    result = RegGetValueA(NULL, NULL, "ProductName", 0, NULL, buffer, &size);
    CHECK(result != 0);
    CHECK((unsigned char)buffer[28] == 0x41);

    size = 29;
    result = RegGetValueA(NULL, NULL, "ProductName", 0, NULL, buffer, &size);
    CHECK(result == 0);
    CHECK(size == 29);
    CHECK(!strcmp(buffer, "Windows Server 2022 Standard"));

    /* A NULL data pointer is a size query. */
    size = 0;
    result = RegGetValueA(NULL, NULL, "ProductName", 0, NULL, NULL, &size);
    CHECK(result == 0);
    CHECK(size == 29);

    size = 4;
    result = RegGetValueA(NULL, NULL, "CurrentVersion", 0, NULL, buffer, &size);
    CHECK(result == 0);
    CHECK(!strcmp(buffer, "6.3"));
}

int main(void)
{
    /* The locale implementation derives its strings from the environment,
     * so pin it to a known value before the constructors run their users. */
    setenv("LC_ALL", "en_US.UTF-8", 1);
    setenv("LANG", "en_US.UTF-8", 1);

    test_cpinfo();
    test_locale_lengths();
    test_slist();
    test_shell_folder_subdir();
    test_registry();

    if (fails) {
        printf("win32 api checks failed: %d\n", fails);
        return 1;
    }
    printf("win32 api checks passed\n");
    return 0;
}
