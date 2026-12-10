#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdio.h>
#include <search.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

extern void WINAPI SetLastError(DWORD dwErrCode);

#define ERROR_INSUFFICIENT_BUFFER 122
#define ERROR_INVALID_PARAMETER 87

#define CP_UTF8 65001
#define EN_US_LANGID 0x0409
#define EN_US_LCID 0x0409
#define UNITED_STATES_GEOID 244

#define LOCALE_SISO639LANGNAME 0x0059
#define LOCALE_SISO3166CTRYNAME 0x005a
#define LOCALE_SNAME 0x005c
#define LOCALE_SISO639LANGNAME2 0x0067
#define LOCALE_SISO3166CTRYNAME2 0x0068
#define LOCALE_SLANGUAGE 0x0002
#define LOCALE_SCOUNTRY 0x0006
#define LOCALE_SABBREVLANGNAME 0x0003
#define LOCALE_SNATIVELANGNAME 0x0004
#define LOCALE_SNATIVECTRYNAME 0x0008
#define LOCALE_IDEFAULTLANGUAGE 0x0009
#define LOCALE_IDEFAULTCOUNTRY 0x000a
#define LOCALE_IDEFAULTCODEPAGE 0x000b
#define LOCALE_IDEFAULTANSICODEPAGE 0x1004
#define LOCALE_IDEFAULTMACCODEPAGE 0x1011
#define LOCALE_RETURN_NUMBER 0x20000000
#define LOCALE_NOUSEROVERRIDE 0x80000000
#define LOCALE_USE_CP_ACP 0x40000000
#define LOCALE_LCTYPE_MASK 0x0fffffff

#define GEO_NATION 1
#define GEO_LATITUDE 2
#define GEO_LONGITUDE 3
#define GEO_ISO2 4
#define GEO_ISO3 5
#define GEO_RFC1766 6
#define GEO_LCID 7
#define GEO_FRIENDLYNAME 8
#define GEO_OFFICIALNAME 9
#define GEO_ISO_UN_NUMBER 12
#define GEO_PARENT 13
#define GEO_NAME 17
#define GEO_ID 18

typedef struct _cpinfo {
    UINT MaxCharSize;
    BYTE DefaultChar[2];
    BYTE LeadByte[12];
} CPINFO, *LPCPINFO;

static void locale_parts(char language[3], char country[3])
{
    const char *locale = getenv("LC_ALL");
    const char *p;
    size_t length;

    strcpy(language, "en");
    strcpy(country, "US");

    if (!locale || !*locale)
        locale = getenv("LANG");
    if (!locale || !*locale || !strcmp(locale, "C") || !strcmp(locale, "POSIX"))
        return;

    length = 0;
    p = locale;
    while (*p && *p != '_' && *p != '-' && *p != '.' && length < 2)
        language[length++] = (char)tolower((unsigned char)*p++);
    language[length] = '\0';

    while (*p && *p != '_' && *p != '-')
        ++p;
    if (*p == '_' || *p == '-')
        ++p;
    length = 0;
    while (*p && *p != '.' && *p != '@' && length < 2)
        country[length++] = (char)toupper((unsigned char)*p++);
    country[length] = '\0';

    if (!language[0])
        strcpy(language, "en");
    if (!country[0])
        strcpy(country, "US");
}

/* The NLS string functions count the terminating null in their return
 * value, both for the required-size query and for a successful copy. */
static int copy_ascii_wide(const char *value, PWCHAR output, int capacity)
{
    size_t length = strlen(value);
    size_t required = length + 1;
    size_t i;

    if (capacity == 0)
        return (int)required;
    if (!output || capacity < (int)required) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (i = 0; i < required; ++i)
        output[i] = (unsigned char)value[i];
    return (int)required;
}

static int copy_ascii_narrow(const char *value, LPSTR output, int capacity)
{
    size_t length = strlen(value);
    size_t required = length + 1;

    if (capacity == 0)
        return (int)required;
    if (!output || capacity < (int)required) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    memcpy(output, value, required);
    return (int)required;
}

static DWORD WINAPI GetUserGeoID(DWORD geoClass)
{
    (void)geoClass;
    return UNITED_STATES_GEOID;
}

static int WINAPI GetGeoInfoW(DWORD location, DWORD geoType, PWCHAR lpGeoData,
                              int cchData, WORD language)
{
    char lang[3];
    char country[3];
    char value[32];

    (void)location;
    (void)language;
    locale_parts(lang, country);

    switch (geoType) {
        case GEO_ISO2:
            snprintf(value, sizeof value, "%s", country);
            break;
        case GEO_ISO3:
            snprintf(value, sizeof value, "%s%s", country, !strcmp(country, "US") ? "A" : "");
            break;
        case GEO_RFC1766:
        case GEO_NAME:
            snprintf(value, sizeof value, "%s-%s", lang, country);
            break;
        case GEO_LCID:
            snprintf(value, sizeof value, "%08x", EN_US_LCID);
            break;
        case GEO_ID:
        case GEO_PARENT:
            snprintf(value, sizeof value, "%u", UNITED_STATES_GEOID);
            break;
        case GEO_FRIENDLYNAME:
        case GEO_OFFICIALNAME:
        case GEO_NATION:
            snprintf(value, sizeof value, "United States");
            break;
        default:
            SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
    }

    return copy_ascii_wide(value, lpGeoData, cchData);
}

static UINT WINAPI GetACP(VOID)
{
    return CP_UTF8;
}

static UINT WINAPI GetOEMCP(VOID)
{
    return CP_UTF8;
}

static WORD WINAPI GetUserDefaultUILanguage(VOID)
{
    return EN_US_LANGID;
}

static WORD WINAPI GetUserDefaultLangID(VOID)
{
    return EN_US_LANGID;
}

static WORD WINAPI GetSystemDefaultLangID(VOID)
{
    return EN_US_LANGID;
}

static DWORD WINAPI GetUserDefaultLCID(VOID)
{
    return EN_US_LCID;
}

static DWORD WINAPI GetSystemDefaultLCID(VOID)
{
    return EN_US_LCID;
}

static DWORD WINAPI GetThreadLocale(VOID)
{
    return EN_US_LCID;
}

static BOOL WINAPI IsValidCodePage(UINT codePage)
{
    return codePage == CP_UTF8 || codePage == 1252 || codePage == 437;
}

static BOOL WINAPI IsValidLocale(DWORD locale, DWORD flags)
{
    (void)flags;
    return locale == EN_US_LCID || locale == 0x1000 || locale == 0x2000 ||
           locale == 0x2400 || locale == 0x007f;
}

static BOOL WINAPI GetCPInfo(UINT codePage, LPCPINFO lpCPInfo)
{
    if (!lpCPInfo || !IsValidCodePage(codePage))
        return FALSE;
    memset(lpCPInfo, 0, sizeof *lpCPInfo);
    lpCPInfo->MaxCharSize = codePage == CP_UTF8 ? 4 : 1;
    lpCPInfo->DefaultChar[0] = '?';
    return TRUE;
}

static const char *locale_string(DWORD type, char storage[32])
{
    char lang[3];
    char country[3];

    locale_parts(lang, country);
    switch (type) {
        case LOCALE_SISO639LANGNAME:
            snprintf(storage, 32, "%s", lang);
            return storage;
        case LOCALE_SISO639LANGNAME2:
            snprintf(storage, 32, "%s", !strcmp(lang, "en") ? "eng" : lang);
            return storage;
        case LOCALE_SISO3166CTRYNAME:
            snprintf(storage, 32, "%s", country);
            return storage;
        case LOCALE_SISO3166CTRYNAME2:
            snprintf(storage, 32, "%s", !strcmp(country, "US") ? "USA" : country);
            return storage;
        case LOCALE_SNAME:
            snprintf(storage, 32, "%s-%s", lang, country);
            return storage;
        case LOCALE_SLANGUAGE:
        case LOCALE_SNATIVELANGNAME:
            return "English";
        case LOCALE_SABBREVLANGNAME:
            return "ENU";
        case LOCALE_SCOUNTRY:
        case LOCALE_SNATIVECTRYNAME:
            return "United States";
        case LOCALE_IDEFAULTLANGUAGE:
            return "0409";
        case LOCALE_IDEFAULTCOUNTRY:
            return "1";
        case LOCALE_IDEFAULTCODEPAGE:
        case LOCALE_IDEFAULTANSICODEPAGE:
        case LOCALE_IDEFAULTMACCODEPAGE:
            return "65001";
        default:
            return NULL;
    }
}

static int WINAPI GetLocaleInfoW(DWORD locale, DWORD lcType, PWCHAR lpLCData,
                                 int cchData)
{
    char storage[32];
    const char *value;
    DWORD type = lcType & LOCALE_LCTYPE_MASK;

    (void)locale;
    if (lcType & LOCALE_RETURN_NUMBER) {
        DWORD number;
        if (!lpLCData || cchData < 2) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        switch (type) {
            case LOCALE_IDEFAULTLANGUAGE:
                number = EN_US_LANGID;
                break;
            case LOCALE_IDEFAULTCOUNTRY:
                number = 1;
                break;
            case LOCALE_IDEFAULTCODEPAGE:
            case LOCALE_IDEFAULTANSICODEPAGE:
            case LOCALE_IDEFAULTMACCODEPAGE:
                number = CP_UTF8;
                break;
            default:
                SetLastError(ERROR_INVALID_PARAMETER);
                return 0;
        }
        memcpy(lpLCData, &number, sizeof number);
        return 2;
    }

    value = locale_string(type, storage);
    if (!value) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return copy_ascii_wide(value, lpLCData, cchData);
}

static int WINAPI GetLocaleInfoA(DWORD locale, DWORD lcType, LPSTR lpLCData,
                                 int cchData)
{
    char storage[32];
    const char *value;
    DWORD type = lcType & LOCALE_LCTYPE_MASK;

    (void)locale;
    if (lcType & LOCALE_RETURN_NUMBER) {
        DWORD number;
        if (!lpLCData || cchData < 4) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        switch (type) {
            case LOCALE_IDEFAULTLANGUAGE:
                number = EN_US_LANGID;
                break;
            case LOCALE_IDEFAULTCOUNTRY:
                number = 1;
                break;
            case LOCALE_IDEFAULTCODEPAGE:
            case LOCALE_IDEFAULTANSICODEPAGE:
            case LOCALE_IDEFAULTMACCODEPAGE:
                number = CP_UTF8;
                break;
            default:
                SetLastError(ERROR_INVALID_PARAMETER);
                return 0;
        }
        memcpy(lpLCData, &number, sizeof number);
        return 4;
    }

    value = locale_string(type, storage);
    if (!value) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return copy_ascii_narrow(value, lpLCData, cchData);
}


#define LCMAP_LOWERCASE 0x00000100
#define LCMAP_UPPERCASE 0x00000200
#define LCMAP_SORTKEY 0x00000400
#define LCMAP_BYTEREV 0x00000800
#define NORM_IGNORECASE 0x00000001
#define LINGUISTIC_IGNORECASE 0x00000010
#define CSTR_LESS_THAN 1
#define CSTR_EQUAL 2
#define CSTR_GREATER_THAN 3

static WCHAR map_wide_char(WCHAR ch, DWORD flags)
{
    if (flags & LCMAP_UPPERCASE) {
        if (ch >= 'a' && ch <= 'z')
            return ch - 'a' + 'A';
        return ch;
    }
    if (flags & LCMAP_LOWERCASE) {
        if (ch >= 'A' && ch <= 'Z')
            return ch - 'A' + 'a';
        return ch;
    }
    return ch;
}

static int map_string_w(DWORD flags, LPCWSTR source, int sourceChars,
                        LPWSTR destination, int destinationChars)
{
    int count;
    int i;

    if (!source || sourceChars == 0)
        return 0;
    count = sourceChars < 0 ? (int)CountWideChars(source) + 1 : sourceChars;
    if (count < 0)
        return 0;
    if (flags & LCMAP_SORTKEY) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (destinationChars == 0)
        return count;
    if (!destination || destinationChars < count) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (i = 0; i < count; ++i) {
        WCHAR ch = map_wide_char(source[i], flags);
        if (flags & LCMAP_BYTEREV)
            ch = (WCHAR)((ch >> 8) | (ch << 8));
        destination[i] = ch;
    }
    return count;
}

static int WINAPI LCMapStringW(DWORD locale, DWORD dwMapFlags, LPCWSTR lpSrcStr,
                               int cchSrc, LPWSTR lpDestStr, int cchDest)
{
    (void)locale;
    return map_string_w(dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

static int WINAPI LCMapStringEx(LPCWSTR lpLocaleName, DWORD dwMapFlags,
                                LPCWSTR lpSrcStr, int cchSrc, LPWSTR lpDestStr,
                                int cchDest, PVOID lpVersionInformation,
                                PVOID lpReserved, PVOID sortHandle)
{
    (void)lpLocaleName;
    (void)lpVersionInformation;
    (void)lpReserved;
    (void)sortHandle;
    return map_string_w(dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

static int WINAPI LCMapStringA(DWORD locale, DWORD dwMapFlags, LPCSTR lpSrcStr,
                               int cchSrc, LPSTR lpDestStr, int cchDest)
{
    int count;
    int i;

    (void)locale;
    if (!lpSrcStr || cchSrc == 0)
        return 0;
    count = cchSrc < 0 ? (int)strlen(lpSrcStr) + 1 : cchSrc;
    if (dwMapFlags & LCMAP_SORTKEY) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (cchDest == 0)
        return count;
    if (!lpDestStr || cchDest < count) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (i = 0; i < count; ++i) {
        unsigned char ch = (unsigned char)lpSrcStr[i];
        if ((dwMapFlags & LCMAP_UPPERCASE) && ch >= 'a' && ch <= 'z')
            ch = ch - 'a' + 'A';
        if ((dwMapFlags & LCMAP_LOWERCASE) && ch >= 'A' && ch <= 'Z')
            ch = ch - 'A' + 'a';
        lpDestStr[i] = (char)ch;
    }
    return count;
}

static int compare_wide_ordinal(LPCWCH first, int firstCount,
                                LPCWCH second, int secondCount,
                                bool ignoreCase)
{
    int firstLength = firstCount < 0 ? (int)CountWideChars(first) : firstCount;
    int secondLength = secondCount < 0 ? (int)CountWideChars(second) : secondCount;
    int common = firstLength < secondLength ? firstLength : secondLength;
    int i;

    for (i = 0; i < common; ++i) {
        WCHAR a = first[i];
        WCHAR b = second[i];
        if (ignoreCase) {
            if (a >= 'A' && a <= 'Z')
                a = a - 'A' + 'a';
            if (b >= 'A' && b <= 'Z')
                b = b - 'A' + 'a';
        }
        if (a < b)
            return -1;
        if (a > b)
            return 1;
    }
    if (firstLength < secondLength)
        return -1;
    if (firstLength > secondLength)
        return 1;
    return 0;
}

static int compare_narrow_ordinal(LPCSTR first, int firstCount,
                                  LPCSTR second, int secondCount,
                                  bool ignoreCase)
{
    int firstLength = firstCount < 0 ? (int)strlen(first) : firstCount;
    int secondLength = secondCount < 0 ? (int)strlen(second) : secondCount;
    int common = firstLength < secondLength ? firstLength : secondLength;
    int i;

    for (i = 0; i < common; ++i) {
        unsigned char a = (unsigned char)first[i];
        unsigned char b = (unsigned char)second[i];
        if (ignoreCase) {
            a = (unsigned char)tolower(a);
            b = (unsigned char)tolower(b);
        }
        if (a < b)
            return -1;
        if (a > b)
            return 1;
    }
    if (firstLength < secondLength)
        return -1;
    if (firstLength > secondLength)
        return 1;
    return 0;
}

static int compare_result(int comparison)
{
    if (comparison < 0)
        return CSTR_LESS_THAN;
    if (comparison > 0)
        return CSTR_GREATER_THAN;
    return CSTR_EQUAL;
}

static int WINAPI CompareStringW(DWORD locale, DWORD dwCmpFlags, LPCWCH lpString1,
                                 int cchCount1, LPCWCH lpString2, int cchCount2)
{
    bool ignoreCase = (dwCmpFlags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) != 0;

    (void)locale;
    if (!lpString1 || !lpString2)
        return 0;
    return compare_result(compare_wide_ordinal(lpString1, cchCount1,
                                               lpString2, cchCount2,
                                               ignoreCase));
}

static int WINAPI CompareStringA(DWORD locale, DWORD dwCmpFlags, LPCSTR lpString1,
                                 int cchCount1, LPCSTR lpString2, int cchCount2)
{
    bool ignoreCase = (dwCmpFlags & NORM_IGNORECASE) != 0;

    (void)locale;
    if (!lpString1 || !lpString2)
        return 0;
    return compare_result(compare_narrow_ordinal(lpString1, cchCount1,
                                                 lpString2, cchCount2,
                                                 ignoreCase));
}

static int WINAPI CompareStringEx(LPCWSTR lpLocaleName, DWORD dwCmpFlags,
                                  LPCWCH lpString1, int cchCount1,
                                  LPCWCH lpString2, int cchCount2,
                                  PVOID lpVersionInformation, PVOID lpReserved,
                                  PVOID lParam)
{
    bool ignoreCase = (dwCmpFlags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) != 0;

    (void)lpLocaleName;
    (void)lpVersionInformation;
    (void)lpReserved;
    (void)lParam;
    if (!lpString1 || !lpString2)
        return 0;
    return compare_result(compare_wide_ordinal(lpString1, cchCount1,
                                               lpString2, cchCount2,
                                               ignoreCase));
}

static int WINAPI CompareStringOrdinal(LPCWCH lpString1, int cchCount1,
                                       LPCWCH lpString2, int cchCount2,
                                       BOOL bIgnoreCase)
{
    if (!lpString1 || !lpString2)
        return 0;
    return compare_result(compare_wide_ordinal(lpString1, cchCount1,
                                               lpString2, cchCount2,
                                               bIgnoreCase != 0));
}

static DWORD WINAPI LocaleNameToLCID(PVOID lpName, DWORD dwFlags)
{
    (void)lpName;
    (void)dwFlags;
    return EN_US_LCID;
}

static int WINAPI GetLocaleInfoEx(LPCWSTR lpLocaleName, DWORD lcType,
                                  LPWSTR lpLCData, int cchData)
{
    (void)lpLocaleName;
    return GetLocaleInfoW(EN_US_LCID, lcType, lpLCData, cchData);
}

static int WINAPI GetUserDefaultLocaleName(PWCHAR lpLocaleName,
                                           int cchLocaleName)
{
    char language[3], country[3], storage[32];
    int result;

    locale_parts(language, country);
    snprintf(storage, sizeof storage, "%s-%s", language, country);
    if (cchLocaleName == 0)
        return (int)strlen(storage) + 1;
    result = copy_ascii_wide(storage, lpLocaleName, cchLocaleName);
    return result;
}

static BOOL WINAPI AreFileApisANSI(VOID)
{
    return TRUE;
}

DECLARE_CRT_EXPORT("GetUserGeoID", GetUserGeoID);
DECLARE_CRT_EXPORT("GetGeoInfoW", GetGeoInfoW);
DECLARE_CRT_EXPORT("GetACP", GetACP);
DECLARE_CRT_EXPORT("GetOEMCP", GetOEMCP);
DECLARE_CRT_EXPORT("GetUserDefaultUILanguage", GetUserDefaultUILanguage);
DECLARE_CRT_EXPORT("GetUserDefaultLangID", GetUserDefaultLangID);
DECLARE_CRT_EXPORT("GetSystemDefaultLangID", GetSystemDefaultLangID);
DECLARE_CRT_EXPORT("GetUserDefaultLCID", GetUserDefaultLCID);
DECLARE_CRT_EXPORT("GetSystemDefaultLCID", GetSystemDefaultLCID);
DECLARE_CRT_EXPORT("GetThreadLocale", GetThreadLocale);
DECLARE_CRT_EXPORT("IsValidCodePage", IsValidCodePage);
DECLARE_CRT_EXPORT("IsValidLocale", IsValidLocale);
DECLARE_CRT_EXPORT("GetCPInfo", GetCPInfo);
DECLARE_CRT_EXPORT("GetLocaleInfoW", GetLocaleInfoW);
DECLARE_CRT_EXPORT("GetLocaleInfoA", GetLocaleInfoA);
DECLARE_CRT_EXPORT("GetLocaleInfoEx", GetLocaleInfoEx);
DECLARE_CRT_EXPORT("LCMapStringW", LCMapStringW);
DECLARE_CRT_EXPORT("LCMapStringA", LCMapStringA);
DECLARE_CRT_EXPORT("LCMapStringEx", LCMapStringEx);
DECLARE_CRT_EXPORT("CompareStringW", CompareStringW);
DECLARE_CRT_EXPORT("CompareStringA", CompareStringA);
DECLARE_CRT_EXPORT("CompareStringEx", CompareStringEx);
DECLARE_CRT_EXPORT("CompareStringOrdinal", CompareStringOrdinal);
DECLARE_CRT_EXPORT("LocaleNameToLCID", LocaleNameToLCID);
DECLARE_CRT_EXPORT("GetUserDefaultLocaleName", GetUserDefaultLocaleName);
DECLARE_CRT_EXPORT("AreFileApisANSI", AreFileApisANSI);
