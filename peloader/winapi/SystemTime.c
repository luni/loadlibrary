#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <stdlib.h>
#include <time.h>
#include <assert.h>

#include "winnt_types.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

typedef struct _SYSTEMTIME {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
} SYSTEMTIME, *PSYSTEMTIME;

typedef struct _TIME_ZONE_INFORMATION {
    LONG Bias;
    WCHAR StandardName[32];
    SYSTEMTIME StandardDate;
    LONG StandardBias;
    WCHAR DaylightName[32];
    SYSTEMTIME DaylightDate;
    LONG DaylightBias;
} TIME_ZONE_INFORMATION, *PTIME_ZONE_INFORMATION;

extern void WINAPI SetLastError(DWORD dwErrCode);

#define ERROR_INVALID_PARAMETER 87
#define TIME_ZONE_ID_UNKNOWN 0
#define TIME_ZONE_ID_STANDARD 1
#define TIME_ZONE_ID_DAYLIGHT 2
#define FILETIME_UNIX_EPOCH_DIFFERENCE 116444736000000000ULL
#define PERFORMANCE_FREQUENCY 10000000LL

static uint64_t filetime_to_uint64(const FILETIME *filetime)
{
    return ((uint64_t)filetime->dwHighDateTime << 32) |
           filetime->dwLowDateTime;
}

static void uint64_to_filetime(uint64_t value, FILETIME *filetime)
{
    filetime->dwLowDateTime = (DWORD)value;
    filetime->dwHighDateTime = (DWORD)(value >> 32);
}

/* Proleptic Gregorian calendar conversions, after Howard Hinnant's
 * algorithms. Unlike timegm/gmtime they cover the whole FILETIME range,
 * including everything between 1601 and the Unix epoch. */

/* Days since 1970-01-01. */
static int64_t days_from_civil(int64_t year, unsigned month, unsigned day)
{
    int64_t era;
    unsigned yoe, doy, doe;

    year -= month <= 2;
    era = (year >= 0 ? year : year - 399) / 400;
    yoe = (unsigned)(year - era * 400);
    doy = (153 * (month + (month > 2 ? (unsigned)-3 : 9)) + 2) / 5 + day - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static void civil_from_days(int64_t z, int64_t *year, unsigned *month,
                            unsigned *day, unsigned *weekday)
{
    int64_t era;
    unsigned doe, yoe, doy, mp;

    *weekday = (unsigned)(((z + 4) % 7 + 7) % 7); /* 1970-01-01 was a Thursday */

    z += 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = (unsigned)(z - era * 146097);
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    *year = (int64_t)yoe + era * 400;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    *day = doy - (153 * mp + 2) / 5 + 1;
    *month = mp + (mp < 10 ? 3 : (unsigned)-9);
    *year += *month <= 2;
}

static BOOL systemtime_valid(const SYSTEMTIME *systemtime)
{
    static const WORD month_days[] = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    WORD days;
    BOOL leap;

    /* SystemTimeToFileTime documents the supported range as 1601-30827. */
    if (systemtime->wYear < 1601 || systemtime->wYear > 30827 ||
        systemtime->wMonth < 1 || systemtime->wMonth > 12)
        return FALSE;

    leap = (systemtime->wYear % 4 == 0 && systemtime->wYear % 100 != 0) ||
           systemtime->wYear % 400 == 0;
    days = month_days[systemtime->wMonth - 1];
    if (systemtime->wMonth == 2 && leap)
        days++;

    if (systemtime->wDay < 1 || systemtime->wDay > days ||
        systemtime->wHour > 23 || systemtime->wMinute > 59 ||
        systemtime->wSecond > 59 || systemtime->wMilliseconds > 999)
        return FALSE;
    return TRUE;
}

/* Seconds of the day from a validated SYSTEMTIME. */
static int64_t systemtime_seconds(const SYSTEMTIME *systemtime)
{
    int64_t days = days_from_civil(systemtime->wYear, systemtime->wMonth,
                                   systemtime->wDay);

    return days * 86400 + systemtime->wHour * 3600 +
           systemtime->wMinute * 60 + systemtime->wSecond;
}

static void systemtime_from_tm(const struct tm *tm, WORD milliseconds,
                               PSYSTEMTIME systemtime)
{
    systemtime->wYear = tm->tm_year + 1900;
    systemtime->wMonth = tm->tm_mon + 1;
    systemtime->wDayOfWeek = tm->tm_wday;
    systemtime->wDay = tm->tm_mday;
    systemtime->wHour = tm->tm_hour;
    systemtime->wMinute = tm->tm_min;
    systemtime->wSecond = tm->tm_sec;
    systemtime->wMilliseconds = milliseconds;
}

static BOOL tm_from_systemtime(const SYSTEMTIME *systemtime, struct tm *tm)
{
    if (!systemtime->wYear || systemtime->wMonth < 1 ||
        systemtime->wMonth > 12 || systemtime->wDay < 1 ||
        systemtime->wDay > 31 || systemtime->wHour > 23 ||
        systemtime->wMinute > 59 || systemtime->wSecond > 60 ||
        systemtime->wMilliseconds > 999)
        return FALSE;

    memset(tm, 0, sizeof *tm);
    tm->tm_year = systemtime->wYear - 1900;
    tm->tm_mon = systemtime->wMonth - 1;
    tm->tm_mday = systemtime->wDay;
    tm->tm_hour = systemtime->wHour;
    tm->tm_min = systemtime->wMinute;
    tm->tm_sec = systemtime->wSecond;
    tm->tm_isdst = -1;
    return TRUE;
}

static time_t timegm_from_systemtime(const SYSTEMTIME *systemtime,
                                     WORD *milliseconds)
{
    struct tm tm;
    time_t result;

    if (!tm_from_systemtime(systemtime, &tm))
        return (time_t)-1;
    result = timegm(&tm);
    if (milliseconds)
        *milliseconds = systemtime->wMilliseconds;
    return result;
}

static long local_utc_offset_seconds(time_t when)
{
    struct tm local_tm;

    tzset();
    if (!localtime_r(&when, &local_tm))
        return 0;
    return (long)local_tm.tm_gmtoff;
}

// These routines are called to check if signing certificates have expired, so
// should return similar values.

STATIC VOID WINAPI GetSystemTime(PSYSTEMTIME lpSystemTime) {
    struct timespec now;
    struct tm utc_tm;
    time_t seconds;

    if (!lpSystemTime)
        return;
    clock_gettime(CLOCK_REALTIME, &now);
    seconds = now.tv_sec;
    if (!gmtime_r(&seconds, &utc_tm)) {
        memset(lpSystemTime, 0, sizeof *lpSystemTime);
        return;
    }
    systemtime_from_tm(&utc_tm, now.tv_nsec / 1000000, lpSystemTime);
}

STATIC VOID WINAPI GetLocalTime(PSYSTEMTIME lpSystemTime) {
    struct timespec now;
    struct tm local_tm;
    time_t seconds;

    if (!lpSystemTime)
        return;
    clock_gettime(CLOCK_REALTIME, &now);
    seconds = now.tv_sec;
    tzset();
    if (!localtime_r(&seconds, &local_tm)) {
        memset(lpSystemTime, 0, sizeof *lpSystemTime);
        return;
    }
    systemtime_from_tm(&local_tm, now.tv_nsec / 1000000, lpSystemTime);
}

STATIC BOOL WINAPI SystemTimeToFileTime(SYSTEMTIME *lpSystemTime, PFILETIME lpFileTime) {
    int64_t seconds;
    uint64_t ticks;

    if (!lpSystemTime || !lpFileTime)
        return FALSE;
    /* Invalid dates (e.g. February 30th) must be rejected, not normalized. */
    if (!systemtime_valid(lpSystemTime)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    seconds = systemtime_seconds(lpSystemTime);
    ticks = (uint64_t)(seconds * 10000000LL +
                       lpSystemTime->wMilliseconds * 10000LL +
                       (int64_t)FILETIME_UNIX_EPOCH_DIFFERENCE);
    uint64_to_filetime(ticks, lpFileTime);
    return TRUE;
}

static VOID filetime_now(PFILETIME lpSystemTimeAsFileTime) {
    struct timespec now;
    uint64_t ticks;

    clock_gettime(CLOCK_REALTIME, &now);
    ticks = (uint64_t)((int64_t)now.tv_sec * 10000000LL +
                       now.tv_nsec / 100 +
                       (int64_t)FILETIME_UNIX_EPOCH_DIFFERENCE);
    uint64_to_filetime(ticks, lpSystemTimeAsFileTime);
}

STATIC VOID WINAPI GetSystemTimePreciseAsFileTime(PFILETIME lpSystemTimeAsFileTime) {
    if (lpSystemTimeAsFileTime)
        filetime_now(lpSystemTimeAsFileTime);
}

STATIC VOID WINAPI GetSystemTimeAsFileTime(PVOID lpSystemTimeAsFileTime) {
    if (lpSystemTimeAsFileTime)
        filetime_now(lpSystemTimeAsFileTime);
}

STATIC BOOL WINAPI QueryPerformanceCounter(LARGE_INTEGER *lpPerformanceCount) {
    struct timespec tm;

    SetLastError(0);
    if (!lpPerformanceCount)
        return FALSE;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &tm) != 0)
        return FALSE;

    *lpPerformanceCount = tm.tv_sec * PERFORMANCE_FREQUENCY +
                          tm.tv_nsec / 100;
    return TRUE;
}

STATIC DWORD WINAPI GetTickCount(VOID) {
    struct timespec tm;

    clock_gettime(CLOCK_MONOTONIC, &tm);
    return (DWORD)(tm.tv_sec * 1000ULL + tm.tv_nsec / 1000000ULL);
}

STATIC ULONGLONG WINAPI GetTickCount64(VOID) {
    struct timespec tm;

    clock_gettime(CLOCK_MONOTONIC, &tm);
    return tm.tv_sec * 1000ULL + tm.tv_nsec / 1000000ULL;
}

STATIC BOOL WINAPI QueryPerformanceFrequency(LARGE_INTEGER *lpFrequency) {
    if (!lpFrequency)
        return FALSE;
    *lpFrequency = PERFORMANCE_FREQUENCY;
    SetLastError(0);
    return TRUE;
}

STATIC BOOL WINAPI
GetProcessTimes(HANDLE hProcess, PFILETIME lpCreationTime, PFILETIME lpExitTime, PFILETIME lpKernelTime,
                PFILETIME lpUserTime) {
    SetLastError(0);
    DebugLog("called");
    return FALSE;
}

STATIC BOOL WINAPI DosDateTimeToFileTime(WORD wFatDate, WORD wFatTime, PFILETIME lpFileTime) {
    SYSTEMTIME systemtime;

    if (!lpFileTime)
        return FALSE;
    memset(&systemtime, 0, sizeof systemtime);
    systemtime.wYear = ((wFatDate >> 9) & 0x7f) + 1980;
    systemtime.wMonth = (wFatDate >> 5) & 0x0f;
    systemtime.wDay = wFatDate & 0x1f;
    systemtime.wHour = (wFatTime >> 11) & 0x1f;
    systemtime.wMinute = (wFatTime >> 5) & 0x3f;
    systemtime.wSecond = (wFatTime & 0x1f) * 2;
    return SystemTimeToFileTime(&systemtime, lpFileTime);
}

STATIC BOOL WINAPI FileTimeToSystemTime(PFILETIME lpFileTime, PSYSTEMTIME lpSystemTime) {
    uint64_t ticks;
    uint64_t total_seconds;
    int64_t unix_seconds;
    int64_t days;
    unsigned day_seconds;
    int64_t year;
    unsigned month, day, weekday;

    if (!lpFileTime || !lpSystemTime)
        return FALSE;
    ticks = filetime_to_uint64(lpFileTime);

    lpSystemTime->wMilliseconds = (WORD)((ticks % 10000000ULL) / 10000ULL);
    total_seconds = ticks / 10000000ULL;

    /* Convert through the Unix epoch; the result is negative for the first
     * 269 years of the FILETIME range, which the civil calendar conversion
     * handles correctly. */
    unix_seconds = (int64_t)(total_seconds / 86400) * 86400 +
                   (int64_t)(total_seconds % 86400) -
                   (int64_t)(FILETIME_UNIX_EPOCH_DIFFERENCE / 10000000ULL);
    days = unix_seconds / 86400;
    if (unix_seconds < 0 && unix_seconds % 86400)
        days--;
    day_seconds = (unsigned)(unix_seconds - days * 86400);

    civil_from_days(days, &year, &month, &day, &weekday);
    /* FILETIME stays within years 1601-30827 by definition. */
    if (year < 1601 || year > 0xFFFF)
        return FALSE;

    lpSystemTime->wYear = (WORD)year;
    lpSystemTime->wMonth = (WORD)month;
    lpSystemTime->wDayOfWeek = (WORD)weekday;
    lpSystemTime->wDay = (WORD)day;
    lpSystemTime->wHour = (WORD)(day_seconds / 3600);
    lpSystemTime->wMinute = (WORD)((day_seconds / 60) % 60);
    lpSystemTime->wSecond = (WORD)(day_seconds % 60);
    return TRUE;
}

STATIC LONG WINAPI CompareFileTime(PFILETIME lpFileTime1, PFILETIME lpFileTime2) {
    uint64_t first = filetime_to_uint64(lpFileTime1);
    uint64_t second = filetime_to_uint64(lpFileTime2);

    if (first < second)
        return -1;
    if (first > second)
        return 1;
    return 0;
}

STATIC DWORD WINAPI GetTimeZoneInformation(PTIME_ZONE_INFORMATION lpTimeZoneInformation) {
    time_t now;
    long offset;

    if (!lpTimeZoneInformation)
        return (DWORD)-1;
    memset(lpTimeZoneInformation, 0, sizeof *lpTimeZoneInformation);
    now = time(NULL);
    offset = local_utc_offset_seconds(now);
    lpTimeZoneInformation->Bias = (LONG)(-offset / 60);
    return TIME_ZONE_ID_UNKNOWN;
}

STATIC BOOL WINAPI SystemTimeToTzSpecificLocalTime(PVOID lpTimeZoneInformation,
                                                   PSYSTEMTIME lpUniversalTime,
                                                   PSYSTEMTIME lpLocalTime) {
    time_t utc_seconds;
    struct tm local_tm;

    (void)lpTimeZoneInformation;
    if (!lpUniversalTime || !lpLocalTime)
        return FALSE;
    utc_seconds = timegm_from_systemtime(lpUniversalTime, NULL);
    if (utc_seconds == (time_t)-1)
        return FALSE;
    tzset();
    if (!localtime_r(&utc_seconds, &local_tm))
        return FALSE;
    systemtime_from_tm(&local_tm, lpUniversalTime->wMilliseconds, lpLocalTime);
    return TRUE;
}

STATIC BOOL WINAPI FileTimeToLocalFileTime(PFILETIME lpFileTime, PFILETIME lpLocalFileTime) {
    uint64_t ticks;
    time_t utc_seconds;
    long offset;

    if (!lpFileTime || !lpLocalFileTime)
        return FALSE;
    ticks = filetime_to_uint64(lpFileTime);
    utc_seconds = (time_t)((ticks - FILETIME_UNIX_EPOCH_DIFFERENCE) / 10000000ULL);
    offset = local_utc_offset_seconds(utc_seconds);
    uint64_to_filetime(ticks + (uint64_t)((int64_t)offset * 10000000LL),
                       lpLocalFileTime);
    return TRUE;
}

STATIC BOOL WINAPI LocalFileTimeToFileTime(PFILETIME lpLocalFileTime, PFILETIME lpFileTime) {
    uint64_t ticks;
    time_t local_seconds;
    time_t utc_guess;
    long offset;

    if (!lpLocalFileTime || !lpFileTime)
        return FALSE;
    ticks = filetime_to_uint64(lpLocalFileTime);
    local_seconds = (time_t)((ticks - FILETIME_UNIX_EPOCH_DIFFERENCE) / 10000000ULL);
    utc_guess = local_seconds;
    offset = local_utc_offset_seconds(utc_guess);
    offset = local_utc_offset_seconds((time_t)(local_seconds - offset));
    uint64_to_filetime(ticks - (uint64_t)((int64_t)offset * 10000000LL),
                       lpFileTime);
    return TRUE;
}

DECLARE_CRT_EXPORT("GetSystemTime", GetSystemTime);

DECLARE_CRT_EXPORT("GetLocalTime", GetLocalTime);

DECLARE_CRT_EXPORT("SystemTimeToFileTime", SystemTimeToFileTime);

DECLARE_CRT_EXPORT("GetSystemTimePreciseAsFileTime", GetSystemTimePreciseAsFileTime);

DECLARE_CRT_EXPORT("GetSystemTimeAsFileTime", GetSystemTimeAsFileTime);

DECLARE_CRT_EXPORT("QueryPerformanceCounter", QueryPerformanceCounter);

DECLARE_CRT_EXPORT("QueryPerformanceFrequency", QueryPerformanceFrequency);

DECLARE_CRT_EXPORT("GetTickCount", GetTickCount);

DECLARE_CRT_EXPORT("GetTickCount64", GetTickCount64);

DECLARE_CRT_EXPORT("GetProcessTimes", GetProcessTimes);

DECLARE_CRT_EXPORT("DosDateTimeToFileTime", DosDateTimeToFileTime);

DECLARE_CRT_EXPORT("FileTimeToSystemTime", FileTimeToSystemTime);

DECLARE_CRT_EXPORT("CompareFileTime", CompareFileTime);

DECLARE_CRT_EXPORT("GetTimeZoneInformation", GetTimeZoneInformation);

DECLARE_CRT_EXPORT("SystemTimeToTzSpecificLocalTime", SystemTimeToTzSpecificLocalTime);

DECLARE_CRT_EXPORT("FileTimeToLocalFileTime", FileTimeToLocalFileTime);

DECLARE_CRT_EXPORT("LocalFileTimeToFileTime", LocalFileTimeToFileTime);
