#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>
#include <stdio.h>
#include <assert.h>
#include <stdlib.h>
#include <ctype.h>
#include <unistd.h>
#include <wchar.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"
#include "win32objects.h"

typedef struct _WIN32_FILE_ATTRIBUTE_DATA {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
} WIN32_FILE_ATTRIBUTE_DATA, *LPWIN32_FILE_ATTRIBUTE_DATA;

extern void WINAPI SetLastError(DWORD dwErrCode);

#define ERROR_FILE_NOT_FOUND 2
#define ERROR_INSUFFICIENT_BUFFER 122

#define FILE_ATTRIBUTE_NORMAL 128
#define FILE_ATTRIBUTE_DIRECTORY 16

#define INVALID_FILE_ATTRIBUTES -1;

static DWORD WINAPI GetFileAttributesW(PVOID lpFileName) {
    DWORD Result = FILE_ATTRIBUTE_NORMAL;
    char *filename = CreateAnsiFromWide(lpFileName);
    DebugLog("%p [%s]", lpFileName, filename);

    if (strstr(filename, "RebootActions") || strstr(filename, "RtSigs")
            ) {
        Result = INVALID_FILE_ATTRIBUTES;
        goto finish;
    }

    finish:
    free(filename);
    return Result;
}

static DWORD WINAPI
GetFileAttributesExW(PWCHAR lpFileName, DWORD fInfoLevelId, LPWIN32_FILE_ATTRIBUTE_DATA lpFileInformation) {
    char *filename = CreateAnsiFromWide(lpFileName);
    DebugLog("%p [%s], %u, %p", lpFileName, filename, fInfoLevelId, lpFileInformation);

    assert(fInfoLevelId == 0);

    lpFileInformation->dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
    free(filename);
    return TRUE;
}

enum {
    CREATE_NEW = 1,
    CREATE_ALWAYS = 2,
    OPEN_EXISTING = 3,
    OPEN_ALWAYS = 4,
    TRUNCATE_EXISTING = 5
};

static HANDLE WINAPI CreateFileA(PCHAR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, PVOID lpSecurityAttributes,
                                 DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    FILE *FileHandle;

    DebugLog("%p [%s], %#x, %#x, %p, %#x, %#x, %p", lpFileName, lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);

    // Translate path seperator.
    while (strchr(lpFileName, '\\'))
        *strchr(lpFileName, '\\') = '/';

    // I'm just going to tolower() everything.
    for (char *t = lpFileName; *t; t++)
        *t = tolower(*t);

    switch (dwCreationDisposition) {
        case OPEN_EXISTING:
            FileHandle = fopen(lpFileName, "r");
            break;
        case CREATE_ALWAYS:
            FileHandle = fopen("/dev/null", "w");
            break;
            // This is the disposition used by CreateTempFile().
        case CREATE_NEW:
            if (strstr(lpFileName, "/faketemp/")) {
                FileHandle = fopen(lpFileName, "w");
                // Unlink it immediately so it's cleaned up on exit.
                unlink(lpFileName);
            } else {
                FileHandle = fopen("/dev/null", "w");
            }
            break;
        default:
            abort();
    }

    DebugLog("%s => %p", lpFileName, FileHandle);

    SetLastError(ERROR_FILE_NOT_FOUND);
    return FileHandle ? FileHandle : INVALID_HANDLE_VALUE;
}


static HANDLE WINAPI
CreateFileW(PWCHAR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, PVOID lpSecurityAttributes,
            DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    FILE *FileHandle;
    char *filename = CreateAnsiFromWide(lpFileName);

    DebugLog("%p [%s], %#x, %#x, %p, %#x, %#x, %p", lpFileName, filename, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);

    // Translate path seperator.
    while (strchr(filename, '\\'))
        *strchr(filename, '\\') = '/';

    // I'm just going to tolower() everything.
    for (char *t = filename; *t; t++)
        *t = tolower(*t);

    //LogMessage("%u %s", dwCreationDisposition, filename);

    switch (dwCreationDisposition) {
        case OPEN_EXISTING:
            FileHandle = fopen(filename, "r");
            break;
        case CREATE_ALWAYS:
            FileHandle = fopen("/dev/null", "w");
            break;
            // This is the disposition used by CreateTempFile().
        case CREATE_NEW:
            if (strstr(filename, "/faketemp/")) {
                FileHandle = fopen(filename, "w");
                // Unlink it immediately so it's cleaned up on exit.
                unlink(filename);
                /*
            } else if (strstr(filename, "mpcache-")) {
                FileHandle = fopen(filename, "w");
                 */
            } else {
                FileHandle = fopen("/dev/null", "w");
            }
            break;
        default:
            abort();
    }

    DebugLog("%s => %p", filename, FileHandle);

    free(filename);

    SetLastError(ERROR_FILE_NOT_FOUND);
    return FileHandle ? FileHandle : INVALID_HANDLE_VALUE;
}

/**
 * TODO: handle 64 bit 
 */
static DWORD WINAPI
SetFilePointer(HANDLE hFile, LONG liDistanceToMove, LONG *lpDistanceToMoveHigh, DWORD dwMoveMethod) {
    int result;

    DebugLog("%p, %d, %p, %u", hFile, liDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod);

    result = fseek(hFile, liDistanceToMove, dwMoveMethod);

    DWORD pos = ftell(hFile);

    if (lpDistanceToMoveHigh) {
        *lpDistanceToMoveHigh = 0;
    }

    return pos;
}


static BOOL WINAPI
SetFilePointerEx(HANDLE hFile, uint64_t liDistanceToMove, uint64_t *lpNewFilePointer, DWORD dwMoveMethod) {
    int result;

    //DebugLog("%p, %llu, %p, %u", hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);

    result = fseek(hFile, liDistanceToMove, dwMoveMethod);

    // dwMoveMethod maps onto SEEK_SET/SEEK_CUR/SEEK_END perfectly.
    if (lpNewFilePointer) {
        *lpNewFilePointer = ftell(hFile);
    }

    // Windows is permissive here.
    return TRUE;
    //return result != -1;
}

static BOOL WINAPI CloseHandle(HANDLE hObject) {
    DebugLog("%p", hObject);
    if (hObject == (HANDLE) 'EVNT'
     || hObject == (HANDLE) 0x41414141
     || hObject == INVALID_HANDLE_VALUE
     || hObject == (HANDLE) 'SEMA'
     || hObject == (HANDLE) 'HEAP'
     || hObject == (HANDLE) 'PROC'
     || hObject == (HANDLE) 'THRD'
     || hObject == (HANDLE) 'MUTX'
     || hObject == (HANDLE) 'TIMR')
        return TRUE;

    if (win32_object_close_handle(hObject))
        return TRUE;

    fclose(hObject);
    return TRUE;
}

static BOOL WINAPI
ReadFile(HANDLE hFile, PVOID lpBuffer, DWORD nNumberOfBytesToRead, PDWORD lpNumberOfBytesRead, PVOID lpOverlapped) {
    *lpNumberOfBytesRead = fread(lpBuffer, 1, nNumberOfBytesToRead, hFile);
    return TRUE;
}

static BOOL WINAPI WriteFile(HANDLE hFile, PVOID lpBuffer, DWORD nNumberOfBytesToWrite, PDWORD lpNumberOfBytesWritten,
                             PVOID lpOverlapped) {
    //*lpNumberOfBytesWritten = fwrite(lpBuffer, 1, nNumberOfBytesToWrite, hFile);
    return TRUE;
}

static BOOL WINAPI DeleteFileW(PWCHAR lpFileName) {
    char *AnsiFilename = CreateAnsiFromWide(lpFileName);

    DebugLog("%p [%s]", lpFileName, AnsiFilename);

    free(AnsiFilename);
    return TRUE;
}

static BOOL WINAPI GetFileSizeEx(HANDLE hFile, uint64_t *lpFileSize) {
    long curpos = ftell(hFile);

    fseek(hFile, 0, SEEK_END);

    *lpFileSize = ftell(hFile);

    fseek(hFile, curpos, SEEK_SET);

    DebugLog("%p, %p => %llu", hFile, lpFileSize, (unsigned long long)*lpFileSize);


    return TRUE;
}

static HANDLE WINAPI FindFirstFileW(PWCHAR lpFileName, PVOID lpFindFileData) {
    char *name = CreateAnsiFromWide(lpFileName);

    DebugLog("%p [%s], %p", lpFileName, name, lpFindFileData);

    free(name);

    SetLastError(ERROR_FILE_NOT_FOUND);

    return INVALID_HANDLE_VALUE;
}

static HANDLE WINAPI FindFirstFileExW(PWCHAR lpFileName,
                                      DWORD fInfoLevelId,
                                      PVOID lpFindFileData,
                                      DWORD fSearchOp,
                                      PVOID lpSearchFilter,
                                      DWORD dwAdditionalFlags) {
    char *name = CreateAnsiFromWide(lpFileName);

    DebugLog("%p [%s], %p", lpFileName, name, lpFindFileData);
    (void)fInfoLevelId;
    (void)fSearchOp;
    (void)lpSearchFilter;
    (void)dwAdditionalFlags;
    free(name);
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_HANDLE_VALUE;
}

static HANDLE WINAPI FindFirstFileExA(LPCSTR lpFileName,
                                      DWORD fInfoLevelId,
                                      PVOID lpFindFileData,
                                      DWORD fSearchOp,
                                      PVOID lpSearchFilter,
                                      DWORD dwAdditionalFlags) {
    DebugLog("%p [%s], %p", lpFileName, lpFileName, lpFindFileData);
    (void)fInfoLevelId;
    (void)fSearchOp;
    (void)lpSearchFilter;
    (void)dwAdditionalFlags;
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_HANDLE_VALUE;
}

static BOOL WINAPI FindNextFileW(HANDLE hFindFile, PVOID lpFindFileData) {
    (void)hFindFile;
    (void)lpFindFileData;
    SetLastError(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static BOOL WINAPI FindNextFileA(HANDLE hFindFile, PVOID lpFindFileData) {
    (void)hFindFile;
    (void)lpFindFileData;
    SetLastError(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static BOOL WINAPI FindClose(HANDLE hFindFile) {
    (void)hFindFile;
    return TRUE;
}

static DWORD WINAPI GetCurrentDirectoryW(DWORD BufferLength, LPWSTR Buffer)
{
    /* The emulated process pretends to run from the system directory, as
     * before; this implementation just failed to copy it anywhere. On
     * success the count excludes the terminator, an undersized buffer
     * yields the required size including it. */
    static const WCHAR current_directory[] = L"C:\\Windows\\System32";
    DWORD length = CountWideChars(current_directory);

    DebugLog("called");
    if (BufferLength < length + 1)
        return length + 1;
    memcpy(Buffer, current_directory, (length + 1) * sizeof(WCHAR));
    return length;
}

static DWORD WINAPI NtOpenSymbolicLinkObject(PHANDLE LinkHandle, DWORD DesiredAccess, PVOID ObjectAttributes)
{
    *LinkHandle = (HANDLE) 'SYMB';
    return STATUS_SUCCESS;
}

static NTSTATUS WINAPI NtQuerySymbolicLinkObject(HANDLE LinkHandle, PUNICODE_STRING LinkTarget, PULONG ReturnedLength) {
    DebugLog("called");
    return STATUS_SUCCESS;
}

static NTSTATUS WINAPI NtClose(HANDLE Handle) {
    return STATUS_SUCCESS;
}

static BOOL WINAPI DeviceIoControl(
        HANDLE hDevice,
        DWORD dwIoControlCode,
        PVOID lpInBuffer,
        DWORD nInBufferSize,
        PVOID lpOutBuffer,
        DWORD nOutBufferSize,
        PDWORD lpBytesReturned,
        PVOID lpOverlapped) {
    DebugLog("called");
    return FALSE;
}

static NTSTATUS WINAPI NtQueryVolumeInformationFile(
        HANDLE FileHandle,
        PVOID IoStatusBlock,
        PVOID FsInformation,
        ULONG Length,
        DWORD FsInformationClass) {
    DebugLog("called");
    return 1;
}

static DWORD WINAPI GetFullPathNameW(
        PWCHAR lpFileName,
        DWORD nBufferLength,
        PWCHAR lpBuffer,
        PWCHAR *lpFilePart) {
    DebugLog("called");
    return 0;
}

static BOOL WINAPI SetEndOfFile(HANDLE hFile) {
    DebugLog("called");
    return ftruncate(fileno(hFile), ftell(hFile)) != -1;
}

static DWORD WINAPI GetFileVersionInfoSizeExW(DWORD dwFlags, PWCHAR lptstrFilename, PDWORD lpdwHandle) {
    DebugLog("%#x, %p, %p", dwFlags, lptstrFilename, lpdwHandle);
    return 0;
}

static BOOL WINAPI
GetFileVersionInfoExW(DWORD dwFlags, PWCHAR lptstrFilename, DWORD dwHandle, DWORD dwLen, PVOID lpData) {
    DebugLog("called");
    return FALSE;
}

static BOOL WINAPI VerQueryValueW(PVOID pBlock, PWCHAR lpSubBlock, PVOID *lplpBuffer, PDWORD puLen) {
    DebugLog("called");
    return FALSE;
}

static DWORD WINAPI QueryDosDevice(PVOID lpDeviceName, PVOID lpTargetPath, DWORD ucchMax)
{
    // Pretend every drive letter maps to the same volume device, and when
    // asked for the full list (lpDeviceName == NULL) report just "C:".
    const char *Target = "\\Device\\HarddiskVolume1";
    char *DeviceName = lpDeviceName ? CreateAnsiFromWide(lpDeviceName) : NULL;
    const char *Result = lpDeviceName ? Target : "C:";
    uint16_t *Out = lpTargetPath;
    size_t Length = strlen(Result);

    DebugLog("%p [%s], %p, %u", lpDeviceName, DeviceName, lpTargetPath, ucchMax);

    free(DeviceName);

    // Result string plus the terminating double null.
    if (ucchMax < Length + 2) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    for (size_t i = 0; i < Length; i++)
        Out[i] = Result[i];

    Out[Length + 0] = L'\0';
    Out[Length + 1] = L'\0';

    return Length + 2;
}

static BOOL WINAPI
GetDiskFreeSpaceExW(PWCHAR lpDirectoryName, PVOID lpFreeBytesAvailableToCaller, PVOID lpTotalNumberOfBytes,
                    QWORD *lpTotalNumberOfFreeBytes) {
    DebugLog("%S", lpDirectoryName);
    *lpTotalNumberOfFreeBytes = 0x000000000ULL;
    return FALSE;
}

STATIC BOOL WINAPI SetFileInformationByHandle(HANDLE hFile,
                                              FILE_INFO_BY_HANDLE_CLASS FileInformationClass,
                                              LPVOID lpFileInformation,
                                              DWORD dwBufferSize) {
    DebugLog("%p %p %hhx", hFile, lpFileInformation, dwBufferSize);
    return true;
}

STATIC DWORD WINAPI GetFileSize(HANDLE hFile,
                                LPDWORD lpFileSizeHigh) {
    union long_int64 file_size;
    file_size.high = 0;
    file_size.low = 0;

    long curpos = ftell(hFile);

    fseek(hFile, 0, SEEK_END);
    file_size.value = ftell(hFile);

    if (lpFileSizeHigh != NULL)
        *lpFileSizeHigh = file_size.high;

    fseek(hFile, curpos, SEEK_SET);

    DebugLog("%p %hhx %hhx", hFile, file_size.high, file_size.low);

    return file_size.low;
}

DECLARE_CRT_EXPORT("VerQueryValueW", VerQueryValueW);

DECLARE_CRT_EXPORT("GetFileVersionInfoExW", GetFileVersionInfoExW);

DECLARE_CRT_EXPORT("GetFileVersionInfoSizeExW", GetFileVersionInfoSizeExW);

DECLARE_CRT_EXPORT("GetFileAttributesW", GetFileAttributesW);

DECLARE_CRT_EXPORT("GetFileAttributesExW", GetFileAttributesExW);

DECLARE_CRT_EXPORT("CreateFileA", CreateFileA);

DECLARE_CRT_EXPORT("CreateFileW", CreateFileW);

DECLARE_CRT_EXPORT("SetFilePointer", SetFilePointer);

DECLARE_CRT_EXPORT("SetFilePointerEx", SetFilePointerEx);

DECLARE_CRT_EXPORT("CloseHandle", CloseHandle);

DECLARE_CRT_EXPORT("ReadFile", ReadFile);

DECLARE_CRT_EXPORT("WriteFile", WriteFile);

DECLARE_CRT_EXPORT("DeleteFileW", DeleteFileW);

DECLARE_CRT_EXPORT("GetFileSizeEx", GetFileSizeEx);

DECLARE_CRT_EXPORT("FindFirstFileW", FindFirstFileW);

DECLARE_CRT_EXPORT("FindFirstFileExW", FindFirstFileExW);

DECLARE_CRT_EXPORT("FindFirstFileExA", FindFirstFileExA);

DECLARE_CRT_EXPORT("FindNextFileW", FindNextFileW);

DECLARE_CRT_EXPORT("FindNextFileA", FindNextFileA);

DECLARE_CRT_EXPORT("FindClose", FindClose);

DECLARE_CRT_EXPORT("GetCurrentDirectoryW", GetCurrentDirectoryW);

DECLARE_CRT_EXPORT("NtOpenSymbolicLinkObject", NtOpenSymbolicLinkObject);

DECLARE_CRT_EXPORT("NtQuerySymbolicLinkObject", NtQuerySymbolicLinkObject);

DECLARE_CRT_EXPORT("NtClose", NtClose);

DECLARE_CRT_EXPORT("DeviceIoControl", DeviceIoControl);

DECLARE_CRT_EXPORT("NtQueryVolumeInformationFile", NtQueryVolumeInformationFile);

DECLARE_CRT_EXPORT("GetFullPathNameW", GetFullPathNameW);

DECLARE_CRT_EXPORT("SetEndOfFile", SetEndOfFile);

DECLARE_CRT_EXPORT("QueryDosDeviceW", QueryDosDevice);

DECLARE_CRT_EXPORT("GetDiskFreeSpaceExW", GetDiskFreeSpaceExW);

DECLARE_CRT_EXPORT("SetFileInformationByHandle", SetFileInformationByHandle);

DECLARE_CRT_EXPORT("GetFileSize", GetFileSize);
