#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdbool.h>
#include <search.h>
#include <assert.h>
#include <stdlib.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"
#include "winstrings.h"

#define ERROR_MOD_NOT_FOUND 126
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS 0x00000004

extern void WINAPI SetLastError(DWORD dwErrCode);

static LONG WINAPI GetCurrentPackageId(uint32_t bufferLength, BYTE buffer)
{
    DebugLog("called");
    return 15700L; // APPMODEL_ERROR_NO_PACKAGE
}

static HANDLE system_module_handle(const char *name)
{
    if (!name)
        return (HANDLE)'MPEN';
    if (!strcasecmp(name, "kernel32.dll") || !strcasecmp(name, "kernel32"))
        return (HANDLE)'KERN';
    if (!strcasecmp(name, "ntdll.dll") || !strcasecmp(name, "ntdll"))
        return (HANDLE)'NTDL';
    if (!strcasecmp(name, "version.dll") || !strcasecmp(name, "version"))
        return (HANDLE)'VERS';

    const struct pe_image *image = pe_find_image_by_name(name);
    if (image)
        return (HANDLE)image->image;
    return NULL;
}

static HANDLE module_handle_from_ansi(const char *name)
{
    if (!name)
        return (HANDLE)'MPEN';

    HANDLE result = system_module_handle(name);
    if (result)
        return result;

    /* Native compatibility DLLs are not real images, but returning a stable
     * nonzero handle is more useful than failing simple existence checks. */
    static const char *native_modules[] = {
        "advapi32.dll", "user32.dll", "ole32.dll", "shell32.dll",
        "winmm.dll", "ws2_32.dll", "rpcrt4.dll", "dsound.dll",
        "bcrypt.dll", "crypt32.dll", "ucrtbase.dll",
    };
    for (size_t i = 0; i < sizeof(native_modules) / sizeof(native_modules[0]); ++i) {
        if (!strcasecmp(name, native_modules[i]))
            return (HANDLE)'LOAD';
    }

    return NULL;
}

static HANDLE WINAPI LoadLibraryExW(PVOID lpFileName, HANDLE hFile, DWORD dwFlags)
{
    char *name = CreateAnsiFromWide(lpFileName);
    HANDLE result = module_handle_from_ansi(name);

    DebugLog("%p [%s], %p, %#x => %p", lpFileName, name, hFile, dwFlags, result);
    free(name);

    if (!result)
        SetLastError(ERROR_MOD_NOT_FOUND);
    return result;
}

static HANDLE WINAPI LoadLibraryW(PVOID lpFileName)
{
    return LoadLibraryExW(lpFileName, NULL, 0);
}

static HANDLE WINAPI LoadLibraryA(PCHAR lpFileName)
{
    HANDLE result = module_handle_from_ansi(lpFileName);
    DebugLog("%s => %p", lpFileName, result);
    if (!result)
        SetLastError(ERROR_MOD_NOT_FOUND);
    return result;
}

static HANDLE WINAPI LoadLibraryExA(PCHAR lpFileName, HANDLE hFile, DWORD dwFlags)
{
    (void)hFile;
    (void)dwFlags;
    return LoadLibraryA(lpFileName);
}

static PVOID WINAPI GetProcAddress(HANDLE hModule, PCHAR lpProcName)
{
    const struct pe_image *image = pe_find_image_by_base(hModule);
    void *result = NULL;

    if ((uintptr_t)lpProcName < 0x10000)
        return NULL;

    if (image) {
        if (get_export_ex(image->name, lpProcName, &result) == 0)
            return result;
    } else if (get_export(lpProcName, &result) == 0) {
        return result;
    }

    DebugLog("FIXME: %s unresolved", lpProcName);
    return NULL;
}

static HANDLE WINAPI GetModuleHandleW(PVOID lpModuleName)
{
    char *name = CreateAnsiFromWide(lpModuleName);
    HANDLE result = module_handle_from_ansi(name);

    DebugLog("%p [%s] => %p", lpModuleName, name, result);
    free(name);
    return result;
}

static HANDLE WINAPI GetModuleHandleA(PCHAR lpModuleName)
{
    HANDLE result = module_handle_from_ansi(lpModuleName);
    DebugLog("%p [%s] => %p", lpModuleName, lpModuleName, result);
    return result;
}

static DWORD copy_module_name_ansi(const struct pe_image *image,
                                   PCHAR lpFilename, DWORD nSize)
{
    char path[256];
    size_t length;

    snprintf(path, sizeof path, "C:\\qaac-unix\\%s",
             image ? image->name : "qaac.exe");
    length = strlen(path);

    /* Nothing may be read or written when the caller provides no space. */
    if (!nSize)
        return 0;
    if (!lpFilename)
        return 0;

    strncpy(lpFilename, path, nSize);
    lpFilename[nSize - 1] = 0;
    return strlen(lpFilename);
}

static DWORD WINAPI GetModuleFileNameA(HANDLE hModule, PCHAR lpFilename, DWORD nSize)
{
    const struct pe_image *image = pe_find_image_by_base(hModule);
    DebugLog("%p, %p, %u", hModule, lpFilename, nSize);
    return copy_module_name_ansi(image, lpFilename, nSize);
}

static DWORD WINAPI GetModuleFileNameW(HANDLE hModule, PWCHAR lpFilename, DWORD nSize)
{
    const struct pe_image *image = pe_find_image_by_base(hModule);
    char narrow[256];
    DWORD len = copy_module_name_ansi(image, narrow, sizeof narrow);
    DWORD i;

    DebugLog("%p, %p, %u", hModule, lpFilename, nSize);
    if (!nSize)
        return 0;
    for (i = 0; i < len && i + 1 < nSize; ++i)
        lpFilename[i] = (unsigned char)narrow[i];
    lpFilename[i] = 0;
    return i;
}

static BOOL WINAPI GetModuleHandleExA(DWORD dwFlags,
                                      LPCSTR lpModuleName,
                                      HMODULE *phModule)
{
    DebugLog("%#x, %p [%s], %p", dwFlags, lpModuleName, lpModuleName, phModule);

    if (!phModule)
        return FALSE;

    if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        const struct pe_image *image = pe_find_image_by_address(lpModuleName);
        if (!image) {
            *phModule = NULL;
            SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
        *phModule = (HANDLE)image->image;
        return TRUE;
    }

    *phModule = GetModuleHandleA((PCHAR)lpModuleName);
    if (!*phModule) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

static BOOL WINAPI GetModuleHandleExW(DWORD dwFlags,
                                      PVOID lpModuleName,
                                      HMODULE *phModule)
{
    DebugLog("%#x, %p, %p", dwFlags, lpModuleName, phModule);

    if (!phModule)
        return FALSE;

    if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        const struct pe_image *image = pe_find_image_by_address(lpModuleName);
        if (!image) {
            *phModule = NULL;
            SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
        *phModule = (HANDLE)image->image;
        return TRUE;
    }

    char *name = CreateAnsiFromWide(lpModuleName);
    BOOL result = GetModuleHandleExA(dwFlags, name, phModule);
    free(name);
    return result;
}

static VOID WINAPI FreeLibrary(PVOID hLibModule)
{
    DebugLog("FreeLibrary(%p)", hLibModule);
}

DECLARE_CRT_EXPORT("GetCurrentPackageId", GetCurrentPackageId);
DECLARE_CRT_EXPORT("FreeLibrary", FreeLibrary);
DECLARE_CRT_EXPORT("LoadLibraryExW", LoadLibraryExW);
DECLARE_CRT_EXPORT("LoadLibraryExA", LoadLibraryExA);
DECLARE_CRT_EXPORT("LoadLibraryW", LoadLibraryW);
DECLARE_CRT_EXPORT("LoadLibraryA", LoadLibraryA);
DECLARE_CRT_EXPORT("GetProcAddress", GetProcAddress);
DECLARE_CRT_EXPORT("GetModuleHandleW", GetModuleHandleW);
DECLARE_CRT_EXPORT("GetModuleHandleA", GetModuleHandleA);
DECLARE_CRT_EXPORT("GetModuleFileNameA", GetModuleFileNameA);
DECLARE_CRT_EXPORT("GetModuleFileNameW", GetModuleFileNameW);
DECLARE_CRT_EXPORT("GetModuleHandleExA", GetModuleHandleExA);
DECLARE_CRT_EXPORT("GetModuleHandleExW", GetModuleHandleExW);
