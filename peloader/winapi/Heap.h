#ifndef LOADLIBRARY_HEAP_H
#define LOADLIBRARY_HEAP_H

#include <stdbool.h>
#include <stddef.h>

PVOID WINAPI HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
BOOL WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, PVOID lpMem);

bool win32_heap_guard_enabled(void);
void *win32_heap_guard_virtual_allocate(size_t size, bool executable);
bool win32_heap_guard_virtual_free(void *ptr);

#endif //LOADLIBRARY_HEAP_H
