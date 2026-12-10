// Test support: the DECLARE_CRT_EXPORT registration constructors reference
// the export tables defined in pe_linker.c. Tests that link only a few
// peloader objects use these stand-ins instead.
#include <stdint.h>
#include <search.h>

#include "winnt_types.h"

struct hsearch_data crtexports = {0};
struct hsearch_data extraexports = {0};

/* threadstate.o notifies the linked DLLs at thread attach and detach; the
 * host side tests never link an image, so there is nothing to notify. */
void pe_dll_thread_notify(DWORD reason)
{
    (void)reason;
}
