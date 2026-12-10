// Test support: the DECLARE_CRT_EXPORT registration constructors reference
// the export tables defined in pe_linker.c. Tests that link only a few
// peloader objects use these stand-ins instead.
#include <search.h>

struct hsearch_data crtexports = {0};
struct hsearch_data extraexports = {0};
