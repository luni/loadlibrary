//
// Copyright (C) 2017 Tavis Ormandy
//
// Portions of this code are based on ndiswrapper, which included this
// notice:
//
// Copyright (C) 2003-2005 Pontus Fuchs, Giridhar Pemmasani
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <asm/unistd.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
#include <errno.h>
#include <string.h>
#include <strings.h>
#include <search.h>
#include <stdlib.h>
#include <assert.h>
#include <err.h>
#include <asm/prctl.h>

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "util.h"
#include "log.h"
#include "hook.h"
#include "threadstate.h"

struct pe_exports {
        char *dll;
        char *name;
        generic_func addr;
        bool forwarder;
        /* Bounds of the image the export was read from. Forwarder strings
         * are validated against these, which also keeps resolution working
         * while linking is still in progress. */
        void *image;
        size_t image_size;
};

static struct pe_exports *pe_exports;
static size_t num_pe_exports;
static size_t num_pe_exports_allocated;
static struct pe_image *linked_images;
static unsigned short num_linked_images;
static bool image_is_linked;
PKUSER_SHARED_DATA SharedUserData;

#define DRIVER_NAME "pelinker"
#define RVA2VA(image, rva, type) \
    (type)(ULONG_PTR)((char *)(image) + (ULONG_PTR)(rva))

/* True when len bytes starting at ptr lie inside the image of image_size
 * bytes. All inputs are untrusted guest data, so the arithmetic is done in
 * a width that cannot wrap. */
static bool image_contains(const void *image, size_t image_size,
                           const void *ptr, size_t len)
{
        uintptr_t base = (uintptr_t) image;
        uintptr_t offset = (uintptr_t) ptr - base;

        if ((uintptr_t) ptr < base)
                return false;
        return offset <= image_size && len <= image_size - offset;
}

/* Returns the byte length of a NUL-terminated string inside the image, or
 * -1 when no terminator exists before the end of the image. */
static long image_string_length(const void *image, size_t image_size,
                                const char *s)
{
        uintptr_t base = (uintptr_t) image;
        uintptr_t offset = (uintptr_t) s - base;
        const char *end;

        if ((uintptr_t) s < base || offset >= image_size)
                return -1;
        end = memchr(s, 0, image_size - offset);
        return end ? (long) (end - s) : -1;
}

//#define DBGLINKER(fmt, ...) printf("%s (%s:%d): " fmt "\n",     \
//                                   DRIVER_NAME, __func__,               \
//                                   __LINE__ , ## __VA_ARGS__);

#define DBGLINKER(fmt, ...)

static bool pe_loader_verbose(void)
{
    const char *value = getenv("QAAC_PELOADER_DEBUG");
    return value && *value && strcmp(value, "0") != 0;
}

#ifndef NDEBUG
#define ERROR(fmt, ...) printf("%s (%s:%d): " fmt "\n", \
                                   DRIVER_NAME, __func__,               \
                                   __LINE__ , ## __VA_ARGS__);
#else
# define ERROR(fmt, ...)
#endif
#define TRACE1(fmt, ...) printf("%s (%s:%d): " fmt "\n",        \
                                   DRIVER_NAME, __func__,               \
                                   __LINE__ , ## __VA_ARGS__);

static const char *image_directory_name[] = {
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "COPYRIGHT",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR"
};

extern struct wrap_export crt_exports[];

struct hsearch_data extraexports;
struct hsearch_data crtexports;

void __destructor clearexports(void)
{
    hdestroy_r(&crtexports);
}

int get_data_export(char *name, uint32_t base, void *result)
{
    uint32_t *hack = result;

    get_export(name, result);

    *hack += base - 0x3000;

    ERROR("THIS WAS A TEMPORARY HACK DO NOT CALL WITHOUT FIXING");
}

void * get_export_address(const char *name)
{
    void *address;
    if (get_export(name, &address) != -1)
        return address;
    return NULL;
}

static const char *dll_basename(const char *name)
{
        const char *backslash = strrchr(name, '\\');
        const char *slash = strrchr(name, '/');
        const char *base = backslash;

        if (slash && (!base || slash > base))
                base = slash;
        return base ? base + 1 : name;
}

/* Compare two DLL names ignoring case, any directory components and the
 * extension. Windows module resolution works on bare module names, so
 * "engine/x64/mpengine.dll", "mpengine.dll" and "MPENGINE" all refer to the
 * same module. */
static int dll_names_equal(const char *a, const char *b)
{
        char base_a[128], base_b[128];
        const char *dot;
        size_t len;

        if (!a || !b)
                return 0;

        a = dll_basename(a);
        b = dll_basename(b);

        dot = strrchr(a, '.');
        len = dot ? (size_t)(dot - a) : strlen(a);
        if (len >= sizeof(base_a))
                len = sizeof(base_a) - 1;
        memcpy(base_a, a, len);
        base_a[len] = '\0';

        dot = strrchr(b, '.');
        len = dot ? (size_t)(dot - b) : strlen(b);
        if (len >= sizeof(base_b))
                len = sizeof(base_b) - 1;
        memcpy(base_b, b, len);
        base_b[len] = '\0';

        return strcasecmp(base_a, base_b) == 0;
}

static int get_native_export(const char *name, void *result)
{
        ENTRY key = { (char *)(name) }, *item;
        int i;
        void **func = result;

        if (crtexports.size) {
            if (hsearch_r(key, FIND, &item, &crtexports)) {
                *func = item->data;
                return 0;
            }
        }

        if (extraexports.size) {
            if (hsearch_r(key, FIND, &item, &extraexports)) {
                *func = item->data;
                return 0;
            }
        }

        // Search the ndiswrapper crt
        for (i = 0; crt_exports[i].name != NULL; i++) {
                if (strcmp(crt_exports[i].name, name) == 0) {
                        *func = crt_exports[i].func;
                        return 0;
                }
        }

        return -1;
}

static const char *map_api_set_dll(const char *dll)
{
        static const char crt_prefix[] = "api-ms-win-crt-";

        if (!dll)
                return dll;
        if (strncasecmp(dll, crt_prefix, strlen(crt_prefix)) == 0)
                return "ucrtbase.dll";
        return dll;
}

static int get_pe_export(const char *dll, const char *name, void *result,
                         unsigned depth);

static int resolve_pe_export(struct pe_exports *export, void *result,
                             unsigned depth)
{
        void **func = result;

        if (!export->forwarder) {
                *func = export->addr;
                return 0;
        }

        if (depth > 8)
                return -1;

        // Forwarded exports are strings of the form DLL.Symbol (occasionally
        // DLL.#ordinal) stored inside the export directory. The string must
        // terminate inside the image it was read from; a corrupt image must
        // not make the scan run past the mapping.
        char *forwarder = (char *) export->addr;
        long forwarder_len;
        char *dot;

        forwarder_len = image_string_length(export->image, export->image_size,
                                            forwarder);
        if (forwarder_len < 0)
                return -1;

        dot = NULL;
        for (long pos = forwarder_len - 1; pos >= 0; --pos) {
                if (forwarder[pos] == '.') {
                        dot = forwarder + pos;
                        break;
                }
        }
        if (!dot)
                return -1;

        char dllname[128];
        size_t dlllen = (size_t)(dot - forwarder);
        if (dlllen >= sizeof(dllname))
                return -1;
        memcpy(dllname, forwarder, dlllen);
        dllname[dlllen] = '\0';

        const char *symbol = dot + 1;
        if (*symbol == '#')
                return -1;

        return get_pe_export(dllname, symbol, result, depth + 1);
}

static int get_pe_export(const char *dll, const char *name, void *result,
                         unsigned depth)
{
        size_t i;
        const char *module = map_api_set_dll(dll);

        // Prefer exports from the named module. Windows import resolution is
        // module-qualified, unlike the original single-image loader.
        if (module) {
                for (i = 0; i < num_pe_exports; i++) {
                        if (dll_names_equal(pe_exports[i].dll, module) &&
                            strcmp(pe_exports[i].name, name) == 0)
                                return resolve_pe_export(&pe_exports[i], result, depth);
                }
        }

        // Native WinAPI compatibility exports act as the system DLLs.
        if (dll && get_native_export(name, result) == 0)
                return 0;

        // Fall back to a global name lookup. This is mostly useful for
        // forwarders and for a few Apple support libraries whose file names
        // differ only in case or versioning.
        for (i = 0; i < num_pe_exports; i++) {
                if (strcmp(pe_exports[i].name, name) == 0)
                        return resolve_pe_export(&pe_exports[i], result, depth);
        }

        if (!dll)
                return get_native_export(name, result);

        return -1;
}

int get_export_ex(const char *dll, const char *name, void *result)
{
        return get_pe_export(dll, name, result, 0);
}

int get_export(const char *name, void *result)
{
        return get_pe_export(NULL, name, result, 0);
}

static void *get_dll_init(char *name)
{
        int i;
        for (i = 0; i < num_pe_exports; i++)
                if ((strcmp(pe_exports[i].dll, name) == 0) &&
                    (strcmp(pe_exports[i].name, "DllInitialize") == 0))
                        return (void *)pe_exports[i].addr;
        return NULL;
}

/*
 * Find and validate the coff header
 *
 */
int check_nt_hdr(IMAGE_NT_HEADERS *nt_hdr)
{
        int i;
        WORD attr;
        PIMAGE_OPTIONAL_HEADER opt_hdr;

        /* Validate the "PE\0\0" signature */
        if (nt_hdr->Signature != IMAGE_NT_SIGNATURE) {
                ERROR("is this driver file? bad signature %08x",
                      nt_hdr->Signature);
                return -EINVAL;
        }

        opt_hdr = &nt_hdr->OptionalHeader;

        if (opt_hdr->Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
        opt_hdr->Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                ERROR("bad magic: %04X", opt_hdr->Magic);
                return -EINVAL;
        }

        /* Validate the image for the current architecture. */
#ifdef __x86_64__
        if (nt_hdr->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
            opt_hdr->Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
#else
        if (nt_hdr->FileHeader.Machine != IMAGE_FILE_MACHINE_I386 ||
            opt_hdr->Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
#endif
                ERROR("PE machine %04X optional-header magic %04X is not supported by this loader",
                      nt_hdr->FileHeader.Machine, opt_hdr->Magic);
                return -EINVAL;
        }

        /* Must have attributes */
        attr = IMAGE_FILE_EXECUTABLE_IMAGE;

        if ((nt_hdr->FileHeader.Characteristics & attr) != attr)
                return -EINVAL;

        /* Must be relocatable */
        attr = IMAGE_FILE_RELOCS_STRIPPED;
        if ((nt_hdr->FileHeader.Characteristics & attr))
                return -EINVAL;

        /* Make sure we have at least one section */
        if (nt_hdr->FileHeader.NumberOfSections == 0)
                return -EINVAL;

        if (opt_hdr->SectionAlignment < opt_hdr->FileAlignment) {
                ERROR("alignment mismatch: section: 0x%x, file: 0x%x",
                      opt_hdr->SectionAlignment, opt_hdr->FileAlignment);
                return -EINVAL;
        }

#if 0
        DBGLINKER("number of datadictionary entries %d",
                  opt_hdr->NumberOfRvaAndSizes);
        for (i = 0; i < opt_hdr->NumberOfRvaAndSizes; i++) {
                DBGLINKER("datadirectory %s RVA:%X Size:%d",
                          (i <= IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) ?
                          image_directory_name[i] : "unknown",
                          opt_hdr->DataDirectory[i].VirtualAddress,
                          opt_hdr->DataDirectory[i].Size);
        }
#endif

        if ((nt_hdr->FileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE))
                return IMAGE_FILE_EXECUTABLE_IMAGE;
        if ((nt_hdr->FileHeader.Characteristics & IMAGE_FILE_DLL))
                return IMAGE_FILE_DLL;
        return -EINVAL;
}

static void WINAPI ordinal_import_stub(void)
{
        warnx("function at %p attempted to call a symbol imported by ordinal", __builtin_return_address(0));
        __debugbreak();
        abort();
}

static void WINAPI unknown_symbol_stub(void)
{
        warnx("function at %p attempted to call an unknown symbol", __builtin_return_address(0));
        __debugbreak();
        abort();
}

int import(void *image, size_t image_size, IMAGE_IMPORT_DESCRIPTOR *dirent, char *dll)
{
        ULONG_PTR *lookup_tbl, *address_tbl;
        char *symname = NULL;
        int i;
        int ret = 0;
        generic_func adr;

        /* Some linkers leave OriginalFirstThunk zero; the loader must use
         * FirstThunk (which initially holds the same thunk data) instead. */
        lookup_tbl = RVA2VA(image,
                            dirent->u.OriginalFirstThunk
                                    ? dirent->u.OriginalFirstThunk
                                    : dirent->FirstThunk,
                            ULONG_PTR *);
        address_tbl = RVA2VA(image, dirent->FirstThunk, ULONG_PTR *);

        /* The thunk tables are scanned until a zero entry, so every single
         * read and write must be kept inside the image; a corrupt table
         * would otherwise walk the loader across the whole address space. */
        for (i = 0; ; i++) {
                if (!image_contains(image, image_size, &lookup_tbl[i],
                                    sizeof(ULONG_PTR)) ||
                    !image_contains(image, image_size, &address_tbl[i],
                                    sizeof(ULONG_PTR))) {
                        ERROR("import thunk table outside image");
                        return -EINVAL;
                }
                if (!lookup_tbl[i])
                        break;
                if (IMAGE_SNAP_BY_ORDINAL(lookup_tbl[i])) {
                        ERROR("ordinal import not supported: %llu", (unsigned long long)lookup_tbl[i]);
                        address_tbl[i] = (ULONG_PTR) ordinal_import_stub;
                        continue;
                }
                else {
                        symname = RVA2VA(image, ((lookup_tbl[i] & ~IMAGE_ORDINAL_FLAG) + 2), char *);
                }
                if (image_string_length(image, image_size, symname) < 0) {
                        ERROR("import name outside image");
                        return -EINVAL;
                }
                if (get_export_ex(dll, symname, &adr) < 0) {
                        if (pe_loader_verbose())
                                fprintf(stderr, "peloader: unresolved import: %s!%s\n", dll, symname);
                        address_tbl[i] = (ULONG_PTR) unknown_symbol_stub;
                        continue;
                } else {
                        //DBGLINKER("found symbol: %s:%s: addr: %p, rva = %llu",
                        //          dll, symname, adr, (uint64_t)address_tbl[i]);
                        address_tbl[i] = (ULONG_PTR)adr;
                }
        }

        return 0;
}

int read_exports(struct pe_image *pe)
{
        IMAGE_EXPORT_DIRECTORY *export_dir_table;
        int i;
        uint32_t *name_table;
        uint32_t *function_table;
        uint16_t *ordinal_table;
        PIMAGE_OPTIONAL_HEADER opt_hdr;
        IMAGE_DATA_DIRECTORY *export_data_dir;
        size_t image_size;

        opt_hdr = &pe->nt_hdr->OptionalHeader;
        image_size = opt_hdr->SizeOfImage;
        export_data_dir =
                &opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

        if (export_data_dir->Size == 0) {
                DBGLINKER("no exports");
                return 0;
        }

        if ((uint64_t) export_data_dir->VirtualAddress +
            export_data_dir->Size > image_size ||
            export_data_dir->Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
                ERROR("export directory outside image");
                return -EINVAL;
        }

        export_dir_table =
                RVA2VA(pe->image, export_data_dir->VirtualAddress,
                       IMAGE_EXPORT_DIRECTORY *);

        /* All three tables are indexed by counts the image itself supplies,
         * so validate their full extent before trusting any of it. Pure
         * 64 bit rva arithmetic, neither the addition nor the multiplication
         * can wrap. */
        if ((uint64_t) export_dir_table->AddressOfNames +
            (uint64_t) export_dir_table->NumberOfNames * 4 > image_size ||
            (uint64_t) export_dir_table->AddressOfNameOrdinals +
            (uint64_t) export_dir_table->NumberOfNames * 2 > image_size ||
            (uint64_t) export_dir_table->AddressOfFunctions +
            (uint64_t) export_dir_table->NumberOfFunctions * 4 > image_size) {
                ERROR("export tables outside image");
                return -EINVAL;
        }

        name_table = (unsigned int *)(pe->image +
                                      export_dir_table->AddressOfNames);
        ordinal_table = (uint16_t *)(pe->image +
                                      export_dir_table->AddressOfNameOrdinals);
        function_table = (uint32_t *)(pe->image +
                                      export_dir_table->AddressOfFunctions);

        if (num_pe_exports + export_dir_table->NumberOfNames >
            num_pe_exports_allocated) {
                size_t newcount = num_pe_exports_allocated
                                ? num_pe_exports_allocated * 2 : 1024;
                while (newcount < num_pe_exports +
                                 export_dir_table->NumberOfNames)
                        newcount *= 2;
                struct pe_exports *newexports =
                        realloc(pe_exports,
                                newcount * sizeof(struct pe_exports));
                if (!newexports)
                        return -ENOMEM;
                pe_exports = newexports;
                num_pe_exports_allocated = newcount;
        }

        for (i = 0; i < export_dir_table->NumberOfNames; i++) {
                uint32_t name_rva = *name_table;
                uint32_t address;
                bool forwarder = false;

                if (*ordinal_table >= export_dir_table->NumberOfFunctions) {
                        ERROR("export ordinal outside function table");
                        return -EINVAL;
                }
                address = function_table[*ordinal_table];

                if (image_string_length(pe->image, image_size,
                                        pe->image + name_rva) < 0) {
                        ERROR("export name outside image");
                        return -EINVAL;
                }
                if (address >= image_size) {
                        ERROR("export address outside image");
                        return -EINVAL;
                }

                if (export_data_dir->VirtualAddress <= address &&
                    address < (export_data_dir->VirtualAddress +
                               export_data_dir->Size)) {
                        forwarder = true;
                }

                //DBGLINKER("export symbol: %s, at %p",
                //          (char *)(pe->image + *name_table),
                //          pe->image + address);

                pe_exports[num_pe_exports].dll = pe->name;
                pe_exports[num_pe_exports].name = pe->image + *name_table;
                pe_exports[num_pe_exports].addr = pe->image + address;
                pe_exports[num_pe_exports].forwarder = forwarder;
                pe_exports[num_pe_exports].image = pe->image;
                pe_exports[num_pe_exports].image_size = pe->size;

                num_pe_exports++;
                name_table++;
                ordinal_table++;
        }
        return 0;
}

int fixup_imports(void *image, IMAGE_NT_HEADERS *nt_hdr)
{
        int i;
        char *name;
        int ret = 0;
        IMAGE_IMPORT_DESCRIPTOR *dirent;
        IMAGE_DATA_DIRECTORY *import_data_dir;
        PIMAGE_OPTIONAL_HEADER opt_hdr;
        size_t image_size;

        opt_hdr = &nt_hdr->OptionalHeader;
        image_size = opt_hdr->SizeOfImage;
        import_data_dir =
                &opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (import_data_dir->VirtualAddress == 0 || import_data_dir->Size == 0)
                return 0;

        if ((uint64_t) import_data_dir->VirtualAddress +
            import_data_dir->Size > image_size) {
                ERROR("import directory outside image");
                return -EINVAL;
        }

        dirent = RVA2VA(image, import_data_dir->VirtualAddress,
                        IMAGE_IMPORT_DESCRIPTOR *);

        /* The descriptor list ends with a zeroed entry; without a bounds
         * check a corrupt image makes this loop walk out of the mapping. */
        for (i = 0; ; i++) {
                if (!image_contains(image, image_size, &dirent[i],
                                    sizeof(*dirent))) {
                        ERROR("import descriptor table outside image");
                        return -EINVAL;
                }
                if (!dirent[i].Name)
                        break;

                name = RVA2VA(image, dirent[i].Name, char*);
                if (image_string_length(image, image_size, name) < 0) {
                        ERROR("import dll name outside image");
                        return -EINVAL;
                }

                DBGLINKER("imports from dll: %s", name);
                ret = import(image, image_size, &dirent[i], name);
                if (ret)
                        return ret;
        }
        return 0;
}

static int fixup_reloc(void *image, IMAGE_NT_HEADERS *nt_hdr)
{
        ULONG_PTR base;
        ULONG_PTR size;
        IMAGE_BASE_RELOCATION *fixup_block;
        IMAGE_DATA_DIRECTORY *base_reloc_data_dir;
        PIMAGE_OPTIONAL_HEADER opt_hdr;

        opt_hdr = &nt_hdr->OptionalHeader;
        base = opt_hdr->ImageBase;
        base_reloc_data_dir =
                &opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (base_reloc_data_dir->Size == 0)
                return 0;

        /* The relocation directory itself must lie inside the image, all
         * rvas below are validated against the in-memory size. */
        if ((uint64_t)base_reloc_data_dir->VirtualAddress +
            base_reloc_data_dir->Size > opt_hdr->SizeOfImage) {
                ERROR("relocation directory outside image");
                return -EINVAL;
        }

        fixup_block = RVA2VA(image, base_reloc_data_dir->VirtualAddress,
                             IMAGE_BASE_RELOCATION *);
        DBGLINKER("fixup_block=%p, image=%p", fixup_block, image);
        DBGLINKER("fixup_block info: %x %d",
                  fixup_block->VirtualAddress, fixup_block->SizeOfBlock);

        ULONG_PTR remaining = base_reloc_data_dir->Size;
        while (remaining >= sizeof(IMAGE_BASE_RELOCATION) &&
               fixup_block->SizeOfBlock) {
                int i;
                WORD fixup, offset;

                if (fixup_block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                    fixup_block->SizeOfBlock > remaining) {
                        ERROR("invalid relocation block size: %u",
                              fixup_block->SizeOfBlock);
                        return -EINVAL;
                }

                size = (fixup_block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);

                for (i = 0; i < size; i++) {
                        uint64_t target;
                        size_t width;

                        fixup = fixup_block->TypeOffset[i];
                        offset = fixup & 0xfff;

                        switch ((fixup >> 12) & 0x0f) {
                        case IMAGE_REL_BASED_ABSOLUTE:
                                continue;
                        case IMAGE_REL_BASED_HIGHLOW:
                                width = sizeof(uint32_t);
                                break;
                        case IMAGE_REL_BASED_DIR64:
                                width = sizeof(uint64_t);
                                break;
                        default:
                                ERROR("unknown fixup: %08X",
                                      (fixup >> 12) & 0x0f);
                                return -EOPNOTSUPP;
                        }

                        /* The write target must lie inside the image; an
                         * out-of-range rva is a corrupt or malicious input
                         * and would otherwise write into unrelated host
                         * memory. */
                        target = (uint64_t)fixup_block->VirtualAddress + offset;
                        if (target + width > opt_hdr->SizeOfImage) {
                                ERROR("relocation target outside image: %llx",
                                      (unsigned long long)target);
                                return -EINVAL;
                        }

                        if (width == sizeof(uint32_t)) {
                                uint32_t addr;
                                uint32_t *loc =
                                        RVA2VA(image, target, uint32_t *);
                                addr = RVA2VA(image, (*loc - base), uint32_t);
                                *loc = addr;
                        } else {
                                uint64_t addr;
                                uint64_t *loc =
                                        RVA2VA(image, target, uint64_t *);
                                addr = RVA2VA(image, (*loc - base), uint64_t);
                                DBGLINKER("relocation: *%p (Val:%llX)= %llx",
                                          loc, *loc, addr);
                                *loc = addr;
                        }
                }

                remaining -= fixup_block->SizeOfBlock;
                fixup_block = (IMAGE_BASE_RELOCATION *)
                        ((void *)fixup_block + fixup_block->SizeOfBlock);
        };

        return 0;
}

/* Expand the image in memory if necessary. The image on disk does not
 * necessarily maps the image of the driver in memory, so we have to
 * re-write it in order to fulfill the sections alignments. The
 * advantage to do that is that rva_to_va becomes a simple
 * addition. */
#define ROUND_UP(N, S) ((((N) + (S) - 1) / (S)) * (S))

static int fix_pe_image(struct pe_image *pe)
{
        void *image;
        IMAGE_SECTION_HEADER *sect_hdr;
        int i, sections;
        int image_size;

        if (pe->size == pe->opt_hdr->SizeOfImage) {
                /* Nothing to do */
                return 0;
        }

        image_size = pe->opt_hdr->SizeOfImage;

        // TODO: If image does not have DYNAMIC_BASE, add MAP_FIXED.

        image      = mmap((PVOID)(pe->opt_hdr->ImageBase),
                          image_size + getpagesize(),
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_ANONYMOUS | MAP_PRIVATE,
                          -1,
                          0);

        if (image == MAP_FAILED) {
                ERROR("failed to mmap desired space for image: %d bytes, image base %#llx, %m",
                    image_size, (unsigned long long)pe->opt_hdr->ImageBase);
                return -ENOMEM;
        }

        memset(image, 0, image_size);

        /* Copy all the headers, ie everything before the first section. */

        sections = pe->nt_hdr->FileHeader.NumberOfSections;
        sect_hdr = IMAGE_FIRST_SECTION(pe->nt_hdr);

        /* The section table itself is read from the file mapping, so it
         * must fit into the file before any of its contents are trusted. */
        if ((uint64_t)((char *) sect_hdr - (char *) pe->image) +
            (uint64_t) sections * sizeof(IMAGE_SECTION_HEADER) > pe->size) {
                ERROR("section table outside file");
                munmap(image, image_size + getpagesize());
                return -EINVAL;
        }

        if ((uint64_t) sect_hdr->PointerToRawData > pe->size ||
            sect_hdr->PointerToRawData > (uint32_t) image_size) {
                ERROR("header size outside file or image");
                munmap(image, image_size + getpagesize());
                return -EINVAL;
        }

        DBGLINKER("copying headers: %u bytes", sect_hdr->PointerToRawData);

        memcpy(image, pe->image, sect_hdr->PointerToRawData);

        /* Copy all the sections */
        for (i = 0; i < sections; i++) {
                DBGLINKER("Copy section %s from %x to %x",
                          sect_hdr->Name, sect_hdr->PointerToRawData,
                          sect_hdr->VirtualAddress);
                if ((uint64_t) sect_hdr->VirtualAddress +
                    sect_hdr->SizeOfRawData > (uint32_t) image_size) {
                        ERROR("Invalid section %s in driver", sect_hdr->Name);
                        munmap(image, image_size + getpagesize());
                        return -EINVAL;
                }

                /* The raw bytes are read from the file mapping; a corrupt
                 * or truncated file must not be read past its end. Sections
                 * without raw data only occupy zero-filled memory. */
                if ((uint64_t) sect_hdr->PointerToRawData +
                    sect_hdr->SizeOfRawData > pe->size) {
                        ERROR("section %s raw data outside file", sect_hdr->Name);
                        munmap(image, image_size + getpagesize());
                        return -EINVAL;
                }

                memcpy(image+sect_hdr->VirtualAddress,
                       pe->image + sect_hdr->PointerToRawData,
                       sect_hdr->SizeOfRawData);
                sect_hdr++;
        }

        // If the original is still there, clean it up.
        munmap(pe->image, pe->map_size ? pe->map_size : pe->size);

        pe->image = image;
        pe->size = image_size;
        pe->map_size = image_size + getpagesize();

        /* Update our internal pointers */
        pe->nt_hdr = (IMAGE_NT_HEADERS *)
                (pe->image + ((IMAGE_DOS_HEADER *)pe->image)->e_lfanew);
        pe->opt_hdr = &pe->nt_hdr->OptionalHeader;

        DBGLINKER("set nt headers: nt_hdr=%p, opt_hdr=%p, image=%p",
                  pe->nt_hdr, pe->opt_hdr, pe->image);

        return 0;
}

const struct pe_image *pe_find_image_by_name(const char *name)
{
        unsigned short i;
        const char *base;

        if (!image_is_linked || !name)
                return NULL;

        base = strrchr(name, '\\');
        if (!base)
                base = strrchr(name, '/');
        base = base ? base + 1 : name;

        for (i = 0; i < num_linked_images; i++) {
                if (dll_names_equal(linked_images[i].name, base))
                        return &linked_images[i];
        }

        return NULL;
}

const struct pe_image *pe_find_image_by_base(const void *base)
{
        unsigned short i;

        if (!image_is_linked || !base)
                return NULL;

        for (i = 0; i < num_linked_images; i++) {
                if (linked_images[i].image == base)
                        return &linked_images[i];
        }

        return NULL;
}

const struct pe_image *pe_find_image_by_address(const void *address)
{
        uintptr_t pc = (uintptr_t) address;
        unsigned short i;

        if (!image_is_linked)
                return NULL;

        for (i = 0; i < num_linked_images; i++) {
                uintptr_t base = (uintptr_t) linked_images[i].image;
                if (pc >= base && pc - base < linked_images[i].size)
                        return &linked_images[i];
        }

        return NULL;
}

/* Invoke the entry point of every linked DLL with DLL_THREAD_ATTACH or
 * DLL_THREAD_DETACH. Process attach and detach stay with the client, which
 * already calls the entry points itself at startup and shutdown; executable
 * images have no DllMain and are skipped here as well. The list is frozen at
 * link time, before any thread can run, so no locking is needed. */
void pe_dll_thread_notify(DWORD reason)
{
        int i;

        if (!image_is_linked)
                return;

        /* Windows attaches in load order and detaches in reverse order, so
         * a DLL can rely on the modules it depends on still being
         * initialized while its detach notification runs. */
        for (i = reason == DLL_THREAD_ATTACH ? 0 : num_linked_images - 1;
             reason == DLL_THREAD_ATTACH ? i < num_linked_images : i >= 0;
             i += reason == DLL_THREAD_ATTACH ? 1 : -1) {
                struct pe_image *pe = &linked_images[i];

                if (!pe->entry)
                        continue;
                if (!(pe->nt_hdr->FileHeader.Characteristics & IMAGE_FILE_DLL))
                        continue;
                pe->entry(pe->image, reason, NULL);
        }
}

int link_pe_images(struct pe_image *pe_image, unsigned short n)
{
        int i;
        struct pe_image *pe;

        if (!pe_image || n == 0)
                return -EINVAL;
        if (image_is_linked)
                return -EBUSY;

        for (i = 0; i < n; i++) {
                IMAGE_DOS_HEADER *dos_hdr;
                pe = &pe_image[i];
                dos_hdr = pe->image;

                if (pe->size < sizeof(IMAGE_DOS_HEADER)) {
                        TRACE1("image too small: %zu", pe->size);
                        return -EINVAL;
                }

                /* The initial mapping is the raw file contents. */
                if (!pe->map_size)
                        pe->map_size = pe->size;

                /* e_lfanew comes from the file, so the whole NT header
                 * structure must be inside the mapping before any of its
                 * fields are read. The optional header size is part of the
                 * image format and exact for every linker produced image;
                 * the section table location depends on it, so anything
                 * else is rejected rather than parsed at a guessed offset. */
                if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE ||
                    (uint64_t) dos_hdr->e_lfanew + sizeof(IMAGE_NT_HEADERS) >
                        pe->size) {
                        TRACE1("NT headers outside image");
                        return -EINVAL;
                }

                pe->nt_hdr =
                        (IMAGE_NT_HEADERS *)(pe->image + dos_hdr->e_lfanew);

                if (pe->nt_hdr->FileHeader.SizeOfOptionalHeader !=
                    sizeof(pe->nt_hdr->OptionalHeader)) {
                        TRACE1("unexpected optional header size: %u",
                               pe->nt_hdr->FileHeader.SizeOfOptionalHeader);
                        return -EINVAL;
                }

                pe->opt_hdr = &pe->nt_hdr->OptionalHeader;

                pe->type = check_nt_hdr(pe->nt_hdr);
                if (pe->type <= 0) {
                        TRACE1("type <= 0");
                        return -EINVAL;
                }

                if (fix_pe_image(pe)) {
                        TRACE1("bad PE image");
                        return -EINVAL;
                }

                if (read_exports(pe)) {
                        TRACE1("read exports failed");
                        return -EINVAL;
                }
        }

        for (i = 0; i < n; i++) {
                pe = &pe_image[i];

                if (fixup_reloc(pe->image, pe->nt_hdr)) {
                        TRACE1("fixup reloc failed");
                        return -EINVAL;
                }
                if (fixup_imports(pe->image, pe->nt_hdr)) {
                        TRACE1("fixup imports failed");
                        return -EINVAL;
                }
                pe->entry = pe->opt_hdr->AddressOfEntryPoint
                        ? RVA2VA(pe->image,
                                 pe->opt_hdr->AddressOfEntryPoint, void *)
                        : NULL;
                //TRACE1("entry is at %p, rva at %08X", pe->entry,
                //       pe->opt_hdr->AddressOfEntryPoint);

                // Check if there were enough data directories for a TLS section.
                if (pe->opt_hdr->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
                    pe->opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress) {
                    // Allocate a TLS slot for the image, write the number into
                    // *TlsData->AddressOfIndex and register the template data,
                    // which is copied into the TLS slots of every thread.
                    PIMAGE_TLS_DIRECTORY TlsData = RVA2VA(pe->image,
                                                          pe->opt_hdr->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress,
                                                          IMAGE_TLS_DIRECTORY *);

                    win32_tls_register_template(TlsData, pe->image, pe->size);
                }
        }

        linked_images = calloc(n, sizeof(struct pe_image));
        if (!linked_images)
                return -ENOMEM;
        memcpy(linked_images, pe_image, n * sizeof(struct pe_image));
        num_linked_images = n;
        image_is_linked = true;

        /* The export table recorded pointers into the caller's image array.
         * Repoint them at the loader-owned copy so the table stays valid
         * after the caller releases or reuses its array. */
        for (i = 0; i < n; i++) {
                size_t j;

                for (j = 0; j < num_pe_exports; j++) {
                        if (pe_exports[j].dll == pe_image[i].name)
                                pe_exports[j].dll = linked_images[i].name;
                }
        }

        /* Copy the static TLS templates into the current thread and run the
         * TLS callbacks before the entry points are invoked. */
        win32_tls_link_complete();
        return 0;
}


// Map (but do not link) the DLL specified in filename, return an image pointer
// and size in the appropriate parameters.
bool pe_load_library(const char *filename, void **image, size_t *size)
{
    struct stat buf;
    int fd;

    assert(image);
    assert(size);

    *image  = MAP_FAILED;
    *size   = 0;
    fd      = -1;

    if (image_is_linked) {
        errno = EBUSY;
        l_error("an image is already linked");
        return false;
    }

    if ((fd = open(filename, O_RDONLY)) < 0) {
        l_error("failed to open pe library %s, %m", filename);
        goto error;
    }

    // Stat the file descriptor to determine filesize.
    if (fstat(fd, &buf) < 0) {
        l_error("failed to stat the specified pe library %s, %m", filename);
        goto error;
    }

    // Attempt to map the file PROT_READ | PROT_WRITE, it doesn't need to be
    // executable yet because I haven't applied the relocations.
    *size  = buf.st_size;
    *image = mmap(NULL, *size, PROT_READ, MAP_SHARED, fd, 0);

    if (*image == MAP_FAILED) {
        l_error("failed to map library %s, %m", filename);
        goto error;
    }

    // If that succeeded, we can proceed.
    l_debug("successfully mapped %s@%p", filename, *image);

    // File descriptor no longer required.
    close(fd);

    // Install a minimal thread information block (TIB), this is required for
    // code that uses SEH as it accesses it via fs selector.
    setup_nt_threadinfo(NULL);

    // Install a minimal KUSER_SHARED_DATA structure.
    setup_kuser_shared_data();

    return true;

error:
    if (fd >= 0)
        close(fd);

    if (*image != MAP_FAILED) {
        munmap(*image, *size);
        *image = MAP_FAILED;
        *size = 0;
    }

    return false;
}

// Unmap and unlink a dll
bool pe_unload_library(struct pe_image pe)
{
    unsigned short i;

    if (!image_is_linked) {
        /* The image was mapped but never linked, unmap it directly. */
        if (munmap(pe.image, pe.map_size ? pe.map_size : pe.size) != 0)
            return false;
        return true;
    }

    /* Linked images are interdependent, so the whole set is unloaded
     * together. After this returns the loader is ready to link a new set. */
    for (i = 0; i < num_linked_images; i++) {
        size_t length = linked_images[i].map_size
                        ? linked_images[i].map_size
                        : linked_images[i].size;

        if (linked_images[i].image && length)
            munmap(linked_images[i].image, length);
    }

    free(linked_images);
    linked_images = NULL;
    num_linked_images = 0;
    image_is_linked = false;

    free(pe_exports);
    pe_exports = NULL;
    num_pe_exports = 0;
    num_pe_exports_allocated = 0;

    return true;
}

// Minimal KUSER_SHARED_DATA structure, for those applications that require it.
bool setup_kuser_shared_data(void)
{
    SharedUserData = mmap((PVOID)(MM_SHARED_USER_DATA_VA),
                          sizeof(KUSER_SHARED_DATA),
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                          -1,
                          0);

    if (SharedUserData == MAP_FAILED) {
        DebugLog("failed to map KUSER_SHARED_DATA, %m");
        return false;
    }

    return true;
}
