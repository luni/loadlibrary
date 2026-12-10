#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <search.h>

#if defined(__i386__) || defined(__x86_64__)
#include <cpuid.h>
#endif

#include "winnt_types.h"
#include "pe_linker.h"
#include "ntoskernel.h"
#include "log.h"
#include "winexports.h"
#include "util.h"

#define PF_FLOATING_POINT_PRECISION_ERRATA 0
#define PF_FLOATING_POINT_EMULATED 1
#define PF_COMPARE_EXCHANGE_DOUBLE 2
#define PF_MMX_INSTRUCTIONS_AVAILABLE 3
#define PF_XMMI_INSTRUCTIONS_AVAILABLE 6
#define PF_3DNOW_INSTRUCTIONS_AVAILABLE 7
#define PF_RDTSC_INSTRUCTION_AVAILABLE 8
#define PF_PAE_ENABLED 9
#define PF_XMMI64_INSTRUCTIONS_AVAILABLE 10
#define PF_SSE_DAZ_MODE_AVAILABLE 11
#define PF_NX_ENABLED 12
#define PF_SSE3_INSTRUCTIONS_AVAILABLE 13
#define PF_COMPARE_EXCHANGE128 14
#define PF_XSAVE_ENABLED 17
#define PF_RDWRFSGSBASE_AVAILABLE 22
#define PF_FASTFAIL_AVAILABLE 23
#define PF_RDRAND_INSTRUCTION_AVAILABLE 28

#if defined(__i386__) || defined(__x86_64__)
static bool processor_cpuid1(unsigned int *ecx, unsigned int *edx)
{
    unsigned int eax;
    unsigned int ebx;

    if (!__get_cpuid(1, &eax, &ebx, ecx, edx))
        return false;
    return true;
}

static bool processor_feature_leaf1(unsigned int ecx_bit,
                                    unsigned int edx_bit)
{
    unsigned int ecx = 0;
    unsigned int edx = 0;

    if (!processor_cpuid1(&ecx, &edx))
        return false;
    if (ecx_bit != (unsigned int)-1 && ecx & (1u << ecx_bit))
        return true;
    if (edx_bit != (unsigned int)-1 && edx & (1u << edx_bit))
        return true;
    return false;
}

static bool processor_have_sse_daz_mode(void)
{
#if defined(__x86_64__)
    return true;
#else
    struct fxsave_area {
        unsigned char data[512];
    } __attribute__((aligned(16))) area;
    unsigned int ecx = 0;
    unsigned int edx = 0;
    unsigned int mxcsr_mask = 0;

    if (!processor_cpuid1(&ecx, &edx) ||
        !(edx & (1u << 26)) || !(edx & (1u << 24)))
        return false;

    memset(&area, 0, sizeof area);
    __asm__ volatile("fxsave %0" : "=m"(area));
    memcpy(&mxcsr_mask, area.data + 28, sizeof mxcsr_mask);
    return (mxcsr_mask & (1u << 6)) != 0;
#endif
}
#endif

STATIC BOOL WINAPI IsProcessorFeaturePresent(DWORD ProcessorFeature) {
    BOOL result = FALSE;

#if defined(__i386__) || defined(__x86_64__)
    switch (ProcessorFeature) {
        case PF_COMPARE_EXCHANGE_DOUBLE:
            result = processor_feature_leaf1(-1u, 8);
            break;
        case PF_MMX_INSTRUCTIONS_AVAILABLE:
            result = processor_feature_leaf1(-1u, 23);
            break;
        case PF_XMMI_INSTRUCTIONS_AVAILABLE:
            result = processor_feature_leaf1(-1u, 25);
            break;
        case PF_RDTSC_INSTRUCTION_AVAILABLE:
            result = processor_feature_leaf1(-1u, 4);
            break;
        case PF_PAE_ENABLED:
            result = processor_feature_leaf1(-1u, 6);
            break;
        case PF_XMMI64_INSTRUCTIONS_AVAILABLE:
            result = processor_feature_leaf1(-1u, 26);
            break;
        case PF_SSE_DAZ_MODE_AVAILABLE:
            result = processor_have_sse_daz_mode();
            break;
        case PF_SSE3_INSTRUCTIONS_AVAILABLE:
            result = processor_feature_leaf1(0, -1u);
            break;
        case PF_COMPARE_EXCHANGE128:
#if defined(__x86_64__)
            result = processor_feature_leaf1(13, -1u);
#else
            result = FALSE;
#endif
            break;
        case PF_XSAVE_ENABLED:
            result = processor_feature_leaf1(27, -1u);
            break;
        case PF_RDRAND_INSTRUCTION_AVAILABLE:
            result = processor_feature_leaf1(30, -1u);
            break;
        case PF_FLOATING_POINT_PRECISION_ERRATA:
        case PF_FLOATING_POINT_EMULATED:
        case PF_3DNOW_INSTRUCTIONS_AVAILABLE:
        case PF_NX_ENABLED:
        case PF_RDWRFSGSBASE_AVAILABLE:
            result = FALSE;
            break;
        case PF_FASTFAIL_AVAILABLE:
            result = TRUE;
            break;
        default:
            result = FALSE;
            break;
    }
#else
    if (ProcessorFeature == PF_FASTFAIL_AVAILABLE)
        result = TRUE;
#endif

    DebugLog("IsProcessorFeaturePresent(%u) => %u", ProcessorFeature, result);
    return result;
}

DECLARE_CRT_EXPORT("IsProcessorFeaturePresent", IsProcessorFeaturePresent);
