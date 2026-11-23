#include <stdint.h>

/* The freestanding Windows runner links without the Visual C++ startup library.
 * Supply the PE TLS directory so the loader gives each host thread its own
 * interpreter cache and Orbis thread identity. */
#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
#pragma section(".rdata$T", read)

__declspec(allocate(".tls")) static unsigned char tls_begin;
__declspec(allocate(".tls$ZZZ")) static unsigned char tls_end;
unsigned long _tls_index;

typedef struct {
    const void *begin;
    const void *end;
    void *index;
    const void *callbacks;
    uint32_t zero_fill;
    uint32_t characteristics;
} BootTlsDirectory;

__declspec(allocate(".rdata$T")) const BootTlsDirectory _tls_used = {
    &tls_begin, &tls_end, &_tls_index, 0, 0, 0
};
