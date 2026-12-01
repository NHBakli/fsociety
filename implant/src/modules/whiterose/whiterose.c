#include "whiterose.h"

#ifdef _WIN32
#include <windows.h>
#endif

void wr_xor_copy(char *out, const char *in, size_t len, unsigned char key) {
    if (!out || !in) return;
    for (size_t i = 0; i < len; i++)
        out[i] = (char)((unsigned char)in[i] ^ key);
}

int wr_xor_match(const char *s, const char *pat, size_t len, unsigned char key) {
    if (!s || !pat) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char a = (unsigned char)s[i];
        unsigned char b = (unsigned char)pat[i] ^ key;
        if (a != b) return 0;
    }
    return 1;
}

void *wr_resolve(const char *module_name, const char *func_name) {
#ifdef _WIN32
    if (!module_name || !func_name) return 0;
    HMODULE h = GetModuleHandleA(module_name);
    if (!h) h = LoadLibraryA(module_name);
    if (!h) return 0;
    return (void *)GetProcAddress(h, func_name);
#else
    (void)module_name; (void)func_name;
    return 0;
#endif
}
