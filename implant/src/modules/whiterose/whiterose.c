#include "whiterose.h"

#ifdef _WIN32
#include <windows.h>
#endif

void wr_xor_copy(char *out, const char *in, size_t len, unsigned char key) {
    if (out == NULL || in == NULL || len == 0U) {
        return;
    }

    for (size_t i = 0U; i < len; i++) {
        out[i] = (char)((unsigned char)in[i] ^ key);
    }
}

bool wr_xor_match(const char *s, const char *pat, size_t len, unsigned char key) {
    if (s == NULL || pat == NULL || len == 0U) {
        return false;
    }

    for (size_t i = 0U; i < len; i++) {
        const unsigned char actual = (unsigned char)s[i];
        const unsigned char expected = (unsigned char)((unsigned char)pat[i] ^ key);
        if (actual != expected) {
            return false;
        }
    }

    return true;
}

void *wr_resolve(const char *module_name, const char *func_name) {
#ifdef _WIN32
    if (module_name == NULL || func_name == NULL) {
        return NULL;
    }

    HMODULE module = GetModuleHandleA(module_name);
    if (module == NULL) {
        module = LoadLibraryA(module_name);
    }
    if (module == NULL) {
        return NULL;
    }

    union {
        FARPROC proc;
        void *ptr;
    } resolved = {0};

    resolved.proc = GetProcAddress(module, func_name);
    return resolved.ptr;
#else
    (void)module_name;
    (void)func_name;
    return NULL;
#endif
}
