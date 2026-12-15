#include "../include/env.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** Environment/`.env` key name. */
#define ENV_KEY_NAME "FS_TRAFFIC_KEY"
/** Maximum length of one `.env` line. */
#define ENV_LINE_MAX 256U

/* Copy at most out_cap bytes of value into out; return the byte count. */
static size_t env_copy_value(const char *value, unsigned char *out, size_t out_cap) {
    const size_t len = strlen(value);
    const size_t copy = len > out_cap ? out_cap : len;
    if (copy > 0U) {
        memcpy(out, value, copy);
    }
    return copy;
}

size_t env_load_traffic_key(unsigned char *out, size_t out_cap) {
    if (out == NULL || out_cap == 0U) {
        return 0U;
    }

    const char *prefix = ENV_KEY_NAME "=";
    const size_t prefix_len = strlen(prefix);
    const char *paths[] = {".env", "../.env"};

    for (size_t i = 0U; i < sizeof(paths) / sizeof(paths[0]); i++) {
        FILE *f = fopen(paths[i], "r");
        if (f == NULL) {
            continue;
        }

        char line[ENV_LINE_MAX] = {0};
        bool found = false;
        size_t result = 0U;
        while (fgets(line, sizeof(line), f) != NULL) {
            line[strcspn(line, "\r\n")] = '\0';
            if (strncmp(line, prefix, prefix_len) != 0) {
                continue;
            }
            found = true;
            result = env_copy_value(line + prefix_len, out, out_cap);
            break;
        }
        fclose(f);
        if (found) {
            return result;
        }
    }

    const char *env = getenv(ENV_KEY_NAME);
    if (env == NULL || env[0] == '\0') {
        return 0U;
    }
    return env_copy_value(env, out, out_cap);
}
