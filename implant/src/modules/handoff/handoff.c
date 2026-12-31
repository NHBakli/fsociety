#include "handoff.h"

#include <stdio.h>
#include <string.h>
#include <windows.h>

/** Buffer sizes local to this module. */
enum {
    HANDOFF_PATH_MAX = MAX_PATH + 32,
    HANDOFF_NAME_MAX = 32,
    HANDOFF_XOR_KEY = 0x5A
};

/*
 * Obfuscated file names (XOR 0x5A), decoded at runtime so the names never
 * appear in the clear in the binary.
 */
static const unsigned char HANDOFF_E_START[9] = {0x29, 0x2E, 0x3B, 0x28, 0x2E,
                                                 0x74, 0x29, 0x33, 0x3D};
static const unsigned char HANDOFF_E_STOP[8] = {0x29, 0x2E, 0x35, 0x2A, 0x74,
                                                0x29, 0x33, 0x3D};
static const unsigned char HANDOFF_E_DIE[7] = {0x3E, 0x33, 0x3F, 0x74, 0x29, 0x33, 0x3D};
static const unsigned char HANDOFF_E_RESULT[10] = {0x28, 0x3F, 0x29, 0x2F, 0x36, 0x2E,
                                                   0x74, 0x3E, 0x3B, 0x2E};

static bool handoff_decode(char *out, size_t out_len, const unsigned char *enc,
                           size_t enc_len) {
    if (out == NULL || out_len == 0U || enc == NULL || enc_len + 1U > out_len) {
        return false;
    }
    for (size_t i = 0U; i < enc_len; i++) {
        out[i] = (char)(enc[i] ^ (unsigned char)HANDOFF_XOR_KEY);
    }
    out[enc_len] = '\0';
    return true;
}

/* Encode the signal file name for @p sig into @p name. */
static bool handoff_signal_name(char *out, size_t out_len, handoff_signal_e sig) {
    const unsigned char *enc;
    size_t len;
    switch (sig) {
        case HANDOFF_SIG_START:
            enc = HANDOFF_E_START;
            len = sizeof(HANDOFF_E_START);
            break;
        case HANDOFF_SIG_STOP:
            enc = HANDOFF_E_STOP;
            len = sizeof(HANDOFF_E_STOP);
            break;
        case HANDOFF_SIG_DIE:
            enc = HANDOFF_E_DIE;
            len = sizeof(HANDOFF_E_DIE);
            break;
        default:
            return false;
    }
    return handoff_decode(out, out_len, enc, len);
}

/* Build the full path "folder\name" for a decoded file name. */
static bool handoff_join(char *out, size_t out_len, const char *folder, const char *name) {
    if (out == NULL || out_len == 0U || folder == NULL || name == NULL) {
        return false;
    }
    const int written = snprintf(out, out_len, "%s\\%s", folder, name);
    return written >= 0 && (size_t)written < out_len;
}

/* Whether a path exists and is a regular file (not a directory). */
static bool handoff_file_exists(const char *path) {
    if (path == NULL) {
        return false;
    }
    const DWORD attrs = GetFileAttributesA(path);
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0U;
}

handoff_status_e handoff_signal(const char *folder, handoff_signal_e sig) {
    if (folder == NULL || folder[0] == '\0') {
        return HANDOFF_ERR_PARAM;
    }
    char name[HANDOFF_NAME_MAX] = {0};
    char path[HANDOFF_PATH_MAX] = {0};
    if (!handoff_signal_name(name, sizeof(name), sig) ||
        !handoff_join(path, sizeof(path), folder, name)) {
        return HANDOFF_ERR_PARAM;
    }
    FILE *file = fopen(path, "w");
    if (file == NULL) {
        return HANDOFF_ERR_IO;
    }
    (void)fputc('1', file);
    fclose(file);
    return HANDOFF_OK;
}

bool handoff_signal_exists(const char *folder, handoff_signal_e sig) {
    char name[HANDOFF_NAME_MAX] = {0};
    char path[HANDOFF_PATH_MAX] = {0};
    if (!handoff_signal_name(name, sizeof(name), sig) ||
        !handoff_join(path, sizeof(path), folder, name)) {
        return false;
    }
    return handoff_file_exists(path);
}

void handoff_signal_clear(const char *folder, handoff_signal_e sig) {
    char name[HANDOFF_NAME_MAX] = {0};
    char path[HANDOFF_PATH_MAX] = {0};
    if (handoff_signal_name(name, sizeof(name), sig) &&
        handoff_join(path, sizeof(path), folder, name)) {
        (void)DeleteFileA(path);
    }
}

handoff_status_e handoff_result_write(const char *folder, const char *text) {
    if (folder == NULL || folder[0] == '\0' || text == NULL) {
        return HANDOFF_ERR_PARAM;
    }
    char name[HANDOFF_NAME_MAX] = {0};
    char path[HANDOFF_PATH_MAX] = {0};
    if (!handoff_decode(name, sizeof(name), HANDOFF_E_RESULT, sizeof(HANDOFF_E_RESULT)) ||
        !handoff_join(path, sizeof(path), folder, name)) {
        return HANDOFF_ERR_PARAM;
    }
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return HANDOFF_ERR_IO;
    }
    const size_t len = strlen(text);
    const size_t written = fwrite(text, 1U, len, file);
    fclose(file);
    return written == len ? HANDOFF_OK : HANDOFF_ERR_IO;
}

bool handoff_result_exists(const char *folder) {
    char name[HANDOFF_NAME_MAX] = {0};
    char path[HANDOFF_PATH_MAX] = {0};
    if (!handoff_decode(name, sizeof(name), HANDOFF_E_RESULT, sizeof(HANDOFF_E_RESULT)) ||
        !handoff_join(path, sizeof(path), folder, name)) {
        return false;
    }
    return handoff_file_exists(path);
}

handoff_status_e handoff_result_read(const char *folder, char *out, size_t out_len) {
    if (folder == NULL || out == NULL || out_len == 0U) {
        return HANDOFF_ERR_PARAM;
    }
    char name[HANDOFF_NAME_MAX] = {0};
    char path[HANDOFF_PATH_MAX] = {0};
    if (!handoff_decode(name, sizeof(name), HANDOFF_E_RESULT, sizeof(HANDOFF_E_RESULT)) ||
        !handoff_join(path, sizeof(path), folder, name)) {
        return HANDOFF_ERR_PARAM;
    }
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return HANDOFF_ERR_NOT_FOUND;
    }
    const size_t n = fread(out, 1U, out_len - 1U, file);
    fclose(file);
    out[n] = '\0';
    return HANDOFF_OK;
}

void handoff_result_clear(const char *folder) {
    char name[HANDOFF_NAME_MAX] = {0};
    char path[HANDOFF_PATH_MAX] = {0};
    if (handoff_decode(name, sizeof(name), HANDOFF_E_RESULT, sizeof(HANDOFF_E_RESULT)) &&
        handoff_join(path, sizeof(path), folder, name)) {
        (void)DeleteFileA(path);
    }
}
