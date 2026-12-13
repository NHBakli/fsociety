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
 * caller-provided buffer. The buffer and position are passed down so no
 * mutable global state is required.
 */

static void scan_file(char *out, size_t out_len, int *out_pos, const char *path) {
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return;
    }

    char buf[1024];
    char lower[1024];
    static const char *const patterns[] = {"password", "api_key", "secret", "token", NULL};

    while (fgets(buf, sizeof(buf), f) != NULL) {
        for (int i = 0; buf[i] != '\0'; i++) {
            lower[i] = (char)tolower((unsigned char)buf[i]);
        }
        lower[strlen(buf)] = '\0';

        for (int i = 0; patterns[i] != NULL; i++) {
            if (strstr(lower, patterns[i]) != NULL) {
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
