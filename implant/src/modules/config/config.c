#include <windows.h>
#include <stdio.h>
#include <shlobj.h>
#include "config.h"

void get_config_path(char *path, size_t max_len) {
    char appdata[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, appdata))) {
        snprintf(path, max_len, "%s\\Microsoft\\config.dat", appdata);
    } else {
        snprintf(path, max_len, "C:\\Windows\\Temp\\config.dat");
    }
}

static int config_load_at(const char *path, char *ip_out, int *port_out) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    if (fscanf(f, "%63s %d", ip_out, port_out) != 2) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

int config_load(char *ip_out, int *port_out) {
    char path[MAX_PATH];
    get_config_path(path, sizeof(path));
    return config_load_at(path, ip_out, port_out);
}

int config_remove(void) {
    char path[MAX_PATH];
    get_config_path(path, sizeof(path));

    if (remove(path) == 0) {
        return 0; /* Succès */
    }
    return -1;
}

int config_save(const char *ip, int port) {
    char path[MAX_PATH];
    get_config_path(path, sizeof(path));

    FILE *f = fopen(path, "w");
    if (!f) return -1;

    fprintf(f, "%s %d\n", ip, port);
    fclose(f);
    return 0;
}

int config_load_path(const char *dir, char *ip_out, int *port_out) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\config.dat", dir);
    return config_load_at(path, ip_out, port_out);
}

int config_save_path(const char *dir, const char *ip, int port) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\config.dat", dir);

    FILE *f = fopen(path, "w");
    if (!f) return -1;

    fprintf(f, "%s %d\n", ip, port);
    fclose(f);
    return 0;
}
