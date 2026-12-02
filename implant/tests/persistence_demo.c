#include <stdio.h>
#include <time.h>
#include <windows.h>

/** Demo log file name. */
#define DEMO_LOG_NAME "fsociety-persistence-demo.log"

/** Maximum temporary path size. */
enum { DEMO_PATH_MAX = MAX_PATH + 64 };

int main(void) {
    char temp_path[MAX_PATH] = {0};
    const DWORD temp_len = GetTempPathA((DWORD)sizeof(temp_path), temp_path);
    if (temp_len == 0U || temp_len >= (DWORD)sizeof(temp_path)) {
        return 1;
    }

    char log_path[DEMO_PATH_MAX] = {0};
    const int written = snprintf(log_path, sizeof(log_path), "%s%s", temp_path, DEMO_LOG_NAME);
    if (written < 0 || (size_t)written >= sizeof(log_path)) {
        return 1;
    }

    const time_t now = time(NULL);
    if (now == (time_t)-1) {
        return 1;
    }

    const struct tm *local = localtime(&now);
    if (local == NULL) {
        return 1;
    }

    FILE *file = fopen(log_path, "a");
    if (file == NULL) {
        return 1;
    }

    const int result = fprintf(file, "[%02d/%02d/%04d %02d:%02d:%02d] Processus ID: %lu\n",
                               local->tm_mday, local->tm_mon + 1, local->tm_year + 1900,
                               local->tm_hour, local->tm_min, local->tm_sec, GetCurrentProcessId());
    fclose(file);

    return result >= 0 ? 0 : 1;
}
