#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client.h"

/** Operator command buffer size. */
#define CONTROLLER_CMD_MAX 2048U
/** Operator response buffer size. */
#define CONTROLLER_RESPONSE_MAX 65536U

int main(void) {
    char cmd[CONTROLLER_CMD_MAX] = {0};
    char response[CONTROLLER_RESPONSE_MAX] = {0};

    while (1) {
        printf("controler> ");
        fflush(stdout);

        if (fgets(cmd, (int)sizeof(cmd), stdin) == NULL) {
            break;
        }
        cmd[strcspn(cmd, "\n")] = '\0';

        if (strcmp(cmd, "exit") == 0) {
            break;
        }
        if (cmd[0] == '\0') {
            continue;
        }

        memset(response, 0, sizeof(response));
        if (send_command(cmd, response, sizeof(response)) == 0) {
            printf("%s\n", response);
        } else {
            printf("[!] command not sent / no response\n");
        }
    }

    return 0;
}
