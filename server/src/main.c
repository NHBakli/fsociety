#include <stdio.h>
#include <stdlib.h>

#include "logger.h"
#include "server.h"

int main(void) {
    char msg[64] = {0};
    (void)snprintf(msg, sizeof(msg),
                   "fsociety-server starting (HTTP agents %d, operators %d)",
                   PORT_AGENTS, PORT_CONTROLER);
    log_info(msg);

    server_ctx_s *ctx = server_ctx_create();
    if (ctx == NULL) {
        log_error("failed to allocate server context");
        return 1;
    }

    const int result = server_run(ctx);
    server_ctx_destroy(ctx);
    return result == 0 ? 0 : 1;
}
