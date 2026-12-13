#include <stdlib.h>

#include "logger.h"
#include "server.h"

int main(void) {
    log_info("fsociety-server starting (agents 4444, operators 5555)");

    server_ctx_s *ctx = server_ctx_create();
    if (ctx == NULL) {
        log_error("failed to allocate server context");
        return 1;
    }

    const int result = server_run(ctx);
    server_ctx_destroy(ctx);
    return result == 0 ? 0 : 1;
}
