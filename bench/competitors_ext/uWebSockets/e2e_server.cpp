// Live HTTP/1.1 loopback E2E server harness for uNetworking/uWebSockets.
// Built against pinned uWebSockets + uSockets headers/libraries when available.
// Prints "READY 127.0.0.1:<port>" once bound and serves GET /health with HTTP/1.1 keep-alive.

#include <cstdio>
#include <cstdlib>
#include <string>

#include "App.h"

int main(int argc, char **argv) {
    int port = 0;
    if (argc >= 2) {
        port = std::atoi(argv[1]);
    }
    uWS::App()
        .get("/health", [](auto *res, auto *req) {
            (void)req;
            res->writeStatus("200 OK")
                ->writeHeader("Content-Type", "text/plain")
                ->end("ok");
        })
        .listen("127.0.0.1", port, [](auto *listen_socket) {
            if (listen_socket) {
                int bound_port = us_socket_local_port(0, reinterpret_cast<struct us_socket_t *>(listen_socket));
                std::printf("READY 127.0.0.1:%d\n", bound_port);
                std::fflush(stdout);
            } else {
                std::fprintf(stderr, "uWebSockets e2e_server failed to listen on 127.0.0.1\n");
                std::exit(1);
            }
        })
        .run();
    return 0;
}
