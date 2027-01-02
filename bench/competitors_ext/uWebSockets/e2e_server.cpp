// Live multi-threaded loopback E2E server harness for uNetworking/uWebSockets.
// Built against the pinned uWebSockets + uSockets commit from sources.json.
// Supports --server-threads <N> (SO_REUSEPORT per-thread uWS::App event loops),
// prints "READY 127.0.0.1:<port>" once all workers are listening, and serves
// GET /health, WS /ws (uncompressed echo), and WS /ws-deflate (RFC 7692 permessage-deflate echo).

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "App.h"

namespace {

int parse_positive_int(const char *val, const char *flag) {
    int n = std::atoi(val);
    if (n <= 0) {
        std::fprintf(stderr, "uWebSockets e2e_server: %s must be >= 1, got '%s'\n", flag, val);
        std::exit(2);
    }
    return n;
}

}  // namespace

int main(int argc, char **argv) {
    int port = 0;
    int server_threads = 1;
    bool request_h2 = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            std::printf(
                "Usage: e2e_server [--port <PORT>] [--server-threads <N>] [--h2] [-h|--help]\n"
                "  --port <PORT>            TCP port to bind (default: 0, ephemeral)\n"
                "  --server-threads <N>     Number of SO_REUSEPORT worker threads (1..=64, default: 1)\n"
                "  --h2                     Reject plaintext h2c with exit code 3\n"
                "  -h, --help               Show this help message and exit 0\n");
            return 0;
        } else if (arg == "--server-threads" && i + 1 < argc) {
            server_threads = parse_positive_int(argv[++i], "--server-threads");
        } else if (arg.rfind("--server-threads=", 0) == 0) {
            server_threads = parse_positive_int(arg.c_str() + 17, "--server-threads");
        } else if (arg == "--port" && i + 1 < argc) {
            port = std::atoi(argv[++i]);
        } else if (arg.rfind("--port=", 0) == 0) {
            port = std::atoi(arg.c_str() + 7);
        } else if (arg == "--h2") {
            request_h2 = true;
        } else if (arg[0] != '-') {
            port = std::atoi(arg.c_str());
        } else {
            std::fprintf(stderr, "uWebSockets e2e_server: unknown option '%s'\n", arg.c_str());
            return 2;
        }
    }

    if (request_h2) {
        // Plaintext uWS::App only speaks HTTP/1.1; uWebSockets HTTP/2 requires TLS ALPN (SSLApp + OpenSSL/nghttp2).
        std::fprintf(stderr, "uWebSockets e2e_server: plaintext h2c is unsupported by uWS::App (requires TLS SSLApp + nghttp2)\n");
        return 3;
    }

    if (server_threads > 64) {
        server_threads = 64;
    }

    std::mutex mu;
    std::condition_variable cv;
    int bound_port = port;
    int ready_workers = 0;
    bool failed = false;

    auto run_worker = [&](int worker_idx) {
        int listen_port = 0;
        {
            std::unique_lock<std::mutex> lk(mu);
            if (worker_idx > 0 && bound_port == 0) {
                cv.wait(lk, [&]() { return bound_port != 0 || failed; });
            }
            if (failed) {
                return;
            }
            listen_port = bound_port;
        }

        struct WsPerSocketData {};
        uWS::App()
            .get("/health", [](auto *res, auto *req) {
                (void)req;
                res->writeStatus("200 OK")
                    ->writeHeader("Content-Type", "text/plain")
                    ->end("ok");
            })
            .ws<WsPerSocketData>("/ws", {
                .compression = uWS::DISABLED,
                .maxPayloadLength = 16 * 1024 * 1024,
                .idleTimeout = 60,
                .message = [](auto *ws, std::string_view message, uWS::OpCode opCode) {
                    ws->send(message, opCode, false);
                },
            })
            .ws<WsPerSocketData>("/ws-deflate", {
                .compression = uWS::SHARED_COMPRESSOR,
                .maxPayloadLength = 16 * 1024 * 1024,
                .idleTimeout = 60,
                .message = [](auto *ws, std::string_view message, uWS::OpCode opCode) {
                    ws->send(message, opCode, true);
                },
            })
            .listen("127.0.0.1", listen_port, [&](auto *listen_socket) {
                std::lock_guard<std::mutex> lk(mu);
                if (!listen_socket) {
                    failed = true;
                    cv.notify_all();
                    std::fprintf(stderr, "uWebSockets e2e_server worker %d failed to listen on 127.0.0.1:%d\n", worker_idx, listen_port);
                    std::exit(1);
                }
                int actual_port = us_socket_local_port(0, reinterpret_cast<struct us_socket_t *>(listen_socket));
                if (bound_port == 0) {
                    bound_port = actual_port;
                    cv.notify_all();
                }
                ready_workers += 1;
                if (ready_workers == server_threads) {
                    std::printf("READY 127.0.0.1:%d\n", bound_port);
                    std::fflush(stdout);
                }
            })
            .run();
    };

    std::vector<std::thread> workers;
    workers.reserve(static_cast<size_t>(server_threads - 1));
    for (int w = 1; w < server_threads; ++w) {
        workers.emplace_back(run_worker, w);
    }
    run_worker(0);
    for (auto &t : workers) {
        if (t.joinable()) {
            t.join();
        }
    }
    return failed ? 1 : 0;
}
