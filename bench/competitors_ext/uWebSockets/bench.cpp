#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>

#include "bench_common.h"
#include "HttpParser.h"

struct UwsCtx {
    char *buf;
    unsigned int len;
};

static bool is_http_1_0(const unsigned char *buf, size_t len) {
    const char *s = reinterpret_cast<const char *>(buf);
    const char *eol = static_cast<const char *>(memchr(s, '\n', len));
    if (!eol) {
        return false;
    }
    std::string_view line(s, static_cast<size_t>(eol - s));
    return line.find("HTTP/1.0") != std::string_view::npos;
}

static size_t parse_once(void *vctx) {
    auto *ctx = static_cast<UwsCtx *>(vctx);
    uWS::HttpParser parser;
    size_t hdrs = 0;
    void *user = ctx;

    auto res = parser.consumePostPadded(
        ctx->buf,
        ctx->len,
        user,
        nullptr,
        [&hdrs](void *u, uWS::HttpRequest *req) -> void * {
            for (auto [k, v] : *req) {
                (void)k;
                (void)v;
                hdrs++;
            }
            return u;
        },
        [](void *u, std::string_view, uint64_t) -> void * {
            return u;
        }
    );

    if (res.second != user || res.first != 0) {
        return 0;
    }
    return static_cast<size_t>(ctx->len) + hdrs;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <payload_dir>\n", argv[0]);
        return 2;
    }

    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    if (bench_load_manifest(argv[1], payloads, BENCH_MAX_PAYLOADS, &count) != 0) {
        return 1;
    }

    /* Verify parity on all HTTP/1.1 head payloads before timing. */
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") != 0) {
            continue;
        }
        if (is_http_1_0(payloads[i].buf, payloads[i].wire_bytes)) {
            continue;
        }

        char *copy = static_cast<char *>(calloc(payloads[i].wire_bytes + BENCH_POST_PAD, 1));
        if (!copy) {
            fprintf(stderr, "error: out of memory\n");
            bench_free_payloads(payloads, count);
            return 1;
        }
        memcpy(copy, payloads[i].buf, payloads[i].wire_bytes);

        uWS::HttpParser parser;
        size_t hdrs = 0;
        bool got_req = false;
        const char *last_end = nullptr;
        void *user = copy;

        auto res = parser.consumePostPadded(
            copy,
            static_cast<unsigned int>(payloads[i].wire_bytes),
            user,
            nullptr,
            [&hdrs, &got_req, &last_end](void *u, uWS::HttpRequest *req) -> void * {
                got_req = true;
                for (auto [k, v] : *req) {
                    (void)k;
                    last_end = v.data() + v.size();
                    hdrs++;
                }
                return u;
            },
            [](void *u, std::string_view, uint64_t) -> void * {
                return u;
            }
        );

        size_t consumed = last_end ? static_cast<size_t>((last_end + 4) - copy) : 0;
        free(copy);

        if (res.second != user || res.first != 0 || !got_req ||
            consumed != payloads[i].wire_bytes || hdrs != payloads[i].expected_count) {
            fprintf(
                stderr,
                "PARITY FAIL [uWebSockets] on %s: consumed=%zu (expected %zu), headers=%zu (expected %zu), err=%d\n",
                payloads[i].name,
                consumed,
                payloads[i].wire_bytes,
                hdrs,
                payloads[i].expected_count,
                res.second == user ? 0 : 1
            );
            bench_free_payloads(payloads, count);
            return 1;
        }
    }

    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") != 0) {
            continue;
        }
        if (is_http_1_0(payloads[i].buf, payloads[i].wire_bytes)) {
            bench_emit_skipped("head", payloads[i].name, "uWebSockets", payloads[i].wire_bytes, "HTTP_1_0_unsupported");
            continue;
        }
        UwsCtx ctx = {
            reinterpret_cast<char *>(payloads[i].buf),
            static_cast<unsigned int>(payloads[i].wire_bytes)
        };
        bench_run_timing("head", payloads[i].name, "uWebSockets", payloads[i].wire_bytes, parse_once, &ctx);
    }

    bench_free_payloads(payloads, count);
    return 0;
}
