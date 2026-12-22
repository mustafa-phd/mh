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

static const char *skip_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    return is_http_1_0(p->buf, p->wire_bytes) ? "HTTP_1_0_unsupported" : nullptr;
}

static int verify_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    char *copy = static_cast<char *>(calloc(p->wire_bytes + BENCH_POST_PAD, 1));
    if (!copy) {
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }
    memcpy(copy, p->buf, p->wire_bytes);

    uWS::HttpParser parser;
    size_t hdrs = 0;
    bool got_req = false;
    const char *last_end = nullptr;
    void *user = copy;

    auto res = parser.consumePostPadded(
        copy,
        static_cast<unsigned int>(p->wire_bytes),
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
        consumed != p->wire_bytes || hdrs != p->expected_count) {
        fprintf(
            stderr,
            "PARITY FAIL [uWebSockets] on %s: consumed=%zu (expected %zu), headers=%zu (expected %zu), err=%d\n",
            p->name,
            consumed,
            p->wire_bytes,
            hdrs,
            p->expected_count,
            res.second == user ? 0 : 1
        );
        return 1;
    }
    return 0;
}

static void bench_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    UwsCtx ctx = {
        reinterpret_cast<char *>(p->buf),
        static_cast<unsigned int>(p->wire_bytes)
    };
    bench_run_timing("head", p->name, "uWebSockets", p->wire_bytes, parse_once, &ctx);
}

int main(int argc, char **argv) {
    return bench_run_head_suite(argc, argv, "uWebSockets", skip_head, verify_head, bench_head, nullptr);
}
