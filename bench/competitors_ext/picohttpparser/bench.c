#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "picohttpparser.h"

#define MAX_HEADERS 64

#ifndef PICO_PARSER_NAME
#define PICO_PARSER_NAME "picohttpparser"
#endif

typedef struct {
    const char *buf;
    size_t len;
} PicoCtx;

static size_t parse_once(void *vctx) {
    PicoCtx *ctx = (PicoCtx *)vctx;
    const char *method = NULL;
    const char *path = NULL;
    size_t method_len = 0;
    size_t path_len = 0;
    int minor_version = 0;
    struct phr_header headers[MAX_HEADERS];
    size_t num_headers = MAX_HEADERS;

    int ret = phr_parse_request(
        ctx->buf,
        ctx->len,
        &method,
        &method_len,
        &path,
        &path_len,
        &minor_version,
        headers,
        &num_headers,
        0
    );
    if (ret <= 0) {
        return 0;
    }
    return (size_t)ret + num_headers;
}

static int verify_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    const char *method = NULL;
    const char *path = NULL;
    size_t method_len = 0;
    size_t path_len = 0;
    int minor_version = 0;
    struct phr_header headers[MAX_HEADERS];
    size_t num_headers = MAX_HEADERS;

    int ret = phr_parse_request(
        (const char *)p->buf,
        p->wire_bytes,
        &method,
        &method_len,
        &path,
        &path_len,
        &minor_version,
        headers,
        &num_headers,
        0
    );
    if (ret != (int)p->wire_bytes || num_headers != p->expected_count ||
        method_len == 0 || path_len == 0) {
        fprintf(
            stderr,
            "PARITY FAIL [" PICO_PARSER_NAME "] on %s: ret=%d (expected %zu), headers=%zu (expected %zu)\n",
            p->name,
            ret,
            p->wire_bytes,
            num_headers,
            p->expected_count
        );
        return 1;
    }
    return 0;
}

static void bench_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    PicoCtx ctx = {(const char *)p->buf, p->wire_bytes};
    bench_run_timing("head", p->name, PICO_PARSER_NAME, p->wire_bytes, parse_once, &ctx);
}

int main(int argc, char **argv) {
    return bench_run_head_suite(argc, argv, PICO_PARSER_NAME, NULL, verify_head, bench_head, NULL);
}
