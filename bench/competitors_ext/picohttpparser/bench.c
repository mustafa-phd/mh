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

    /* Verify parity across all head payloads before timing. */
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") != 0) {
            continue;
        }
        const char *method = NULL;
        const char *path = NULL;
        size_t method_len = 0;
        size_t path_len = 0;
        int minor_version = 0;
        struct phr_header headers[MAX_HEADERS];
        size_t num_headers = MAX_HEADERS;

        int ret = phr_parse_request(
            (const char *)payloads[i].buf,
            payloads[i].wire_bytes,
            &method,
            &method_len,
            &path,
            &path_len,
            &minor_version,
            headers,
            &num_headers,
            0
        );
        if (ret != (int)payloads[i].wire_bytes || num_headers != payloads[i].expected_count ||
            method_len == 0 || path_len == 0) {
            fprintf(
                stderr,
                "PARITY FAIL [" PICO_PARSER_NAME "] on %s: ret=%d (expected %zu), headers=%zu (expected %zu)\n",
                payloads[i].name,
                ret,
                payloads[i].wire_bytes,
                num_headers,
                payloads[i].expected_count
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
        PicoCtx ctx = {(const char *)payloads[i].buf, payloads[i].wire_bytes};
        bench_run_timing("head", payloads[i].name, PICO_PARSER_NAME, payloads[i].wire_bytes, parse_once, &ctx);
    }

    bench_free_payloads(payloads, count);
    return 0;
}
