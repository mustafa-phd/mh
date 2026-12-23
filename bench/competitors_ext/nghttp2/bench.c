#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "nghttp2/nghttp2.h"

typedef struct {
    nghttp2_hd_inflater *inflater;
    const uint8_t *buf;
    size_t len;
} Nghttp2Ctx;

static size_t decode_once(void *vctx) {
    Nghttp2Ctx *ctx = (Nghttp2Ctx *)vctx;
    const uint8_t *in = ctx->buf;
    size_t inlen = ctx->len;
    size_t acc = 0;

    for (;;) {
        nghttp2_nv nv;
        int inflate_flags = 0;
        ssize_t rv = nghttp2_hd_inflate_hd2(ctx->inflater, &nv, &inflate_flags, in, inlen, 1);
        if (rv < 0) {
            return 0;
        }
        in += (size_t)rv;
        inlen -= (size_t)rv;
        if (inflate_flags & NGHTTP2_HD_INFLATE_EMIT) {
            acc += nv.namelen + nv.valuelen;
        }
        if (inflate_flags & NGHTTP2_HD_INFLATE_FINAL) {
            nghttp2_hd_inflate_end_headers(ctx->inflater);
            break;
        }
        if (rv == 0 && inlen == 0) {
            break;
        }
    }
    return acc;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }

    Nghttp2Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (nghttp2_hd_inflate_new(&ctx.inflater) != 0) {
        fprintf(stderr, "error: nghttp2_hd_inflate_new failed\n");
        bench_free_payloads(payloads, count);
        return 1;
    }

    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "h2") != 0) {
            continue;
        }
        ctx.buf = payloads[i].buf;
        ctx.len = payloads[i].wire_bytes;
        if (decode_once(&ctx) == 0) {
            fprintf(stderr, "PARITY FAIL [nghttp2] on %s\n", payloads[i].name);
            nghttp2_hd_inflate_del(ctx.inflater);
            bench_free_payloads(payloads, count);
            return 1;
        }
        bench_run_timing("h2", payloads[i].name, "nghttp2", payloads[i].wire_bytes, decode_once, &ctx);
    }

    nghttp2_hd_inflate_del(ctx.inflater);
    bench_free_payloads(payloads, count);
    return 0;
}
