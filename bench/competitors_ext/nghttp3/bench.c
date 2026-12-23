#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "nghttp3/nghttp3.h"

typedef struct {
    nghttp3_qpack_decoder *dec;
    const uint8_t *buf;
    size_t len;
} Nghttp3Ctx;

static size_t decode_once(void *vctx) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    nghttp3_qpack_stream_context *sctx = NULL;
    if (nghttp3_qpack_stream_context_new(&sctx, 0, nghttp3_mem_default()) != 0) {
        return 0;
    }
    const uint8_t *p = ctx->buf;
    size_t rem = ctx->len;
    size_t acc = 0;

    for (;;) {
        nghttp3_qpack_nv nv;
        uint8_t flags = 0;
        nghttp3_ssize rv = nghttp3_qpack_decoder_read_request(ctx->dec, sctx, &nv, &flags, p, rem, 1);
        if (rv < 0) {
            nghttp3_qpack_stream_context_del(sctx);
            return 0;
        }
        p += (size_t)rv;
        rem -= (size_t)rv;
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
            acc += nv.name->len + nv.value->len;
            nghttp3_rcbuf_decref(nv.name);
            nghttp3_rcbuf_decref(nv.value);
        }
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL) {
            break;
        }
        if (rv == 0 && rem == 0) {
            break;
        }
    }
    nghttp3_qpack_stream_context_del(sctx);
    return acc;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }

    Nghttp3Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (nghttp3_qpack_decoder_new(&ctx.dec, 4096, 0, nghttp3_mem_default()) != 0) {
        fprintf(stderr, "error: nghttp3_qpack_decoder_new failed\n");
        bench_free_payloads(payloads, count);
        return 1;
    }

    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "h3") != 0) {
            continue;
        }
        ctx.buf = payloads[i].buf;
        ctx.len = payloads[i].wire_bytes;
        if (decode_once(&ctx) == 0) {
            fprintf(stderr, "PARITY FAIL [nghttp3] on %s\n", payloads[i].name);
            nghttp3_qpack_decoder_del(ctx.dec);
            bench_free_payloads(payloads, count);
            return 1;
        }
        bench_run_timing("h3", payloads[i].name, "nghttp3", payloads[i].wire_bytes, decode_once, &ctx);
    }

    nghttp3_qpack_decoder_del(ctx.dec);
    bench_free_payloads(payloads, count);
    return 0;
}
