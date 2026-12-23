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

static int init_ctx(void *vctx) {
    Nghttp2Ctx *ctx = (Nghttp2Ctx *)vctx;
    if (nghttp2_hd_inflate_new(&ctx->inflater) != 0) {
        fprintf(stderr, "error: nghttp2_hd_inflate_new failed\n");
        return 1;
    }
    return 0;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len) {
    Nghttp2Ctx *ctx = (Nghttp2Ctx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
}

static int warm_ctx(void *vctx, const unsigned char *buf, size_t len) {
    bind_payload(vctx, buf, len);
    return decode_once(vctx) > 0 ? 0 : 1;
}

static void cleanup_ctx(void *vctx) {
    Nghttp2Ctx *ctx = (Nghttp2Ctx *)vctx;
    nghttp2_hd_inflate_del(ctx->inflater);
    ctx->inflater = NULL;
}

int main(int argc, char **argv) {
    Nghttp2Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    return bench_run_codec_suite(argc, argv, "h2", "nghttp2", init_ctx, warm_ctx, bind_payload, decode_once, cleanup_ctx, &ctx);
}
