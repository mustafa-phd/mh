#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "nghttp3/nghttp3.h"

typedef struct {
    nghttp3_qpack_decoder *dec;
    nghttp3_qpack_stream_context *sctx;
    const uint8_t *buf;
    size_t len;
} Nghttp3Ctx;

static size_t decode_once(void *vctx) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    nghttp3_qpack_stream_context_reset(ctx->sctx);
    const uint8_t *p = ctx->buf;
    size_t rem = ctx->len;
    size_t acc = 0;

    for (;;) {
        nghttp3_qpack_nv nv;
        uint8_t flags = 0;
        nghttp3_ssize rv = nghttp3_qpack_decoder_read_request(ctx->dec, ctx->sctx, &nv, &flags, p, rem, 1);
        if (rv < 0) {
            return 0;
        }
        p += (size_t)rv;
        rem -= (size_t)rv;
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
            acc += nghttp3_rcbuf_get_buf(nv.name).len + nghttp3_rcbuf_get_buf(nv.value).len;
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
    if (nghttp3_qpack_decoder_get_decoder_streamlen2(ctx->dec) > 0) {
        uint8_t dec_bytes[64];
        nghttp3_buf dbuf = {dec_bytes, dec_bytes + sizeof(dec_bytes), dec_bytes, dec_bytes};
        nghttp3_qpack_decoder_write_decoder(ctx->dec, &dbuf);
    }
    return acc;
}

static int init_ctx(void *vctx) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    if (nghttp3_qpack_decoder_new(&ctx->dec, 4096, 0, nghttp3_mem_default()) != 0) {
        fprintf(stderr, "error: nghttp3_qpack_decoder_new failed\n");
        return 1;
    }
    if (nghttp3_qpack_stream_context_new(&ctx->sctx, 0, nghttp3_mem_default()) != 0) {
        fprintf(stderr, "error: nghttp3_qpack_stream_context_new failed\n");
        nghttp3_qpack_decoder_del(ctx->dec);
        ctx->dec = NULL;
        return 1;
    }
    return 0;
}

static int warm_ctx(void *vctx, const unsigned char *buf, size_t len) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    if (len > 0 && (buf[0] & 0xe0) != 0x20) {
        static const uint8_t set_cap_4096[3] = {0x3f, 0xe1, 0x1f};
        if (nghttp3_qpack_decoder_read_encoder(ctx->dec, set_cap_4096, sizeof(set_cap_4096)) != (nghttp3_ssize)sizeof(set_cap_4096)) {
            return 1;
        }
    }
    nghttp3_ssize rv = nghttp3_qpack_decoder_read_encoder(ctx->dec, buf, len);
    return (rv < 0 || (size_t)rv != len) ? 1 : 0;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
}

static void cleanup_ctx(void *vctx) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    nghttp3_qpack_stream_context_del(ctx->sctx);
    nghttp3_qpack_decoder_del(ctx->dec);
    ctx->sctx = NULL;
    ctx->dec = NULL;
}

int main(int argc, char **argv) {
    Nghttp3Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    return bench_run_codec_suite(argc, argv, "h3", "nghttp3", init_ctx, warm_ctx, bind_payload, decode_once, cleanup_ctx, &ctx);
}
