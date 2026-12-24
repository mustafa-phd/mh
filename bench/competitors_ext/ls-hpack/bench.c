#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "lshpack.h"

typedef struct {
    struct lshpack_dec dec;
    const unsigned char *buf;
    size_t len;
    size_t expected_count;
    char decode_buf[4096];
} LsHpackCtx;

static size_t decode_once(void *vctx) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    const unsigned char *p = ctx->buf;
    const unsigned char *end = ctx->buf + ctx->len;
    size_t acc = 0;
    size_t hdrs = 0;

    while (p < end) {
        struct lsxpack_header xhdr;
        memset(&xhdr, 0, sizeof(xhdr));
        lsxpack_header_prepare_decode(&xhdr, ctx->decode_buf, 0, sizeof(ctx->decode_buf));
        int rc = lshpack_dec_decode(&ctx->dec, &p, end, &xhdr);
        if (rc != 0) {
            return 0;
        }
        acc += (size_t)xhdr.name_len + (size_t)xhdr.val_len;
        hdrs++;
    }
    if (ctx->expected_count != 0 && hdrs != ctx->expected_count) {
        return 0;
    }
    return acc;
}

static int init_ctx(void *vctx) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    lshpack_dec_init(&ctx->dec);
    return 0;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static void cleanup_ctx(void *vctx) {
    lshpack_dec_cleanup(&((LsHpackCtx *)vctx)->dec);
}

typedef struct {
    struct lshpack_enc enc;
    struct lsxpack_header hdrs[32];
    size_t hdr_count;
    unsigned char out_buf[4096];
} LsHpackEncCtx;

static int init_enc_ctx(void *vctx) {
    LsHpackEncCtx *ctx = (LsHpackEncCtx *)vctx;
    if (lshpack_enc_init(&ctx->enc) != 0) {
        return 1;
    }
    lshpack_enc_set_max_capacity(&ctx->enc, 0);
    return 0;
}

static void bind_enc_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    LsHpackEncCtx *ctx = (LsHpackEncCtx *)vctx;
    BenchKvHeader kvs[32];
    size_t n = bench_parse_kv_headers(buf, len, kvs, 32);
    ctx->hdr_count = (expected_count != 0 && n != expected_count) ? 0 : n;
    for (size_t i = 0; i < ctx->hdr_count; i++) {
        memset(&ctx->hdrs[i], 0, sizeof(ctx->hdrs[i]));
        lsxpack_header_set_offset2(
            &ctx->hdrs[i],
            (const char *)buf,
            (size_t)(kvs[i].name - (const char *)buf),
            kvs[i].name_len,
            (size_t)(kvs[i].value - (const char *)buf),
            kvs[i].value_len
        );
    }
}

static size_t encode_once(void *vctx) {
    LsHpackEncCtx *ctx = (LsHpackEncCtx *)vctx;
    if (ctx->hdr_count == 0) {
        return 0;
    }
    unsigned char *p = ctx->out_buf;
    unsigned char *end = ctx->out_buf + sizeof(ctx->out_buf);
    for (size_t i = 0; i < ctx->hdr_count; i++) {
        unsigned char *next = lshpack_enc_encode(&ctx->enc, p, end, &ctx->hdrs[i]);
        if (next == p) {
            return 0;
        }
        p = next;
    }
    return (size_t)(p - ctx->out_buf);
}

static int warm_enc_ctx(void *vctx, const unsigned char *buf, size_t len) {
    LsHpackEncCtx *ctx = (LsHpackEncCtx *)vctx;
    lshpack_enc_set_max_capacity(&ctx->enc, 4096);
    if (lshpack_enc_use_hist(&ctx->enc, 1) != 0) {
        return 1;
    }
    bind_enc_payload(ctx, buf, len, 0);
    return encode_once(ctx) > 0 ? 0 : 1;
}

static void cleanup_enc_ctx(void *vctx) {
    lshpack_enc_cleanup(&((LsHpackEncCtx *)vctx)->enc);
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    LsHpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_codec_suite_loaded(payloads, count, "h2", "ls-hpack", init_ctx, NULL, bind_payload, decode_once, cleanup_ctx, &ctx);
    if (rc == 0) {
        LsHpackEncCtx ectx;
        memset(&ectx, 0, sizeof(ectx));
        rc = bench_run_loaded_payloads(payloads, count, "h2-encode", NULL, "h2", "ls-hpack", init_enc_ctx, warm_enc_ctx, bind_enc_payload, encode_once, cleanup_enc_ctx, &ectx);
    }
    if (rc == 0) {
        /* ls-hpack is an HPACK codec library with no HTTP/2 framing or connection state machine. */
        for (size_t i = 0; i < count; i++) {
            if (strcmp(payloads[i].kind, "h2-conn") == 0) {
                bench_emit_skipped("h2", payloads[i].name, "ls-hpack", payloads[i].wire_bytes, "hpack_codec_only");
            }
        }
    }
    bench_free_payloads(payloads, count);
    return rc;
}
