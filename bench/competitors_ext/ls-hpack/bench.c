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

static size_t parse_lsxpack_hdrs(const unsigned char *buf, size_t len, size_t expected_count, struct lsxpack_header *hdrs) {
    BenchKvHeader kvs[32];
    size_t n = bench_parse_kv_headers(buf, len, kvs, 32);
    size_t hdr_count = (expected_count != 0 && n != expected_count) ? 0 : n;
    for (size_t i = 0; i < hdr_count; i++) {
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        lsxpack_header_set_offset2(
            &hdrs[i],
            (const char *)buf,
            (size_t)(kvs[i].name - (const char *)buf),
            kvs[i].name_len,
            (size_t)(kvs[i].value - (const char *)buf),
            kvs[i].value_len
        );
    }
    return hdr_count;
}

static void bind_enc_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    LsHpackEncCtx *ctx = (LsHpackEncCtx *)vctx;
    ctx->hdr_count = parse_lsxpack_hdrs(buf, len, expected_count, ctx->hdrs);
}

static size_t encode_hdrs_once(LsHpackEncCtx *ctx, struct lsxpack_header *hdrs, size_t hdr_count) {
    if (hdr_count == 0) {
        return 0;
    }
    unsigned char *p = ctx->out_buf;
    unsigned char *end = ctx->out_buf + sizeof(ctx->out_buf);
    for (size_t i = 0; i < hdr_count; i++) {
        unsigned char *next = lshpack_enc_encode(&ctx->enc, p, end, &hdrs[i]);
        if (next == p) {
            return 0;
        }
        p = next;
    }
    return (size_t)(p - ctx->out_buf);
}

static size_t encode_once(void *vctx) {
    LsHpackEncCtx *ctx = (LsHpackEncCtx *)vctx;
    return encode_hdrs_once(ctx, ctx->hdrs, ctx->hdr_count);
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

typedef struct {
    LsHpackCtx inner;
    BenchVariedBatch batch;
    size_t idx;
} LsHpackVariedDecCtx;

static size_t decode_varied_once(void *vctx) {
    LsHpackVariedDecCtx *v = (LsHpackVariedDecCtx *)vctx;
    const BenchVariedItem *it = &v->batch.items[v->idx];
    v->idx = (v->idx + 1) % v->batch.count;
    v->inner.buf = it->buf;
    v->inner.len = it->len;
    return decode_once(&v->inner);
}

typedef struct {
    LsHpackEncCtx inner;
    struct lsxpack_header items[BENCH_MAX_VARIED][32];
    size_t hdr_counts[BENCH_MAX_VARIED];
    size_t count;
    size_t idx;
} LsHpackVariedEncCtx;

static size_t encode_varied_once(void *vctx) {
    LsHpackVariedEncCtx *v = (LsHpackVariedEncCtx *)vctx;
    size_t i = v->idx;
    v->idx = (i + 1) % v->count;
    return encode_hdrs_once(&v->inner, v->items[i], v->hdr_counts[i]);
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
    for (size_t i = 0; rc == 0 && i < count; i++) {
        const BenchPayload *p = &payloads[i];
        if (strcmp(p->kind, "h2-varied") == 0) {
            LsHpackVariedDecCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            if (bench_unpack_varied(p->buf, p->wire_bytes, &vctx.batch) != 0 || init_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0) {
                bind_payload(&vctx.inner, p->init_buf, p->init_bytes, 0);
                if (decode_once(&vctx.inner) == 0) {
                    fprintf(stderr, "WARM FAIL [ls-hpack] on %s\n", p->name); cleanup_ctx(&vctx.inner); rc = 1; break;
                }
            }
            vctx.inner.expected_count = p->expected_count;
            for (size_t k = 0; k < vctx.batch.count; k++) {
                if (decode_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [ls-hpack] on %s[%zu]\n", p->name, k); cleanup_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h2", p->name, "ls-hpack", vctx.batch.items[0].len, decode_varied_once, &vctx);
                cleanup_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h2-encode-varied") == 0) {
            LsHpackVariedEncCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            BenchVariedBatch batch;
            if (bench_unpack_varied(p->buf, p->wire_bytes, &batch) != 0 || init_enc_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0 && warm_enc_ctx(&vctx.inner, p->init_buf, p->init_bytes) != 0) {
                fprintf(stderr, "WARM FAIL [ls-hpack] on %s\n", p->name); cleanup_enc_ctx(&vctx.inner); rc = 1; break;
            }
            vctx.count = batch.count;
            for (size_t k = 0; k < batch.count; k++) {
                vctx.hdr_counts[k] = parse_lsxpack_hdrs(batch.items[k].buf, batch.items[k].len, p->expected_count, vctx.items[k]);
                if (encode_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [ls-hpack] on %s[%zu]\n", p->name, k); cleanup_enc_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h2", p->name, "ls-hpack", batch.items[0].len, encode_varied_once, &vctx);
                cleanup_enc_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h2-conn") == 0) {
            /* ls-hpack is an HPACK codec library with no HTTP/2 framing or connection state machine. */
            bench_emit_skipped("h2", p->name, "ls-hpack", p->wire_bytes, "hpack_codec_only");
        } else if (strcmp(p->kind, "h2-conn-varied") == 0) {
            BenchVariedBatch batch;
            size_t wb = bench_unpack_varied(p->buf, p->wire_bytes, &batch) == 0 ? batch.items[0].len : p->wire_bytes;
            bench_emit_skipped("h2", p->name, "ls-hpack", wb, "hpack_codec_only");
        }
    }
    bench_free_payloads(payloads, count);
    return rc;
}
