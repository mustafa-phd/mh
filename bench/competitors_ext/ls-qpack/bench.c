#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "lsxpack_header.h"
#include "lsqpack.h"

typedef struct {
    struct lsqpack_dec dec;
    const unsigned char *buf;
    size_t len;
    size_t expected_count;
    size_t acc;
    size_t hdrs;
    char decode_buf[4096];
    struct lsxpack_header xhdr;
} LsQpackCtx;

static void on_unblocked(void *hblock_ctx) {
    (void)hblock_ctx;
}

static struct lsxpack_header *prepare_decode(void *hblock_ctx, struct lsxpack_header *xhdr, size_t space) {
    LsQpackCtx *ctx = (LsQpackCtx *)hblock_ctx;
    if (space > sizeof(ctx->decode_buf)) {
        return NULL;
    }
    if (!xhdr) {
        xhdr = &ctx->xhdr;
        memset(xhdr, 0, sizeof(*xhdr));
    }
    lsxpack_header_prepare_decode(xhdr, ctx->decode_buf, 0, sizeof(ctx->decode_buf));
    return xhdr;
}

static int process_header(void *hblock_ctx, struct lsxpack_header *xhdr) {
    LsQpackCtx *ctx = (LsQpackCtx *)hblock_ctx;
    ctx->acc += (size_t)xhdr->name_len + (size_t)xhdr->val_len;
    ctx->hdrs++;
    return 0;
}

static const struct lsqpack_dec_hset_if HSET_IF = {
    .dhi_unblocked = on_unblocked,
    .dhi_prepare_decode = prepare_decode,
    .dhi_process_header = process_header,
};

static size_t decode_once(void *vctx) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    const unsigned char *p = ctx->buf;
    unsigned char dec_buf[64];
    size_t dec_sz = sizeof(dec_buf);
    ctx->acc = 0;
    ctx->hdrs = 0;

    enum lsqpack_read_header_status st = lsqpack_dec_header_in(
        &ctx->dec, ctx, 0, ctx->len, &p, ctx->len, dec_buf, &dec_sz
    );
    if (st != LQRHS_DONE) {
        return 0;
    }
    if (ctx->expected_count != 0 && ctx->hdrs != ctx->expected_count) {
        return 0;
    }
    return ctx->acc;
}

static int init_ctx(void *vctx) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    lsqpack_dec_init(&ctx->dec, NULL, 4096, 0, &HSET_IF, (enum lsqpack_dec_opts)0);
    return 0;
}

static int warm_ctx(void *vctx, const unsigned char *buf, size_t len) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    return lsqpack_dec_enc_in(&ctx->dec, buf, len) == 0 ? 0 : 1;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static void cleanup_ctx(void *vctx) {
    lsqpack_dec_cleanup(&((LsQpackCtx *)vctx)->dec);
}

typedef struct {
    struct lsqpack_enc enc;
    struct lsxpack_header hdrs[32];
    size_t hdr_count;
    unsigned cap;
    int initialized;
} LsQpackEncCtx;

static int init_enc_ctx(void *vctx) {
    LsQpackEncCtx *ctx = (LsQpackEncCtx *)vctx;
    memset(ctx, 0, sizeof(*ctx));
    lsqpack_enc_preinit(&ctx->enc, NULL);
    return 0;
}

static int ensure_lsqpack_enc(LsQpackEncCtx *ctx) {
    if (ctx->initialized) {
        return 0;
    }
    unsigned char tsu[16];
    size_t tsu_sz = sizeof(tsu);
    enum lsqpack_enc_opts opts = LSQPACK_ENC_OPT_STAGE_2;
    unsigned max_risked = 0;
    if (ctx->cap > 0) {
        opts = (enum lsqpack_enc_opts)(LSQPACK_ENC_OPT_STAGE_2 | LSQPACK_ENC_OPT_IX_AGGR);
        max_risked = 1;
    }
    if (lsqpack_enc_init(&ctx->enc, NULL, ctx->cap, ctx->cap, max_risked, opts, tsu, &tsu_sz) != 0) {
        return 1;
    }
    ctx->initialized = 1;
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
    LsQpackEncCtx *ctx = (LsQpackEncCtx *)vctx;
    ctx->hdr_count = parse_lsxpack_hdrs(buf, len, expected_count, ctx->hdrs);
}

static size_t encode_hdrs_once(LsQpackEncCtx *ctx, struct lsxpack_header *hdrs, size_t hdr_count) {
    if (hdr_count == 0 || ensure_lsqpack_enc(ctx) != 0) {
        return 0;
    }
    if (lsqpack_enc_start_header(&ctx->enc, 0, 0) != 0) {
        return 0;
    }
    unsigned char enc_buf[4096];
    unsigned char hdr_buf[4096];
    size_t hdr_total = 0;
    for (size_t i = 0; i < hdr_count; i++) {
        size_t enc_sz = sizeof(enc_buf);
        size_t hdr_sz = sizeof(hdr_buf) - hdr_total;
        enum lsqpack_enc_status st = lsqpack_enc_encode(
            &ctx->enc, enc_buf, &enc_sz, hdr_buf + hdr_total, &hdr_sz, &hdrs[i], (enum lsqpack_enc_flags)0
        );
        if (st != LQES_OK) {
            return 0;
        }
        hdr_total += hdr_sz;
    }
    unsigned char pref_buf[32];
    ssize_t pref_sz = lsqpack_enc_end_header(&ctx->enc, pref_buf, sizeof(pref_buf), NULL);
    if (pref_sz <= 0) {
        return 0;
    }
    if (pref_buf[0] != 0) {
        static const unsigned char section_ack[1] = {0x80};
        if (lsqpack_enc_decoder_in(&ctx->enc, section_ack, sizeof(section_ack)) != 0) {
            return 0;
        }
    }
    return (size_t)pref_sz + hdr_total;
}

static size_t encode_once(void *vctx) {
    LsQpackEncCtx *ctx = (LsQpackEncCtx *)vctx;
    return encode_hdrs_once(ctx, ctx->hdrs, ctx->hdr_count);
}

static int warm_enc_ctx(void *vctx, const unsigned char *buf, size_t len) {
    LsQpackEncCtx *ctx = (LsQpackEncCtx *)vctx;
    ctx->cap = 4096;
    if (ensure_lsqpack_enc(ctx) != 0) {
        return 1;
    }
    bind_enc_payload(ctx, buf, len, 0);
    return encode_once(ctx) == 0 ? 1 : 0;
}

static void cleanup_enc_ctx(void *vctx) {
    LsQpackEncCtx *ctx = (LsQpackEncCtx *)vctx;
    if (ctx->initialized) {
        lsqpack_enc_cleanup(&ctx->enc);
        ctx->initialized = 0;
    }
}

typedef struct {
    LsQpackCtx inner;
    BenchVariedBatch batch;
    size_t idx;
} LsQpackVariedDecCtx;

static size_t decode_varied_once(void *vctx) {
    LsQpackVariedDecCtx *v = (LsQpackVariedDecCtx *)vctx;
    const BenchVariedItem *it = &v->batch.items[v->idx];
    v->idx = (v->idx + 1) % v->batch.count;
    v->inner.buf = it->buf;
    v->inner.len = it->len;
    return decode_once(&v->inner);
}

typedef struct {
    LsQpackEncCtx inner;
    struct lsxpack_header items[BENCH_MAX_VARIED][32];
    size_t hdr_counts[BENCH_MAX_VARIED];
    size_t count;
    size_t idx;
} LsQpackVariedEncCtx;

static size_t encode_varied_once(void *vctx) {
    LsQpackVariedEncCtx *v = (LsQpackVariedEncCtx *)vctx;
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

    LsQpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_codec_suite_loaded(payloads, count, "h3", "ls-qpack", init_ctx, warm_ctx, bind_payload, decode_once, cleanup_ctx, &ctx);
    if (rc == 0) {
        LsQpackEncCtx ectx;
        memset(&ectx, 0, sizeof(ectx));
        rc = bench_run_loaded_payloads(payloads, count, "h3-encode", NULL, "h3", "ls-qpack", init_enc_ctx, warm_enc_ctx, bind_enc_payload, encode_once, cleanup_enc_ctx, &ectx);
    }
    for (size_t i = 0; rc == 0 && i < count; i++) {
        const BenchPayload *p = &payloads[i];
        if (strcmp(p->kind, "h3-varied") == 0) {
            LsQpackVariedDecCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            if (bench_unpack_varied(p->buf, p->wire_bytes, &vctx.batch) != 0 || init_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0 && warm_ctx(&vctx.inner, p->init_buf, p->init_bytes) != 0) {
                fprintf(stderr, "WARM FAIL [ls-qpack] on %s\n", p->name); cleanup_ctx(&vctx.inner); rc = 1; break;
            }
            vctx.inner.expected_count = p->expected_count;
            for (size_t k = 0; k < vctx.batch.count; k++) {
                if (decode_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [ls-qpack] on %s[%zu]\n", p->name, k); cleanup_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h3", p->name, "ls-qpack", vctx.batch.items[0].len, decode_varied_once, &vctx);
                cleanup_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h3-encode-varied") == 0) {
            LsQpackVariedEncCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            BenchVariedBatch batch;
            if (bench_unpack_varied(p->buf, p->wire_bytes, &batch) != 0 || init_enc_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0 && warm_enc_ctx(&vctx.inner, p->init_buf, p->init_bytes) != 0) {
                fprintf(stderr, "WARM FAIL [ls-qpack] on %s\n", p->name); cleanup_enc_ctx(&vctx.inner); rc = 1; break;
            }
            vctx.count = batch.count;
            for (size_t k = 0; k < batch.count; k++) {
                vctx.hdr_counts[k] = parse_lsxpack_hdrs(batch.items[k].buf, batch.items[k].len, p->expected_count, vctx.items[k]);
                if (encode_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [ls-qpack] on %s[%zu]\n", p->name, k); cleanup_enc_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h3", p->name, "ls-qpack", batch.items[0].len, encode_varied_once, &vctx);
                cleanup_enc_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h3-validate") == 0 || strcmp(p->kind, "h3-conn") == 0) {
            /* ls-qpack is a QPACK codec library with no HTTP/3 request validator or connection state machine. */
            bench_emit_skipped("h3", p->name, "ls-qpack", p->wire_bytes, "qpack_codec_only");
        } else if (strcmp(p->kind, "h3-conn-varied") == 0) {
            BenchVariedBatch batch;
            size_t wb = bench_unpack_varied(p->buf, p->wire_bytes, &batch) == 0 ? batch.items[0].len : p->wire_bytes;
            bench_emit_skipped("h3", p->name, "ls-qpack", wb, "qpack_codec_only");
        }
    }
    bench_free_payloads(payloads, count);
    return rc;
}
