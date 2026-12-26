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
    size_t expected_count;
} Nghttp3Ctx;

static size_t decode_once(void *vctx) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    nghttp3_qpack_stream_context_reset(ctx->sctx);
    const uint8_t *p = ctx->buf;
    size_t rem = ctx->len;
    size_t acc = 0;
    size_t hdrs = 0;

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
            hdrs++;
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
    if (ctx->expected_count != 0 && hdrs != ctx->expected_count) {
        return 0;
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

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static void cleanup_ctx(void *vctx) {
    Nghttp3Ctx *ctx = (Nghttp3Ctx *)vctx;
    nghttp3_qpack_stream_context_del(ctx->sctx);
    nghttp3_qpack_decoder_del(ctx->dec);
    ctx->sctx = NULL;
    ctx->dec = NULL;
}

typedef struct {
    nghttp3_conn *conn;
    const uint8_t *buf;
    size_t len;
    int64_t next_stream_id;
    size_t acc;
    size_t data_bytes;
    size_t saw_hdr;
    size_t saw_data;
} Nghttp3FrameCtx;

static int on_h3_recv_header(nghttp3_conn *conn, int64_t stream_id, int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)token;
    (void)flags;
    (void)stream_user_data;
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)user_data;
    ctx->acc += nghttp3_rcbuf_get_buf(name).len + nghttp3_rcbuf_get_buf(value).len;
    ctx->saw_hdr = 1;
    return 0;
}

static int on_h3_recv_data(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data, size_t datalen, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)data;
    (void)stream_user_data;
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)user_data;
    ctx->acc += datalen;
    ctx->data_bytes += datalen;
    ctx->saw_data = 1;
    return 0;
}

static int init_frame_ctx(void *vctx) {
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)vctx;
    nghttp3_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.recv_header = on_h3_recv_header;
    cbs.recv_data = on_h3_recv_data;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    if (nghttp3_conn_server_new(&ctx->conn, &cbs, &settings, nghttp3_mem_default(), ctx) != 0) {
        return 1;
    }
    nghttp3_conn_set_max_client_streams_bidi(ctx->conn, 1000000000ULL);
    ctx->next_stream_id = 0;
    return 0;
}

static void bind_frame_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    (void)expected_count;
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
}

static void cleanup_frame_ctx(void *vctx) {
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)vctx;
    if (ctx->conn) {
        nghttp3_conn_del(ctx->conn);
        ctx->conn = NULL;
    }
}

static size_t decode_frames_once(void *vctx) {
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)vctx;
    if (ctx->next_stream_id >= 1024) {
        cleanup_frame_ctx(ctx);
        if (init_frame_ctx(ctx) != 0) {
            return 0;
        }
    }
    int64_t sid = ctx->next_stream_id;
    ctx->next_stream_id += 4;
    ctx->acc = 0;
    ctx->data_bytes = 0;
    ctx->saw_hdr = 0;
    ctx->saw_data = 0;
    nghttp3_ssize rv = nghttp3_conn_read_stream2(ctx->conn, sid, ctx->buf, ctx->len, 1, 0);
    nghttp3_conn_close_stream(ctx->conn, sid, 0);
    if (rv < 0 || (size_t)rv + ctx->data_bytes != ctx->len || !ctx->saw_hdr || !ctx->saw_data) {
        return 0;
    }
    return ctx->acc;
}

typedef struct {
    nghttp3_qpack_encoder *enc;
    nghttp3_nv nva[32];
    size_t nvlen;
    nghttp3_buf pbuf;
    nghttp3_buf rbuf;
    nghttp3_buf ebuf;
} Nghttp3EncCtx;

static int init_enc_ctx(void *vctx) {
    Nghttp3EncCtx *ctx = (Nghttp3EncCtx *)vctx;
    if (nghttp3_qpack_encoder_new(&ctx->enc, 4096, nghttp3_mem_default()) != 0) {
        return 1;
    }
    nghttp3_buf_init(&ctx->pbuf);
    nghttp3_buf_init(&ctx->rbuf);
    nghttp3_buf_init(&ctx->ebuf);
    return 0;
}

static size_t parse_nva(const unsigned char *buf, size_t len, size_t expected_count, nghttp3_nv *nva) {
    BenchKvHeader kvs[32];
    size_t n = bench_parse_kv_headers(buf, len, kvs, 32);
    size_t nvlen = (expected_count != 0 && n != expected_count) ? 0 : n;
    for (size_t i = 0; i < nvlen; i++) {
        nva[i].name = (uint8_t *)kvs[i].name;
        nva[i].namelen = kvs[i].name_len;
        nva[i].value = (uint8_t *)kvs[i].value;
        nva[i].valuelen = kvs[i].value_len;
        nva[i].flags = NGHTTP3_NV_FLAG_NONE;
    }
    return nvlen;
}

static void bind_enc_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Nghttp3EncCtx *ctx = (Nghttp3EncCtx *)vctx;
    ctx->nvlen = parse_nva(buf, len, expected_count, ctx->nva);
}

static size_t encode_nva_once(Nghttp3EncCtx *ctx, const nghttp3_nv *nva, size_t nvlen) {
    if (nvlen == 0) {
        return 0;
    }
    nghttp3_buf_reset(&ctx->pbuf);
    nghttp3_buf_reset(&ctx->rbuf);
    nghttp3_buf_reset(&ctx->ebuf);
    int rv = nghttp3_qpack_encoder_encode(ctx->enc, &ctx->pbuf, &ctx->rbuf, &ctx->ebuf, 0, nva, nvlen);
    if (rv != 0) {
        return 0;
    }
    if (nghttp3_buf_len(&ctx->pbuf) > 0 && ctx->pbuf.pos[0] != 0) {
        static const uint8_t section_ack[1] = {0x80};
        if (nghttp3_qpack_encoder_read_decoder(ctx->enc, section_ack, sizeof(section_ack)) != (nghttp3_ssize)sizeof(section_ack)) {
            return 0;
        }
    }
    return nghttp3_buf_len(&ctx->pbuf) + nghttp3_buf_len(&ctx->rbuf);
}

static size_t encode_once(void *vctx) {
    Nghttp3EncCtx *ctx = (Nghttp3EncCtx *)vctx;
    return encode_nva_once(ctx, ctx->nva, ctx->nvlen);
}

static int warm_enc_ctx(void *vctx, const unsigned char *buf, size_t len) {
    Nghttp3EncCtx *ctx = (Nghttp3EncCtx *)vctx;
    nghttp3_qpack_encoder_set_max_dtable_capacity(ctx->enc, 4096);
    nghttp3_qpack_encoder_set_max_blocked_streams(ctx->enc, 100);
    bind_enc_payload(ctx, buf, len, 0);
    if (encode_once(ctx) == 0) {
        return 1;
    }
    nghttp3_qpack_encoder_ack_everything(ctx->enc);
    return 0;
}

static void cleanup_enc_ctx(void *vctx) {
    Nghttp3EncCtx *ctx = (Nghttp3EncCtx *)vctx;
    nghttp3_buf_free(&ctx->pbuf, nghttp3_mem_default());
    nghttp3_buf_free(&ctx->rbuf, nghttp3_mem_default());
    nghttp3_buf_free(&ctx->ebuf, nghttp3_mem_default());
    if (ctx->enc) {
        nghttp3_qpack_encoder_del(ctx->enc);
        ctx->enc = NULL;
    }
}

typedef struct {
    nghttp3_conn *conn;
    uint8_t *framed;
    size_t framed_len;
    size_t expected_count;
    int64_t next_stream_id;
    size_t acc;
    size_t hdrs;
} Nghttp3ValCtx;

static int on_val_recv_header(nghttp3_conn *conn, int64_t stream_id, int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)token;
    (void)flags;
    (void)stream_user_data;
    Nghttp3ValCtx *ctx = (Nghttp3ValCtx *)user_data;
    ctx->acc += nghttp3_rcbuf_get_buf(name).len + nghttp3_rcbuf_get_buf(value).len;
    ctx->hdrs++;
    return 0;
}

static int init_val_ctx(void *vctx) {
    Nghttp3ValCtx *ctx = (Nghttp3ValCtx *)vctx;
    nghttp3_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.recv_header = on_val_recv_header;
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    if (nghttp3_conn_server_new(&ctx->conn, &cbs, &settings, nghttp3_mem_default(), ctx) != 0) {
        return 1;
    }
    nghttp3_conn_set_max_client_streams_bidi(ctx->conn, 1000000000ULL);
    ctx->next_stream_id = 0;
    return 0;
}

static size_t encode_quic_varint_u64(uint8_t *dst, uint64_t v) {
    if (v < 64) {
        dst[0] = (uint8_t)v;
        return 1;
    }
    if (v < 16384) {
        dst[0] = (uint8_t)(0x40 | (v >> 8));
        dst[1] = (uint8_t)(v & 0xff);
        return 2;
    }
    dst[0] = (uint8_t)(0x80 | ((v >> 24) & 0x3f));
    dst[1] = (uint8_t)((v >> 16) & 0xff);
    dst[2] = (uint8_t)((v >> 8) & 0xff);
    dst[3] = (uint8_t)(v & 0xff);
    return 4;
}

static void bind_val_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Nghttp3ValCtx *ctx = (Nghttp3ValCtx *)vctx;
    free(ctx->framed);
    ctx->framed = (uint8_t *)malloc(len + 10);
    ctx->framed_len = 0;
    ctx->expected_count = expected_count;
    if (!ctx->framed) {
        return;
    }
    size_t pos = 0;
    ctx->framed[pos++] = 0x01; /* HTTP/3 HEADERS frame type */
    pos += encode_quic_varint_u64(ctx->framed + pos, (uint64_t)len);
    memcpy(ctx->framed + pos, buf, len);
    ctx->framed_len = pos + len;
}

static void cleanup_val_ctx(void *vctx) {
    Nghttp3ValCtx *ctx = (Nghttp3ValCtx *)vctx;
    free(ctx->framed);
    ctx->framed = NULL;
    if (ctx->conn) {
        nghttp3_conn_del(ctx->conn);
        ctx->conn = NULL;
    }
}

static size_t validate_headers_once(void *vctx) {
    Nghttp3ValCtx *ctx = (Nghttp3ValCtx *)vctx;
    if (!ctx->framed || ctx->framed_len == 0) {
        return 0;
    }
    if (ctx->next_stream_id >= 1024) {
        if (ctx->conn) {
            nghttp3_conn_del(ctx->conn);
            ctx->conn = NULL;
        }
        if (init_val_ctx(ctx) != 0) {
            return 0;
        }
    }
    int64_t sid = ctx->next_stream_id;
    ctx->next_stream_id += 4;
    ctx->acc = 0;
    ctx->hdrs = 0;
    nghttp3_ssize rv = nghttp3_conn_read_stream2(ctx->conn, sid, ctx->framed, ctx->framed_len, 0, 0);
    nghttp3_conn_close_stream(ctx->conn, sid, 0);
    if (rv < 0 || (size_t)rv != ctx->framed_len) {
        return 0;
    }
    if (ctx->expected_count != 0 && ctx->hdrs != ctx->expected_count) {
        return 0;
    }
    return ctx->acc;
}

typedef struct {
    const uint8_t *buf;
    size_t len;
} Nghttp3HdrCtx;

static void bind_hdr_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    (void)expected_count;
    Nghttp3HdrCtx *ctx = (Nghttp3HdrCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
}

static size_t decode_h3_frame_header_once(void *vctx) {
    Nghttp3HdrCtx *ctx = (Nghttp3HdrCtx *)vctx;
    const uint8_t *p = ctx->buf;
    const uint8_t *end = ctx->buf + ctx->len;
    if (p >= end) {
        return 0;
    }
    size_t need = (size_t)1u << (p[0] >> 6);
    if ((size_t)(end - p) < need) {
        return 0;
    }
    int64_t ftype = 0, flen = 0;
    p = nghttp3_get_varint(&ftype, p);
    if (p >= end) {
        return 0;
    }
    need = (size_t)1u << (p[0] >> 6);
    if ((size_t)(end - p) < need) {
        return 0;
    }
    p = nghttp3_get_varint(&flen, p);
    return (size_t)ftype + (size_t)flen + (size_t)(p - ctx->buf);
}

typedef struct {
    Nghttp3Ctx inner;
    BenchVariedBatch batch;
    size_t idx;
} Nghttp3VariedDecCtx;

static size_t decode_varied_once(void *vctx) {
    Nghttp3VariedDecCtx *v = (Nghttp3VariedDecCtx *)vctx;
    const BenchVariedItem *it = &v->batch.items[v->idx];
    v->idx = (v->idx + 1) % v->batch.count;
    v->inner.buf = it->buf;
    v->inner.len = it->len;
    return decode_once(&v->inner);
}

typedef struct {
    Nghttp3EncCtx inner;
    nghttp3_nv items[BENCH_MAX_VARIED][32];
    size_t nvlens[BENCH_MAX_VARIED];
    size_t count;
    size_t idx;
} Nghttp3VariedEncCtx;

static size_t encode_varied_once(void *vctx) {
    Nghttp3VariedEncCtx *v = (Nghttp3VariedEncCtx *)vctx;
    size_t i = v->idx;
    v->idx = (i + 1) % v->count;
    return encode_nva_once(&v->inner, v->items[i], v->nvlens[i]);
}

typedef struct {
    Nghttp3FrameCtx inner;
    BenchVariedBatch batch;
    size_t idx;
} Nghttp3VariedFrameCtx;

static size_t decode_frames_varied_once(void *vctx) {
    Nghttp3VariedFrameCtx *v = (Nghttp3VariedFrameCtx *)vctx;
    const BenchVariedItem *it = &v->batch.items[v->idx];
    v->idx = (v->idx + 1) % v->batch.count;
    v->inner.buf = it->buf;
    v->inner.len = it->len;
    return decode_frames_once(&v->inner);
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    Nghttp3Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_codec_suite_loaded(payloads, count, "h3", "nghttp3", init_ctx, warm_ctx, bind_payload, decode_once, cleanup_ctx, &ctx);
    if (rc == 0) {
        Nghttp3ValCtx vctx;
        memset(&vctx, 0, sizeof(vctx));
        rc = bench_run_loaded_payloads(payloads, count, "h3-validate", NULL, "h3", "nghttp3", init_val_ctx, NULL, bind_val_payload, validate_headers_once, cleanup_val_ctx, &vctx);
    }
    if (rc == 0) {
        Nghttp3EncCtx ectx;
        memset(&ectx, 0, sizeof(ectx));
        rc = bench_run_loaded_payloads(payloads, count, "h3-encode", NULL, "h3", "nghttp3", init_enc_ctx, warm_enc_ctx, bind_enc_payload, encode_once, cleanup_enc_ctx, &ectx);
    }
    if (rc == 0) {
        Nghttp3HdrCtx hctx;
        memset(&hctx, 0, sizeof(hctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h3-frame", "h3_frame_header_decode", "h3", "nghttp3", NULL, bind_hdr_payload, decode_h3_frame_header_once, NULL, &hctx);
    }
    /* Note: nghttp3_conn_read_stream2() is stateful (connection + QPACK inflation), so it is excluded from stateless marb-h3-frame-data-large. */
    if (rc == 0) {
        Nghttp3FrameCtx cctx;
        memset(&cctx, 0, sizeof(cctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h3-conn", "e2e_h3_conn", "h3", "nghttp3", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &cctx);
    }
    for (size_t i = 0; rc == 0 && i < count; i++) {
        const BenchPayload *p = &payloads[i];
        if (strcmp(p->kind, "h3-varied") == 0) {
            Nghttp3VariedDecCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            if (bench_unpack_varied(p->buf, p->wire_bytes, &vctx.batch) != 0 || init_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0 && warm_ctx(&vctx.inner, p->init_buf, p->init_bytes) != 0) {
                fprintf(stderr, "WARM FAIL [nghttp3] on %s\n", p->name); cleanup_ctx(&vctx.inner); rc = 1; break;
            }
            vctx.inner.expected_count = p->expected_count;
            for (size_t k = 0; k < vctx.batch.count; k++) {
                if (decode_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [nghttp3] on %s[%zu]\n", p->name, k); cleanup_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h3", p->name, "nghttp3", vctx.batch.items[0].len, decode_varied_once, &vctx);
                cleanup_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h3-encode-varied") == 0) {
            Nghttp3VariedEncCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            BenchVariedBatch batch;
            if (bench_unpack_varied(p->buf, p->wire_bytes, &batch) != 0 || init_enc_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0 && warm_enc_ctx(&vctx.inner, p->init_buf, p->init_bytes) != 0) {
                fprintf(stderr, "WARM FAIL [nghttp3] on %s\n", p->name); cleanup_enc_ctx(&vctx.inner); rc = 1; break;
            }
            vctx.count = batch.count;
            for (size_t k = 0; k < batch.count; k++) {
                vctx.nvlens[k] = parse_nva(batch.items[k].buf, batch.items[k].len, p->expected_count, vctx.items[k]);
                if (encode_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [nghttp3] on %s[%zu]\n", p->name, k); cleanup_enc_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h3", p->name, "nghttp3", batch.items[0].len, encode_varied_once, &vctx);
                cleanup_enc_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h3-conn-varied") == 0) {
            Nghttp3VariedFrameCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            if (bench_unpack_varied(p->buf, p->wire_bytes, &vctx.batch) != 0 || init_frame_ctx(&vctx.inner) != 0) { rc = 1; break; }
            for (size_t k = 0; k < vctx.batch.count; k++) {
                if (decode_frames_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [nghttp3] on %s[%zu]\n", p->name, k); cleanup_frame_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h3", p->name, "nghttp3", vctx.batch.items[0].len, decode_frames_varied_once, &vctx);
                cleanup_frame_ctx(&vctx.inner);
            }
        }
    }
    bench_free_payloads(payloads, count);
    return rc;
}
