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
} Nghttp3FrameCtx;

static int on_h3_recv_header(nghttp3_conn *conn, int64_t stream_id, int32_t token, nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)token;
    (void)flags;
    (void)stream_user_data;
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)user_data;
    ctx->acc += nghttp3_rcbuf_get_buf(name).len + nghttp3_rcbuf_get_buf(value).len;
    return 0;
}

static int on_h3_recv_data(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data, size_t datalen, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_id;
    (void)data;
    (void)stream_user_data;
    Nghttp3FrameCtx *ctx = (Nghttp3FrameCtx *)user_data;
    ctx->acc += datalen;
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
    nghttp3_ssize rv = nghttp3_conn_read_stream2(ctx->conn, sid, ctx->buf, ctx->len, 1, 0);
    nghttp3_conn_close_stream(ctx->conn, sid, 0);
    if (rv < 0) {
        return 0;
    }
    return ctx->acc;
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
        Nghttp3FrameCtx fctx;
        memset(&fctx, 0, sizeof(fctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h3-frame", "marb-h3-frame-data-large", "h3", "nghttp3", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &fctx);
    }
    if (rc == 0) {
        Nghttp3FrameCtx cctx;
        memset(&cctx, 0, sizeof(cctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h3-conn", "e2e_h3_conn", "h3", "nghttp3", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &cctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
