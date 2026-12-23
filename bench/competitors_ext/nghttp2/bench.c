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
    size_t expected_count;
} Nghttp2Ctx;

static size_t decode_once(void *vctx) {
    Nghttp2Ctx *ctx = (Nghttp2Ctx *)vctx;
    const uint8_t *in = ctx->buf;
    size_t inlen = ctx->len;
    size_t acc = 0;
    size_t hdrs = 0;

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
            hdrs++;
        }
        if (inflate_flags & NGHTTP2_HD_INFLATE_FINAL) {
            nghttp2_hd_inflate_end_headers(ctx->inflater);
            break;
        }
        if (rv == 0 && inlen == 0) {
            break;
        }
    }
    if (ctx->expected_count != 0 && hdrs != ctx->expected_count) {
        return 0;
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

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Nghttp2Ctx *ctx = (Nghttp2Ctx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static void cleanup_ctx(void *vctx) {
    Nghttp2Ctx *ctx = (Nghttp2Ctx *)vctx;
    nghttp2_hd_inflate_del(ctx->inflater);
    ctx->inflater = NULL;
}

typedef struct {
    nghttp2_session_callbacks *cbs;
    nghttp2_option *opt;
    const uint8_t *buf;
    size_t len;
    size_t expected_frames;
    size_t acc;
    size_t frames;
    int validate_http;
} Nghttp2FrameCtx;

static int on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
    (void)session;
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)user_data;
    ctx->acc += frame->hd.length + 1;
    ctx->frames++;
    return 0;
}

static int on_data_chunk_recv(nghttp2_session *session, uint8_t flags, int32_t stream_id, const uint8_t *data, size_t len, void *user_data) {
    (void)session;
    (void)flags;
    (void)stream_id;
    (void)data;
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)user_data;
    ctx->acc += len;
    return 0;
}

static int init_frame_ctx(void *vctx) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    if (nghttp2_session_callbacks_new(&ctx->cbs) != 0) {
        return 1;
    }
    nghttp2_session_callbacks_set_on_frame_recv_callback(ctx->cbs, on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(ctx->cbs, on_data_chunk_recv);
    if (nghttp2_option_new(&ctx->opt) != 0) {
        nghttp2_session_callbacks_del(ctx->cbs);
        ctx->cbs = NULL;
        return 1;
    }
    nghttp2_option_set_no_recv_client_magic(ctx->opt, 1);
    nghttp2_option_set_no_auto_window_update(ctx->opt, 1);
    nghttp2_option_set_no_closed_streams(ctx->opt, 1);
    if (!ctx->validate_http) {
        nghttp2_option_set_no_http_messaging(ctx->opt, 1);
    }
    return 0;
}

static void bind_frame_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_frames = expected_count;
}

static size_t decode_frames_once(void *vctx) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    nghttp2_session *session = NULL;
    if (nghttp2_session_server_new2(&session, ctx->cbs, ctx, ctx->opt) != 0) {
        return 0;
    }
    ctx->acc = 0;
    ctx->frames = 0;
    static const uint8_t empty_settings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
    nghttp2_ssize s_rv = nghttp2_session_mem_recv2(session, empty_settings, sizeof(empty_settings));
    if (s_rv != (nghttp2_ssize)sizeof(empty_settings)) {
        nghttp2_session_del(session);
        return 0;
    }
    ctx->acc = 0;
    ctx->frames = 0;
    nghttp2_ssize rv = nghttp2_session_mem_recv2(session, ctx->buf, ctx->len);
    nghttp2_session_del(session);
    if (rv != (nghttp2_ssize)ctx->len) {
        return 0;
    }
    if (ctx->expected_frames != 0 && ctx->frames != ctx->expected_frames) {
        return 0;
    }
    return ctx->acc;
}

static void cleanup_frame_ctx(void *vctx) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    if (ctx->opt) {
        nghttp2_option_del(ctx->opt);
        ctx->opt = NULL;
    }
    if (ctx->cbs) {
        nghttp2_session_callbacks_del(ctx->cbs);
        ctx->cbs = NULL;
    }
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    Nghttp2Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_codec_suite_loaded(payloads, count, "h2", "nghttp2", init_ctx, NULL, bind_payload, decode_once, cleanup_ctx, &ctx);
    if (rc == 0) {
        Nghttp2FrameCtx fctx;
        memset(&fctx, 0, sizeof(fctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h2-frame", "h2-frame-decode", "h2", "nghttp2", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &fctx);
    }
    if (rc == 0) {
        Nghttp2FrameCtx cctx;
        memset(&cctx, 0, sizeof(cctx));
        cctx.validate_http = 1;
        rc = bench_run_named_payload_loaded(payloads, count, "h2-conn", "e2e_h2_conn", "h2", "nghttp2", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &cctx);
    }
    if (rc == 0) {
        Nghttp2FrameCtx sctx;
        memset(&sctx, 0, sizeof(sctx));
        sctx.validate_http = 1;
        rc = bench_run_named_payload_loaded(payloads, count, "h2-conn", "h2_stress_multistream", "h2", "nghttp2", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &sctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
