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

typedef struct {
    nghttp2_session_callbacks *cbs;
    nghttp2_option *opt;
    const uint8_t *buf;
    size_t len;
    size_t acc;
} Nghttp2FrameCtx;

static int on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
    (void)session;
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)user_data;
    ctx->acc += frame->hd.length + 1;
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
    nghttp2_option_set_no_http_messaging(ctx->opt, 1);
    return 0;
}

static void bind_frame_payload(void *vctx, const unsigned char *buf, size_t len) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
}

static size_t decode_frames_once(void *vctx) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    nghttp2_session *session = NULL;
    if (nghttp2_session_server_new2(&session, ctx->cbs, ctx, ctx->opt) != 0) {
        return 0;
    }
    ctx->acc = 0;
    static const uint8_t empty_settings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
    nghttp2_ssize s_rv = nghttp2_session_mem_recv2(session, empty_settings, sizeof(empty_settings));
    if (s_rv != (nghttp2_ssize)sizeof(empty_settings)) {
        nghttp2_session_del(session);
        return 0;
    }
    nghttp2_ssize rv = nghttp2_session_mem_recv2(session, ctx->buf, ctx->len);
    nghttp2_session_del(session);
    if (rv != (nghttp2_ssize)ctx->len) {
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
    Nghttp2Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    int rc = bench_run_codec_suite(argc, argv, "h2", "nghttp2", init_ctx, warm_ctx, bind_payload, decode_once, cleanup_ctx, &ctx);
    if (rc != 0) {
        return rc;
    }
    Nghttp2FrameCtx fctx;
    memset(&fctx, 0, sizeof(fctx));
    return bench_run_named_payload(argc, argv, "h2-frame", "h2-frame-decode", "h2", "nghttp2", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &fctx);
}
