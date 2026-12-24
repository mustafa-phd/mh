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
    nghttp2_session *session;
    uint8_t *work_buf;
    size_t len;
    size_t expected_frames;
    size_t acc;
    size_t frames;
    size_t stream_offsets[32];
    uint32_t stream_slots[32];
    size_t num_stream_frames;
    uint32_t stream_stride;
    uint32_t next_stream_id;
    size_t data_bytes_since_reset;
    size_t iters_since_reset;
    size_t max_iters_before_reset;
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
    ctx->data_bytes_since_reset += len;
    return 0;
}

static int reset_nghttp2_session(Nghttp2FrameCtx *ctx) {
    if (ctx->session) {
        nghttp2_session_del(ctx->session);
        ctx->session = NULL;
    }
    if (nghttp2_session_server_new2(&ctx->session, ctx->cbs, ctx, ctx->opt) != 0) {
        return 1;
    }
    static const uint8_t empty_settings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
    nghttp2_ssize s_rv = nghttp2_session_mem_recv2(ctx->session, empty_settings, sizeof(empty_settings));
    if (s_rv != (nghttp2_ssize)sizeof(empty_settings)) {
        nghttp2_session_del(ctx->session);
        ctx->session = NULL;
        return 1;
    }
    ctx->next_stream_id = 1;
    ctx->data_bytes_since_reset = 0;
    ctx->iters_since_reset = 0;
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
    return reset_nghttp2_session(ctx);
}

static void bind_frame_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    free(ctx->work_buf);
    ctx->work_buf = (uint8_t *)malloc(len);
    if (ctx->work_buf) {
        memcpy(ctx->work_buf, buf, len);
    }
    ctx->len = len;
    ctx->expected_frames = expected_count;
    ctx->num_stream_frames = 0;
    uint32_t max_slot = 0;
    size_t pos = 0;
    while (pos + 9 <= len) {
        size_t flen = ((size_t)buf[pos] << 16) | ((size_t)buf[pos + 1] << 8) | (size_t)buf[pos + 2];
        uint32_t sid = (((uint32_t)(buf[pos + 5] & 0x7f)) << 24) | ((uint32_t)buf[pos + 6] << 16) |
                       ((uint32_t)buf[pos + 7] << 8) | (uint32_t)buf[pos + 8];
        if (sid != 0 && ctx->num_stream_frames < 32) {
            uint32_t slot = (sid - 1) / 2;
            ctx->stream_offsets[ctx->num_stream_frames] = pos + 5;
            ctx->stream_slots[ctx->num_stream_frames] = slot;
            ctx->num_stream_frames++;
            if (slot > max_slot) {
                max_slot = slot;
            }
        }
        pos += 9 + flen;
    }
    ctx->stream_stride = (max_slot + 1) * 2;
    reset_nghttp2_session(ctx);
}

static size_t decode_frames_once(void *vctx) {
    Nghttp2FrameCtx *ctx = (Nghttp2FrameCtx *)vctx;
    if (!ctx->work_buf || !ctx->session) {
        return 0;
    }
    size_t reset_limit = ctx->max_iters_before_reset ? ctx->max_iters_before_reset : 256;
    if (ctx->iters_since_reset >= reset_limit || ctx->data_bytes_since_reset >= 32768) {
        if (reset_nghttp2_session(ctx) != 0) {
            return 0;
        }
    }
    uint32_t base_sid = ctx->next_stream_id;
    for (size_t i = 0; i < ctx->num_stream_frames; i++) {
        uint32_t sid = base_sid + ctx->stream_slots[i] * 2;
        size_t off = ctx->stream_offsets[i];
        ctx->work_buf[off] = (uint8_t)((sid >> 24) & 0x7f);
        ctx->work_buf[off + 1] = (uint8_t)((sid >> 16) & 0xff);
        ctx->work_buf[off + 2] = (uint8_t)((sid >> 8) & 0xff);
        ctx->work_buf[off + 3] = (uint8_t)(sid & 0xff);
    }
    ctx->next_stream_id += ctx->stream_stride;
    ctx->iters_since_reset++;
    ctx->acc = 0;
    ctx->frames = 0;
    nghttp2_ssize rv = nghttp2_session_mem_recv2(ctx->session, ctx->work_buf, ctx->len);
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
    free(ctx->work_buf);
    ctx->work_buf = NULL;
    if (ctx->session) {
        nghttp2_session_del(ctx->session);
        ctx->session = NULL;
    }
    if (ctx->opt) {
        nghttp2_option_del(ctx->opt);
        ctx->opt = NULL;
    }
    if (ctx->cbs) {
        nghttp2_session_callbacks_del(ctx->cbs);
        ctx->cbs = NULL;
    }
}

typedef struct {
    nghttp2_hd_deflater *deflater;
    nghttp2_nv nva[32];
    size_t nvlen;
    uint8_t out_buf[4096];
} Nghttp2EncCtx;

static int init_enc_ctx(void *vctx) {
    Nghttp2EncCtx *ctx = (Nghttp2EncCtx *)vctx;
    if (nghttp2_hd_deflate_new(&ctx->deflater, 4096) != 0) {
        return 1;
    }
    if (nghttp2_hd_deflate_change_table_size(ctx->deflater, 0) != 0) {
        return 1;
    }
    return 0;
}

static void bind_enc_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Nghttp2EncCtx *ctx = (Nghttp2EncCtx *)vctx;
    BenchKvHeader kvs[32];
    size_t n = bench_parse_kv_headers(buf, len, kvs, 32);
    ctx->nvlen = (expected_count != 0 && n != expected_count) ? 0 : n;
    for (size_t i = 0; i < ctx->nvlen; i++) {
        ctx->nva[i].name = (uint8_t *)kvs[i].name;
        ctx->nva[i].namelen = kvs[i].name_len;
        ctx->nva[i].value = (uint8_t *)kvs[i].value;
        ctx->nva[i].valuelen = kvs[i].value_len;
        ctx->nva[i].flags = NGHTTP2_NV_FLAG_NONE;
    }
}

static size_t encode_once(void *vctx) {
    Nghttp2EncCtx *ctx = (Nghttp2EncCtx *)vctx;
    if (ctx->nvlen == 0) {
        return 0;
    }
    nghttp2_ssize rv = nghttp2_hd_deflate_hd2(ctx->deflater, ctx->out_buf, sizeof(ctx->out_buf), ctx->nva, ctx->nvlen);
    return rv > 0 ? (size_t)rv : 0;
}

static int warm_enc_ctx(void *vctx, const unsigned char *buf, size_t len) {
    Nghttp2EncCtx *ctx = (Nghttp2EncCtx *)vctx;
    if (nghttp2_hd_deflate_change_table_size(ctx->deflater, 4096) != 0) {
        return 1;
    }
    bind_enc_payload(ctx, buf, len, 0);
    return encode_once(ctx) > 0 ? 0 : 1;
}

static void cleanup_enc_ctx(void *vctx) {
    Nghttp2EncCtx *ctx = (Nghttp2EncCtx *)vctx;
    if (ctx->deflater) {
        nghttp2_hd_deflate_del(ctx->deflater);
        ctx->deflater = NULL;
    }
}

static size_t decode_and_validate_once(void *vctx) {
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
            if (!nghttp2_check_header_name(nv.name, nv.namelen) || !nghttp2_check_header_value(nv.value, nv.valuelen)) {
                return 0;
            }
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
        Nghttp2Ctx vctx;
        memset(&vctx, 0, sizeof(vctx));
        rc = bench_run_loaded_payloads(payloads, count, "h2-validate", "hpack_validate", "h2", "nghttp2", init_ctx, NULL, bind_payload, decode_and_validate_once, cleanup_ctx, &vctx);
    }
    if (rc == 0) {
        Nghttp2EncCtx ectx;
        memset(&ectx, 0, sizeof(ectx));
        rc = bench_run_loaded_payloads(payloads, count, "h2-encode", NULL, "h2", "nghttp2", init_enc_ctx, warm_enc_ctx, bind_enc_payload, encode_once, cleanup_enc_ctx, &ectx);
    }
    /* Note: nghttp2_session_mem_recv2() is stateful (session resets + HPACK inflation), so it is excluded from stateless h2-frame-decode. */
    if (rc == 0) {
        Nghttp2FrameCtx cctx;
        memset(&cctx, 0, sizeof(cctx));
        cctx.validate_http = 1;
        cctx.max_iters_before_reset = 256;
        rc = bench_run_named_payload_loaded(payloads, count, "h2-conn", "e2e_h2_conn", "h2", "nghttp2", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &cctx);
    }
    if (rc == 0) {
        Nghttp2FrameCtx sctx;
        memset(&sctx, 0, sizeof(sctx));
        sctx.validate_http = 1;
        sctx.max_iters_before_reset = 64;
        rc = bench_run_named_payload_loaded(payloads, count, "h2-conn", "h2_stress_multistream", "h2", "nghttp2", init_frame_ctx, bind_frame_payload, decode_frames_once, cleanup_frame_ctx, &sctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
