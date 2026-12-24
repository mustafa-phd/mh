#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "h2o/hpack.h"
#include "h2o/http2_common.h"

typedef struct {
    h2o_hpack_header_table_t table;
    h2o_mem_pool_t pool;
    const uint8_t *buf;
    size_t len;
    size_t expected_count;
} H2oHpackCtx;

static size_t decode_once(void *vctx) {
    H2oHpackCtx *ctx = (H2oHpackCtx *)vctx;
    const uint8_t *p = ctx->buf;
    const uint8_t *end = ctx->buf + ctx->len;
    size_t acc = 0;
    size_t hdrs = 0;

    h2o_mem_clear_pool(&ctx->pool);
    while (p < end) {
        h2o_iovec_t *name = NULL;
        h2o_iovec_t value = {NULL, 0};
        const char *err_desc = NULL;
        int rc = h2o_hpack_decode_header(&ctx->pool, &ctx->table, &name, &value, &p, end, &err_desc);
        if (rc != 0) {
            return 0;
        }
        if (name != NULL) {
            acc += name->len + value.len;
            hdrs++;
        }
    }
    if (ctx->expected_count != 0 && hdrs != ctx->expected_count) {
        return 0;
    }
    return acc;
}

static int init_ctx(void *vctx) {
    H2oHpackCtx *ctx = (H2oHpackCtx *)vctx;
    memset(&ctx->table, 0, sizeof(ctx->table));
    ctx->table.hpack_capacity = 4096;
    ctx->table.hpack_max_capacity = 4096;
    h2o_mem_init_pool(&ctx->pool);
    return 0;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oHpackCtx *ctx = (H2oHpackCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static void cleanup_ctx(void *vctx) {
    H2oHpackCtx *ctx = (H2oHpackCtx *)vctx;
    h2o_hpack_dispose_header_table(&ctx->table);
    h2o_mem_clear_pool(&ctx->pool);
}

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t expected_frames;
} H2oFrameCtx;

static void bind_frame_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oFrameCtx *ctx = (H2oFrameCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_frames = expected_count;
}

static size_t decode_frames_once(void *vctx) {
    H2oFrameCtx *ctx = (H2oFrameCtx *)vctx;
    const uint8_t *p = ctx->buf;
    size_t rem = ctx->len;
    size_t acc = 0;
    size_t frames = 0;
    h2o_http2_settings_t settings = H2O_HTTP2_SETTINGS_DEFAULT;

    while (rem > 0) {
        h2o_http2_frame_t frame;
        const char *err_desc = NULL;
        ssize_t n = h2o_http2_decode_frame(&frame, p, rem, 16384, &err_desc);
        if (n <= 0) {
            return 0;
        }
        p += (size_t)n;
        rem -= (size_t)n;
        switch (frame.type) {
            case H2O_HTTP2_FRAME_TYPE_DATA: {
                h2o_http2_data_payload_t d;
                if (h2o_http2_decode_data_payload(&d, &frame, &err_desc) != 0) {
                    return 0;
                }
                acc += d.length;
                break;
            }
            case H2O_HTTP2_FRAME_TYPE_HEADERS: {
                h2o_http2_headers_payload_t h;
                if (h2o_http2_decode_headers_payload(&h, &frame, &err_desc) != 0) {
                    return 0;
                }
                acc += h.headers_len;
                break;
            }
            case H2O_HTTP2_FRAME_TYPE_SETTINGS: {
                if (h2o_http2_update_peer_settings(&settings, frame.payload, frame.length, &err_desc) != 0) {
                    return 0;
                }
                acc += frame.length;
                break;
            }
            case H2O_HTTP2_FRAME_TYPE_WINDOW_UPDATE: {
                h2o_http2_window_update_payload_t wu;
                int is_stream = 0;
                if (h2o_http2_decode_window_update_payload(&wu, &frame, &err_desc, &is_stream) != 0) {
                    return 0;
                }
                acc += (size_t)wu.window_size_increment;
                break;
            }
            default:
                acc += frame.length;
                break;
        }
        frames++;
    }
    if (ctx->expected_frames != 0 && frames != ctx->expected_frames) {
        return 0;
    }
    return acc;
}

static size_t decode_frame_header_once(void *vctx) {
    H2oFrameCtx *ctx = (H2oFrameCtx *)vctx;
    h2o_http2_frame_t frame;
    const char *err_desc = NULL;
    ssize_t n = h2o_http2_decode_frame(&frame, ctx->buf, ctx->len, 16384, &err_desc);
    if (n != 9 && n != H2O_HTTP2_ERROR_INCOMPLETE) {
        return 0;
    }
    return (size_t)frame.length + (size_t)frame.stream_id;
}

typedef struct {
    size_t length;
    uint8_t type;
    uint8_t flags;
    int32_t stream_id;
    uint8_t out[9];
    int valid;
} H2oEncodeFrameHeaderCtx;

static void bind_encode_frame_header_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oEncodeFrameHeaderCtx *ctx = (H2oEncodeFrameHeaderCtx *)vctx;
    (void)expected_count;
    if (len < 9) {
        ctx->valid = 0;
        return;
    }
    ctx->length = ((size_t)buf[0] << 16) | ((size_t)buf[1] << 8) | (size_t)buf[2];
    ctx->type = buf[3];
    ctx->flags = buf[4];
    ctx->stream_id = (int32_t)((((uint32_t)(buf[5] & 0x7f)) << 24) | ((uint32_t)buf[6] << 16) |
                               ((uint32_t)buf[7] << 8) | (uint32_t)buf[8]);
    ctx->valid = 1;
}

static size_t encode_frame_header_once(void *vctx) {
    H2oEncodeFrameHeaderCtx *ctx = (H2oEncodeFrameHeaderCtx *)vctx;
    if (!ctx->valid) {
        return 0;
    }
    uint8_t *end = h2o_http2_encode_frame_header(ctx->out, ctx->length, ctx->type, ctx->flags, ctx->stream_id);
    return (size_t)(end - ctx->out) + (size_t)ctx->out[0] + (size_t)ctx->out[8];
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    H2oHpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_codec_suite_loaded(payloads, count, "h2", "h2o", init_ctx, NULL, bind_payload, decode_once, cleanup_ctx, &ctx);
    if (rc == 0) {
        /* H2O's request flattener emits framed HTTP/2 HEADERS rather than raw HPACK blocks; skip raw h2-encode rows for parity. */
        for (size_t i = 0; i < count; i++) {
            if (strcmp(payloads[i].kind, "h2-encode") == 0) {
                bench_emit_skipped("h2", payloads[i].name, "h2o", payloads[i].wire_bytes, "framed_request_only");
            }
        }
    }
    if (rc == 0) {
        H2oFrameCtx fctx;
        memset(&fctx, 0, sizeof(fctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h2-frame", "h2-frame-decode", "h2", "h2o", NULL, bind_frame_payload, decode_frames_once, NULL, &fctx);
    }
    if (rc == 0) {
        H2oFrameCtx hctx;
        memset(&hctx, 0, sizeof(hctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h2-frame", "frame_header_decode", "h2", "h2o", NULL, bind_frame_payload, decode_frame_header_once, NULL, &hctx);
    }
    if (rc == 0) {
        H2oEncodeFrameHeaderCtx ehctx;
        memset(&ehctx, 0, sizeof(ehctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h2-frame", "frame_header_encode", "h2", "h2o", NULL, bind_encode_frame_header_payload, encode_frame_header_once, NULL, &ehctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
