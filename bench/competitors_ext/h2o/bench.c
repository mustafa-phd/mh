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
    h2o_hpack_header_table_t table;
    uint32_t capacity;
    h2o_buffer_t *out_buf;
    h2o_iovec_t method;
    h2o_url_t url;
    h2o_header_t headers[32];
    h2o_iovec_t names[32];
    size_t num_headers;
} H2oEncCtx;

static h2o_buffer_prototype_t bench_h2o_buf_proto = {{16}, NULL};

static int init_enc_ctx(void *vctx) {
    H2oEncCtx *ctx = (H2oEncCtx *)vctx;
    memset(ctx, 0, sizeof(*ctx));
    h2o_buffer_init(&ctx->out_buf, &bench_h2o_buf_proto);
    return 0;
}

static void bind_enc_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oEncCtx *ctx = (H2oEncCtx *)vctx;
    BenchKvHeader kvs[32];
    size_t n = bench_parse_kv_headers(buf, len, kvs, 32);
    ctx->num_headers = 0;
    ctx->method = h2o_iovec_init(NULL, 0);
    memset(&ctx->url, 0, sizeof(ctx->url));
    ctx->url.scheme = &H2O_URL_SCHEME_HTTPS;
    if (expected_count != 0 && n != expected_count) {
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (kvs[i].name_len == 7 && memcmp(kvs[i].name, ":method", 7) == 0) {
            ctx->method = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
        } else if (kvs[i].name_len == 7 && memcmp(kvs[i].name, ":scheme", 7) == 0) {
            ctx->url.scheme = (kvs[i].value_len == 4 && memcmp(kvs[i].value, "http", 4) == 0)
                                  ? &H2O_URL_SCHEME_HTTP
                                  : &H2O_URL_SCHEME_HTTPS;
        } else if (kvs[i].name_len == 10 && memcmp(kvs[i].name, ":authority", 10) == 0) {
            ctx->url.authority = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
        } else if (kvs[i].name_len == 5 && memcmp(kvs[i].name, ":path", 5) == 0) {
            ctx->url.path = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
        } else if (ctx->num_headers < 32) {
            size_t idx = ctx->num_headers++;
            ctx->names[idx] = h2o_iovec_init(kvs[i].name, kvs[i].name_len);
            ctx->headers[idx].name = &ctx->names[idx];
            ctx->headers[idx].orig_name = NULL;
            ctx->headers[idx].value = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
            ctx->headers[idx].flags = (h2o_header_flags_t){0};
        }
    }
}

static size_t encode_once(void *vctx) {
    H2oEncCtx *ctx = (H2oEncCtx *)vctx;
    if (ctx->method.len == 0) {
        return 0;
    }
    h2o_buffer_consume(&ctx->out_buf, ctx->out_buf->size);
    h2o_hpack_flatten_request(
        &ctx->out_buf, &ctx->table, ctx->capacity, 1, 16384,
        ctx->method, &ctx->url, h2o_iovec_init(NULL, 0),
        ctx->headers, ctx->num_headers, 0, 0
    );
    return ctx->out_buf->size;
}

static int warm_enc_ctx(void *vctx, const unsigned char *buf, size_t len) {
    H2oEncCtx *ctx = (H2oEncCtx *)vctx;
    ctx->capacity = 4096;
    ctx->table.hpack_capacity = 4096;
    ctx->table.hpack_max_capacity = 4096;
    bind_enc_payload(ctx, buf, len, 0);
    return encode_once(ctx) > 0 ? 0 : 1;
}

static void cleanup_enc_ctx(void *vctx) {
    H2oEncCtx *ctx = (H2oEncCtx *)vctx;
    h2o_hpack_dispose_header_table(&ctx->table);
    h2o_buffer_dispose(&ctx->out_buf);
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
        H2oEncCtx ectx;
        memset(&ectx, 0, sizeof(ectx));
        rc = bench_run_loaded_payloads(payloads, count, "h2-encode", NULL, "h2", "h2o", init_enc_ctx, warm_enc_ctx, bind_enc_payload, encode_once, cleanup_enc_ctx, &ectx);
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
    bench_free_payloads(payloads, count);
    return rc;
}
