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

typedef struct {
    h2o_hpack_header_table_t table;
    h2o_mem_pool_t pool;
    uint8_t *work_buf;
    size_t len;
    size_t expected_frames;
    size_t stream_offsets[32];
    uint32_t stream_slots[32];
    size_t num_stream_frames;
    uint32_t stream_stride;
    uint32_t next_stream_id;
    uint32_t last_stream_id;
    uint32_t open_streams[32];
    size_t num_open_streams;
    size_t conn_window;
    size_t iters_since_reset;
    size_t max_iters_before_reset;
} H2oConnCtx;

static void reset_h2o_conn(H2oConnCtx *ctx) {
    h2o_hpack_dispose_header_table(&ctx->table);
    memset(&ctx->table, 0, sizeof(ctx->table));
    ctx->table.hpack_capacity = 4096;
    ctx->table.hpack_max_capacity = 4096;
    ctx->next_stream_id = 1;
    ctx->last_stream_id = 0;
    ctx->num_open_streams = 0;
    ctx->conn_window = 65535;
    ctx->iters_since_reset = 0;
}

static int init_conn_ctx(void *vctx) {
    H2oConnCtx *ctx = (H2oConnCtx *)vctx;
    memset(&ctx->table, 0, sizeof(ctx->table));
    ctx->table.hpack_capacity = 4096;
    ctx->table.hpack_max_capacity = 4096;
    h2o_mem_init_pool(&ctx->pool);
    ctx->next_stream_id = 1;
    ctx->last_stream_id = 0;
    ctx->num_open_streams = 0;
    ctx->conn_window = 65535;
    ctx->iters_since_reset = 0;
    return 0;
}

static void bind_conn_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oConnCtx *ctx = (H2oConnCtx *)vctx;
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
    reset_h2o_conn(ctx);
}

static size_t process_conn_wire(H2oConnCtx *ctx, const uint8_t *buf, size_t len) {
    h2o_mem_clear_pool(&ctx->pool);
    const uint8_t *p = buf;
    size_t rem = len;
    size_t acc = 0;
    size_t frames = 0;
    while (rem > 0) {
        h2o_http2_frame_t frame;
        const char *err_desc = NULL;
        ssize_t n = h2o_http2_decode_frame(&frame, p, rem, 16384, &err_desc);
        if (n <= 0) {
            return 0;
        }
        p += (size_t)n;
        rem -= (size_t)n;
        if (frame.type == H2O_HTTP2_FRAME_TYPE_HEADERS) {
            h2o_http2_headers_payload_t h;
            if (h2o_http2_decode_headers_payload(&h, &frame, &err_desc) != 0) {
                return 0;
            }
            if (frame.stream_id == 0 || (frame.stream_id & 1) == 0 || frame.stream_id <= ctx->last_stream_id) {
                return 0;
            }
            ctx->last_stream_id = frame.stream_id;
            h2o_iovec_t method = {NULL, 0}, authority = {NULL, 0}, path = {NULL, 0}, protocol = {NULL, 0};
            h2o_iovec_t expect = {NULL, 0}, datagram_flow_id = {NULL, 0};
            const h2o_url_scheme_t *scheme = NULL;
            h2o_headers_t headers = {NULL, 0, 0};
            int pseudo_map = 0;
            size_t content_length = SIZE_MAX;
            if (h2o_hpack_parse_request(
                    &ctx->pool, h2o_hpack_decode_header, &ctx->table, &method, &scheme, &authority, &path, &protocol,
                    &headers, &pseudo_map, &content_length, &expect, &datagram_flow_id, h.headers, h.headers_len, &err_desc
                ) != 0) {
                return 0;
            }
            if ((frame.flags & H2O_HTTP2_FRAME_FLAG_END_STREAM) == 0) {
                if (ctx->num_open_streams >= 32) {
                    return 0;
                }
                ctx->open_streams[ctx->num_open_streams++] = frame.stream_id;
            }
            acc += headers.size + (method.base != NULL) + (scheme != NULL) + (authority.base != NULL) + (path.base != NULL);
        } else if (frame.type == H2O_HTTP2_FRAME_TYPE_DATA) {
            h2o_http2_data_payload_t d;
            if (h2o_http2_decode_data_payload(&d, &frame, &err_desc) != 0) {
                return 0;
            }
            size_t found = ctx->num_open_streams;
            for (size_t i = 0; i < ctx->num_open_streams; i++) {
                if (ctx->open_streams[i] == frame.stream_id) {
                    found = i;
                    break;
                }
            }
            if (found == ctx->num_open_streams || d.length > ctx->conn_window) {
                return 0;
            }
            ctx->conn_window -= d.length;
            if (frame.flags & H2O_HTTP2_FRAME_FLAG_END_STREAM) {
                ctx->open_streams[found] = ctx->open_streams[--ctx->num_open_streams];
            }
            acc += d.length;
        } else {
            acc += frame.length;
        }
        frames++;
    }
    if ((ctx->expected_frames != 0 && frames != ctx->expected_frames) || ctx->num_open_streams != 0) {
        return 0;
    }
    return len + acc;
}

static size_t decode_conn_once(void *vctx) {
    H2oConnCtx *ctx = (H2oConnCtx *)vctx;
    if (!ctx->work_buf) {
        return 0;
    }
    size_t reset_limit = ctx->max_iters_before_reset ? ctx->max_iters_before_reset : 256;
    if (ctx->iters_since_reset >= reset_limit) {
        reset_h2o_conn(ctx);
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
    return process_conn_wire(ctx, ctx->work_buf, ctx->len);
}

static void cleanup_conn_ctx(void *vctx) {
    H2oConnCtx *ctx = (H2oConnCtx *)vctx;
    free(ctx->work_buf);
    ctx->work_buf = NULL;
    h2o_hpack_dispose_header_table(&ctx->table);
    h2o_mem_clear_pool(&ctx->pool);
}

typedef struct {
    H2oHpackCtx inner;
    BenchVariedBatch batch;
    size_t idx;
} H2oVariedDecCtx;

static size_t decode_varied_once(void *vctx) {
    H2oVariedDecCtx *v = (H2oVariedDecCtx *)vctx;
    const BenchVariedItem *it = &v->batch.items[v->idx];
    v->idx = (v->idx + 1) % v->batch.count;
    v->inner.buf = it->buf;
    v->inner.len = it->len;
    return decode_once(&v->inner);
}

typedef struct {
    H2oConnCtx inner;
    BenchVariedBatch batch;
    size_t idx;
} H2oVariedConnCtx;

static size_t decode_conn_varied_once(void *vctx) {
    H2oVariedConnCtx *v = (H2oVariedConnCtx *)vctx;
    H2oConnCtx *ctx = &v->inner;
    if (!ctx->work_buf) {
        return 0;
    }
    size_t reset_limit = ctx->max_iters_before_reset ? ctx->max_iters_before_reset : 256;
    if (ctx->iters_since_reset >= reset_limit) {
        reset_h2o_conn(ctx);
    }
    const BenchVariedItem *it = &v->batch.items[v->idx];
    v->idx = (v->idx + 1) % v->batch.count;
    memcpy(ctx->work_buf, it->buf, it->len);
    uint32_t sid = ctx->next_stream_id;
    size_t pos = 0;
    while (pos + 9 <= it->len) {
        size_t flen = ((size_t)ctx->work_buf[pos] << 16) | ((size_t)ctx->work_buf[pos + 1] << 8) | (size_t)ctx->work_buf[pos + 2];
        ctx->work_buf[pos + 5] = (uint8_t)((sid >> 24) & 0x7f);
        ctx->work_buf[pos + 6] = (uint8_t)((sid >> 16) & 0xff);
        ctx->work_buf[pos + 7] = (uint8_t)((sid >> 8) & 0xff);
        ctx->work_buf[pos + 8] = (uint8_t)(sid & 0xff);
        pos += 9 + flen;
    }
    ctx->next_stream_id += 2;
    ctx->iters_since_reset++;
    return process_conn_wire(ctx, ctx->work_buf, it->len);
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
    if (rc == 0) {
        H2oConnCtx cctx;
        memset(&cctx, 0, sizeof(cctx));
        cctx.max_iters_before_reset = 256;
        rc = bench_run_named_payload_loaded(payloads, count, "h2-conn", "e2e_h2_conn", "h2", "h2o", init_conn_ctx, bind_conn_payload, decode_conn_once, cleanup_conn_ctx, &cctx);
    }
    if (rc == 0) {
        H2oConnCtx sctx;
        memset(&sctx, 0, sizeof(sctx));
        sctx.max_iters_before_reset = 64;
        rc = bench_run_named_payload_loaded(payloads, count, "h2-conn", "h2_stress_multistream", "h2", "h2o", init_conn_ctx, bind_conn_payload, decode_conn_once, cleanup_conn_ctx, &sctx);
    }
    for (size_t i = 0; rc == 0 && i < count; i++) {
        const BenchPayload *p = &payloads[i];
        if (strcmp(p->kind, "h2-varied") == 0) {
            H2oVariedDecCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            if (bench_unpack_varied(p->buf, p->wire_bytes, &vctx.batch) != 0 || init_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0) {
                bind_payload(&vctx.inner, p->init_buf, p->init_bytes, 0);
                if (decode_once(&vctx.inner) == 0) {
                    fprintf(stderr, "WARM FAIL [h2o] on %s\n", p->name); cleanup_ctx(&vctx.inner); rc = 1; break;
                }
            }
            vctx.inner.expected_count = p->expected_count;
            for (size_t k = 0; k < vctx.batch.count; k++) {
                if (decode_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [h2o] on %s[%zu]\n", p->name, k); cleanup_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h2", p->name, "h2o", vctx.batch.items[0].len, decode_varied_once, &vctx);
                cleanup_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h2-encode-varied") == 0) {
            BenchVariedBatch batch;
            size_t wb = bench_unpack_varied(p->buf, p->wire_bytes, &batch) == 0 ? batch.items[0].len : p->wire_bytes;
            bench_emit_skipped("h2", p->name, "h2o", wb, "framed_request_only");
        } else if (strcmp(p->kind, "h2-conn-varied") == 0) {
            H2oVariedConnCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            vctx.inner.max_iters_before_reset = 256;
            vctx.inner.expected_frames = p->expected_count;
            if (bench_unpack_varied(p->buf, p->wire_bytes, &vctx.batch) != 0 || init_conn_ctx(&vctx.inner) != 0) { rc = 1; break; }
            size_t max_len = 0;
            for (size_t k = 0; k < vctx.batch.count; k++) {
                if (vctx.batch.items[k].len > max_len) max_len = vctx.batch.items[k].len;
            }
            vctx.inner.work_buf = (uint8_t *)malloc(max_len);
            if (!vctx.inner.work_buf) { cleanup_conn_ctx(&vctx.inner); rc = 1; break; }
            for (size_t k = 0; k < vctx.batch.count; k++) {
                if (decode_conn_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [h2o] on %s[%zu]\n", p->name, k); cleanup_conn_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h2", p->name, "h2o", vctx.batch.items[0].len, decode_conn_varied_once, &vctx);
                cleanup_conn_ctx(&vctx.inner);
            }
        }
    }
    bench_free_payloads(payloads, count);
    return rc;
}
