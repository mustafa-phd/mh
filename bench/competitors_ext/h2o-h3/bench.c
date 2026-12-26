#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "h2o/http3_common.h"
#include "h2o/qpack.h"

typedef struct {
    h2o_qpack_decoder_t *dec;
    h2o_mem_pool_t pool;
    const uint8_t *buf;
    size_t len;
    size_t expected_count;
    int64_t next_sid;
} H2oQpackCtx;

static int init_qpack_ctx(void *vctx) {
    H2oQpackCtx *ctx = (H2oQpackCtx *)vctx;
    ctx->dec = h2o_qpack_create_decoder(4096, 0);
    if (!ctx->dec) {
        fprintf(stderr, "error: h2o_qpack_create_decoder failed\n");
        return 1;
    }
    h2o_mem_init_pool(&ctx->pool);
    ctx->next_sid = 0;
    return 0;
}

static void bind_qpack_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oQpackCtx *ctx = (H2oQpackCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static size_t decode_qpack_once(void *vctx) {
    H2oQpackCtx *ctx = (H2oQpackCtx *)vctx;
    h2o_mem_clear_pool(&ctx->pool);
    h2o_iovec_t method = {NULL, 0}, authority = {NULL, 0}, path = {NULL, 0}, protocol = {NULL, 0};
    h2o_iovec_t expect = {NULL, 0}, datagram_flow_id = {NULL, 0};
    const h2o_url_scheme_t *scheme = NULL;
    h2o_headers_t headers = {NULL, 0, 0};
    int pseudo_map = 0;
    size_t content_length = SIZE_MAX;
    uint8_t outbuf[64];
    size_t outbufsize = sizeof(outbuf);
    uint64_t blocked_ref = 0;
    h2o_qpack_section_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    const char *err_desc = NULL;
    int64_t sid = ctx->next_sid;
    ctx->next_sid += 4;

    int rc = h2o_qpack_parse_request(
        &ctx->pool, ctx->dec, sid, &method, &scheme, &authority, &path, &protocol,
        &headers, &pseudo_map, &content_length, &expect, &datagram_flow_id,
        0, &blocked_ref, &stats, outbuf, &outbufsize, ctx->buf, ctx->len, &err_desc
    );
    if (rc != 0) {
        return 0;
    }
    size_t total_hdrs = headers.size + (method.base != NULL) + (scheme != NULL) + (authority.base != NULL) + (path.base != NULL) + (protocol.base != NULL)
        + (content_length != SIZE_MAX) + (expect.base != NULL) + (datagram_flow_id.base != NULL);
    if (ctx->expected_count != 0 && total_hdrs != ctx->expected_count) {
        return 0;
    }
    size_t acc = method.len + authority.len + path.len + protocol.len + (scheme ? scheme->name.len : 0)
        + (content_length != SIZE_MAX ? content_length : 0) + expect.len + datagram_flow_id.len;
    for (size_t i = 0; i < headers.size; i++) {
        acc += headers.entries[i].name->len + headers.entries[i].value.len;
    }
    return acc > 0 ? acc : 1;
}

static void cleanup_qpack_ctx(void *vctx) {
    H2oQpackCtx *ctx = (H2oQpackCtx *)vctx;
    if (ctx->dec) {
        h2o_qpack_destroy_decoder(ctx->dec);
        ctx->dec = NULL;
    }
    h2o_mem_clear_pool(&ctx->pool);
}

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t expected_frames;
} H2oH3FrameCtx;

static void bind_h3_frame_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oH3FrameCtx *ctx = (H2oH3FrameCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_frames = expected_count;
}

static size_t decode_h3_frame_header_once(void *vctx) {
    H2oH3FrameCtx *ctx = (H2oH3FrameCtx *)vctx;
    const uint8_t *src = ctx->buf;
    const uint8_t *end = ctx->buf + ctx->len;
    h2o_http3_read_frame_t frame;
    const char *err_desc = NULL;
    if (h2o_http3_read_frame(&frame, 0, H2O_HTTP3_STREAM_TYPE_REQUEST, 65536, &src, end, &err_desc) != 0) {
        return 0;
    }
    return (size_t)frame.type + (size_t)frame.length + (size_t)(src - ctx->buf);
}

static size_t decode_h3_frames_once(void *vctx) {
    H2oH3FrameCtx *ctx = (H2oH3FrameCtx *)vctx;
    const uint8_t *src = ctx->buf;
    const uint8_t *end = ctx->buf + ctx->len;
    size_t acc = 0, frames = 0;
    while (src < end) {
        h2o_http3_read_frame_t frame;
        const char *err_desc = NULL;
        if (h2o_http3_read_frame(&frame, 0, H2O_HTTP3_STREAM_TYPE_REQUEST, 65536, &src, end, &err_desc) != 0) {
            return 0;
        }
        if (frame.type == H2O_HTTP3_FRAME_TYPE_DATA) {
            if ((uint64_t)(end - src) < frame.length) {
                return 0;
            }
            src += frame.length;
        }
        acc += (size_t)frame.type + (size_t)frame.length;
        frames++;
    }
    if (ctx->expected_frames != 0 && frames != ctx->expected_frames) {
        return 0;
    }
    return acc;
}

typedef struct {
    h2o_iovec_t method;
    const h2o_url_scheme_t *scheme;
    h2o_iovec_t authority;
    h2o_iovec_t path;
    h2o_iovec_t protocol;
    h2o_iovec_t raw_names[32];
    h2o_header_t headers[32];
    size_t num_headers;
    int valid;
} H2oQpackEncItem;

typedef struct {
    h2o_qpack_encoder_t *enc;
    h2o_mem_pool_t pool;
    h2o_byte_vector_t enc_buf;
    H2oQpackEncItem item;
    int use_dyn;
} H2oQpackEncCtx;

static int init_qpack_enc_ctx(void *vctx) {
    H2oQpackEncCtx *ctx = (H2oQpackEncCtx *)vctx;
    memset(ctx, 0, sizeof(*ctx));
    h2o_mem_init_pool(&ctx->pool);
    return 0;
}

static int ensure_h2o_qpack_enc(H2oQpackEncCtx *ctx) {
    if (ctx->enc) {
        return 0;
    }
    ctx->enc = h2o_qpack_create_encoder(ctx->use_dyn ? 4096 : 0, ctx->use_dyn ? 100 : 0);
    return ctx->enc ? 0 : 1;
}

static void parse_qpack_enc_item(const unsigned char *buf, size_t len, size_t expected_count, H2oQpackEncItem *item) {
    BenchKvHeader kvs[32];
    size_t n = bench_parse_kv_headers(buf, len, kvs, 32);
    item->valid = 0;
    item->method = h2o_iovec_init(NULL, 0);
    item->scheme = &H2O_URL_SCHEME_HTTPS;
    item->authority = h2o_iovec_init(NULL, 0);
    item->path = h2o_iovec_init(NULL, 0);
    item->protocol = h2o_iovec_init(NULL, 0);
    item->num_headers = 0;
    if (n == 0 || (expected_count != 0 && n != expected_count)) {
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (kvs[i].name_len == 7 && memcmp(kvs[i].name, ":method", 7) == 0) {
            item->method = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
        } else if (kvs[i].name_len == 7 && memcmp(kvs[i].name, ":scheme", 7) == 0) {
            item->scheme = (kvs[i].value_len == 4 && memcmp(kvs[i].value, "http", 4) == 0) ? &H2O_URL_SCHEME_HTTP : &H2O_URL_SCHEME_HTTPS;
        } else if (kvs[i].name_len == 10 && memcmp(kvs[i].name, ":authority", 10) == 0) {
            item->authority = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
        } else if (kvs[i].name_len == 5 && memcmp(kvs[i].name, ":path", 5) == 0) {
            item->path = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
        } else if (kvs[i].name_len == 9 && memcmp(kvs[i].name, ":protocol", 9) == 0) {
            item->protocol = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
        } else if (item->num_headers < 32) {
            size_t idx = item->num_headers++;
            const h2o_token_t *tok = h2o_lookup_token(kvs[i].name, kvs[i].name_len);
            if (tok) {
                item->headers[idx].name = (h2o_iovec_t *)&tok->buf;
            } else {
                item->raw_names[idx] = h2o_iovec_init(kvs[i].name, kvs[i].name_len);
                item->headers[idx].name = &item->raw_names[idx];
            }
            item->headers[idx].value = h2o_iovec_init(kvs[i].value, kvs[i].value_len);
            item->headers[idx].orig_name = NULL;
            item->headers[idx].flags = (h2o_header_flags_t){0};
        }
    }
    item->valid = (item->method.base != NULL && item->path.base != NULL);
}

static void bind_qpack_enc_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    H2oQpackEncCtx *ctx = (H2oQpackEncCtx *)vctx;
    parse_qpack_enc_item(buf, len, expected_count, &ctx->item);
}

/* Note: h2o_qpack_flatten_request() emits a framed HTTP/3 HEADERS frame (frame type + length
 * varints followed by the QPACK encoded field section) rather than a raw QPACK field section. */
static size_t encode_qpack_item_once(H2oQpackEncCtx *ctx, const H2oQpackEncItem *item) {
    if (!item->valid || ensure_h2o_qpack_enc(ctx) != 0) {
        return 0;
    }
    h2o_mem_clear_pool(&ctx->pool);
    ctx->enc_buf.size = 0;
    h2o_iovec_t datagram_flow_id = {NULL, 0};
    h2o_qpack_section_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    h2o_iovec_t out = h2o_qpack_flatten_request(
        ctx->enc, &ctx->pool, 0, ctx->use_dyn ? &ctx->enc_buf : NULL,
        item->method, item->scheme, item->authority, item->path, item->protocol,
        item->headers, item->num_headers, datagram_flow_id, &stats
    );
    if (out.len == 0) {
        return 0;
    }
    if (ctx->use_dyn) {
        const uint8_t *fsrc = (const uint8_t *)out.base;
        const uint8_t *fend = fsrc + out.len;
        h2o_http3_read_frame_t frame;
        const char *err_desc = NULL;
        if (h2o_http3_read_frame(&frame, 0, H2O_HTTP3_STREAM_TYPE_REQUEST, 65536, &fsrc, fend, &err_desc) != 0 ||
            frame.type != H2O_HTTP3_FRAME_TYPE_HEADERS || frame.payload == NULL || frame.length == 0) {
            return 0;
        }
        if (frame.payload[0] != 0) {
            static const uint8_t section_ack[1] = {0x80};
            const uint8_t *p = section_ack;
            if (h2o_qpack_encoder_handle_input(ctx->enc, &p, section_ack + sizeof(section_ack), &err_desc) != 0) {
                return 0;
            }
        }
    }
    return out.len;
}

static size_t encode_qpack_once(void *vctx) {
    H2oQpackEncCtx *ctx = (H2oQpackEncCtx *)vctx;
    return encode_qpack_item_once(ctx, &ctx->item);
}

static int warm_qpack_enc_ctx(void *vctx, const unsigned char *buf, size_t len) {
    H2oQpackEncCtx *ctx = (H2oQpackEncCtx *)vctx;
    ctx->use_dyn = 1;
    if (ensure_h2o_qpack_enc(ctx) != 0) {
        return 1;
    }
    bind_qpack_enc_payload(ctx, buf, len, 0);
    return encode_qpack_once(ctx) > 0 ? 0 : 1;
}

static void cleanup_qpack_enc_ctx(void *vctx) {
    H2oQpackEncCtx *ctx = (H2oQpackEncCtx *)vctx;
    if (ctx->enc) {
        h2o_qpack_destroy_encoder(ctx->enc);
        ctx->enc = NULL;
    }
    free(ctx->enc_buf.entries);
    ctx->enc_buf.entries = NULL;
    ctx->enc_buf.size = 0;
    ctx->enc_buf.capacity = 0;
    h2o_mem_clear_pool(&ctx->pool);
}

typedef struct {
    H2oQpackEncCtx inner;
    H2oQpackEncItem items[BENCH_MAX_VARIED];
    size_t count;
    size_t idx;
} H2oQpackVariedEncCtx;

static size_t encode_qpack_varied_once(void *vctx) {
    H2oQpackVariedEncCtx *v = (H2oQpackVariedEncCtx *)vctx;
    size_t i = v->idx;
    v->idx = (i + 1) % v->count;
    return encode_qpack_item_once(&v->inner, &v->items[i]);
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    H2oQpackCtx qctx;
    memset(&qctx, 0, sizeof(qctx));
    /* h2o_qpack_parse_request() performs full RFC 9114 request validation; run it strictly on validated h3-validate rows. */
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "h3-validate") != 0) {
            continue;
        }
        if (init_qpack_ctx(&qctx) != 0) {
            bench_free_payloads(payloads, count);
            return 1;
        }
        bind_qpack_payload(&qctx, payloads[i].buf, payloads[i].wire_bytes, payloads[i].expected_count);
        if (decode_qpack_once(&qctx) == 0) {
            fprintf(stderr, "PARITY FAIL [h2o-h3] on %s\n", payloads[i].name);
            cleanup_qpack_ctx(&qctx);
            bench_free_payloads(payloads, count);
            return 1;
        }
        bench_run_timing("h3", payloads[i].name, "h2o-h3", payloads[i].wire_bytes, decode_qpack_once, &qctx);
        cleanup_qpack_ctx(&qctx);
    }

    H2oQpackEncCtx ectx;
    memset(&ectx, 0, sizeof(ectx));
    rc = bench_run_loaded_payloads(payloads, count, "h3-encode", NULL, "h3", "h2o-h3", init_qpack_enc_ctx, warm_qpack_enc_ctx, bind_qpack_enc_payload, encode_qpack_once, cleanup_qpack_enc_ctx, &ectx);
    if (rc == 0) {
        H2oH3FrameCtx fctx;
        memset(&fctx, 0, sizeof(fctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h3-frame", "marb-h3-frame-data-large", "h3", "h2o-h3", NULL, bind_h3_frame_payload, decode_h3_frames_once, NULL, &fctx);
    }
    if (rc == 0) {
        H2oH3FrameCtx hctx;
        memset(&hctx, 0, sizeof(hctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h3-frame", "h3_frame_header_decode", "h3", "h2o-h3", NULL, bind_h3_frame_payload, decode_h3_frame_header_once, NULL, &hctx);
    }
    for (size_t i = 0; rc == 0 && i < count; i++) {
        const BenchPayload *p = &payloads[i];
        if (strcmp(p->kind, "h3-encode-varied") == 0) {
            H2oQpackVariedEncCtx vctx;
            memset(&vctx, 0, sizeof(vctx));
            BenchVariedBatch batch;
            if (bench_unpack_varied(p->buf, p->wire_bytes, &batch) != 0 || init_qpack_enc_ctx(&vctx.inner) != 0) { rc = 1; break; }
            if (p->init_buf && p->init_bytes > 0 && warm_qpack_enc_ctx(&vctx.inner, p->init_buf, p->init_bytes) != 0) {
                fprintf(stderr, "WARM FAIL [h2o-h3] on %s\n", p->name); cleanup_qpack_enc_ctx(&vctx.inner); rc = 1; break;
            }
            vctx.count = batch.count;
            for (size_t k = 0; k < batch.count; k++) {
                parse_qpack_enc_item(batch.items[k].buf, batch.items[k].len, p->expected_count, &vctx.items[k]);
                if (encode_qpack_varied_once(&vctx) == 0) {
                    fprintf(stderr, "PARITY FAIL [h2o-h3] on %s[%zu]\n", p->name, k); cleanup_qpack_enc_ctx(&vctx.inner); rc = 1; break;
                }
            }
            if (rc == 0) {
                vctx.idx = 0;
                bench_run_timing_varied("h3", p->name, "h2o-h3", batch.items[0].len, encode_qpack_varied_once, &vctx);
                cleanup_qpack_enc_ctx(&vctx.inner);
            }
        } else if (strcmp(p->kind, "h3-varied") == 0) {
            BenchVariedBatch batch;
            size_t wb = bench_unpack_varied(p->buf, p->wire_bytes, &batch) == 0 ? batch.items[0].len : p->wire_bytes;
            bench_emit_skipped("h3", p->name, "h2o-h3", wb, "validated_request_only");
        } else if (strcmp(p->kind, "h3-conn-varied") == 0) {
            BenchVariedBatch batch;
            size_t wb = bench_unpack_varied(p->buf, p->wire_bytes, &batch) == 0 ? batch.items[0].len : p->wire_bytes;
            bench_emit_skipped("h3", p->name, "h2o-h3", wb, "no_standalone_h3_conn");
        }
    }
    bench_free_payloads(payloads, count);
    return rc;
}
