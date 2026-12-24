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

static int warm_qpack_ctx(void *vctx, const unsigned char *buf, size_t len) {
    H2oQpackCtx *ctx = (H2oQpackCtx *)vctx;
    const uint8_t *src = buf;
    const uint8_t *end = buf + len;
    int64_t unblocked = 0;
    const char *err_desc = NULL;
    if (len > 0 && (buf[0] & 0xe0) != 0x20) {
        static const uint8_t set_cap_4096[3] = {0x3f, 0xe1, 0x1f};
        const uint8_t *cs = set_cap_4096;
        if (h2o_qpack_decoder_handle_input(ctx->dec, &unblocked, &cs, set_cap_4096 + sizeof(set_cap_4096), &err_desc) != 0) {
            return 1;
        }
    }
    return h2o_qpack_decoder_handle_input(ctx->dec, &unblocked, &src, end, &err_desc) == 0 ? 0 : 1;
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
    size_t acc = method.len + authority.len + path.len + protocol.len + (scheme ? scheme->name.len : 0);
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
        if (payloads[i].init_buf && payloads[i].init_bytes > 0) {
            if (warm_qpack_ctx(&qctx, payloads[i].init_buf, payloads[i].init_bytes) != 0) {
                fprintf(stderr, "WARM FAIL [h2o-h3] on %s\n", payloads[i].name);
                cleanup_qpack_ctx(&qctx);
                bench_free_payloads(payloads, count);
                return 1;
            }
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

    H2oH3FrameCtx fctx;
    memset(&fctx, 0, sizeof(fctx));
    rc = bench_run_named_payload_loaded(payloads, count, "h3-frame", "marb-h3-frame-data-large", "h3", "h2o-h3", NULL, bind_h3_frame_payload, decode_h3_frames_once, NULL, &fctx);
    if (rc == 0) {
        H2oH3FrameCtx hctx;
        memset(&hctx, 0, sizeof(hctx));
        rc = bench_run_named_payload_loaded(payloads, count, "h3-frame", "h3_frame_header_decode", "h3", "h2o-h3", NULL, bind_h3_frame_payload, decode_h3_frame_header_once, NULL, &hctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
