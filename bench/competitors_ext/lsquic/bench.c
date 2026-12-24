#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>

#include "bench_common.h"
#include "lsquic.h"
#include "lsquic_types.h"
#include "lsquic_int_types.h"
#include "lsquic_packet_common.h"
#include "lsquic_packet_in.h"
#include "lsquic_parse.h"
#include "lsquic_parse_common.h"
#include "lsquic_varint.h"

typedef struct {
    unsigned char *buf;
    size_t len;
    size_t expected_count;
} LsquicCtx;

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    ctx->buf = (unsigned char *)buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static size_t decode_varint_once(void *vctx) {
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    const unsigned char *p = ctx->buf;
    const unsigned char *end = ctx->buf + ctx->len;
    size_t acc = 0, count = 0;
    while (p < end) {
        uint64_t val = 0;
        int n = lsquic_varint_read(p, end, &val);
        if (n <= 0) {
            return 0;
        }
        p += (size_t)n;
        acc += (size_t)val + (size_t)n;
        count++;
    }
    if (ctx->expected_count != 0 && count != ctx->expected_count) {
        return 0;
    }
    return acc;
}

static size_t decode_initial_hdr_once(void *vctx) {
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    struct lsquic_packet_in pkt;
    struct packin_parse_state state;
    memset(&pkt, 0, sizeof(pkt));
    pkt.pi_data = ctx->buf;
    if (lsquic_ietf_v1_parse_packet_in_long_begin(&pkt, ctx->len, 1, 8, &state) != 0) {
        return 0;
    }
    return (size_t)pkt.pi_header_sz + (size_t)pkt.pi_data_sz + (size_t)pkt.pi_dcid.len + (size_t)pkt.pi_scid_len;
}

static size_t decode_short_hdr_once(void *vctx) {
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    if (ctx->len == 0) {
        return 0;
    }
    struct lsquic_packet_in pkt;
    struct packin_parse_state state;
    memset(&pkt, 0, sizeof(pkt));
    pkt.pi_data = ctx->buf;
    if (lsquic_ietf_v1_parse_packet_in_short_begin(&pkt, ctx->len, 1, 8, &state) != 0) {
        return 0;
    }
    return (size_t)pkt.pi_header_sz + (size_t)pkt.pi_dcid.len + (size_t)state.pps_nbytes;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    LsquicCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_varint_decode", "h3", "lsquic", NULL, bind_payload, decode_varint_once, NULL, &ctx);
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_initial_header_decode", "h3", "lsquic", NULL, bind_payload, decode_initial_hdr_once, NULL, &ctx);
    }
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_short_header_decode", "h3", "lsquic", NULL, bind_payload, decode_short_hdr_once, NULL, &ctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
