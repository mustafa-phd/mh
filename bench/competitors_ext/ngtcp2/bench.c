#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "ngtcp2/ngtcp2.h"
#include "ngtcp2_conv.h"

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t expected_count;
} Ngtcp2Ctx;

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    Ngtcp2Ctx *ctx = (Ngtcp2Ctx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static size_t decode_varint_once(void *vctx) {
    Ngtcp2Ctx *ctx = (Ngtcp2Ctx *)vctx;
    const uint8_t *p = ctx->buf;
    const uint8_t *end = ctx->buf + ctx->len;
    size_t acc = 0, count = 0;
    while (p < end) {
        size_t need = (size_t)1u << (p[0] >> 6);
        if ((size_t)(end - p) < need) {
            return 0;
        }
        int64_t val = 0;
        const uint8_t *next = ngtcp2_get_varint(&val, p);
        acc += (size_t)val + (size_t)(next - p);
        p = next;
        count++;
    }
    if (ctx->expected_count != 0 && count != ctx->expected_count) {
        return 0;
    }
    return acc;
}

static size_t decode_long_hdr_once(void *vctx) {
    Ngtcp2Ctx *ctx = (Ngtcp2Ctx *)vctx;
    ngtcp2_pkt_hd hd;
    ngtcp2_ssize n = ngtcp2_pkt_decode_hd_long(&hd, ctx->buf, ctx->len);
    if (n < 0) {
        return 0;
    }
    return (size_t)n + hd.dcid.datalen + hd.scid.datalen + (size_t)hd.len;
}

static size_t decode_short_hdr_once(void *vctx) {
    Ngtcp2Ctx *ctx = (Ngtcp2Ctx *)vctx;
    ngtcp2_pkt_hd hd;
    ngtcp2_ssize n = ngtcp2_pkt_decode_hd_short(&hd, ctx->buf, ctx->len, 8);
    if (n < 0) {
        return 0;
    }
    return (size_t)n + hd.dcid.datalen + 1;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    Ngtcp2Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_varint_decode", "h3", "ngtcp2", NULL, bind_payload, decode_varint_once, NULL, &ctx);
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_initial_header_decode", "h3", "ngtcp2", NULL, bind_payload, decode_long_hdr_once, NULL, &ctx);
    }
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_short_header_decode", "h3", "ngtcp2", NULL, bind_payload, decode_short_hdr_once, NULL, &ctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
