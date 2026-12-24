#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "msquic_packet_shim.h"

typedef struct {
    const uint8_t *raw;
    size_t raw_len;
    size_t expected_count;
} MsQuicCtx;

static int init_ctx(void *vctx) {
    memset(vctx, 0, sizeof(MsQuicCtx));
    MsQuicLib.CidTotalLength = 8;
    return 0;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    MsQuicCtx *ctx = (MsQuicCtx *)vctx;
    ctx->raw = buf;
    ctx->raw_len = len;
    ctx->expected_count = expected_count;
}

static size_t decode_varint_once(void *vctx) {
    MsQuicCtx *ctx = (MsQuicCtx *)vctx;
    uint16_t off = 0;
    uint16_t len = (uint16_t)ctx->raw_len;
    size_t acc = 0, count = 0;
    while (off < len) {
        uint16_t start = off;
        QUIC_VAR_INT val = 0;
        if (!QuicVarIntDecode(len, ctx->raw, &off, &val)) {
            return 0;
        }
        acc += (size_t)val + (size_t)(off - start);
        count++;
    }
    if (ctx->expected_count != 0 && count != ctx->expected_count) {
        return 0;
    }
    return acc;
}

static size_t decode_initial_once(void *vctx) {
    MsQuicCtx *ctx = (MsQuicCtx *)vctx;
    QUIC_RX_PACKET pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.AvailBuffer = ctx->raw;
    pkt.AvailBufferLength = (uint16_t)ctx->raw_len;
    if (!QuicPacketValidateInvariant(NULL, &pkt, TRUE)) {
        return 0;
    }
    const uint8_t *token = NULL;
    uint16_t token_len = 0;
    if (!QuicPacketValidateLongHeaderV1(NULL, FALSE, &pkt, &token, &token_len, FALSE)) {
        return 0;
    }
    return (size_t)pkt.HeaderLength + (size_t)pkt.DestCidLen + (size_t)pkt.SourceCidLen + (size_t)token_len + 1;
}

static size_t decode_short_once(void *vctx) {
    MsQuicCtx *ctx = (MsQuicCtx *)vctx;
    QUIC_RX_PACKET pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.AvailBuffer = ctx->raw;
    pkt.AvailBufferLength = (uint16_t)ctx->raw_len;
    if (!QuicPacketValidateInvariant(NULL, &pkt, TRUE)) {
        return 0;
    }
    if (!QuicPacketValidateShortHeaderV1(NULL, &pkt, FALSE)) {
        return 0;
    }
    if (pkt.DestCidLen != 8) {
        return 0;
    }
    return (size_t)pkt.HeaderLength + (size_t)pkt.DestCidLen + 1;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    MsQuicCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_varint_decode", "h3", "msquic", init_ctx, bind_payload, decode_varint_once, NULL, &ctx);
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_initial_header_decode", "h3", "msquic", init_ctx, bind_payload, decode_initial_once, NULL, &ctx);
    }
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_short_header_decode", "h3", "msquic", init_ctx, bind_payload, decode_short_once, NULL, &ctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
