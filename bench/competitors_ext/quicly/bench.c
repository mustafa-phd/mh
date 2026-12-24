#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "picotls.h"
#include "quicly.h"

typedef struct {
    quicly_context_t qctx;
    uint8_t padded[2048];
    size_t padded_len;
    const uint8_t *raw;
    size_t raw_len;
    size_t expected_count;
} QuiclyCtx;

static size_t bench_decrypt_cid(quicly_cid_encryptor_t *self, quicly_cid_plaintext_t *plaintext, const void *encrypted, size_t len) {
    (void)self;
    (void)encrypted;
    if (plaintext != NULL) {
        memset(plaintext, 0, sizeof(*plaintext));
    }
    return len == 0 ? 8 : len;
}

static quicly_cid_encryptor_t BENCH_CID_ENCRYPTOR = {
    .encrypt_cid = NULL,
    .decrypt_cid = bench_decrypt_cid,
    .generate_stateless_reset_token = NULL,
};

static int init_ctx(void *vctx) {
    QuiclyCtx *ctx = (QuiclyCtx *)vctx;
    memset(ctx, 0, sizeof(*ctx));
    ctx->qctx.transport_params.max_udp_payload_size = 1200;
    ctx->qctx.cid_encryptor = &BENCH_CID_ENCRYPTOR;
    return 0;
}

static void bind_varint(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    QuiclyCtx *ctx = (QuiclyCtx *)vctx;
    ctx->raw = buf;
    ctx->raw_len = len;
    ctx->expected_count = expected_count;
}

static size_t decode_varint_once(void *vctx) {
    QuiclyCtx *ctx = (QuiclyCtx *)vctx;
    const uint8_t *p = ctx->raw;
    const uint8_t *end = ctx->raw + ctx->raw_len;
    size_t acc = 0, count = 0;
    while (p < end) {
        const uint8_t *start = p;
        uint64_t val = ptls_decode_quicint(&p, end);
        if (val == UINT64_MAX) {
            return 0;
        }
        acc += (size_t)val + (size_t)(p - start);
        count++;
    }
    if (ctx->expected_count != 0 && count != ctx->expected_count) {
        return 0;
    }
    return acc;
}

static void bind_packet(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    (void)expected_count;
    QuiclyCtx *ctx = (QuiclyCtx *)vctx;
    memset(ctx->padded, 0, sizeof(ctx->padded));
    size_t copy_len = len < sizeof(ctx->padded) ? len : sizeof(ctx->padded);
    memcpy(ctx->padded, buf, copy_len);
    ctx->padded_len = copy_len;
    ctx->raw = buf;
    ctx->raw_len = len;
}

static size_t decode_packet_once(void *vctx) {
    QuiclyCtx *ctx = (QuiclyCtx *)vctx;
    quicly_decoded_packet_t pkt;
    size_t off = 0;
    size_t n = quicly_decode_packet(&ctx->qctx, &pkt, ctx->padded, ctx->padded_len, &off);
    if (n == SIZE_MAX || pkt.cid.dest.encrypted.len != 8) {
        return 0;
    }
    return pkt.cid.dest.encrypted.len + pkt.cid.src.len + (size_t)pkt.version + 1;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }
    bench_print_header();

    QuiclyCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_varint_decode", "h3", "quicly", init_ctx, bind_varint, decode_varint_once, NULL, &ctx);
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_initial_header_decode", "h3", "quicly", init_ctx, bind_packet, decode_packet_once, NULL, &ctx);
    }
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_short_header_decode", "h3", "quicly", init_ctx, bind_packet, decode_packet_once, NULL, &ctx);
    }
    bench_free_payloads(payloads, count);
    return rc;
}
