#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "ngtcp2/ngtcp2.h"
#include "ngtcp2_conv.h"
#include "ngtcp2_pkt.h"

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

typedef struct {
    uint64_t vals[16];
    size_t count;
    uint8_t out[64];
} Ngtcp2VarintEncCtx;

static size_t encode_varint_once(void *vctx) {
    Ngtcp2VarintEncCtx *ctx = (Ngtcp2VarintEncCtx *)vctx;
    size_t acc = 0;
    for (size_t i = 0; i < ctx->count; i++) {
        uint8_t *end = ngtcp2_put_uvarint(ctx->out, ctx->vals[i]);
        acc += (size_t)ctx->out[0] + (size_t)(end - ctx->out);
    }
    return acc;
}

typedef struct {
    ngtcp2_pkt_hd hd;
    uint8_t out[128];
} Ngtcp2HdrEncCtx;

static size_t encode_long_hdr_once(void *vctx) {
    Ngtcp2HdrEncCtx *ctx = (Ngtcp2HdrEncCtx *)vctx;
    ngtcp2_ssize n = ngtcp2_pkt_encode_hd_long(ctx->out, sizeof(ctx->out), &ctx->hd);
    return n > 0 ? (size_t)n + (size_t)ctx->out[0] : 0;
}

static size_t encode_short_hdr_once(void *vctx) {
    Ngtcp2HdrEncCtx *ctx = (Ngtcp2HdrEncCtx *)vctx;
    ngtcp2_ssize n = ngtcp2_pkt_encode_hd_short(ctx->out, sizeof(ctx->out), &ctx->hd);
    return n > 0 ? (size_t)n + (size_t)ctx->out[0] : 0;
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
        for (size_t i = 0; i < count; i++) {
            if (strcmp(payloads[i].kind, "quic") == 0 && strcmp(payloads[i].name, "quic_varint_decode") == 0) {
                Ngtcp2VarintEncCtx vectx;
                memset(&vectx, 0, sizeof(vectx));
                const uint8_t *p = payloads[i].buf, *end = payloads[i].buf + payloads[i].wire_bytes;
                while (p < end && vectx.count < 16) {
                    size_t need = (size_t)1u << (p[0] >> 6);
                    if ((size_t)(end - p) < need) {
                        break;
                    }
                    int64_t val = 0;
                    p = ngtcp2_get_varint(&val, p);
                    vectx.vals[vectx.count++] = (uint64_t)val;
                }
                if (vectx.count == 0 || encode_varint_once(&vectx) == 0) {
                    fprintf(stderr, "PARITY FAIL [ngtcp2] on quic_varint_encode\n");
                    rc = 1;
                } else {
                    bench_run_timing("h3", "quic_varint_encode", "ngtcp2", payloads[i].wire_bytes, encode_varint_once, &vectx);
                }
            }
        }
    }
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_initial_header_decode", "h3", "ngtcp2", NULL, bind_payload, decode_long_hdr_once, NULL, &ctx);
    }
    if (rc == 0) {
        for (size_t i = 0; i < count; i++) {
            if (strcmp(payloads[i].kind, "quic") == 0 && strcmp(payloads[i].name, "quic_initial_header_decode") == 0) {
                Ngtcp2HdrEncCtx hectx;
                memset(&hectx, 0, sizeof(hectx));
                if (ngtcp2_pkt_decode_hd_long(&hectx.hd, payloads[i].buf, payloads[i].wire_bytes) < 0) {
                    fprintf(stderr, "PARITY FAIL [ngtcp2] on quic_initial_header_encode\n");
                    rc = 1;
                } else {
                    hectx.hd.pkt_num = 1;
                    hectx.hd.pkt_numlen = 2;
                    ngtcp2_ssize elen = ngtcp2_pkt_encode_hd_long(hectx.out, sizeof(hectx.out), &hectx.hd);
                    if (elen <= 0) {
                        fprintf(stderr, "PARITY FAIL [ngtcp2] on quic_initial_header_encode\n");
                        rc = 1;
                    } else {
                        bench_run_timing("h3", "quic_initial_header_encode", "ngtcp2", (size_t)elen, encode_long_hdr_once, &hectx);
                    }
                }
            }
        }
    }
    if (rc == 0) {
        rc = bench_run_named_payload_loaded(payloads, count, "quic", "quic_short_header_decode", "h3", "ngtcp2", NULL, bind_payload, decode_short_hdr_once, NULL, &ctx);
    }
    if (rc == 0) {
        for (size_t i = 0; i < count; i++) {
            if (strcmp(payloads[i].kind, "quic") == 0 && strcmp(payloads[i].name, "quic_short_header_decode") == 0) {
                Ngtcp2HdrEncCtx sectx;
                memset(&sectx, 0, sizeof(sectx));
                if (ngtcp2_pkt_decode_hd_short(&sectx.hd, payloads[i].buf, payloads[i].wire_bytes, 8) < 0) {
                    fprintf(stderr, "PARITY FAIL [ngtcp2] on quic_short_header_encode\n");
                    rc = 1;
                } else {
                    sectx.hd.pkt_num = 1;
                    sectx.hd.pkt_numlen = 2;
                    ngtcp2_ssize elen = ngtcp2_pkt_encode_hd_short(sectx.out, sizeof(sectx.out), &sectx.hd);
                    if (elen <= 0) {
                        fprintf(stderr, "PARITY FAIL [ngtcp2] on quic_short_header_encode\n");
                        rc = 1;
                    } else {
                        bench_run_timing("h3", "quic_short_header_encode", "ngtcp2", (size_t)elen, encode_short_hdr_once, &sectx);
                    }
                }
            }
        }
    }
    bench_free_payloads(payloads, count);
    return rc;
}
