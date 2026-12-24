#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "lsquic_varint.h"

typedef struct {
    const unsigned char *buf;
    size_t len;
} LsquicCtx;

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    (void)expected_count;
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
}

static size_t decode_varint_once(void *vctx) {
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    uint64_t val = 0;
    int n = lsquic_varint_read(ctx->buf, ctx->buf + ctx->len, &val);
    if (n <= 0) {
        return 0;
    }
    return (size_t)val + (size_t)n;
}

static size_t decode_initial_hdr_once(void *vctx) {
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    const unsigned char *p = ctx->buf;
    const unsigned char *end = ctx->buf + ctx->len;
    if (ctx->len < 7 || (p[0] & 0xc0) != 0xc0) {
        return 0;
    }
    uint32_t ver = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 8) | (uint32_t)p[4];
    p += 5;
    uint8_t dcid_len = *p++;
    if ((size_t)(end - p) < (size_t)dcid_len + 1) {
        return 0;
    }
    p += dcid_len;
    uint8_t scid_len = *p++;
    if ((size_t)(end - p) < (size_t)scid_len) {
        return 0;
    }
    p += scid_len;
    uint64_t token_len = 0, payload_len = 0;
    int n1 = lsquic_varint_read(p, end, &token_len);
    if (n1 <= 0 || (uint64_t)(end - (p + n1)) < token_len) {
        return 0;
    }
    p += (size_t)n1 + (size_t)token_len;
    int n2 = lsquic_varint_read(p, end, &payload_len);
    if (n2 <= 0) {
        return 0;
    }
    return (size_t)ver + dcid_len + scid_len + (size_t)payload_len + (size_t)(p + n2 - ctx->buf);
}

static size_t decode_short_hdr_once(void *vctx) {
    LsquicCtx *ctx = (LsquicCtx *)vctx;
    if (ctx->len < 9 || (ctx->buf[0] & 0xc0) != 0x40) {
        return 0;
    }
    size_t pn_len = (size_t)(ctx->buf[0] & 0x03) + 1;
    return 1 + 8 + pn_len;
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
