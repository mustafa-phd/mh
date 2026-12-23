#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "lshpack.h"

typedef struct {
    struct lshpack_dec dec;
    const unsigned char *buf;
    size_t len;
    char decode_buf[4096];
} LsHpackCtx;

static size_t decode_once(void *vctx) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    const unsigned char *p = ctx->buf;
    const unsigned char *end = ctx->buf + ctx->len;
    size_t count = 0;

    while (p < end) {
        struct lsxpack_header xhdr;
        memset(&xhdr, 0, sizeof(xhdr));
        lsxpack_header_prepare_decode(&xhdr, ctx->decode_buf, 0, sizeof(ctx->decode_buf));
        int rc = lshpack_dec_decode(&ctx->dec, &p, end, &xhdr);
        if (rc != 0) {
            return 0;
        }
        count += (size_t)xhdr.name_len + (size_t)xhdr.val_len;
    }
    return count;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }

    LsHpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    lshpack_dec_init(&ctx.dec);

    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "h2") != 0) {
            continue;
        }
        ctx.buf = payloads[i].buf;
        ctx.len = payloads[i].wire_bytes;
        if (decode_once(&ctx) == 0) {
            fprintf(stderr, "PARITY FAIL [ls-hpack] on %s\n", payloads[i].name);
            lshpack_dec_cleanup(&ctx.dec);
            bench_free_payloads(payloads, count);
            return 1;
        }
        bench_run_timing("h2", payloads[i].name, "ls-hpack", payloads[i].wire_bytes, decode_once, &ctx);
    }

    lshpack_dec_cleanup(&ctx.dec);
    bench_free_payloads(payloads, count);
    return 0;
}
