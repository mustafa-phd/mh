#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "lsqpack.h"

typedef struct {
    struct lsqpack_dec dec;
    const unsigned char *buf;
    size_t len;
    size_t acc;
    char decode_buf[4096];
    struct lsxpack_header xhdr;
} LsQpackCtx;

static void on_unblocked(void *hblock_ctx) {
    (void)hblock_ctx;
}

static struct lsxpack_header *prepare_decode(void *hblock_ctx, struct lsxpack_header *xhdr, size_t space) {
    LsQpackCtx *ctx = (LsQpackCtx *)hblock_ctx;
    if (space > sizeof(ctx->decode_buf)) {
        return NULL;
    }
    if (!xhdr) {
        xhdr = &ctx->xhdr;
        memset(xhdr, 0, sizeof(*xhdr));
    }
    lsxpack_header_prepare_decode(xhdr, ctx->decode_buf, 0, sizeof(ctx->decode_buf));
    return xhdr;
}

static int process_header(void *hblock_ctx, struct lsxpack_header *xhdr) {
    LsQpackCtx *ctx = (LsQpackCtx *)hblock_ctx;
    ctx->acc += (size_t)xhdr->name_len + (size_t)xhdr->val_len;
    return 0;
}

static const struct lsqpack_dec_hset_if HSET_IF = {
    .dhi_unblocked = on_unblocked,
    .dhi_prepare_decode = prepare_decode,
    .dhi_process_header = process_header,
};

static size_t decode_once(void *vctx) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    const unsigned char *p = ctx->buf;
    unsigned char dec_buf[64];
    size_t dec_sz = sizeof(dec_buf);
    ctx->acc = 0;

    enum lsqpack_read_header_status st = lsqpack_dec_header_in(
        &ctx->dec, ctx, 0, ctx->len, &p, ctx->len, dec_buf, &dec_sz
    );
    if (st != LQRHS_DONE) {
        return 0;
    }
    return ctx->acc;
}

int main(int argc, char **argv) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) {
        return rc;
    }

    LsQpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    lsqpack_dec_init(&ctx.dec, NULL, 4096, 0, &HSET_IF, (enum lsqpack_dec_opts)0);

    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "h3") != 0) {
            continue;
        }
        ctx.buf = payloads[i].buf;
        ctx.len = payloads[i].wire_bytes;
        if (decode_once(&ctx) == 0) {
            fprintf(stderr, "PARITY FAIL [ls-qpack] on %s\n", payloads[i].name);
            lsqpack_dec_cleanup(&ctx.dec);
            bench_free_payloads(payloads, count);
            return 1;
        }
        bench_run_timing("h3", payloads[i].name, "ls-qpack", payloads[i].wire_bytes, decode_once, &ctx);
    }

    lsqpack_dec_cleanup(&ctx.dec);
    bench_free_payloads(payloads, count);
    return 0;
}
