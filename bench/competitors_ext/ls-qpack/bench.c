#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "lsxpack_header.h"
#include "lsqpack.h"

typedef struct {
    struct lsqpack_dec dec;
    const unsigned char *buf;
    size_t len;
    size_t expected_count;
    size_t acc;
    size_t hdrs;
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
    ctx->hdrs++;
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
    ctx->hdrs = 0;

    enum lsqpack_read_header_status st = lsqpack_dec_header_in(
        &ctx->dec, ctx, 0, ctx->len, &p, ctx->len, dec_buf, &dec_sz
    );
    if (st != LQRHS_DONE) {
        return 0;
    }
    if (ctx->expected_count != 0 && ctx->hdrs != ctx->expected_count) {
        return 0;
    }
    return ctx->acc;
}

static int init_ctx(void *vctx) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    lsqpack_dec_init(&ctx->dec, NULL, 4096, 0, &HSET_IF, (enum lsqpack_dec_opts)0);
    return 0;
}

static int warm_ctx(void *vctx, const unsigned char *buf, size_t len) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    return lsqpack_dec_enc_in(&ctx->dec, buf, len) == 0 ? 0 : 1;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    LsQpackCtx *ctx = (LsQpackCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static void cleanup_ctx(void *vctx) {
    lsqpack_dec_cleanup(&((LsQpackCtx *)vctx)->dec);
}

int main(int argc, char **argv) {
    LsQpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    return bench_run_codec_suite(argc, argv, "h3", "ls-qpack", init_ctx, warm_ctx, bind_payload, decode_once, cleanup_ctx, &ctx);
}
