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
    size_t expected_count;
    char decode_buf[4096];
} LsHpackCtx;

static size_t decode_once(void *vctx) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    const unsigned char *p = ctx->buf;
    const unsigned char *end = ctx->buf + ctx->len;
    size_t acc = 0;
    size_t hdrs = 0;

    while (p < end) {
        struct lsxpack_header xhdr;
        memset(&xhdr, 0, sizeof(xhdr));
        lsxpack_header_prepare_decode(&xhdr, ctx->decode_buf, 0, sizeof(ctx->decode_buf));
        int rc = lshpack_dec_decode(&ctx->dec, &p, end, &xhdr);
        if (rc != 0) {
            return 0;
        }
        acc += (size_t)xhdr.name_len + (size_t)xhdr.val_len;
        hdrs++;
    }
    if (ctx->expected_count != 0 && hdrs != ctx->expected_count) {
        return 0;
    }
    return acc;
}

static int init_ctx(void *vctx) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    lshpack_dec_init(&ctx->dec);
    return 0;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len, size_t expected_count) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
    ctx->expected_count = expected_count;
}

static void cleanup_ctx(void *vctx) {
    lshpack_dec_cleanup(&((LsHpackCtx *)vctx)->dec);
}

int main(int argc, char **argv) {
    LsHpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    return bench_run_codec_suite(argc, argv, "h2", "ls-hpack", init_ctx, NULL, bind_payload, decode_once, cleanup_ctx, &ctx);
}
