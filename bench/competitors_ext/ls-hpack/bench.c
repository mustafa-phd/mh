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

static int init_ctx(void *vctx) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    lshpack_dec_init(&ctx->dec);
    return 0;
}

static void bind_payload(void *vctx, const unsigned char *buf, size_t len) {
    LsHpackCtx *ctx = (LsHpackCtx *)vctx;
    ctx->buf = buf;
    ctx->len = len;
}

static int warm_ctx(void *vctx, const unsigned char *buf, size_t len) {
    bind_payload(vctx, buf, len);
    return decode_once(vctx) > 0 ? 0 : 1;
}

static void cleanup_ctx(void *vctx) {
    lshpack_dec_cleanup(&((LsHpackCtx *)vctx)->dec);
}

int main(int argc, char **argv) {
    LsHpackCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    return bench_run_codec_suite(argc, argv, "h2", "ls-hpack", init_ctx, warm_ctx, bind_payload, decode_once, cleanup_ctx, &ctx);
}
