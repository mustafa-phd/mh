#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "h3.h"

typedef struct {
    const char *buf;
    int len;
} H3Ctx;

static size_t parse_once(void *vctx) {
    H3Ctx *ctx = (H3Ctx *)vctx;
    RequestHeader hdr;
    hdr.HeaderSize = 0;
    int ret = h3_request_header_parse(&hdr, ctx->buf, ctx->len);
    if (ret != 0) {
        return 0;
    }
    return (size_t)ctx->len + (size_t)hdr.HeaderSize;
}

static const char *skip_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    return p->expected_count > MAX_HEADER_SIZE ? "exceeds_MAX_HEADER_SIZE_20" : NULL;
}

static int verify_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    RequestHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int ret = h3_request_header_parse(&hdr, (const char *)p->buf, (int)p->wire_bytes);
    if (ret != 0 || (size_t)hdr.HeaderSize != p->expected_count ||
        hdr.RequestMethodLen <= 0 || hdr.RequestURILen <= 0) {
        fprintf(
            stderr,
            "PARITY FAIL [h3] on %s: ret=%d, headers=%u (expected %zu)\n",
            p->name,
            ret,
            hdr.HeaderSize,
            p->expected_count
        );
        return 1;
    }
    if (hdr.HeaderSize > 0) {
        const HeaderField *last = &hdr.Fields[hdr.HeaderSize - 1];
        size_t consumed = (size_t)((last->Value + last->ValueLen + 4) - (const char *)p->buf);
        if (consumed != p->wire_bytes) {
            fprintf(
                stderr,
                "PARITY FAIL [h3] on %s: consumed=%zu (expected %zu)\n",
                p->name,
                consumed,
                p->wire_bytes
            );
            return 1;
        }
    }
    return 0;
}

static void bench_head(const BenchPayload *p, void *suite_ctx) {
    (void)suite_ctx;
    H3Ctx ctx = {(const char *)p->buf, (int)p->wire_bytes};
    bench_run_timing("head", p->name, "h3", p->wire_bytes, parse_once, &ctx);
}

int main(int argc, char **argv) {
    return bench_run_head_suite(argc, argv, "h3", skip_head, verify_head, bench_head, NULL);
}
