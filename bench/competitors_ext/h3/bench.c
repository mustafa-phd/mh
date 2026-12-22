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

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <payload_dir>\n", argv[0]);
        return 2;
    }

    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    if (bench_load_manifest(argv[1], payloads, BENCH_MAX_PAYLOADS, &count) != 0) {
        return 1;
    }

    /* Verify parity across all head payloads supported by h3's fixed MAX_HEADER_SIZE. */
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") != 0) {
            continue;
        }
        if (payloads[i].expected_count > MAX_HEADER_SIZE) {
            continue;
        }
        RequestHeader hdr;
        memset(&hdr, 0, sizeof(hdr));
        int ret = h3_request_header_parse(&hdr, (const char *)payloads[i].buf, (int)payloads[i].wire_bytes);
        if (ret != 0 || (size_t)hdr.HeaderSize != payloads[i].expected_count ||
            hdr.RequestMethodLen <= 0 || hdr.RequestURILen <= 0) {
            fprintf(
                stderr,
                "PARITY FAIL [h3] on %s: ret=%d, headers=%u (expected %zu)\n",
                payloads[i].name,
                ret,
                hdr.HeaderSize,
                payloads[i].expected_count
            );
            bench_free_payloads(payloads, count);
            return 1;
        }
        if (hdr.HeaderSize > 0) {
            const HeaderField *last = &hdr.Fields[hdr.HeaderSize - 1];
            size_t consumed = (size_t)((last->Value + last->ValueLen + 4) - (const char *)payloads[i].buf);
            if (consumed != payloads[i].wire_bytes) {
                fprintf(
                    stderr,
                    "PARITY FAIL [h3] on %s: consumed=%zu (expected %zu)\n",
                    payloads[i].name,
                    consumed,
                    payloads[i].wire_bytes
                );
                bench_free_payloads(payloads, count);
                return 1;
            }
        }
    }

    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") != 0) {
            continue;
        }
        if (payloads[i].expected_count > MAX_HEADER_SIZE) {
            bench_emit_skipped("head", payloads[i].name, "h3", payloads[i].wire_bytes, "exceeds_MAX_HEADER_SIZE_20");
            continue;
        }
        H3Ctx ctx = {(const char *)payloads[i].buf, (int)payloads[i].wire_bytes};
        bench_run_timing("head", payloads[i].name, "h3", payloads[i].wire_bytes, parse_once, &ctx);
    }

    bench_free_payloads(payloads, count);
    return 0;
}
