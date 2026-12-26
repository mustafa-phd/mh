#ifndef MARB_LSXPACK_COMMON_H
#define MARB_LSXPACK_COMMON_H

#include <stddef.h>
#include <string.h>

#include "bench_common.h"

/* Shared helper for LiteSpeed HPACK/QPACK harnesses; include after lshpack.h / lsxpack_header.h. */
static size_t parse_lsxpack_hdrs(
    const unsigned char *buf,
    size_t len,
    size_t expected_count,
    struct lsxpack_header *hdrs
) {
    BenchKvHeader kvs[32];
    size_t n = bench_parse_kv_headers(buf, len, kvs, 32);
    size_t hdr_count = (expected_count != 0 && n != expected_count) ? 0 : n;
    for (size_t i = 0; i < hdr_count; i++) {
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        lsxpack_header_set_offset2(
            &hdrs[i],
            (const char *)buf,
            (size_t)(kvs[i].name - (const char *)buf),
            kvs[i].name_len,
            (size_t)(kvs[i].value - (const char *)buf),
            kvs[i].value_len
        );
    }
    return hdr_count;
}

#endif /* MARB_LSXPACK_COMMON_H */
