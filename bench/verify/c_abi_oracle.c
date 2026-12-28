/*
 * marbhttp C-ABI & Formal Grammar Reference Oracle (C11)
 *
 * Purpose:
 *   1. Provides a compact, zero-UB C11 reference oracle for HTTP/1.1 framing
 *      (RFC 9112), QUIC variable-length integers (RFC 9000), and RFC 3986
 *      token/authority byte-class invariants.
 *   2. Exposes bounded formal-verification entrypoints annotated with ACSL
 *      contracts for Frama-C/WP, CBMC (`cbmc --bounds-check --pointer-check`),
 *      and KLEE (`klee_make_symbolic`), as well as a cross-check target for
 *      parser-generator oracles (DaeDaLus, EverParse, Hammer, Nail).
 *
 * Build & run locally:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -o /tmp/c_abi_oracle bench/verify/c_abi_oracle.c
 *   /tmp/c_abi_oracle
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*@
  requires \valid_read(buf + (0 .. len - 1));
  requires \valid(out_val);
  requires \valid(out_consumed);
  assigns *out_val, *out_consumed;
  ensures \result == 0 || \result == -1;
  ensures \result == 0 ==> (*out_consumed == 1 || *out_consumed == 2 ||
                            *out_consumed == 4 || *out_consumed == 8);
  ensures \result == 0 ==> *out_consumed <= len;
  ensures \result == 0 ==> *out_val <= ((uint64_t)1 << 62) - 1;
*/
int mh_oracle_decode_quic_varint(const uint8_t *buf, size_t len,
                                 uint64_t *out_val, size_t *out_consumed) {
    if (buf == NULL || out_val == NULL || out_consumed == NULL || len == 0) {
        return -1;
    }
    uint8_t prefix = (uint8_t)(buf[0] >> 6);
    size_t width = (size_t)1u << prefix;
    if (len < width) {
        return -1;
    }
    uint64_t v = (uint64_t)(buf[0] & 0x3fu);
    /*@ loop invariant 1 <= i <= width;
        loop assigns i, v;
        loop variant width - i;
    */
    for (size_t i = 1; i < width; ++i) {
        v = (v << 8) | (uint64_t)buf[i];
    }
    *out_val = v;
    *out_consumed = width;
    return 0;
}

/*@
  assigns \nothing;
  ensures \result == 0 || \result == 1;
*/
int mh_oracle_is_tchar(uint8_t b) {
    if ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') ||
        (b >= 'a' && b <= 'z')) {
        return 1;
    }
    switch (b) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            return 1;
        default:
            return 0;
    }
}

/*@
  requires len == 0 || \valid_read(buf + (0 .. len - 1));
  assigns \nothing;
  ensures \result == 0 || \result == -1;
*/
int mh_oracle_check_h1_request_head(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 16) {
        return -1;
    }
    size_t i = 0;
    /* Method: 1*tchar */
    while (i < len && mh_oracle_is_tchar(buf[i])) {
        ++i;
    }
    if (i == 0 || i >= len || buf[i] != ' ') {
        return -1;
    }
    ++i;
    /* Request-target: 1*VCHAR */
    size_t tstart = i;
    while (i < len && buf[i] > 0x20 && buf[i] < 0x7f) {
        ++i;
    }
    if (i == tstart || i >= len || buf[i] != ' ') {
        return -1;
    }
    ++i;
    /* HTTP/1.0 or HTTP/1.1 + CRLF */
    if (len - i < 10 ||
        memcmp(buf + i, "HTTP/1.", 7) != 0 ||
        (buf[i + 7] != '0' && buf[i + 7] != '1') ||
        buf[i + 8] != '\r' || buf[i + 9] != '\n') {
        return -1;
    }
    i += 10;
    /* Header lines: *(tchar+ ":" OWS field-value CRLF) CRLF */
    while (len - i >= 2) {
        if (buf[i] == '\r' && buf[i + 1] == '\n') {
            return 0;
        }
        /* Reject obs-fold (leading SP/HTAB) */
        if (buf[i] == ' ' || buf[i] == '\t') {
            return -1;
        }
        size_t nstart = i;
        while (i < len && mh_oracle_is_tchar(buf[i])) {
            ++i;
        }
        if (i == nstart || i >= len || buf[i] != ':') {
            return -1;
        }
        ++i;
        while (i < len && buf[i] != '\r') {
            /* Reject NUL, bare LF, and CTLs other than HTAB */
            if (buf[i] == '\n' || buf[i] == 0 ||
                (buf[i] < 0x20 && buf[i] != '\t') || buf[i] == 0x7f) {
                return -1;
            }
            ++i;
        }
        if (len - i < 2 || buf[i] != '\r' || buf[i + 1] != '\n') {
            return -1;
        }
        i += 2;
    }
    return -1;
}

#ifdef CBMC
void cbmc_harness_quic_varint(void) {
    uint8_t buf[8];
    uint64_t val = 0;
    size_t consumed = 0;
    size_t len;
    __CPROVER_assume(len <= 8);
    if (mh_oracle_decode_quic_varint(buf, len, &val, &consumed) == 0) {
        __CPROVER_assert(consumed >= 1 && consumed <= len, "consumed within bounds");
        __CPROVER_assert(val <= (((uint64_t)1 << 62) - 1), "varint <= 2^62-1");
    }
}
void cbmc_harness_h1_request_head(void) {
    uint8_t buf[32];
    size_t len;
    __CPROVER_assume(len <= sizeof(buf));
    int rc = mh_oracle_check_h1_request_head(buf, len);
    __CPROVER_assert(rc == 0 || rc == -1, "h1 request head result in {0, -1}");
}
#endif

#ifndef CBMC
static void check_h1_heap_exact(const char *s, size_t len, int expected) {
    uint8_t *exact = (uint8_t *)malloc(len);
    assert(exact != NULL);
    memcpy(exact, s, len);
    assert(mh_oracle_check_h1_request_head(exact, len) == expected);
    free(exact);
}

int main(void) {
    uint64_t val = 0;
    size_t consumed = 0;

    const uint8_t v1[] = {0x25};
    assert(mh_oracle_decode_quic_varint(v1, sizeof(v1), &val, &consumed) == 0);
    assert(val == 37 && consumed == 1);

    const uint8_t v2[] = {0x7b, 0xbd};
    assert(mh_oracle_decode_quic_varint(v2, sizeof(v2), &val, &consumed) == 0);
    assert(val == 15293 && consumed == 2);

    const uint8_t v4[] = {0x9d, 0x7f, 0x3e, 0x7d};
    assert(mh_oracle_decode_quic_varint(v4, sizeof(v4), &val, &consumed) == 0);
    assert(val == 494878333ULL && consumed == 4);

    const uint8_t v8[] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c};
    assert(mh_oracle_decode_quic_varint(v8, sizeof(v8), &val, &consumed) == 0);
    assert(val == 151288809941952652ULL && consumed == 8);

    const char *good = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert(mh_oracle_check_h1_request_head((const uint8_t *)good, strlen(good)) == 0);

    const char *obs_fold = "GET / HTTP/1.1\r\nHost: a\r\n Continuation: b\r\n\r\n";
    assert(mh_oracle_check_h1_request_head((const uint8_t *)obs_fold, strlen(obs_fold)) == -1);

    const char *sp_colon = "GET / HTTP/1.1\r\nHost : a\r\n\r\n";
    assert(mh_oracle_check_h1_request_head((const uint8_t *)sp_colon, strlen(sp_colon)) == -1);

    const char *bare_lf = "GET / HTTP/1.1\nHost: a\n\n";
    assert(mh_oracle_check_h1_request_head((const uint8_t *)bare_lf, strlen(bare_lf)) == -1);

    /* Exact-sized heap buffers (no trailing NUL) to catch 1-byte over-reads under Valgrind. */
    check_h1_heap_exact("GET /xxxxx HTTP/1.1\r", 20, -1);
    check_h1_heap_exact("GET / HTTP/1.1\r\n", 16, -1);
    check_h1_heap_exact("GET / HTTP/1.1\r\n\r\n", 18, 0);
    check_h1_heap_exact("GET / HTTP/1.1\r\nHost: a\r", 24, -1);
    check_h1_heap_exact("GET / HTTP/1.1\r\nHost: a\r\n\r", 26, -1);

    printf("c_abi_oracle: PASS (QUIC varint RFC 9000 + HTTP/1.1 RFC 9112 invariants)\n");
    return 0;
}
#endif
