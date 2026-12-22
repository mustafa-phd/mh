#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "llhttp.h"

typedef struct {
    size_t headers;
    size_t body_bytes;
    int headers_complete;
    int message_complete;
} LlhttpState;

static int on_header_field_complete(llhttp_t *parser) {
    LlhttpState *st = (LlhttpState *)parser->data;
    st->headers++;
    return 0;
}

static int on_headers_complete(llhttp_t *parser) {
    LlhttpState *st = (LlhttpState *)parser->data;
    st->headers_complete = 1;
    return 0;
}

static int on_body(llhttp_t *parser, const char *at, size_t length) {
    (void)at;
    LlhttpState *st = (LlhttpState *)parser->data;
    st->body_bytes += length;
    return 0;
}

static int on_message_complete(llhttp_t *parser) {
    LlhttpState *st = (LlhttpState *)parser->data;
    st->message_complete = 1;
    return 0;
}

typedef struct {
    const char *buf;
    size_t len;
    llhttp_settings_t *settings;
} HeadCtx;

static size_t parse_head_once(void *vctx) {
    HeadCtx *ctx = (HeadCtx *)vctx;
    LlhttpState st = {0, 0, 0, 0};
    llhttp_t parser;
    llhttp_init(&parser, HTTP_REQUEST, ctx->settings);
    parser.data = &st;

    llhttp_errno_t err = llhttp_execute(&parser, ctx->buf, ctx->len);
    if (err != HPE_OK || !st.message_complete) {
        return 0;
    }
    return ctx->len + st.headers;
}

typedef struct {
    const char *wire;
    size_t wire_len;
    llhttp_t chunk_template;
} ChunkCtx;

static size_t decode_chunked_once(void *vctx) {
    ChunkCtx *ctx = (ChunkCtx *)vctx;
    LlhttpState st = {0, 0, 0, 0};
    llhttp_t parser = ctx->chunk_template;
    parser.data = &st;

    llhttp_errno_t err = llhttp_execute(&parser, ctx->wire, ctx->wire_len);
    if (err != HPE_OK || !st.message_complete) {
        return 0;
    }
    return st.body_bytes;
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

    llhttp_settings_t head_settings;
    llhttp_settings_init(&head_settings);
    head_settings.on_header_field_complete = on_header_field_complete;
    head_settings.on_headers_complete = on_headers_complete;
    head_settings.on_message_complete = on_message_complete;

    llhttp_settings_t chunk_settings;
    llhttp_settings_init(&chunk_settings);
    chunk_settings.on_body = on_body;
    chunk_settings.on_message_complete = on_message_complete;

    /* Prepare a pre-parsed chunked request template so chunked timing measures only wire decoding. */
    static const char chunk_head[] =
        "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
    llhttp_t chunk_template;
    LlhttpState tpl_state = {0, 0, 0, 0};
    llhttp_init(&chunk_template, HTTP_REQUEST, &chunk_settings);
    chunk_template.data = &tpl_state;
    llhttp_errno_t tpl_err = llhttp_execute(&chunk_template, chunk_head, sizeof(chunk_head) - 1);
    if (tpl_err != HPE_OK || tpl_state.message_complete) {
        fprintf(stderr, "PARITY FAIL [llhttp]: failed to prime chunked template (err=%d)\n", (int)tpl_err);
        bench_free_payloads(payloads, count);
        return 1;
    }

    /* Verify parity across all head and chunked payloads before timing. */
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") == 0) {
            LlhttpState st = {0, 0, 0, 0};
            llhttp_t parser;
            llhttp_init(&parser, HTTP_REQUEST, &head_settings);
            parser.data = &st;
            llhttp_errno_t err = llhttp_execute(&parser, (const char *)payloads[i].buf, payloads[i].wire_bytes);
            if (err != HPE_OK || !st.headers_complete || !st.message_complete ||
                st.headers != payloads[i].expected_count) {
                fprintf(
                    stderr,
                    "PARITY FAIL [llhttp] head %s: err=%d (%s), complete=%d, headers=%zu (expected %zu)\n",
                    payloads[i].name,
                    (int)err,
                    llhttp_errno_name(err),
                    st.message_complete,
                    st.headers,
                    payloads[i].expected_count
                );
                bench_free_payloads(payloads, count);
                return 1;
            }
        } else if (strcmp(payloads[i].kind, "chunked") == 0) {
            LlhttpState st = {0, 0, 0, 0};
            llhttp_t parser = chunk_template;
            parser.data = &st;
            llhttp_errno_t err = llhttp_execute(&parser, (const char *)payloads[i].buf, payloads[i].wire_bytes);
            if (err != HPE_OK || !st.message_complete || st.body_bytes != payloads[i].expected_count) {
                fprintf(
                    stderr,
                    "PARITY FAIL [llhttp-chunked] %s: err=%d (%s), complete=%d, body=%zu (expected %zu)\n",
                    payloads[i].name,
                    (int)err,
                    llhttp_errno_name(err),
                    st.message_complete,
                    st.body_bytes,
                    payloads[i].expected_count
                );
                bench_free_payloads(payloads, count);
                return 1;
            }
        }
    }

    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") == 0) {
            HeadCtx ctx = {(const char *)payloads[i].buf, payloads[i].wire_bytes, &head_settings};
            bench_run_timing("head", payloads[i].name, "llhttp", payloads[i].wire_bytes, parse_head_once, &ctx);
        } else if (strcmp(payloads[i].kind, "chunked") == 0) {
            ChunkCtx ctx = {(const char *)payloads[i].buf, payloads[i].wire_bytes, chunk_template};
            bench_run_timing("chunked", payloads[i].name, "llhttp-chunked", payloads[i].wire_bytes, decode_chunked_once, &ctx);
        }
    }

    bench_free_payloads(payloads, count);
    return 0;
}
