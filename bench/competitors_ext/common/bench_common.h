#ifndef BENCH_COMMON_H
#define BENCH_COMMON_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BENCH_WARMUP_NS (30ULL * 1000000ULL)
#define BENCH_ROUND_NS  (60ULL * 1000000ULL)
#define BENCH_ROUNDS    5
#define BENCH_BATCH     64
#define BENCH_MAX_PAYLOADS 32
#define BENCH_MAX_VARIED   64
#define BENCH_POST_PAD  64

typedef struct {
    char kind[32];
    char name[64];
    char filename[128];
    unsigned char *buf;
    size_t wire_bytes;
    unsigned char *init_buf;
    size_t init_bytes;
    size_t expected_count;
} BenchPayload;

typedef struct {
    const unsigned char *buf;
    size_t len;
} BenchVariedItem;

typedef struct {
    BenchVariedItem items[BENCH_MAX_VARIED];
    size_t count;
} BenchVariedBatch;

typedef size_t (*bench_fn_t)(void *ctx);
typedef const char *(*bench_head_skip_fn_t)(const BenchPayload *p, void *suite_ctx);
typedef int (*bench_head_verify_fn_t)(const BenchPayload *p, void *suite_ctx);
typedef void (*bench_head_bench_fn_t)(const BenchPayload *p, void *suite_ctx);
typedef int (*bench_codec_init_fn_t)(void *ctx);
typedef int (*bench_codec_warm_fn_t)(void *ctx, const unsigned char *buf, size_t len);
typedef void (*bench_codec_bind_fn_t)(void *ctx, const unsigned char *buf, size_t len, size_t expected_count);
typedef void (*bench_codec_cleanup_fn_t)(void *ctx);
typedef int (*bench_varied_setup_fn_t)(void *ctx, const BenchPayload *p, const BenchVariedBatch *batch);
typedef void (*bench_varied_reset_fn_t)(void *ctx);

typedef struct {
    const char *name;
    size_t name_len;
    const char *value;
    size_t value_len;
} BenchKvHeader;

static inline uint64_t bench_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline int bench_cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static inline void bench_print_header(void) {
    printf("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n");
}

static inline void bench_emit_skipped(const char *kind, const char *payload, const char *parser, size_t wire_bytes, const char *reason) {
    printf("%s\t%s\t%s\t%zu\t0.000\t0.0000\t0.0000\tskipped:%s\n", kind, payload, parser, wire_bytes, reason);
}

static inline void bench_run_timing_inner(const char *kind, const char *payload, const char *parser, size_t wire_bytes, bench_fn_t fn, void *ctx, int check_constant_acc) {
    volatile size_t sink = 0;
    size_t expected = fn(ctx);
    if (expected == 0) {
        fprintf(stderr, "PARITY FAIL [%s] during timing init on %s\n", parser, payload);
        exit(1);
    }
    sink += expected;

    uint64_t warm_start = bench_now_ns();
    while (bench_now_ns() - warm_start < BENCH_WARMUP_NS) sink += fn(ctx);

    int eff_batch = BENCH_BATCH;
    uint64_t cal_t0 = bench_now_ns();
    for (int b = 0; b < BENCH_BATCH; b++) sink += fn(ctx);
    uint64_t cal_dt = bench_now_ns() - cal_t0;
    uint64_t cal_target = BENCH_ROUND_NS / 128ULL;
    if (cal_dt < cal_target) {
        uint64_t scale = cal_target / (cal_dt > 0 ? cal_dt : 1ULL);
        if (scale > 1024ULL) scale = 1024ULL;
        if (scale > 1ULL) eff_batch = BENCH_BATCH * (int)scale;
    }

    double samples[BENCH_ROUNDS];
    for (int r = 0; r < BENCH_ROUNDS; r++) {
        uint64_t iters = 0, start = bench_now_ns(), elapsed = 0;
        size_t acc = 0;
        for (;;) {
            for (int b = 0; b < eff_batch; b++) acc += fn(ctx);
            iters += (uint64_t)eff_batch;
            elapsed = bench_now_ns() - start;
            if (elapsed >= BENCH_ROUND_NS) break;
        }
        if (check_constant_acc) {
            if (expected > 0 && acc != expected * (size_t)iters) {
                fprintf(stderr, "PARITY FAIL [%s] during timing on %s (got %zu, expected %zu)\n", parser, payload, acc, expected * (size_t)iters);
                exit(1);
            }
        } else if (acc == 0) {
            fprintf(stderr, "PARITY FAIL [%s] during varied timing on %s (acc=0)\n", parser, payload);
            exit(1);
        }
        sink += acc;
        samples[r] = (double)elapsed / (double)iters;
    }
    (void)sink;

    qsort(samples, BENCH_ROUNDS, sizeof(double), bench_cmp_double);
    double ns = samples[BENCH_ROUNDS / 4];
    double gib_s = ((double)wire_bytes) / (ns * 1e-9) / (1024.0 * 1024.0 * 1024.0);
    printf("%s\t%s\t%s\t%zu\t%.3f\t%.4f\t%.4f\tok\n", kind, payload, parser, wire_bytes, ns, 1e3 / ns, gib_s);
}

static inline void bench_run_timing(const char *kind, const char *payload, const char *parser, size_t wire_bytes, bench_fn_t fn, void *ctx) {
    bench_run_timing_inner(kind, payload, parser, wire_bytes, fn, ctx, 1);
}

static inline void bench_run_timing_varied(const char *kind, const char *payload, const char *parser, size_t wire_bytes, bench_fn_t fn, void *ctx) {
    bench_run_timing_inner(kind, payload, parser, wire_bytes, fn, ctx, 0);
}

static inline uint32_t bench_read_u32_le(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int bench_unpack_varied(const unsigned char *raw, size_t raw_len, BenchVariedBatch *out) {
    if (!raw || !out || raw_len < 4) return -1;
    uint32_t count = bench_read_u32_le(raw);
    if (count == 0 || count > BENCH_MAX_VARIED) return -1;
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (raw_len - pos < 4) return -1;
        uint32_t len = bench_read_u32_le(raw + pos);
        pos += 4;
        if (raw_len - pos < (size_t)len) return -1;
        out->items[i].buf = raw + pos;
        out->items[i].len = (size_t)len;
        pos += (size_t)len;
    }
    if (pos != raw_len) return -1;
    out->count = (size_t)count;
    return 0;
}

static inline int bench_load_manifest(const char *payload_dir, BenchPayload *out, size_t max_out, size_t *out_count) {
    char manifest_path[1024];
    int n = snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.tsv", payload_dir);
    if (n <= 0 || (size_t)n >= sizeof(manifest_path)) { fprintf(stderr, "error: payload_dir path too long\n"); return -1; }
    FILE *fp = fopen(manifest_path, "r");
    if (!fp) { fprintf(stderr, "error: failed to open %s\n", manifest_path); return -1; }

    char line[1024];
    size_t count = 0;
    int first = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (first) { first = 0; continue; }
        if (line[0] == '\n' || line[0] == '\0') continue;
        if (count >= max_out) { fprintf(stderr, "error: manifest exceeds %zu payloads\n", max_out); fclose(fp); return -1; }

        BenchPayload *p = &out[count];
        memset(p, 0, sizeof(*p));
        unsigned long wb = 0, ec = 0;
        if (sscanf(line, "%31[^\t]\t%63[^\t]\t%127[^\t]\t%lu\t%lu", p->kind, p->name, p->filename, &wb, &ec) != 5) {
            fprintf(stderr, "error: malformed manifest line: %s", line); fclose(fp); return -1;
        }
        p->wire_bytes = (size_t)wb;
        p->expected_count = (size_t)ec;

        char file_path[1200];
        int fn = snprintf(file_path, sizeof(file_path), "%s/%s", payload_dir, p->filename);
        if (fn <= 0 || (size_t)fn >= sizeof(file_path)) { fprintf(stderr, "error: payload file path too long\n"); fclose(fp); return -1; }
        FILE *bfp = fopen(file_path, "rb");
        if (!bfp) { fprintf(stderr, "error: failed to open payload file %s\n", file_path); fclose(fp); return -1; }
        p->buf = (unsigned char *)calloc(p->wire_bytes + BENCH_POST_PAD, 1);
        if (!p->buf) { fprintf(stderr, "error: out of memory allocating payload %s\n", p->name); fclose(bfp); fclose(fp); return -1; }
        size_t got = fread(p->buf, 1, p->wire_bytes, bfp);
        fclose(bfp);
        if (got != p->wire_bytes) {
            fprintf(stderr, "error: payload %s size mismatch (read %zu, expected %zu)\n", p->name, got, p->wire_bytes);
            fclose(fp); return -1;
        }

        char init_path[1216];
        int in = snprintf(init_path, sizeof(init_path), "%s.init", file_path);
        if (in > 0 && (size_t)in < sizeof(init_path)) {
            FILE *ifp = fopen(init_path, "rb");
            if (ifp) {
                if (fseek(ifp, 0, SEEK_END) == 0) {
                    long isz = ftell(ifp);
                    if (isz > 0 && fseek(ifp, 0, SEEK_SET) == 0) {
                        p->init_buf = (unsigned char *)calloc((size_t)isz + BENCH_POST_PAD, 1);
                        if (p->init_buf && fread(p->init_buf, 1, (size_t)isz, ifp) == (size_t)isz) p->init_bytes = (size_t)isz;
                    }
                }
                fclose(ifp);
            }
        }
        count++;
    }
    fclose(fp);
    *out_count = count;
    return 0;
}

static inline void bench_free_payloads(BenchPayload *payloads, size_t count) {
    for (size_t i = 0; i < count; i++) {
        free(payloads[i].buf); payloads[i].buf = NULL;
        free(payloads[i].init_buf); payloads[i].init_buf = NULL;
    }
}

static inline int bench_init_cli(int argc, char **argv, BenchPayload *payloads, size_t max_payloads, size_t *out_count) {
    if (argc < 2) { fprintf(stderr, "Usage: %s <payload_dir>\n", argv[0]); return 2; }
    return bench_load_manifest(argv[1], payloads, max_payloads, out_count) != 0 ? 1 : 0;
}

static inline int bench_run_head_suite(
    int argc, char **argv, const char *parser_name,
    bench_head_skip_fn_t skip_fn, bench_head_verify_fn_t verify_fn, bench_head_bench_fn_t bench_fn, void *suite_ctx
) {
    BenchPayload payloads[BENCH_MAX_PAYLOADS];
    size_t count = 0;
    int rc = bench_init_cli(argc, argv, payloads, BENCH_MAX_PAYLOADS, &count);
    if (rc != 0) return rc;

    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") != 0 || (skip_fn && skip_fn(&payloads[i], suite_ctx))) continue;
        if (verify_fn(&payloads[i], suite_ctx) != 0) { bench_free_payloads(payloads, count); return 1; }
    }
    bench_print_header();
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, "head") != 0) continue;
        const char *reason = skip_fn ? skip_fn(&payloads[i], suite_ctx) : NULL;
        if (reason) bench_emit_skipped("head", payloads[i].name, parser_name, payloads[i].wire_bytes, reason);
        else bench_fn(&payloads[i], suite_ctx);
    }
    bench_free_payloads(payloads, count);
    return 0;
}

static inline size_t bench_parse_kv_headers(const unsigned char *buf, size_t len, BenchKvHeader *out, size_t max_out) {
    size_t count = 0, pos = 0;
    while (pos < len && count < max_out) {
        size_t line_start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t line_end = pos;
        if (pos < len && buf[pos] == '\n') pos++;
        if (line_end == line_start) continue;
        size_t tab = line_start;
        while (tab < line_end && buf[tab] != '\t') tab++;
        if (tab >= line_end) return 0;
        out[count].name = (const char *)(buf + line_start);
        out[count].name_len = tab - line_start;
        out[count].value = (const char *)(buf + tab + 1);
        out[count].value_len = line_end - (tab + 1);
        count++;
    }
    return count;
}

static inline int bench_run_loaded_payloads(
    const BenchPayload *payloads, size_t count, const char *manifest_kind, const char *only_name,
    const char *emit_kind, const char *parser_name,
    bench_codec_init_fn_t init_fn, bench_codec_warm_fn_t warm_fn, bench_codec_bind_fn_t bind_fn,
    bench_fn_t decode_fn, bench_codec_cleanup_fn_t cleanup_fn, void *ctx
) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(payloads[i].kind, manifest_kind) != 0) continue;
        if (only_name && strcmp(payloads[i].name, only_name) != 0) continue;
        if (init_fn && init_fn(ctx) != 0) return 1;
        if (payloads[i].init_buf && payloads[i].init_bytes > 0) {
            int warm_rc = warm_fn
                ? warm_fn(ctx, payloads[i].init_buf, payloads[i].init_bytes)
                : (bind_fn(ctx, payloads[i].init_buf, payloads[i].init_bytes, 0), decode_fn(ctx) > 0 ? 0 : 1);
            if (warm_rc != 0) {
                fprintf(stderr, "WARM FAIL [%s] on %s\n", parser_name, payloads[i].name);
                if (cleanup_fn) cleanup_fn(ctx);
                return 1;
            }
        }
        bind_fn(ctx, payloads[i].buf, payloads[i].wire_bytes, payloads[i].expected_count);
        if (decode_fn(ctx) == 0) {
            fprintf(stderr, "PARITY FAIL [%s] on %s\n", parser_name, payloads[i].name);
            if (cleanup_fn) cleanup_fn(ctx);
            return 1;
        }
        bench_run_timing(emit_kind, payloads[i].name, parser_name, payloads[i].wire_bytes, decode_fn, ctx);
        if (cleanup_fn) cleanup_fn(ctx);
    }
    return 0;
}

static inline int bench_run_codec_suite_loaded(
    const BenchPayload *payloads, size_t count, const char *kind, const char *parser_name,
    bench_codec_init_fn_t init_fn, bench_codec_warm_fn_t warm_fn, bench_codec_bind_fn_t bind_fn,
    bench_fn_t decode_fn, bench_codec_cleanup_fn_t cleanup_fn, void *ctx
) {
    return bench_run_loaded_payloads(payloads, count, kind, NULL, kind, parser_name, init_fn, warm_fn, bind_fn, decode_fn, cleanup_fn, ctx);
}

static inline int bench_run_named_payload_loaded(
    const BenchPayload *payloads, size_t count, const char *manifest_kind, const char *payload_name,
    const char *emit_kind, const char *parser_name,
    bench_codec_init_fn_t init_fn, bench_codec_bind_fn_t bind_fn,
    bench_fn_t decode_fn, bench_codec_cleanup_fn_t cleanup_fn, void *ctx
) {
    return bench_run_loaded_payloads(payloads, count, manifest_kind, payload_name, emit_kind, parser_name, init_fn, NULL, bind_fn, decode_fn, cleanup_fn, ctx);
}

static inline void bench_emit_skipped_varied(const char *emit_kind, const BenchPayload *p, const char *parser, const char *reason) {
    BenchVariedBatch batch;
    size_t wb = bench_unpack_varied(p->buf, p->wire_bytes, &batch) == 0 ? batch.items[0].len : p->wire_bytes;
    bench_emit_skipped(emit_kind, p->name, parser, wb, reason);
}

static inline int bench_run_varied_payload(
    const BenchPayload *p, const char *emit_kind, const char *parser_name,
    bench_varied_setup_fn_t setup_fn, bench_fn_t step_fn, bench_varied_reset_fn_t reset_fn,
    bench_codec_cleanup_fn_t cleanup_fn, void *ctx
) {
    BenchVariedBatch batch;
    if (bench_unpack_varied(p->buf, p->wire_bytes, &batch) != 0) return 1;
    if (setup_fn && setup_fn(ctx, p, &batch) != 0) {
        if (cleanup_fn) cleanup_fn(ctx);
        return 1;
    }
    for (size_t k = 0; k < batch.count; k++) {
        if (step_fn(ctx) == 0) {
            fprintf(stderr, "PARITY FAIL [%s] on %s[%zu]\n", parser_name, p->name, k);
            if (cleanup_fn) cleanup_fn(ctx);
            return 1;
        }
    }
    if (reset_fn) reset_fn(ctx);
    bench_run_timing_varied(emit_kind, p->name, parser_name, batch.items[0].len, step_fn, ctx);
    if (cleanup_fn) cleanup_fn(ctx);
    return 0;
}

typedef struct {
    void *inner;
    BenchVariedBatch batch;
    size_t idx;
    size_t expected_count;
    bench_codec_bind_fn_t bind_fn;
    bench_fn_t decode_fn;
} BenchVariedCodecCtx;

static inline size_t bench_varied_codec_step(void *vctx) {
    BenchVariedCodecCtx *v = (BenchVariedCodecCtx *)vctx;
    const BenchVariedItem *it = &v->batch.items[v->idx];
    v->idx = (v->idx + 1) % v->batch.count;
    v->bind_fn(v->inner, it->buf, it->len, v->expected_count);
    return v->decode_fn(v->inner);
}

static inline int bench_run_varied_codec_loaded(
    const BenchPayload *p, const char *emit_kind, const char *parser_name,
    bench_codec_init_fn_t init_fn, bench_codec_warm_fn_t warm_fn, bench_codec_bind_fn_t bind_fn,
    bench_fn_t decode_fn, bench_codec_cleanup_fn_t cleanup_fn, void *inner_ctx
) {
    BenchVariedCodecCtx v;
    memset(&v, 0, sizeof(v));
    v.inner = inner_ctx;
    v.expected_count = p->expected_count;
    v.bind_fn = bind_fn;
    v.decode_fn = decode_fn;
    if (bench_unpack_varied(p->buf, p->wire_bytes, &v.batch) != 0) return 1;
    if (init_fn && init_fn(inner_ctx) != 0) return 1;
    if (p->init_buf && p->init_bytes > 0) {
        int warm_rc = warm_fn
            ? warm_fn(inner_ctx, p->init_buf, p->init_bytes)
            : (bind_fn(inner_ctx, p->init_buf, p->init_bytes, 0), decode_fn(inner_ctx) > 0 ? 0 : 1);
        if (warm_rc != 0) {
            fprintf(stderr, "WARM FAIL [%s] on %s\n", parser_name, p->name);
            if (cleanup_fn) cleanup_fn(inner_ctx);
            return 1;
        }
    }
    for (size_t k = 0; k < v.batch.count; k++) {
        if (bench_varied_codec_step(&v) == 0) {
            fprintf(stderr, "PARITY FAIL [%s] on %s[%zu]\n", parser_name, p->name, k);
            if (cleanup_fn) cleanup_fn(inner_ctx);
            return 1;
        }
    }
    v.idx = 0;
    bench_run_timing_varied(emit_kind, p->name, parser_name, v.batch.items[0].len, bench_varied_codec_step, &v);
    if (cleanup_fn) cleanup_fn(inner_ctx);
    return 0;
}

#endif /* BENCH_COMMON_H */
