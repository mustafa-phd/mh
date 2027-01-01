/*
 * In-process C libbrotli benchmark harness for bench/competitors_ext/run_codecs.sh.
 * Replaces subprocess `brotli` CLI + disk-file I/O with in-memory libbrotli
 * encode/decode using a pre-allocated reusable arena allocator (zero per-iteration
 * heap allocation) and streaming chunked state reuse across chunks.
 */

#define _POSIX_C_SOURCE 200809L

#include <brotli/decode.h>
#include <brotli/encode.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint8_t *base;
    size_t cap;
    size_t offset;
} BumpArena;

static void *arena_alloc(void *opaque, size_t size) {
    BumpArena *a = (BumpArena *)opaque;
    size_t aligned = (size + 15u) & ~((size_t)15u);
    if (aligned == 0) {
        aligned = 16;
    }
    if (a->offset + aligned > a->cap) {
        return malloc(size);
    }
    void *ptr = a->base + a->offset;
    a->offset += aligned;
    return ptr;
}

static void arena_free(void *opaque, void *address) {
    BumpArena *a = (BumpArena *)opaque;
    if (!address) {
        return;
    }
    uint8_t *p = (uint8_t *)address;
    if (p >= a->base && p < a->base + a->cap) {
        return;
    }
    free(address);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint8_t *read_file_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    if (n != (size_t)sz) {
        free(buf);
        return NULL;
    }
    *out_len = n;
    return buf;
}

static size_t encode_stream_inproc(
    BumpArena *arena,
    const uint8_t *input,
    size_t input_len,
    uint8_t *out,
    size_t out_cap,
    size_t chunk_size,
    int quality
) {
    arena->offset = 0;
    BrotliEncoderState *st = BrotliEncoderCreateInstance(arena_alloc, arena_free, arena);
    if (!st) {
        return 0;
    }
    BrotliEncoderSetParameter(st, BROTLI_PARAM_QUALITY, (uint32_t)quality);
    BrotliEncoderSetParameter(st, BROTLI_PARAM_LGWIN, 22u);
    BrotliEncoderSetParameter(st, BROTLI_PARAM_SIZE_HINT, (uint32_t)input_len);

    size_t in_pos = 0;
    size_t out_pos = 0;
    size_t step = (chunk_size > 0 && chunk_size < input_len) ? chunk_size : input_len;
    if (step == 0) {
        step = 1;
    }

    while (!BrotliEncoderIsFinished(st)) {
        size_t rem = input_len - in_pos;
        size_t avail_in = rem > step ? step : rem;
        const uint8_t *next_in = input + in_pos;
        size_t avail_out = out_cap - out_pos;
        uint8_t *next_out = out + out_pos;
        BrotliEncoderOperation op = (in_pos + avail_in >= input_len)
                                        ? BROTLI_OPERATION_FINISH
                                        : BROTLI_OPERATION_PROCESS;
        if (!BrotliEncoderCompressStream(st, op, &avail_in, &next_in, &avail_out, &next_out, NULL)) {
            BrotliEncoderDestroyInstance(st);
            return 0;
        }
        in_pos = (size_t)(next_in - input);
        out_pos = (size_t)(next_out - out);
    }
    BrotliEncoderDestroyInstance(st);
    return out_pos;
}

static size_t decode_stream_inproc(
    BumpArena *arena,
    const uint8_t *input,
    size_t input_len,
    uint8_t *out,
    size_t out_cap,
    size_t chunk_size
) {
    arena->offset = 0;
    BrotliDecoderState *st = BrotliDecoderCreateInstance(arena_alloc, arena_free, arena);
    if (!st) {
        return 0;
    }
    size_t in_pos = 0;
    size_t out_pos = 0;
    size_t step = (chunk_size > 0 && chunk_size < input_len) ? chunk_size : input_len;
    if (step == 0) {
        step = 1;
    }

    for (;;) {
        size_t rem = input_len - in_pos;
        size_t avail_in = rem > step ? step : rem;
        const uint8_t *next_in = input + in_pos;
        size_t avail_out = out_cap - out_pos;
        uint8_t *next_out = out + out_pos;
        BrotliDecoderResult res = BrotliDecoderDecompressStream(st, &avail_in, &next_in, &avail_out, &next_out, NULL);
        in_pos = (size_t)(next_in - input);
        out_pos = (size_t)(next_out - out);
        if (res == BROTLI_DECODER_RESULT_SUCCESS) {
            break;
        }
        if (res == BROTLI_DECODER_RESULT_ERROR) {
            BrotliDecoderDestroyInstance(st);
            return 0;
        }
        if (res == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT && in_pos >= input_len) {
            BrotliDecoderDestroyInstance(st);
            return 0;
        }
    }
    BrotliDecoderDestroyInstance(st);
    return out_pos;
}

static int run_mode_for_payload(
    BumpArena *arena,
    const uint8_t *raw,
    size_t raw_len,
    size_t iters,
    const char *mode_name,
    size_t chunk_size
) {
    size_t comp_cap = raw_len * 2u + 4096u;
    size_t dec_cap = raw_len + 4096u;
    uint8_t *comp_buf = (uint8_t *)malloc(comp_cap);
    uint8_t *dec_buf = (uint8_t *)malloc(dec_cap);
    if (!comp_buf || !dec_buf) {
        free(comp_buf);
        free(dec_buf);
        return 1;
    }

    /* Warmup + exact roundtrip verification */
    size_t comp_len = encode_stream_inproc(arena, raw, raw_len, comp_buf, comp_cap, chunk_size, 4);
    size_t dec_len = decode_stream_inproc(arena, comp_buf, comp_len, dec_buf, dec_cap, chunk_size);
    if (comp_len == 0 || dec_len != raw_len || memcmp(dec_buf, raw, raw_len) != 0) {
        fprintf(stderr, "c-libbrotli roundtrip mismatch (mode=%s size=%zu comp=%zu dec=%zu)\n",
                mode_name, raw_len, comp_len, dec_len);
        free(comp_buf);
        free(dec_buf);
        return 1;
    }

    uint8_t *wire = (uint8_t *)malloc(comp_len);
    if (!wire) {
        free(comp_buf);
        free(dec_buf);
        return 1;
    }
    memcpy(wire, comp_buf, comp_len);

    size_t warm = iters / 8u;
    if (warm < 1u) {
        warm = 1u;
    }
    if (warm > 8u) {
        warm = 8u;
    }
    volatile size_t sink = 0;
    for (size_t i = 0; i < warm; i++) {
        sink += encode_stream_inproc(arena, raw, raw_len, comp_buf, comp_cap, chunk_size, 4);
    }

    uint64_t t0 = now_ns();
    for (size_t i = 0; i < iters; i++) {
        sink += encode_stream_inproc(arena, raw, raw_len, comp_buf, comp_cap, chunk_size, 4);
    }
    uint64_t enc_elapsed = now_ns() - t0;

    for (size_t i = 0; i < warm; i++) {
        sink += decode_stream_inproc(arena, wire, comp_len, dec_buf, dec_cap, chunk_size);
    }
    t0 = now_ns();
    for (size_t i = 0; i < iters; i++) {
        sink += decode_stream_inproc(arena, wire, comp_len, dec_buf, dec_cap, chunk_size);
    }
    uint64_t dec_elapsed = now_ns() - t0;
    (void)sink;

    double enc_ns = (double)enc_elapsed / (double)iters;
    double dec_ns = (double)dec_elapsed / (double)iters;
    if (enc_ns < 1.0) {
        enc_ns = 1.0;
    }
    if (dec_ns < 1.0) {
        dec_ns = 1.0;
    }
    double mib = (double)raw_len / (1024.0 * 1024.0);
    double enc_mib = mib / (enc_ns / 1e9);
    double dec_mib = mib / (dec_ns / 1e9);
    double ratio = (double)comp_len / (double)(raw_len ? raw_len : 1u);

    fprintf(stderr, "[c-brotli] brotli c-libbrotli %s encode size=%zu comp=%zu ratio=%.4f ns/iter=%.1f MiB/s=%.2f\n",
            mode_name, raw_len, comp_len, ratio, enc_ns, enc_mib);
    fprintf(stderr, "[c-brotli] brotli c-libbrotli %s decode size=%zu comp=%zu ratio=%.4f ns/iter=%.1f MiB/s=%.2f\n",
            mode_name, raw_len, comp_len, ratio, dec_ns, dec_mib);

    free(wire);
    free(comp_buf);
    free(dec_buf);
    return 0;
}

int main(int argc, char **argv) {
    const char *corpus_dir = NULL;
    const char *mode = "oneshot";
    const char *sizes_csv = "4096,65536";
    size_t iters = 16;
    size_t chunk_size = 1024;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *eq = strchr(arg, '=');
        if (strcmp(arg, "--corpus-dir") == 0 && i + 1 < argc) {
            corpus_dir = argv[++i];
        } else if (strncmp(arg, "--corpus-dir=", 13) == 0 && arg[13] != '\0') {
            corpus_dir = arg + 13;
        } else if ((strcmp(arg, "--iters") == 0 && i + 1 < argc) || strncmp(arg, "--iters=", 8) == 0) {
            const char *val = eq ? (arg + 8) : argv[++i];
            char *endp = NULL;
            long v = strtol(val, &endp, 10);
            if (!val[0] || !endp || *endp != '\0' || v <= 0) {
                fprintf(stderr, "invalid --iters value '%s' (must be >= 1)\n", val);
                return 2;
            }
            iters = (size_t)v;
        } else if ((strcmp(arg, "--chunk-size") == 0 && i + 1 < argc) || strncmp(arg, "--chunk-size=", 13) == 0) {
            const char *val = eq ? (arg + 13) : argv[++i];
            char *endp = NULL;
            long v = strtol(val, &endp, 10);
            if (!val[0] || !endp || *endp != '\0' || v <= 0) {
                fprintf(stderr, "invalid --chunk-size value '%s' (must be >= 1)\n", val);
                return 2;
            }
            chunk_size = (size_t)v;
        } else if (strcmp(arg, "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (strncmp(arg, "--mode=", 7) == 0 && arg[7] != '\0') {
            mode = arg + 7;
        } else if (strcmp(arg, "--sizes") == 0 && i + 1 < argc) {
            sizes_csv = argv[++i];
        } else if (strncmp(arg, "--sizes=", 8) == 0 && arg[8] != '\0') {
            sizes_csv = arg + 8;
        } else if (strcmp(arg, "--version") == 0) {
            uint32_t v = BrotliEncoderVersion();
            printf("libbrotli %u.%u.%u (in-process)\n", v >> 24, (v >> 12) & 0xfffu, v & 0xfffu);
            return 0;
        } else {
            fprintf(stderr, "unknown or invalid argument: %s\n", arg);
            return 2;
        }
    }

    if (!corpus_dir) {
        fprintf(stderr, "Usage: c_brotli_bench --corpus-dir <DIR> [--iters N] [--mode oneshot|streaming|all] [--chunk-size N] [--sizes 4096,65536]\n");
        return 2;
    }

    /* Single reusable 32 MiB bump arena so encode/decode iterations incur zero malloc/free syscalls. */
    BumpArena arena;
    arena.cap = 32u * 1024u * 1024u;
    arena.base = (uint8_t *)malloc(arena.cap);
    arena.offset = 0;
    if (!arena.base) {
        fprintf(stderr, "c-libbrotli failed to allocate reusable arena\n");
        return 1;
    }

    uint32_t ver = BrotliEncoderVersion();
    fprintf(stderr, "[c-brotli] in-process libbrotli %u.%u.%u (reused arena/state, zero subprocess/disk I/O)\n",
            ver >> 24, (ver >> 12) & 0xfffu, ver & 0xfffu);

    char *sizes_copy = strdup(sizes_csv);
    if (!sizes_copy) {
        free(arena.base);
        return 1;
    }
    int rc = 0;
    if (strcmp(mode, "oneshot") != 0 && strcmp(mode, "streaming") != 0 && strcmp(mode, "all") != 0) {
        fprintf(stderr, "c-libbrotli unknown --mode '%s' (expected oneshot, streaming, or all)\n", mode);
        free(sizes_copy);
        free(arena.base);
        return 2;
    }

    char *saveptr = NULL;
    for (char *tok = strtok_r(sizes_copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr)) {
        size_t sz = (size_t)strtoull(tok, NULL, 10);
        if (sz == 0) {
            continue;
        }
        char path[1024];
        snprintf(path, sizeof(path), "%s/payload_%zu.bin", corpus_dir, sz);
        size_t raw_len = 0;
        uint8_t *raw = read_file_all(path, &raw_len);
        if (!raw) {
            fprintf(stderr, "c-libbrotli failed to read %s\n", path);
            rc = 1;
            break;
        }
        if (strcmp(mode, "oneshot") == 0 || strcmp(mode, "all") == 0) {
            if (run_mode_for_payload(&arena, raw, raw_len, iters, "oneshot", 0) != 0) {
                free(raw);
                rc = 1;
                break;
            }
        }
        if (strcmp(mode, "streaming") == 0 || strcmp(mode, "all") == 0) {
            if (run_mode_for_payload(&arena, raw, raw_len, iters, "streaming", chunk_size) != 0) {
                free(raw);
                rc = 1;
                break;
            }
        }
        free(raw);
    }
    free(sizes_copy);
    free(arena.base);
    return rc;
}
