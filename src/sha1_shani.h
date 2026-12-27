#ifndef DUCO_SHA1_SHANI_H
#define DUCO_SHA1_SHANI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <immintrin.h>

typedef enum {
    DUCO_ENGINE_AUTO = 0,
    DUCO_ENGINE_SHANI,
    DUCO_ENGINE_AVX2,
    DUCO_ENGINE_HYBRID
} duco_engine_t;

typedef struct {
    uint8_t  prefix[40];
    uint32_t expected[5];
    uint32_t W_prefix[10];

    /* Precomputed SHA-NI midstate after round 7 */
    __m128i  mid_abcd;
    __m128i  mid_e0;
    __m128i  mid_msg0;      /* sha1msg1(W0..3, W4..7) */
    __m128i  mid_msg1;      /* W4..7 */
    __m128i  target_abcd;   /* expected_abcd - init_abcd */
    uint32_t w8;
    uint32_t w9;

    /* Precomputed scalar/AVX2 midstate after round 9 + round-75 early exit target */
    uint32_t r10[5];
    uint32_t req_a76;       /* rotl32(expected[4] - H4, 2) */
} duco_job_t;

/* Runtime CPUID checks. */
bool duco_cpu_has_shani(void);
bool duco_cpu_has_avx2(void);

/* Initialize global precomputed message-schedule delta tables (safe to call multiple times). */
void duco_shani_init(void);

/* Parse 40-char hex string into 5 big-endian uint32_t words. Returns false on invalid hex. */
bool duco_hex_to_words(const char *hex40, uint32_t out[5]);

/* Precompute per-job SHA-NI & AVX2 midstates for a 40-byte ASCII prefix and 40-char hex target. */
bool duco_job_prepare(duco_job_t *job, const char *prefix40, const char *expected_hex40);

/* Scalar SHA-1 verification for a single nonce (exact check of all 160 bits). */
bool duco_verify_nonce(const duco_job_t *job, uint64_t nonce);

/*
 * 5-way SHA-NI engine with 100-nonce schedule reuse, precomputed XOR deltas,
 * k=0/k=1 sha1nexte elimination, and round-75 early exit.
 */
int64_t duco_mine_range_shani(const duco_job_t *job,
                              uint64_t start,
                              uint64_t count,
                              uint64_t *hashes_done);

/*
 * 16-way (2x8) AVX2 engine with round-9 midstate, 160-nonce shared delta schedule,
 * and round-75 early exit.
 */
int64_t duco_mine_range_avx2(const duco_job_t *job,
                             uint64_t start,
                             uint64_t count,
                             uint64_t *hashes_done);

/* Single-stream SHA-NI reference engine (kept for testing & baseline comparison). */
int64_t duco_mine_range_shani_1way(const duco_job_t *job,
                                   uint64_t start,
                                   uint64_t count,
                                   uint64_t *hashes_done);

/* Compute full SHA-1 of arbitrary short message (< 56 bytes) for self-test. */
void duco_sha1_short_ref(const uint8_t *msg, size_t len, uint32_t out[5]);

#endif /* DUCO_SHA1_SHANI_H */
