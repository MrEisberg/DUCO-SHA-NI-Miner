#include "sha1_shani.h"

#include <cpuid.h>
#include <pthread.h>
#include <string.h>

static const uint32_t H0 = 0x67452301u;
static const uint32_t H1 = 0xEFCDAB89u;
static const uint32_t H2 = 0x98BADCFEu;
static const uint32_t H3 = 0x10325476u;
static const uint32_t H4 = 0xC3D2E1F0u;

static const uint32_t K0 = 0x5A827999u;
static const uint32_t K1 = 0x6ED9EBA1u;
static const uint32_t K2 = 0x8F1BBCDCu;
static const uint32_t K3 = 0xCA62C1D6u;

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

/* Precomputed message-schedule XOR deltas for digit position pos (0..10), digit d (0..9) */
static __m128i  g_delta_ni[11][10][17] __attribute__((aligned(64)));
static uint32_t g_delta_sc[11][10][66] __attribute__((aligned(64)));
static pthread_once_t g_delta_once = PTHREAD_ONCE_INIT;

static void init_deltas_once(void) {
    for (int pos = 0; pos < 11; pos++) {
        int word_idx = 10 + (pos >> 2);
        int shift = (3 - (pos & 3)) * 8;
        for (int d = 0; d < 10; d++) {
            uint32_t W[76];
            memset(W, 0, sizeof(W));
            W[word_idx] = (uint32_t)d << shift;
            for (int t = 16; t < 76; t++) {
                W[t] = rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1);
            }
            for (int k = 0; k < 17; k++) {
                int base = 8 + k * 4;
                g_delta_ni[pos][d][k] = _mm_set_epi32((int)W[base], (int)W[base + 1],
                                                      (int)W[base + 2], (int)W[base + 3]);
            }
            for (int t = 10; t < 76; t++) {
                g_delta_sc[pos][d][t - 10] = W[t];
            }
        }
    }
}

void duco_shani_init(void) {
    pthread_once(&g_delta_once, init_deltas_once);
}

bool duco_cpu_has_shani(void) {
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return false;
    if (!(ecx & (1u << 19))) return false; /* SSE4.1 */
    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return false;
    return (ebx & (1u << 29)) != 0; /* SHA-NI */
}

bool duco_cpu_has_avx2(void) {
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return false;
    /* OSXSAVE (bit 27) and AVX (bit 28) */
    if ((ecx & ((1u << 27) | (1u << 28))) != ((1u << 27) | (1u << 28))) return false;
    unsigned int xcr0_lo = 0, xcr0_hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    if ((xcr0_lo & 0x6u) != 0x6u) return false; /* XMM + YMM state enabled by OS */
    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return false;
    return (ebx & (1u << 5)) != 0; /* AVX2 */
}

static inline int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool duco_hex_to_words(const char *hex40, uint32_t out[5]) {
    for (int i = 0; i < 5; i++) {
        uint32_t w = 0;
        for (int j = 0; j < 8; j++) {
            int nib = hex_nibble(hex40[i * 8 + j]);
            if (nib < 0) return false;
            w = (w << 4) | (uint32_t)nib;
        }
        out[i] = w;
    }
    return true;
}

void duco_sha1_short_ref(const uint8_t *msg, size_t len, uint32_t out[5]) {
    uint8_t block[64];
    memset(block, 0, sizeof(block));
    memcpy(block, msg, len);
    block[len] = 0x80;
    uint64_t bit_len = (uint64_t)len * 8u;
    block[56] = (uint8_t)(bit_len >> 56);
    block[57] = (uint8_t)(bit_len >> 48);
    block[58] = (uint8_t)(bit_len >> 40);
    block[59] = (uint8_t)(bit_len >> 32);
    block[60] = (uint8_t)(bit_len >> 24);
    block[61] = (uint8_t)(bit_len >> 16);
    block[62] = (uint8_t)(bit_len >> 8);
    block[63] = (uint8_t)(bit_len);

    uint32_t W[80];
    for (int t = 0; t < 16; t++) {
        W[t] = ((uint32_t)block[t * 4] << 24) |
               ((uint32_t)block[t * 4 + 1] << 16) |
               ((uint32_t)block[t * 4 + 2] << 8) |
               (uint32_t)block[t * 4 + 3];
    }
    for (int t = 16; t < 80; t++) {
        W[t] = rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1);
    }

    uint32_t a = H0, b = H1, c = H2, d = H3, e = H4;
    for (int t = 0; t < 80; t++) {
        uint32_t f, k;
        if (t < 20) {
            f = (b & c) | ((~b) & d);
            k = K0;
        } else if (t < 40) {
            f = b ^ c ^ d;
            k = K1;
        } else if (t < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = K2;
        } else {
            f = b ^ c ^ d;
            k = K3;
        }
        uint32_t tmp = rotl32(a, 5) + f + e + k + W[t];
        e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }

    out[0] = H0 + a;
    out[1] = H1 + b;
    out[2] = H2 + c;
    out[3] = H3 + d;
    out[4] = H4 + e;
}

bool duco_job_prepare(duco_job_t *job, const char *prefix40, const char *expected_hex40) {
    if (!job || !prefix40 || !expected_hex40) return false;
    duco_shani_init();
    if (!duco_hex_to_words(expected_hex40, job->expected)) return false;

    memcpy(job->prefix, prefix40, 40);
    for (int t = 0; t < 10; t++) {
        int i = t * 4;
        job->W_prefix[t] = ((uint32_t)job->prefix[i] << 24) |
                           ((uint32_t)job->prefix[i + 1] << 16) |
                           ((uint32_t)job->prefix[i + 2] << 8) |
                           (uint32_t)job->prefix[i + 3];
    }
    job->w8 = job->W_prefix[8];
    job->w9 = job->W_prefix[9];

    /* Scalar/AVX2 midstate after round 9 */
    uint32_t a = H0, b = H1, c = H2, d = H3, e = H4;
    for (int t = 0; t < 10; t++) {
        uint32_t tmp = rotl32(a, 5) + ((b & c) | ((~b) & d)) + e + K0 + job->W_prefix[t];
        e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    job->r10[0] = a;
    job->r10[1] = b;
    job->r10[2] = c;
    job->r10[3] = d;
    job->r10[4] = e;
    job->req_a76 = rotl32(job->expected[4] - H4, 2);

    /* SHA-NI midstate after round 7 (only if CPU supports SHA-NI) */
    if (duco_cpu_has_shani()) {
        const __m128i init_abcd = _mm_set_epi32((int)H0, (int)H1, (int)H2, (int)H3);
        const __m128i init_e0   = _mm_set_epi32((int)H4, 0, 0, 0);

        __m128i msg0 = _mm_set_epi32((int)job->W_prefix[0], (int)job->W_prefix[1],
                                     (int)job->W_prefix[2], (int)job->W_prefix[3]);
        __m128i msg1 = _mm_set_epi32((int)job->W_prefix[4], (int)job->W_prefix[5],
                                     (int)job->W_prefix[6], (int)job->W_prefix[7]);

        __m128i e0   = _mm_add_epi32(init_e0, msg0);
        __m128i e1   = init_abcd;
        __m128i abcd = _mm_sha1rnds4_epu32(init_abcd, e0, 0);

        e1   = _mm_sha1nexte_epu32(e1, msg1);
        e0   = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
        msg0 = _mm_sha1msg1_epu32(msg0, msg1);

        job->mid_abcd = abcd;
        job->mid_e0   = e0;
        job->mid_msg0 = msg0;
        job->mid_msg1 = msg1;

        __m128i exp_abcd = _mm_set_epi32((int)job->expected[0], (int)job->expected[1],
                                         (int)job->expected[2], (int)job->expected[3]);
        job->target_abcd = _mm_sub_epi32(exp_abcd, init_abcd);
    }

    return true;
}

static inline int digit_len_u64(uint64_t n) {
    if (n < 10ULL) return 1;
    if (n < 100ULL) return 2;
    if (n < 1000ULL) return 3;
    if (n < 10000ULL) return 4;
    if (n < 100000ULL) return 5;
    if (n < 1000000ULL) return 6;
    if (n < 10000000ULL) return 7;
    if (n < 100000000ULL) return 8;
    if (n < 1000000000ULL) return 9;
    if (n < 10000000000ULL) return 10;
    return 11;
}

static inline int u64_to_ascii(uint64_t n, uint8_t out[16]) {
    uint8_t tmp[16];
    int len = 0;
    do {
        tmp[len++] = (uint8_t)('0' + (n % 10u));
        n /= 10u;
    } while (n > 0);
    for (int i = 0; i < len; i++) {
        out[i] = tmp[len - 1 - i];
    }
    return len;
}

bool duco_verify_nonce(const duco_job_t *job, uint64_t nonce) {
    uint8_t msg[56];
    memcpy(msg, job->prefix, 40);
    int dlen = u64_to_ascii(nonce, msg + 40);
    uint32_t digest[5];
    duco_sha1_short_ref(msg, (size_t)(40 + dlen), digest);
    return digest[0] == job->expected[0] &&
           digest[1] == job->expected[1] &&
           digest[2] == job->expected[2] &&
           digest[3] == job->expected[3] &&
           digest[4] == job->expected[4];
}

static inline void pack_digits_words(const uint8_t *digits, int len,
                                     uint32_t *w10, uint32_t *w11, uint32_t *w12) {
    uint8_t s[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < len; i++) s[i] = digits[i];
    s[len] = 0x80;
    *w10 = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | s[3];
    *w11 = ((uint32_t)s[4] << 24) | ((uint32_t)s[5] << 16) | ((uint32_t)s[6] << 8) | s[7];
    *w12 = ((uint32_t)s[8] << 24) | ((uint32_t)s[9] << 16) | ((uint32_t)s[10] << 8) | s[11];
}

static inline int increment_digits(uint8_t digits[16], int len) {
    int pos = len - 1;
    while (pos >= 0) {
        if (digits[pos] < '9') {
            digits[pos]++;
            return len;
        }
        digits[pos] = '0';
        pos--;
    }
    digits[0] = '1';
    for (int i = 1; i <= len; i++) digits[i] = '0';
    return len + 1;
}

/* ========================================================================= */
/* Engine 1: SHA-NI (1-way baseline + 5-way 100-nonce delta engine)          */
/* ========================================================================= */

static inline __m128i shani_rounds_8_75_1way(const duco_job_t *job, __m128i msg2, __m128i msg3) {
    __m128i abcd = job->mid_abcd;
    __m128i e0   = job->mid_e0;
    __m128i msg0 = job->mid_msg0;
    __m128i msg1 = job->mid_msg1;
    __m128i e1;

    e0   = _mm_sha1nexte_epu32(e0, msg2);
    e1   = abcd;
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
    msg1 = _mm_sha1msg1_epu32(msg1, msg2);
    msg0 = _mm_xor_si128(msg0, msg2);

    #define S1(FUNC, MA, MB, MC, MD, EA, EB) do { \
        EA   = _mm_sha1nexte_epu32(EA, MA); \
        EB   = abcd; \
        abcd = _mm_sha1rnds4_epu32(abcd, EA, FUNC); \
        MB   = _mm_sha1msg2_epu32(MB, MA); \
        MD   = _mm_sha1msg1_epu32(MD, MA); \
        MC   = _mm_xor_si128(MC, MA); \
    } while (0)

    S1(0, msg3, msg0, msg1, msg2, e1, e0);
    S1(0, msg0, msg1, msg2, msg3, e0, e1);
    S1(1, msg1, msg2, msg3, msg0, e1, e0);
    S1(1, msg2, msg3, msg0, msg1, e0, e1);
    S1(1, msg3, msg0, msg1, msg2, e1, e0);
    S1(1, msg0, msg1, msg2, msg3, e0, e1);
    S1(1, msg1, msg2, msg3, msg0, e1, e0);
    S1(2, msg2, msg3, msg0, msg1, e0, e1);
    S1(2, msg3, msg0, msg1, msg2, e1, e0);
    S1(2, msg0, msg1, msg2, msg3, e0, e1);
    S1(2, msg1, msg2, msg3, msg0, e1, e0);
    S1(2, msg2, msg3, msg0, msg1, e0, e1);
    S1(3, msg3, msg0, msg1, msg2, e1, e0);

    /* Rounds 64-67 */
    e0   = _mm_sha1nexte_epu32(e0, msg0);
    e1   = abcd;
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);
    msg1 = _mm_sha1msg2_epu32(msg1, msg0);
    msg2 = _mm_xor_si128(msg2, msg0);

    /* Rounds 68-71 */
    e1   = _mm_sha1nexte_epu32(e1, msg1);
    e0   = abcd;
    abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);
    msg2 = _mm_sha1msg2_epu32(msg2, msg1);

    /* Rounds 72-75 -> lane 3 is A_76 */
    e0   = _mm_sha1nexte_epu32(e0, msg2);
    abcd = _mm_sha1rnds4_epu32(abcd, e0, 3);

    #undef S1
    return abcd;
}

int64_t duco_mine_range_shani_1way(const duco_job_t *job,
                                   uint64_t start,
                                   uint64_t count,
                                   uint64_t *hashes_done) {
    if (count == 0) return -1;

    uint8_t digits[16];
    int len = u64_to_ascii(start, digits);
    if (len < 1 || len > 11) return -1;

    const __m128i vreq = _mm_set1_epi32((int)job->req_a76);
    const int w8 = (int)job->w8;
    const int w9 = (int)job->w9;
    uint64_t done = 0;

    for (uint64_t i = 0; i < count; i++) {
        uint32_t w10, w11, w12;
        pack_digits_words(digits, len, &w10, &w11, &w12);
        __m128i msg2 = _mm_set_epi32(w8, w9, (int)w10, (int)w11);
        __m128i msg3 = _mm_set_epi32((int)w12, 0, 0, (40 + len) << 3);

        __m128i abcd = shani_rounds_8_75_1way(job, msg2, msg3);
        done++;

        if (__builtin_expect((_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(abcd, vreq))) & 8) != 0, 0)) {
            if (duco_verify_nonce(job, start + i)) {
                if (hashes_done) *hashes_done += done;
                return (int64_t)(start + i);
            }
        }

        if (i + 1 < count) {
            len = increment_digits(digits, len);
            if (len > 11) break;
        }
    }

    if (hashes_done) *hashes_done += done;
    return -1;
}

/* Build full 17-vector message schedule (rounds 8..75) once using SHA-NI */
static inline void build_schedule_ni(__m128i m0, __m128i m1, __m128i m2, __m128i m3,
                                     __m128i out[17]) {
    out[0] = m2;
    m1 = _mm_sha1msg1_epu32(m1, m2);
    m0 = _mm_xor_si128(m0, m2);

    out[1] = m3;
    m0 = _mm_sha1msg2_epu32(m0, m3);
    m2 = _mm_sha1msg1_epu32(m2, m3);
    m1 = _mm_xor_si128(m1, m3);

    #define GEN_STEP(IDX, MA, MB, MC, MD) do { \
        out[IDX] = MA; \
        MB = _mm_sha1msg2_epu32(MB, MA); \
        MD = _mm_sha1msg1_epu32(MD, MA); \
        MC = _mm_xor_si128(MC, MA); \
    } while (0)

    GEN_STEP(2,  m0, m1, m2, m3);
    GEN_STEP(3,  m1, m2, m3, m0);
    GEN_STEP(4,  m2, m3, m0, m1);
    GEN_STEP(5,  m3, m0, m1, m2);
    GEN_STEP(6,  m0, m1, m2, m3);
    GEN_STEP(7,  m1, m2, m3, m0);
    GEN_STEP(8,  m2, m3, m0, m1);
    GEN_STEP(9,  m3, m0, m1, m2);
    GEN_STEP(10, m0, m1, m2, m3);
    GEN_STEP(11, m1, m2, m3, m0);
    GEN_STEP(12, m2, m3, m0, m1);
    GEN_STEP(13, m3, m0, m1, m2);

    out[14] = m0;
    m1 = _mm_sha1msg2_epu32(m1, m0);
    m2 = _mm_xor_si128(m2, m0);

    out[15] = m1;
    m2 = _mm_sha1msg2_epu32(m2, m1);

    out[16] = m2;
    #undef GEN_STEP
}

/*
 * 5-way SHA-NI evaluation for len <= 8 (pos <= 7):
 * - k=0 skips 4/5 sha1nexte (lane 3 of delta[0] is always 0)
 * - k=1 shares a single sha1nexte across all 5 streams (delta[1] is always 0 for len <= 8)
 * - Stops at round 75 and checks A_76 across all 5 streams in one bitmask
 */
static inline int eval_5way_ni_le8(__m128i mid_abcd, __m128i mid_e0, __m128i vreq,
                                   const __m128i row[17],
                                   const __m128i *d0, const __m128i *d1, const __m128i *d2,
                                   const __m128i *d3, const __m128i *d4) {
    __m128i m0 = _mm_sha1nexte_epu32(mid_e0, row[0]);
    __m128i a0 = _mm_sha1rnds4_epu32(mid_abcd, d0 ? _mm_xor_si128(m0, d0[0]) : m0, 0);
    __m128i a1 = _mm_sha1rnds4_epu32(mid_abcd, _mm_xor_si128(m0, d1[0]), 0);
    __m128i a2 = _mm_sha1rnds4_epu32(mid_abcd, _mm_xor_si128(m0, d2[0]), 0);
    __m128i a3 = _mm_sha1rnds4_epu32(mid_abcd, _mm_xor_si128(m0, d3[0]), 0);
    __m128i a4 = _mm_sha1rnds4_epu32(mid_abcd, _mm_xor_si128(m0, d4[0]), 0);

    __m128i ek1 = _mm_sha1nexte_epu32(mid_abcd, row[1]);
    __m128i e0 = a0; a0 = _mm_sha1rnds4_epu32(a0, ek1, 0);
    __m128i e1 = a1; a1 = _mm_sha1rnds4_epu32(a1, ek1, 0);
    __m128i e2 = a2; a2 = _mm_sha1rnds4_epu32(a2, ek1, 0);
    __m128i e3 = a3; a3 = _mm_sha1rnds4_epu32(a3, ek1, 0);
    __m128i e4 = a4; a4 = _mm_sha1rnds4_epu32(a4, ek1, 0);

    #define R5(K, F) do { \
        __m128i m = row[K]; \
        __m128i t; \
        e0 = _mm_sha1nexte_epu32(e0, d0 ? _mm_xor_si128(m, d0[K]) : m); \
        t = a0; a0 = _mm_sha1rnds4_epu32(a0, e0, F); e0 = t; \
        e1 = _mm_sha1nexte_epu32(e1, _mm_xor_si128(m, d1[K])); \
        t = a1; a1 = _mm_sha1rnds4_epu32(a1, e1, F); e1 = t; \
        e2 = _mm_sha1nexte_epu32(e2, _mm_xor_si128(m, d2[K])); \
        t = a2; a2 = _mm_sha1rnds4_epu32(a2, e2, F); e2 = t; \
        e3 = _mm_sha1nexte_epu32(e3, _mm_xor_si128(m, d3[K])); \
        t = a3; a3 = _mm_sha1rnds4_epu32(a3, e3, F); e3 = t; \
        e4 = _mm_sha1nexte_epu32(e4, _mm_xor_si128(m, d4[K])); \
        t = a4; a4 = _mm_sha1rnds4_epu32(a4, e4, F); e4 = t; \
    } while (0)

    R5(2, 0);
    R5(3, 1); R5(4, 1); R5(5, 1); R5(6, 1); R5(7, 1);
    R5(8, 2); R5(9, 2); R5(10, 2); R5(11, 2); R5(12, 2);
    R5(13, 3); R5(14, 3); R5(15, 3); R5(16, 3);
    #undef R5

    __m128i t01 = _mm_unpackhi_epi32(a0, a1);
    __m128i t23 = _mm_unpackhi_epi32(a2, a3);
    __m128i a0123 = _mm_unpackhi_epi64(t01, t23);
    int m4 = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(a0123, vreq)));
    int m5 = (_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(a4, vreq))) & 8) ? 16 : 0;
    return m4 | m5;
}

/*
 * 5-way SHA-NI evaluation for len >= 9 (pos >= 8):
 * W8..W11 (k=0) are constant across all 10 digits -> rounds 8..11 computed ONCE (only 16 sha1rnds4/hash!).
 */
static inline int eval_5way_ni_ge9(__m128i r12_abcd, __m128i mid_abcd, __m128i vreq,
                                   const __m128i row[17],
                                   const __m128i *d0, const __m128i *d1, const __m128i *d2,
                                   const __m128i *d3, const __m128i *d4) {
    __m128i m1 = row[1];
    __m128i e0 = _mm_sha1nexte_epu32(mid_abcd, d0 ? _mm_xor_si128(m1, d0[1]) : m1);
    __m128i e1 = _mm_sha1nexte_epu32(mid_abcd, _mm_xor_si128(m1, d1[1]));
    __m128i e2 = _mm_sha1nexte_epu32(mid_abcd, _mm_xor_si128(m1, d2[1]));
    __m128i e3 = _mm_sha1nexte_epu32(mid_abcd, _mm_xor_si128(m1, d3[1]));
    __m128i e4 = _mm_sha1nexte_epu32(mid_abcd, _mm_xor_si128(m1, d4[1]));

    __m128i a0 = _mm_sha1rnds4_epu32(r12_abcd, e0, 0); e0 = r12_abcd;
    __m128i a1 = _mm_sha1rnds4_epu32(r12_abcd, e1, 0); e1 = r12_abcd;
    __m128i a2 = _mm_sha1rnds4_epu32(r12_abcd, e2, 0); e2 = r12_abcd;
    __m128i a3 = _mm_sha1rnds4_epu32(r12_abcd, e3, 0); e3 = r12_abcd;
    __m128i a4 = _mm_sha1rnds4_epu32(r12_abcd, e4, 0); e4 = r12_abcd;

    #define R5(K, F) do { \
        __m128i m = row[K]; \
        __m128i t; \
        e0 = _mm_sha1nexte_epu32(e0, d0 ? _mm_xor_si128(m, d0[K]) : m); \
        t = a0; a0 = _mm_sha1rnds4_epu32(a0, e0, F); e0 = t; \
        e1 = _mm_sha1nexte_epu32(e1, _mm_xor_si128(m, d1[K])); \
        t = a1; a1 = _mm_sha1rnds4_epu32(a1, e1, F); e1 = t; \
        e2 = _mm_sha1nexte_epu32(e2, _mm_xor_si128(m, d2[K])); \
        t = a2; a2 = _mm_sha1rnds4_epu32(a2, e2, F); e2 = t; \
        e3 = _mm_sha1nexte_epu32(e3, _mm_xor_si128(m, d3[K])); \
        t = a3; a3 = _mm_sha1rnds4_epu32(a3, e3, F); e3 = t; \
        e4 = _mm_sha1nexte_epu32(e4, _mm_xor_si128(m, d4[K])); \
        t = a4; a4 = _mm_sha1rnds4_epu32(a4, e4, F); e4 = t; \
    } while (0)

    R5(2, 0);
    R5(3, 1); R5(4, 1); R5(5, 1); R5(6, 1); R5(7, 1);
    R5(8, 2); R5(9, 2); R5(10, 2); R5(11, 2); R5(12, 2);
    R5(13, 3); R5(14, 3); R5(15, 3); R5(16, 3);
    #undef R5

    __m128i t01 = _mm_unpackhi_epi32(a0, a1);
    __m128i t23 = _mm_unpackhi_epi32(a2, a3);
    __m128i a0123 = _mm_unpackhi_epi64(t01, t23);
    int m4 = _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(a0123, vreq)));
    int m5 = (_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(a4, vreq))) & 8) ? 16 : 0;
    return m4 | m5;
}

int64_t duco_mine_range_shani(const duco_job_t *job,
                              uint64_t start,
                              uint64_t count,
                              uint64_t *hashes_done) {
    if (count == 0) return -1;

    uint8_t digits[16];
    int len = u64_to_ascii(start, digits);
    if (len < 1 || len > 11) return -1;

    const __m128i mid_abcd = job->mid_abcd;
    const __m128i mid_e0   = job->mid_e0;
    const __m128i mid_m0   = job->mid_msg0;
    const __m128i mid_m1   = job->mid_msg1;
    const __m128i vreq     = _mm_set1_epi32((int)job->req_a76);
    const int w8 = (int)job->w8;
    const int w9 = (int)job->w9;

    uint64_t done = 0;
    uint64_t i = 0;

    while (i < count) {
        /* 100-nonce fast path for len in [2, 8] when aligned on ...00 */
        if (len >= 2 && len <= 8 && digits[len - 1] == '0' && digits[len - 2] == '0' && (count - i) >= 100u) {
            uint32_t w10, w11, w12;
            pack_digits_words(digits, len, &w10, &w11, &w12);
            __m128i msg2 = _mm_set_epi32(w8, w9, (int)w10, (int)w11);
            __m128i msg3 = _mm_set_epi32((int)w12, 0, 0, (40 + len) << 3);

            __m128i base[17];
            build_schedule_ni(mid_m0, mid_m1, msg2, msg3, base);

            const int p_ones = len - 1;
            const int p_tens = len - 2;
            const __m128i *d1 = g_delta_ni[p_ones][1];
            const __m128i *d2 = g_delta_ni[p_ones][2];
            const __m128i *d3 = g_delta_ni[p_ones][3];
            const __m128i *d4 = g_delta_ni[p_ones][4];
            const __m128i *d5 = g_delta_ni[p_ones][5];
            const __m128i *d6 = g_delta_ni[p_ones][6];
            const __m128i *d7 = g_delta_ni[p_ones][7];
            const __m128i *d8 = g_delta_ni[p_ones][8];
            const __m128i *d9 = g_delta_ni[p_ones][9];

            for (int t = 0; t < 10; t++) {
                __m128i row_buf[17];
                const __m128i *row = base;
                if (t > 0) {
                    const __m128i *dt = g_delta_ni[p_tens][t];
                    row_buf[0] = _mm_xor_si128(base[0], dt[0]);
                    row_buf[1] = base[1];
                    for (int k = 2; k < 17; k++) row_buf[k] = _mm_xor_si128(base[k], dt[k]);
                    row = row_buf;
                }

                int mask0 = eval_5way_ni_le8(mid_abcd, mid_e0, vreq, row, NULL, d1, d2, d3, d4);
                if (__builtin_expect(mask0 != 0, 0)) {
                    for (int u = 0; u < 5; u++) {
                        if (mask0 & (1 << u)) {
                            uint64_t cand = start + i + (uint64_t)(t * 10 + u);
                            if (duco_verify_nonce(job, cand)) {
                                if (hashes_done) *hashes_done += done + (uint64_t)(t * 10 + u) + 1u;
                                return (int64_t)cand;
                            }
                        }
                    }
                }

                int mask1 = eval_5way_ni_le8(mid_abcd, mid_e0, vreq, row, d5, d6, d7, d8, d9);
                if (__builtin_expect(mask1 != 0, 0)) {
                    for (int u = 0; u < 5; u++) {
                        if (mask1 & (1 << u)) {
                            uint64_t cand = start + i + (uint64_t)(t * 10 + 5 + u);
                            if (duco_verify_nonce(job, cand)) {
                                if (hashes_done) *hashes_done += done + (uint64_t)(t * 10 + 5 + u) + 1u;
                                return (int64_t)cand;
                            }
                        }
                    }
                }
            }

            done += 100u;
            i += 100u;
            if (i < count) {
                digits[len - 2] = '9';
                digits[len - 1] = '9';
                len = increment_digits(digits, len);
                if (len > 11) break;
            }
        }
        /* 10-nonce fast path for len >= 9 (skips rounds 0..11 -> 16 sha1rnds4/hash) */
        else if (len >= 9 && digits[len - 1] == '0' && (count - i) >= 10u) {
            uint32_t w10, w11, w12;
            pack_digits_words(digits, len, &w10, &w11, &w12);
            __m128i msg2 = _mm_set_epi32(w8, w9, (int)w10, (int)w11);
            __m128i msg3 = _mm_set_epi32((int)w12, 0, 0, (40 + len) << 3);

            __m128i base[17];
            build_schedule_ni(mid_m0, mid_m1, msg2, msg3, base);

            /* Rounds 8-11 computed ONCE for all 10 nonces */
            __m128i r12_abcd = _mm_sha1rnds4_epu32(mid_abcd, _mm_sha1nexte_epu32(mid_e0, base[0]), 0);
            const int p = len - 1;

            int mask0 = eval_5way_ni_ge9(r12_abcd, mid_abcd, vreq, base,
                                         NULL, g_delta_ni[p][1], g_delta_ni[p][2],
                                         g_delta_ni[p][3], g_delta_ni[p][4]);
            if (__builtin_expect(mask0 != 0, 0)) {
                for (int u = 0; u < 5; u++) {
                    if (mask0 & (1 << u)) {
                        uint64_t cand = start + i + (uint64_t)u;
                        if (duco_verify_nonce(job, cand)) {
                            if (hashes_done) *hashes_done += done + (uint64_t)u + 1u;
                            return (int64_t)cand;
                        }
                    }
                }
            }

            int mask1 = eval_5way_ni_ge9(r12_abcd, mid_abcd, vreq, base,
                                         g_delta_ni[p][5], g_delta_ni[p][6], g_delta_ni[p][7],
                                         g_delta_ni[p][8], g_delta_ni[p][9]);
            if (__builtin_expect(mask1 != 0, 0)) {
                for (int u = 0; u < 5; u++) {
                    if (mask1 & (1 << u)) {
                        uint64_t cand = start + i + (uint64_t)(5 + u);
                        if (duco_verify_nonce(job, cand)) {
                            if (hashes_done) *hashes_done += done + (uint64_t)(5 + u) + 1u;
                            return (int64_t)cand;
                        }
                    }
                }
            }

            done += 10u;
            i += 10u;
            if (i < count) {
                digits[len - 1] = '9';
                len = increment_digits(digits, len);
                if (len > 11) break;
            }
        }
        /* Scalar-stepped 1-way SHA-NI for unaligned head/tail nonces */
        else {
            uint32_t w10, w11, w12;
            pack_digits_words(digits, len, &w10, &w11, &w12);
            __m128i msg2 = _mm_set_epi32(w8, w9, (int)w10, (int)w11);
            __m128i msg3 = _mm_set_epi32((int)w12, 0, 0, (40 + len) << 3);

            __m128i abcd = shani_rounds_8_75_1way(job, msg2, msg3);
            done++;

            if (__builtin_expect((_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(abcd, vreq))) & 8) != 0, 0)) {
                if (duco_verify_nonce(job, start + i)) {
                    if (hashes_done) *hashes_done += done;
                    return (int64_t)(start + i);
                }
            }

            i++;
            if (i < count) {
                len = increment_digits(digits, len);
                if (len > 11) break;
            }
        }
    }

    if (hashes_done) *hashes_done += done;
    return -1;
}

/* ========================================================================= */
/* Engine 2: AVX2 16-way (2x8 parallel streams, 160 hashes per schedule)     */
/* ========================================================================= */

static inline __m256i vrotl5(__m256i x)  { return _mm256_or_si256(_mm256_slli_epi32(x, 5),  _mm256_srli_epi32(x, 27)); }
static inline __m256i vrotl30(__m256i x) { return _mm256_or_si256(_mm256_slli_epi32(x, 30), _mm256_srli_epi32(x, 2)); }
static inline __m256i vrotl1(__m256i x)  { return _mm256_or_si256(_mm256_slli_epi32(x, 1),  _mm256_srli_epi32(x, 31)); }

#define AR0_2(a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, w0, w1) do { \
    e0 = _mm256_add_epi32(e0, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a0), _mm256_or_si256(_mm256_and_si256(b0, c0), _mm256_andnot_si256(b0, d0))), _mm256_add_epi32(vK0, (w0)))); \
    e1 = _mm256_add_epi32(e1, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a1), _mm256_or_si256(_mm256_and_si256(b1, c1), _mm256_andnot_si256(b1, d1))), _mm256_add_epi32(vK0, (w1)))); \
    b0 = vrotl30(b0); b1 = vrotl30(b1); \
} while (0)

#define AR1_2(a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, w0, w1) do { \
    e0 = _mm256_add_epi32(e0, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a0), _mm256_xor_si256(_mm256_xor_si256(b0, c0), d0)), _mm256_add_epi32(vK1, (w0)))); \
    e1 = _mm256_add_epi32(e1, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a1), _mm256_xor_si256(_mm256_xor_si256(b1, c1), d1)), _mm256_add_epi32(vK1, (w1)))); \
    b0 = vrotl30(b0); b1 = vrotl30(b1); \
} while (0)

#define AR2_2(a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, w0, w1) do { \
    e0 = _mm256_add_epi32(e0, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a0), _mm256_or_si256(_mm256_and_si256(b0, c0), _mm256_and_si256(d0, _mm256_or_si256(b0, c0)))), _mm256_add_epi32(vK2, (w0)))); \
    e1 = _mm256_add_epi32(e1, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a1), _mm256_or_si256(_mm256_and_si256(b1, c1), _mm256_and_si256(d1, _mm256_or_si256(b1, c1)))), _mm256_add_epi32(vK2, (w1)))); \
    b0 = vrotl30(b0); b1 = vrotl30(b1); \
} while (0)

#define AR3_2(a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, w0, w1) do { \
    e0 = _mm256_add_epi32(e0, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a0), _mm256_xor_si256(_mm256_xor_si256(b0, c0), d0)), _mm256_add_epi32(vK3, (w0)))); \
    e1 = _mm256_add_epi32(e1, _mm256_add_epi32(_mm256_add_epi32(vrotl5(a1), _mm256_xor_si256(_mm256_xor_si256(b1, c1), d1)), _mm256_add_epi32(vK3, (w1)))); \
    b0 = vrotl30(b0); b1 = vrotl30(b1); \
} while (0)

int64_t duco_mine_range_avx2(const duco_job_t *job,
                             uint64_t start,
                             uint64_t count,
                             uint64_t *hashes_done) {
    if (count == 0) return -1;

    const __m256i vK0 = _mm256_set1_epi32((int)K0);
    const __m256i vK1 = _mm256_set1_epi32((int)K1);
    const __m256i vK2 = _mm256_set1_epi32((int)K2);
    const __m256i vK3 = _mm256_set1_epi32((int)K3);
    const __m256i r10_0 = _mm256_set1_epi32((int)job->r10[0]);
    const __m256i r10_1 = _mm256_set1_epi32((int)job->r10[1]);
    const __m256i r10_2 = _mm256_set1_epi32((int)job->r10[2]);
    const __m256i r10_3 = _mm256_set1_epi32((int)job->r10[3]);
    const __m256i r10_4 = _mm256_set1_epi32((int)job->r10[4]);
    const __m256i vreq  = _mm256_set1_epi32((int)job->req_a76);

    __m256i vW0[76], vW1[76];
    for (int t = 0; t < 10; t++) {
        __m256i vp = _mm256_set1_epi32((int)job->W_prefix[t]);
        vW0[t] = vp;
        vW1[t] = vp;
    }
    vW0[13] = vW1[13] = _mm256_setzero_si256();
    vW0[14] = vW1[14] = _mm256_setzero_si256();

    uint64_t n = start;
    uint64_t end = start + count;
    uint64_t done = 0;

    while (n < end) {
        int len = digit_len_u64(n);
        if (len >= 2 && (n % 10ULL) == 0ULL && (end - n) >= 160ULL && digit_len_u64(n + 159ULL) == len) {
            uint8_t base_digits[16];
            u64_to_ascii(n, base_digits);

            uint32_t w10_a[8], w11_a[8], w12_a[8];
            uint32_t w10_b[8], w11_b[8], w12_b[8];
            for (int lane = 0; lane < 8; lane++) {
                pack_digits_words(base_digits, len, &w10_a[lane], &w11_a[lane], &w12_a[lane]);
                increment_digits(base_digits, len - 1);
            }
            for (int lane = 0; lane < 8; lane++) {
                pack_digits_words(base_digits, len, &w10_b[lane], &w11_b[lane], &w12_b[lane]);
                if (lane < 7) increment_digits(base_digits, len - 1);
            }

            vW0[10] = _mm256_loadu_si256((const __m256i *)w10_a);
            vW0[11] = _mm256_loadu_si256((const __m256i *)w11_a);
            vW0[12] = _mm256_loadu_si256((const __m256i *)w12_a);
            vW1[10] = _mm256_loadu_si256((const __m256i *)w10_b);
            vW1[11] = _mm256_loadu_si256((const __m256i *)w11_b);
            vW1[12] = _mm256_loadu_si256((const __m256i *)w12_b);
            vW0[15] = vW1[15] = _mm256_set1_epi32((40 + len) << 3);

            for (int t = 16; t < 76; t++) {
                vW0[t] = vrotl1(_mm256_xor_si256(_mm256_xor_si256(vW0[t - 3], vW0[t - 8]),
                                                 _mm256_xor_si256(vW0[t - 14], vW0[t - 16])));
                vW1[t] = vrotl1(_mm256_xor_si256(_mm256_xor_si256(vW1[t - 3], vW1[t - 8]),
                                                 _mm256_xor_si256(vW1[t - 14], vW1[t - 16])));
            }

            const int last_pos = len - 1;
            for (int d = 0; d < 10; d++) {
                const uint32_t *del = g_delta_sc[last_pos][d];
                __m256i a0 = r10_0, b0 = r10_1, c0 = r10_2, d0 = r10_3, e0 = r10_4;
                __m256i a1 = r10_0, b1 = r10_1, c1 = r10_2, d1 = r10_3, e1 = r10_4;

                #define STEP_D(MACRO, a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, T) do { \
                    __m256i dl = _mm256_set1_epi32((int)del[(T) - 10]); \
                    MACRO(a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, \
                          _mm256_xor_si256(vW0[T], dl), _mm256_xor_si256(vW1[T], dl)); \
                } while (0)

                STEP_D(AR0_2, a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, 10);
                STEP_D(AR0_2, e0,a0,b0,c0,d0, e1,a1,b1,c1,d1, 11);
                STEP_D(AR0_2, d0,e0,a0,b0,c0, d1,e1,a1,b1,c1, 12);
                AR0_2(c0,d0,e0,a0,b0, c1,d1,e1,a1,b1, vW0[13], vW1[13]);
                AR0_2(b0,c0,d0,e0,a0, b1,c1,d1,e1,a1, vW0[14], vW1[14]);
                AR0_2(a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, vW0[15], vW1[15]);
                STEP_D(AR0_2, e0,a0,b0,c0,d0, e1,a1,b1,c1,d1, 16);
                STEP_D(AR0_2, d0,e0,a0,b0,c0, d1,e1,a1,b1,c1, 17);
                STEP_D(AR0_2, c0,d0,e0,a0,b0, c1,d1,e1,a1,b1, 18);
                STEP_D(AR0_2, b0,c0,d0,e0,a0, b1,c1,d1,e1,a1, 19);

                for (int t = 20; t < 40; t += 5) {
                    STEP_D(AR1_2, a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, t);
                    STEP_D(AR1_2, e0,a0,b0,c0,d0, e1,a1,b1,c1,d1, t + 1);
                    STEP_D(AR1_2, d0,e0,a0,b0,c0, d1,e1,a1,b1,c1, t + 2);
                    STEP_D(AR1_2, c0,d0,e0,a0,b0, c1,d1,e1,a1,b1, t + 3);
                    STEP_D(AR1_2, b0,c0,d0,e0,a0, b1,c1,d1,e1,a1, t + 4);
                }
                for (int t = 40; t < 60; t += 5) {
                    STEP_D(AR2_2, a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, t);
                    STEP_D(AR2_2, e0,a0,b0,c0,d0, e1,a1,b1,c1,d1, t + 1);
                    STEP_D(AR2_2, d0,e0,a0,b0,c0, d1,e1,a1,b1,c1, t + 2);
                    STEP_D(AR2_2, c0,d0,e0,a0,b0, c1,d1,e1,a1,b1, t + 3);
                    STEP_D(AR2_2, b0,c0,d0,e0,a0, b1,c1,d1,e1,a1, t + 4);
                }
                for (int t = 60; t < 75; t += 5) {
                    STEP_D(AR3_2, a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, t);
                    STEP_D(AR3_2, e0,a0,b0,c0,d0, e1,a1,b1,c1,d1, t + 1);
                    STEP_D(AR3_2, d0,e0,a0,b0,c0, d1,e1,a1,b1,c1, t + 2);
                    STEP_D(AR3_2, c0,d0,e0,a0,b0, c1,d1,e1,a1,b1, t + 3);
                    STEP_D(AR3_2, b0,c0,d0,e0,a0, b1,c1,d1,e1,a1, t + 4);
                }
                STEP_D(AR3_2, a0,b0,c0,d0,e0, a1,b1,c1,d1,e1, 75);
                #undef STEP_D

                __m256i eq0 = _mm256_cmpeq_epi32(e0, vreq);
                __m256i eq1 = _mm256_cmpeq_epi32(e1, vreq);
                if (__builtin_expect(_mm256_movemask_ps(_mm256_castsi256_ps(_mm256_or_si256(eq0, eq1))) != 0, 0)) {
                    int m0 = _mm256_movemask_ps(_mm256_castsi256_ps(eq0));
                    int m1 = _mm256_movemask_ps(_mm256_castsi256_ps(eq1));
                    for (int lane = 0; lane < 8; lane++) {
                        if (m0 & (1 << lane)) {
                            uint64_t cand = n + (uint64_t)lane * 10ULL + (uint64_t)d;
                            if (duco_verify_nonce(job, cand)) {
                                if (hashes_done) *hashes_done += done + (uint64_t)(d * 16 + lane + 1);
                                return (int64_t)cand;
                            }
                        }
                        if (m1 & (1 << lane)) {
                            uint64_t cand = n + (uint64_t)(lane + 8) * 10ULL + (uint64_t)d;
                            if (duco_verify_nonce(job, cand)) {
                                if (hashes_done) *hashes_done += done + (uint64_t)(d * 16 + 8 + lane + 1);
                                return (int64_t)cand;
                            }
                        }
                    }
                }
            }

            done += 160ULL;
            n += 160ULL;
        } else {
            done++;
            if (duco_verify_nonce(job, n)) {
                if (hashes_done) *hashes_done += done;
                return (int64_t)n;
            }
            n++;
        }
    }

    if (hashes_done) *hashes_done += done;
    return -1;
}
