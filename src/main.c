#define _GNU_SOURCE

#include "pool.h"
#include "sha1_shani.h"

#include <curl/curl.h>
#include <getopt.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MINER_SOFTWARE "DUCO-SHA-NI-Miner 2.0"
#define MINE_BATCH     1048576ULL

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void format_time(char out[16]) {
    time_t t = time(NULL);
    struct tm tm_now;
    localtime_r(&t, &tm_now);
    strftime(out, 16, "%H:%M:%S", &tm_now);
}

static void generate_chip_id(char out[24]) {
    unsigned int seed = (unsigned int)time(NULL) ^ (unsigned int)getpid();
    uint32_t r = ((uint32_t)rand_r(&seed) << 16) ^ (uint32_t)rand_r(&seed);
    snprintf(out, 24, "DUCOID%08X", r);
}

static void pin_to_cpu(int cpu_id) {
    if (cpu_id < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu_id, &set);
    pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

/*
 * Discover Linux SMT sibling topology so hybrid mode pairs one SHA-NI thread
 * and one AVX2 thread onto each physical core.
 * Returns total logical CPUs discovered; fills primary_cpus[0..n_cores-1] and
 * secondary_cpus[0..n_sec-1].
 */
typedef struct {
    int primary[256];
    int n_primary;
    int secondary[256];
    int n_secondary;
} cpu_topo_t;

static void discover_topology(cpu_topo_t *topo, int max_cpus) {
    memset(topo, 0, sizeof(*topo));
    bool seen[256] = {false};

    for (int cpu = 0; cpu < max_cpus && cpu < 256; cpu++) {
        if (seen[cpu]) continue;
        char path[128];
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", cpu);
        FILE *f = fopen(path, "r");
        if (!f) {
            topo->primary[topo->n_primary++] = cpu;
            seen[cpu] = true;
            continue;
        }
        char buf[64] = {0};
        if (fgets(buf, sizeof(buf), f)) {
            int sibs[8];
            int ns = 0;
            char *p = buf;
            while (*p && ns < 8) {
                char *end = NULL;
                long v = strtol(p, &end, 10);
                if (end == p) { p++; continue; }
                if (v >= 0 && v < 256) sibs[ns++] = (int)v;
                p = (*end == ',' || *end == '-') ? end + 1 : end;
                if (*end == '\n' || *end == '\0') break;
            }
            if (ns >= 1) {
                topo->primary[topo->n_primary++] = sibs[0];
                seen[sibs[0]] = true;
                for (int k = 1; k < ns; k++) {
                    if (!seen[sibs[k]]) {
                        topo->secondary[topo->n_secondary++] = sibs[k];
                        seen[sibs[k]] = true;
                    }
                }
            }
        }
        fclose(f);
    }
}

/* ========================================================================= */
/* Self-test                                                                 */
/* ========================================================================= */

static void words_to_hex(const uint32_t w[5], char out[41]) {
    snprintf(out, 41, "%08x%08x%08x%08x%08x", w[0], w[1], w[2], w[3], w[4]);
}

static int run_self_test(void) {
    duco_shani_init();
    bool has_ni   = duco_cpu_has_shani();
    bool has_avx2 = duco_cpu_has_avx2();
    printf("[test] CPUID: SHA-NI=%s, AVX2=%s\n", has_ni ? "yes" : "no", has_avx2 ? "yes" : "no");
    if (!has_ni && !has_avx2) {
        printf("[test] FAIL: CPU supports neither SHA-NI nor AVX2\n");
        return 1;
    }

    uint32_t abc_digest[5];
    char abc_hex[41];
    duco_sha1_short_ref((const uint8_t *)"abc", 3, abc_digest);
    words_to_hex(abc_digest, abc_hex);
    if (strcmp(abc_hex, "a9993e364706816aba3e25717850c26c9cd0d89d") != 0) {
        printf("[test] FAIL: SHA1(\"abc\") = %s\n", abc_hex);
        return 1;
    }
    printf("[test] Reference SHA-1(\"abc\") vector: OK\n");

    const char *prefix = "4b97c52a9e01d8f3c6a2417b09e58d3f2a1c4e70";
    const uint64_t test_nonces[] = {
        0, 1, 8, 9, 10, 11, 55, 98, 99, 100, 101, 199, 200,
        999, 1000, 1234, 9999, 10000, 99999, 100000,
        9999999, 10000000, 12345678, 99999998, 99999999,
        100000000, 100000001, 100000099, 100000100, 100000255
    };
    size_t n_cases = sizeof(test_nonces) / sizeof(test_nonces[0]);

    for (size_t i = 0; i < n_cases; i++) {
        uint64_t target_nonce = test_nonces[i];
        char msg[64];
        int len = snprintf(msg, sizeof(msg), "%s%llu", prefix, (unsigned long long)target_nonce);
        uint32_t digest[5];
        char expected[41];
        duco_sha1_short_ref((const uint8_t *)msg, (size_t)len, digest);
        words_to_hex(digest, expected);

        duco_job_t job;
        if (!duco_job_prepare(&job, prefix, expected)) {
            printf("[test] FAIL: duco_job_prepare failed for nonce %llu\n",
                   (unsigned long long)target_nonce);
            return 1;
        }

        /* Wide window to exercise 100-nonce SHA-NI and 160-nonce AVX2 paths + boundaries */
        uint64_t start = (target_nonce >= 237) ? target_nonce - 237 : 0;
        uint64_t count = (target_nonce - start) + 211;

        if (has_ni) {
            uint64_t h1 = 0, h5 = 0;
            int64_t f1 = duco_mine_range_shani_1way(&job, start, count, &h1);
            int64_t f5 = duco_mine_range_shani(&job, start, count, &h5);
            if (f1 != (int64_t)target_nonce || f5 != (int64_t)target_nonce) {
                printf("[test] FAIL SHA-NI: nonce=%llu (1way=%lld, 5way=%lld)\n",
                       (unsigned long long)target_nonce, (long long)f1, (long long)f5);
                return 1;
            }
            if (h1 != (target_nonce - start + 1) || h5 != (target_nonce - start + 1)) {
                printf("[test] FAIL SHA-NI count: nonce=%llu (h1=%llu, h5=%llu, exp=%llu)\n",
                       (unsigned long long)target_nonce,
                       (unsigned long long)h1, (unsigned long long)h5,
                       (unsigned long long)(target_nonce - start + 1));
                return 1;
            }
        }
        if (has_avx2) {
            uint64_t ha = 0;
            int64_t fa = duco_mine_range_avx2(&job, start, count, &ha);
            if (fa != (int64_t)target_nonce) {
                printf("[test] FAIL AVX2: nonce=%llu (avx2=%lld)\n",
                       (unsigned long long)target_nonce, (long long)fa);
                return 1;
            }
        }
    }

    printf("[test] All %zu DUCO-S1 boundary cases passed across SHA-NI (1-way & 5-way) and AVX2 (16-way)!\n",
           n_cases);
    return 0;
}

/* ========================================================================= */
/* Benchmark (timed steady-state for accurate multi-thread & hybrid numbers) */
/* ========================================================================= */

typedef struct {
    const duco_job_t *job;
    int               cpu;
    bool              use_avx2;
    bool              use_1way;
    uint64_t          start;
    _Atomic int      *go;
    _Atomic int      *stop;
    uint64_t          hashes;
} bench_worker_t;

static void *bench_timed_worker(void *arg) {
    bench_worker_t *b = (bench_worker_t *)arg;
    pin_to_cpu(b->cpu);

    while (!atomic_load_explicit(b->go, memory_order_acquire)) {}

    uint64_t pos = b->start;
    uint64_t total = 0;
    const uint64_t chunk = 200000ULL;

    while (!atomic_load_explicit(b->stop, memory_order_relaxed)) {
        uint64_t h = 0;
        if (b->use_1way) {
            duco_mine_range_shani_1way(b->job, pos, chunk, &h);
        } else if (b->use_avx2) {
            duco_mine_range_avx2(b->job, pos, chunk, &h);
        } else {
            duco_mine_range_shani(b->job, pos, chunk, &h);
        }
        total += h;
        pos += chunk;
        if (pos > 80000000ULL) pos = 10000000ULL;
    }

    b->hashes = total;
    return NULL;
}

static void run_bench_case(const char *label, const duco_job_t *job,
                           const cpu_topo_t *topo, int threads,
                           duco_engine_t eng, bool use_1way, double duration_sec) {
    pthread_t *tids = calloc((size_t)threads, sizeof(pthread_t));
    bench_worker_t *args = calloc((size_t)threads, sizeof(bench_worker_t));
    _Atomic int go = 0;
    _Atomic int stop = 0;

    for (int i = 0; i < threads; i++) {
        args[i].job = job;
        args[i].start = 10000000ULL + (uint64_t)i * 1000000ULL;
        args[i].go = &go;
        args[i].stop = &stop;
        args[i].use_1way = use_1way;

        if (eng == DUCO_ENGINE_HYBRID) {
            if (i < topo->n_primary) {
                args[i].cpu = topo->primary[i];
                args[i].use_avx2 = false;
            } else {
                int s = (i - topo->n_primary) % (topo->n_secondary > 0 ? topo->n_secondary : 1);
                args[i].cpu = topo->n_secondary > 0 ? topo->secondary[s] : -1;
                args[i].use_avx2 = true;
            }
        } else {
            args[i].use_avx2 = (eng == DUCO_ENGINE_AVX2);
            if (i < topo->n_primary) args[i].cpu = topo->primary[i];
            else if (i - topo->n_primary < topo->n_secondary) args[i].cpu = topo->secondary[i - topo->n_primary];
            else args[i].cpu = -1;
        }
        pthread_create(&tids[i], NULL, bench_timed_worker, &args[i]);
    }

    usleep(30000);
    double t0 = now_sec();
    atomic_store_explicit(&go, 1, memory_order_release);
    usleep((useconds_t)(duration_sec * 1e6));
    atomic_store_explicit(&stop, 1, memory_order_release);

    uint64_t total = 0;
    for (int i = 0; i < threads; i++) {
        pthread_join(tids[i], NULL);
        total += args[i].hashes;
    }
    double dt = now_sec() - t0;
    printf("[bench] %-34s %7.2f MH/s (%.2f MH/s/thread)\n",
           label, (double)total / dt / 1e6, ((double)total / dt / 1e6) / (double)threads);

    free(tids);
    free(args);
}

static int run_benchmark(int threads, double duration_sec) {
    duco_shani_init();
    bool has_ni = duco_cpu_has_shani();
    bool has_avx2 = duco_cpu_has_avx2();
    if (!has_ni && !has_avx2) {
        fprintf(stderr, "Error: CPU supports neither SHA-NI nor AVX2.\n");
        return 1;
    }

    long ncpus = sysconf(_SC_NPROCESSORS_ONLN);
    cpu_topo_t topo;
    discover_topology(&topo, (int)(ncpus > 0 ? ncpus : threads));

    duco_job_t job;
    duco_job_prepare(&job,
                     "0123456789abcdef0123456789abcdef01234567",
                     "0000000000000000000000000000000000000000");

    printf("[bench] Topology: %d physical core(s), %d SMT sibling(s) | %.1fs per test\n",
           topo.n_primary, topo.n_secondary, duration_sec);

    if (has_ni) {
        run_bench_case("1T  SHA-NI 1-way (baseline)", &job, &topo, 1, DUCO_ENGINE_SHANI, true,  duration_sec);
        run_bench_case("1T  SHA-NI 5-way (delta)",    &job, &topo, 1, DUCO_ENGINE_SHANI, false, duration_sec);
    }
    if (has_avx2) {
        run_bench_case("1T  AVX2   16-way (delta)",   &job, &topo, 1, DUCO_ENGINE_AVX2,  false, duration_sec);
    }
    if (threads > 1) {
        char lbl[64];
        if (has_ni) {
            snprintf(lbl, sizeof(lbl), "%dT SHA-NI 5-way", threads);
            run_bench_case(lbl, &job, &topo, threads, DUCO_ENGINE_SHANI, false, duration_sec);
        }
        if (has_avx2) {
            snprintf(lbl, sizeof(lbl), "%dT AVX2   16-way", threads);
            run_bench_case(lbl, &job, &topo, threads, DUCO_ENGINE_AVX2, false, duration_sec);
        }
        if (has_ni && has_avx2 && topo.n_secondary > 0 && threads > topo.n_primary) {
            snprintf(lbl, sizeof(lbl), "%dT Hybrid Pinned (SHA-NI+AVX2)", threads);
            run_bench_case(lbl, &job, &topo, threads, DUCO_ENGINE_HYBRID, false, duration_sec);
        }
    }
    return 0;
}

/* ========================================================================= */
/* Multi-threaded Pool Miner                                                 */
/* ========================================================================= */

typedef struct {
    char          username[64];
    char          mining_key[64];
    char          rigid[64];
    char          diff_tier[16];
    char          chip_id[24];
    char          host[128];
    uint16_t      port;
    uint32_t      wallet_id;
    int           threads;
    bool          manual_pool;
    bool          pin_threads;
    duco_engine_t engine;
} miner_cfg_t;

typedef struct {
    int                id;
    int                cpu_pin;
    bool               use_avx2;
    const miner_cfg_t *cfg;
    _Atomic uint64_t  *total_accepted;
    _Atomic uint64_t  *total_rejected;
    _Atomic uint64_t  *total_hashes;
    _Atomic double    *thread_hashrate;
} worker_ctx_t;

static void *worker_main(void *arg) {
    worker_ctx_t *w = (worker_ctx_t *)arg;
    const miner_cfg_t *cfg = w->cfg;
    const char *eng_tag = w->use_avx2 ? "AVX2" : "SHA-NI";

    if (cfg->pin_threads && w->cpu_pin >= 0) {
        pin_to_cpu(w->cpu_pin);
    }

    uint64_t local_hashes = 0;
    double   local_compute_sec = 0.0;
    int      backoff_sec = 2;

    while (!g_stop) {
        char host[128];
        uint16_t port = cfg->port;
        char err[160];

        if (cfg->manual_pool) {
            snprintf(host, sizeof(host), "%s", cfg->host);
        } else {
            duco_pool_info_t pool;
            if (!duco_fetch_pool(&pool, err, sizeof(err))) {
                char ts[16];
                format_time(ts);
                fprintf(stderr, "%s | CPU%d (%s) | %s — retrying in %ds\n",
                        ts, w->id, eng_tag, err, backoff_sec);
                for (int s = 0; s < backoff_sec && !g_stop; s++) sleep(1);
                if (backoff_sec < 60) backoff_sec *= 2;
                continue;
            }
            snprintf(host, sizeof(host), "%s", pool.host);
            port = pool.port;
        }

        char ver[64] = {0};
        int fd = duco_pool_connect(host, port, ver, sizeof(ver), err, sizeof(err));
        if (fd < 0) {
            char ts[16];
            format_time(ts);
            fprintf(stderr, "%s | CPU%d (%s) | %s — retrying in %ds\n",
                    ts, w->id, eng_tag, err, backoff_sec);
            for (int s = 0; s < backoff_sec && !g_stop; s++) sleep(1);
            if (backoff_sec < 60) backoff_sec *= 2;
            continue;
        }

        backoff_sec = 2;
        {
            char ts[16];
            format_time(ts);
            printf("%s | CPU%d (%s) | Connected to %s:%u (pool v%s)\n",
                   ts, w->id, eng_tag, host, port, ver);
            fflush(stdout);
        }

        while (!g_stop) {
            duco_job_desc_t desc;
            double job_rtt = 0.0;
            bool fatal = false;
            if (!duco_pool_request_job(fd, cfg->username, cfg->diff_tier, cfg->mining_key,
                                       &desc, &job_rtt, &fatal, err, sizeof(err))) {
                char ts[16];
                format_time(ts);
                fprintf(stderr, "%s | CPU%d (%s) | %s\n", ts, w->id, eng_tag, err);
                if (fatal) g_stop = 1;
                break;
            }

            duco_job_t job;
            if (!duco_job_prepare(&job, desc.prefix, desc.expected)) {
                char ts[16];
                format_time(ts);
                fprintf(stderr, "%s | CPU%d (%s) | Invalid job hex from pool\n", ts, w->id, eng_tag);
                continue;
            }

            uint64_t max_nonce = desc.difficulty * 100ULL + 1ULL;
            double t_start = now_sec();
            int64_t found = -1;
            uint64_t share_hashes = 0;

            for (uint64_t n = 0; n < max_nonce && !g_stop; ) {
                uint64_t batch = max_nonce - n;
                if (batch > MINE_BATCH) batch = MINE_BATCH;
                uint64_t batch_h = 0;
                found = w->use_avx2
                    ? duco_mine_range_avx2(&job, n, batch, &batch_h)
                    : duco_mine_range_shani(&job, n, batch, &batch_h);
                share_hashes += batch_h;
                atomic_fetch_add_explicit(w->total_hashes, batch_h, memory_order_relaxed);
                if (found >= 0) break;
                n += batch;
            }

            double compute_sec = now_sec() - t_start;
            if (compute_sec < 1e-6) compute_sec = 1e-6;
            local_hashes += share_hashes;
            local_compute_sec += compute_sec;

            double hr = (double)local_hashes / local_compute_sec;
            atomic_store_explicit(w->thread_hashrate, hr, memory_order_relaxed);

            if (g_stop) break;
            if (found < 0) {
                char ts[16];
                format_time(ts);
                fprintf(stderr, "%s | CPU%d (%s) | Nonce not found in [0, %llu) — requesting new job\n",
                        ts, w->id, eng_tag, (unsigned long long)max_nonce);
                continue;
            }

            double sub_rtt = 0.0;
            char reason[128] = {0};
            duco_feedback_t fb = duco_pool_submit_share(
                fd, (uint64_t)found, hr, MINER_SOFTWARE,
                cfg->rigid, cfg->chip_id, cfg->wallet_id,
                &sub_rtt, reason, sizeof(reason));

            char ts[16];
            format_time(ts);
            if (fb == DUCO_FB_GOOD) {
                uint64_t acc = atomic_fetch_add_explicit(w->total_accepted, 1, memory_order_relaxed) + 1;
                uint64_t rej = atomic_load_explicit(w->total_rejected, memory_order_relaxed);
                printf("%s | CPU%d (%-6s) | GOOD  diff=%-8llu nonce=%-10lld %.2f MH/s | ping %.0fms | %llu/%llu\n",
                       ts, w->id, eng_tag, (unsigned long long)desc.difficulty, (long long)found,
                       hr / 1e6, sub_rtt, (unsigned long long)acc, (unsigned long long)(acc + rej));
                fflush(stdout);
            } else if (fb == DUCO_FB_BAD || fb == DUCO_FB_ERR) {
                uint64_t rej = atomic_fetch_add_explicit(w->total_rejected, 1, memory_order_relaxed) + 1;
                uint64_t acc = atomic_load_explicit(w->total_accepted, memory_order_relaxed);
                printf("%s | CPU%d (%-6s) | %-4s  diff=%-8llu nonce=%-10lld (%s) | %llu/%llu\n",
                       ts, w->id, eng_tag, fb == DUCO_FB_BAD ? "BAD" : "ERR",
                       (unsigned long long)desc.difficulty, (long long)found, reason,
                       (unsigned long long)acc, (unsigned long long)(acc + rej));
                fflush(stdout);
            } else if (fb == DUCO_FB_FATAL) {
                fprintf(stderr, "%s | CPU%d (%s) | FATAL: %s\n", ts, w->id, eng_tag, reason);
                g_stop = 1;
                break;
            } else {
                fprintf(stderr, "%s | CPU%d (%s) | Disconnected: %s\n", ts, w->id, eng_tag, reason);
                break;
            }
        }

        close(fd);
    }

    return NULL;
}

static void print_usage(const char *prog) {
    printf("Usage: %s [options]\n\n"
           "Options:\n"
           "  -u, --user <name>       Duino-Coin username (required for mining)\n"
           "  -k, --key <key>         Mining key (optional)\n"
           "  -r, --rig <id>          Rig identifier (default: SHA-NI)\n"
           "  -d, --diff <tier>       Starting difficulty: LOW, MEDIUM, NET, EXTREME (default: NET)\n"
           "  -t, --threads <n>       Worker threads (default: online CPUs)\n"
           "  -e, --engine <mode>     Engine: auto, shani, avx2, hybrid (default: auto)\n"
           "      --no-pin            Disable CPU affinity pinning\n"
           "      --host <ip>         Manual pool IPv4/host (skips getPool)\n"
           "      --port <port>       Manual pool port (required with --host)\n"
           "      --chip-id <id>      Override shared DUCOID chip identifier\n"
           "      --test              Run SHA-NI & AVX2 self-tests and exit\n"
           "      --bench             Run timed steady-state throughput benchmark and exit\n"
           "      --bench-sec <sec>   Seconds per benchmark mode (default: 1.5)\n"
           "  -h, --help              Show this help\n",
           prog);
}

static const char *engine_name(duco_engine_t e) {
    switch (e) {
        case DUCO_ENGINE_SHANI:  return "shani";
        case DUCO_ENGINE_AVX2:   return "avx2";
        case DUCO_ENGINE_HYBRID: return "hybrid";
        default:                 return "auto";
    }
}

int main(int argc, char **argv) {
    miner_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.rigid, sizeof(cfg.rigid), "SHA-NI");
    snprintf(cfg.diff_tier, sizeof(cfg.diff_tier), "NET");
    generate_chip_id(cfg.chip_id);
    cfg.pin_threads = true;
    cfg.engine = DUCO_ENGINE_AUTO;

    long ncpus = sysconf(_SC_NPROCESSORS_ONLN);
    cfg.threads = (ncpus > 0 && ncpus <= 256) ? (int)ncpus : 1;

    unsigned int seed = (unsigned int)time(NULL) ^ (unsigned int)getpid();
    cfg.wallet_id = (uint32_t)(rand_r(&seed) % 90000 + 10000);

    bool do_test = false;
    bool do_bench = false;
    double bench_sec = 1.5;

    static const struct option long_opts[] = {
        { "user",      required_argument, 0, 'u' },
        { "key",       required_argument, 0, 'k' },
        { "rig",       required_argument, 0, 'r' },
        { "diff",      required_argument, 0, 'd' },
        { "threads",   required_argument, 0, 't' },
        { "engine",    required_argument, 0, 'e' },
        { "no-pin",    no_argument,       0, 1000 },
        { "host",      required_argument, 0, 1001 },
        { "port",      required_argument, 0, 1002 },
        { "chip-id",   required_argument, 0, 1003 },
        { "test",      no_argument,       0, 1004 },
        { "bench",     no_argument,       0, 1005 },
        { "bench-sec", required_argument, 0, 1006 },
        { "help",      no_argument,       0, 'h' },
        { 0, 0, 0, 0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "u:k:r:d:t:e:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'u': snprintf(cfg.username, sizeof(cfg.username), "%s", optarg); break;
            case 'k': snprintf(cfg.mining_key, sizeof(cfg.mining_key), "%s", optarg); break;
            case 'r': snprintf(cfg.rigid, sizeof(cfg.rigid), "%s", optarg); break;
            case 'd': snprintf(cfg.diff_tier, sizeof(cfg.diff_tier), "%s", optarg); break;
            case 't': cfg.threads = atoi(optarg); break;
            case 'e':
                if (strcmp(optarg, "auto") == 0) cfg.engine = DUCO_ENGINE_AUTO;
                else if (strcmp(optarg, "shani") == 0) cfg.engine = DUCO_ENGINE_SHANI;
                else if (strcmp(optarg, "avx2") == 0) cfg.engine = DUCO_ENGINE_AVX2;
                else if (strcmp(optarg, "hybrid") == 0) cfg.engine = DUCO_ENGINE_HYBRID;
                else {
                    fprintf(stderr, "Error: unknown engine '%s' (expected auto|shani|avx2|hybrid)\n", optarg);
                    return 1;
                }
                break;
            case 1000: cfg.pin_threads = false; break;
            case 1001: snprintf(cfg.host, sizeof(cfg.host), "%s", optarg); cfg.manual_pool = true; break;
            case 1002: cfg.port = (uint16_t)atoi(optarg); break;
            case 1003: snprintf(cfg.chip_id, sizeof(cfg.chip_id), "%s", optarg); break;
            case 1004: do_test = true; break;
            case 1005: do_bench = true; break;
            case 1006: bench_sec = atof(optarg); if (bench_sec < 0.2) bench_sec = 0.2; break;
            case 'h':
            default:
                print_usage(argv[0]);
                return opt == 'h' ? 0 : 1;
        }
    }

    if (cfg.threads < 1) cfg.threads = 1;
    if (cfg.threads > 256) cfg.threads = 256;

    if (do_test) return run_self_test();
    if (do_bench) return run_benchmark(cfg.threads, bench_sec);

    if (cfg.username[0] == '\0') {
        fprintf(stderr, "Error: --user <username> is required (or use --test / --bench).\n");
        print_usage(argv[0]);
        return 1;
    }
    if (cfg.manual_pool && cfg.port == 0) {
        fprintf(stderr, "Error: --port is required when --host is specified.\n");
        return 1;
    }

    bool has_ni   = duco_cpu_has_shani();
    bool has_avx2 = duco_cpu_has_avx2();
    cpu_topo_t topo;
    discover_topology(&topo, (int)(ncpus > 0 ? ncpus : cfg.threads));

    if (cfg.engine == DUCO_ENGINE_AUTO) {
        if (has_ni && has_avx2 && topo.n_secondary > 0 && cfg.threads > topo.n_primary) {
            cfg.engine = DUCO_ENGINE_HYBRID;
        } else if (has_ni) {
            cfg.engine = DUCO_ENGINE_SHANI;
        } else if (has_avx2) {
            cfg.engine = DUCO_ENGINE_AVX2;
        } else {
            fprintf(stderr, "Error: CPU supports neither SHA-NI nor AVX2.\n");
            return 1;
        }
    } else if (cfg.engine == DUCO_ENGINE_SHANI && !has_ni) {
        fprintf(stderr, "Error: CPU does not support SHA-NI.\n");
        return 1;
    } else if (cfg.engine == DUCO_ENGINE_AVX2 && !has_avx2) {
        fprintf(stderr, "Error: CPU does not support AVX2.\n");
        return 1;
    } else if (cfg.engine == DUCO_ENGINE_HYBRID && (!has_ni || !has_avx2)) {
        fprintf(stderr, "Error: hybrid engine requires both SHA-NI and AVX2.\n");
        return 1;
    }

    duco_shani_init();
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    curl_global_init(CURL_GLOBAL_DEFAULT);

    printf("%s | user=%s rig=%s diff=%s threads=%d engine=%s pin=%s chip=%s\n",
           MINER_SOFTWARE, cfg.username, cfg.rigid, cfg.diff_tier, cfg.threads,
           engine_name(cfg.engine), cfg.pin_threads ? "on" : "off", cfg.chip_id);
    fflush(stdout);

    _Atomic uint64_t total_accepted = 0;
    _Atomic uint64_t total_rejected = 0;
    _Atomic uint64_t total_hashes   = 0;
    _Atomic double  *thread_hr      = calloc((size_t)cfg.threads, sizeof(_Atomic double));
    pthread_t       *tids           = calloc((size_t)cfg.threads, sizeof(pthread_t));
    worker_ctx_t    *ctxs           = calloc((size_t)cfg.threads, sizeof(worker_ctx_t));

    for (int i = 0; i < cfg.threads; i++) {
        ctxs[i].id              = i;
        ctxs[i].cfg             = &cfg;
        ctxs[i].total_accepted  = &total_accepted;
        ctxs[i].total_rejected  = &total_rejected;
        ctxs[i].total_hashes    = &total_hashes;
        ctxs[i].thread_hashrate = &thread_hr[i];

        if (cfg.engine == DUCO_ENGINE_HYBRID) {
            if (i < topo.n_primary) {
                ctxs[i].cpu_pin = topo.primary[i];
                ctxs[i].use_avx2 = false;
            } else {
                int s = (i - topo.n_primary) % (topo.n_secondary > 0 ? topo.n_secondary : 1);
                ctxs[i].cpu_pin = topo.n_secondary > 0 ? topo.secondary[s] : -1;
                ctxs[i].use_avx2 = true;
            }
        } else {
            ctxs[i].use_avx2 = (cfg.engine == DUCO_ENGINE_AVX2);
            if (i < topo.n_primary) ctxs[i].cpu_pin = topo.primary[i];
            else if (i - topo.n_primary < topo.n_secondary) ctxs[i].cpu_pin = topo.secondary[i - topo.n_primary];
            else ctxs[i].cpu_pin = -1;
        }
        pthread_create(&tids[i], NULL, worker_main, &ctxs[i]);
    }

    double start_time = now_sec();
    int tick = 0;
    while (!g_stop) {
        sleep(1);
        if (++tick >= 15 && !g_stop) {
            tick = 0;
            double sum_hr = 0.0;
            for (int i = 0; i < cfg.threads; i++) {
                sum_hr += atomic_load_explicit(&thread_hr[i], memory_order_relaxed);
            }
            uint64_t acc = atomic_load_explicit(&total_accepted, memory_order_relaxed);
            uint64_t rej = atomic_load_explicit(&total_rejected, memory_order_relaxed);
            uint64_t h   = atomic_load_explicit(&total_hashes, memory_order_relaxed);
            char ts[16];
            format_time(ts);
            printf("%s | TOTAL | %.2f MH/s | shares %llu/%llu | %.1fM hashes | uptime %.0fs\n",
                   ts, sum_hr / 1e6,
                   (unsigned long long)acc, (unsigned long long)(acc + rej),
                   (double)h / 1e6, now_sec() - start_time);
            fflush(stdout);
        }
    }

    printf("\nShutting down...\n");
    for (int i = 0; i < cfg.threads; i++) {
        pthread_join(tids[i], NULL);
    }

    free(thread_hr);
    free(tids);
    free(ctxs);
    curl_global_cleanup();
    return 0;
}
