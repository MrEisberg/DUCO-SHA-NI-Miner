# DUCO-SHA-NI-Miner

Native C multi-threaded Duino-Coin (`DUCO-S1`) CPU miner combining a **5-way SHA-NI** engine and a **16-way (2×8) AVX2** engine with Linux SMT topology-aware hybrid core pinning.

## Optimizations (v2.0)

- **5-way SHA-NI + 100-nonce XOR-delta schedule:**
  - Precomputes the SHA-1 midstate for rounds 0–7 once per job (and rounds 8–11 once per 10 nonces for ≥9-digit nonces).
  - Computes the 17-vector SHA-NI message schedule once per 100 nonces (`...00`–`...99`), then applies precomputed L1-resident GF(2) XOR deltas instead of running `sha1msg1`/`sha1msg2` per hash.
  - Eliminates 4/5 `sha1nexte` at rounds 8–11 (lane 3 delta is zero) and shares a single `sha1nexte` across all 5 streams at rounds 12–15 (`len <= 8`).
  - Evaluates 5 independent streams in parallel (10 live state registers + scratch, zero spills) to hide Zen 3's 6-cycle `sha1rnds4` latency.
- **Round-75 early exit (`A_76 == ROTL(expected[4] - H4, 2)`):**
  - Skips rounds 76–79 completely on both SHA-NI and AVX2 engines, cutting `sha1rnds4` from 18 down to 17 (16 for ≥9-digit nonces). Candidates are verified across all 160 bits via scalar SHA-1.
- **16-way (2×8) AVX2 engine:**
  - Runs two interleaved 8-wide AVX2 SHA-1 streams from the round-9 midstate, sharing one broadcast delta per round across 160 nonces per schedule build.
- **SMT-Paired Hybrid Mode (`--engine hybrid`, default in `auto` on SMT CPUs):**
  - Reads `/sys/devices/system/cpu/cpu*/topology/thread_siblings_list` and pins one **SHA-NI 5-way** worker and one **AVX2 16-way** worker onto the two SMT siblings of each physical core, saturating both the SHA-NI unit and the 256-bit vector ALU pipes simultaneously.

## Requirements

- x86-64 Linux CPU with `sha_ni` + `sse4_1` and/or `avx2`
- `gcc` (recommended; schedules SHA-NI 5-way ~18% faster than clang on Zen 3), `make`, `libcurl`

## Build & Benchmark

```bash
make
./duco-shani-miner --test
./duco-shani-miner --bench
```

Measured on AMD Ryzen 7 5800X3D (8C/16T, GCC `-O3 -march=native`):

| Mode | Throughput | Per Thread |
|---|---:|---:|
| 1T SHA-NI 1-way (baseline) | 27.58 MH/s | 27.58 MH/s |
| 1T SHA-NI 5-way (delta) | 116.22 MH/s | 116.22 MH/s |
| 1T AVX2 16-way (delta) | 118.81 MH/s | 118.81 MH/s |
| 16T SHA-NI 5-way | 994.35 MH/s | 62.15 MH/s |
| 16T AVX2 16-way | 1,062.50 MH/s | 66.41 MH/s |
| **16T Hybrid Pinned (8× SHA-NI + 8× AVX2)** | **1,370.72 MH/s** | **85.67 MH/s** |

## Usage

```bash
./duco-shani-miner -u <username> [-k <mining_key>] [-r <rig_name>] [-d NET] [-t 16] [-e auto]
```

Options:
- `-u, --user <name>` — Duino-Coin username (required for mining)
- `-k, --key <key>` — Mining key (optional)
- `-r, --rig <id>` — Rig identifier (default: `SHA-NI`)
- `-d, --diff <tier>` — Starting difficulty tier: `LOW`, `MEDIUM`, `NET`, `EXTREME` (default: `NET`)
- `-t, --threads <n>` — Worker threads (default: online CPUs)
- `-e, --engine <mode>` — `auto`, `shani`, `avx2`, or `hybrid` (default: `auto`)
- `--no-pin` — Disable CPU affinity pinning
- `--host <ip> --port <port>` — Override pool endpoint (skips `getPool`)
- `--chip-id <id>` — Override shared `DUCOID` chip identifier
- `--test` — Run SHA-NI & AVX2 self-tests (SHA-1 vectors + 30 DUCO-S1 boundary cases)
- `--bench [--bench-sec <s>]` — Run timed steady-state throughput benchmark

## Downloads

Tagged releases publish a prebuilt Linux x86-64 tarball (built in CI with portable `-msha -mavx2` flags) plus `SHA256SUMS.txt` on [GitHub Releases](https://github.com/MrEisberg/DUCO-SHA-NI-Miner/releases). For maximum throughput on your own CPU, building from source with `-march=native` (plain `make`) is still recommended. Requires libcurl at runtime.

## License

MIT — see [LICENSE](LICENSE).
