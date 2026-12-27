#ifndef DUCO_POOL_H
#define DUCO_POOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char     host[128];
    uint16_t port;
    char     name[64];
} duco_pool_info_t;

typedef struct {
    char     prefix[41];
    char     expected[41];
    uint64_t difficulty;
} duco_job_desc_t;

typedef enum {
    DUCO_FB_GOOD = 0,
    DUCO_FB_BAD,
    DUCO_FB_ERR,
    DUCO_FB_FATAL,
    DUCO_FB_NET_ERR
} duco_feedback_t;

/* Fetch best pool from https://server.duinocoin.com/getPool over IPv4. */
bool duco_fetch_pool(duco_pool_info_t *out, char *err_buf, size_t err_len);

/* Connect to pool over IPv4 TCP and read the server version greeting. Returns socket fd or -1. */
int duco_pool_connect(const char *host, uint16_t port,
                      char *version_out, size_t version_len,
                      char *err_buf, size_t err_len);

/* Request a DUCO-S1 job: JOB,<user>,<diff>,<key>, */
bool duco_pool_request_job(int fd,
                           const char *username,
                           const char *diff_tier,
                           const char *mining_key,
                           duco_job_desc_t *job_out,
                           double *rtt_ms_out,
                           bool *fatal_out,
                           char *err_buf, size_t err_len);

/* Submit a solved share: <nonce>,<hashrate>,<software>,<rigid>,<chip_id>,<wallet_id> */
duco_feedback_t duco_pool_submit_share(int fd,
                                       uint64_t nonce,
                                       double hashrate,
                                       const char *software,
                                       const char *rigid,
                                       const char *chip_id,
                                       uint32_t wallet_id,
                                       double *rtt_ms_out,
                                       char *reason_out, size_t reason_len);

#endif /* DUCO_POOL_H */
