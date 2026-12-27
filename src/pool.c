#define _POSIX_C_SOURCE 200809L

#include "pool.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} curl_buf_t;

static size_t curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t bytes = size * nmemb;
    curl_buf_t *b = (curl_buf_t *)userdata;
    if (b->len + bytes + 1 > b->cap) {
        size_t new_cap = (b->cap ? b->cap * 2 : 1024);
        while (new_cap < b->len + bytes + 1) new_cap *= 2;
        if (new_cap > 65536) return 0;
        char *p = realloc(b->data, new_cap);
        if (!p) return 0;
        b->data = p;
        b->cap = new_cap;
    }
    memcpy(b->data + b->len, ptr, bytes);
    b->len += bytes;
    b->data[b->len] = '\0';
    return bytes;
}

static bool json_extract_string(const char *json, const char *key, char *out, size_t out_len) {
    char pattern[64];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return false;
    p += strlen(pattern);
    while (*p && (*p == ' ' || *p == '\t' || *p == ':')) p++;
    if (*p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_len) {
        out[i++] = *p++;
    }
    out[i] = '\0';
    return *p == '"' && i > 0;
}

static bool json_extract_u16(const char *json, const char *key, uint16_t *out) {
    char pattern[64];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return false;
    p += strlen(pattern);
    while (*p && (*p == ' ' || *p == '\t' || *p == ':' || *p == '"')) p++;
    if (!isdigit((unsigned char)*p)) return false;
    unsigned long v = strtoul(p, NULL, 10);
    if (v == 0 || v > 65535) return false;
    *out = (uint16_t)v;
    return true;
}

bool duco_fetch_pool(duco_pool_info_t *out, char *err_buf, size_t err_len) {
    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(err_buf, err_len, "curl_easy_init failed");
        return false;
    }

    curl_buf_t buf = {0};
    curl_easy_setopt(curl, CURLOPT_URL, "https://server.duinocoin.com/getPool");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 8L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "DUCO-SHA-NI-Miner/1.0");

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        snprintf(err_buf, err_len, "getPool failed: %s", curl_easy_strerror(res));
        free(buf.data);
        return false;
    }
    if (http_code != 200 || !buf.data) {
        snprintf(err_buf, err_len, "getPool HTTP %ld", http_code);
        free(buf.data);
        return false;
    }

    memset(out, 0, sizeof(*out));
    bool ok_ip   = json_extract_string(buf.data, "ip", out->host, sizeof(out->host));
    bool ok_port = json_extract_u16(buf.data, "port", &out->port);
    if (!json_extract_string(buf.data, "name", out->name, sizeof(out->name))) {
        snprintf(out->name, sizeof(out->name), "%.56s:%u", out->host, out->port);
    }
    free(buf.data);

    if (!ok_ip || !ok_port) {
        snprintf(err_buf, err_len, "getPool response missing ip/port");
        return false;
    }
    return true;
}

static bool send_all(int fd, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static ssize_t recv_msg(int fd, char *buf, size_t buf_len) {
    ssize_t n;
    do {
        n = recv(fd, buf, buf_len - 1, 0);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return n;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    return n;
}

int duco_pool_connect(const char *host, uint16_t port,
                      char *version_out, size_t version_len,
                      char *err_buf, size_t err_len) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET; /* IPv4 only */
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, port_str, &hints, &res);
    if (rc != 0) {
        snprintf(err_buf, err_len, "getaddrinfo(%s:%u): %s", host, port, gai_strerror(rc));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;

        struct timeval tv = { .tv_sec = 20, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        snprintf(err_buf, err_len, "connect(%s:%u): %s", host, port, strerror(errno));
        return -1;
    }

    /* Set steady-state 35s socket timeout */
    struct timeval tv = { .tv_sec = 35, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char greet[64];
    ssize_t n = recv_msg(fd, greet, sizeof(greet));
    if (n <= 0) {
        snprintf(err_buf, err_len, "pool closed before greeting");
        close(fd);
        return -1;
    }

    if (version_out && version_len > 0) {
        snprintf(version_out, version_len, "%s", greet);
    }
    return fd;
}

bool duco_pool_request_job(int fd,
                           const char *username,
                           const char *diff_tier,
                           const char *mining_key,
                           duco_job_desc_t *job_out,
                           double *rtt_ms_out,
                           bool *fatal_out,
                           char *err_buf, size_t err_len) {
    if (fatal_out) *fatal_out = false;

    char req[256];
    int req_len = snprintf(req, sizeof(req), "JOB,%s,%s,%s,",
                           username,
                           diff_tier ? diff_tier : "MEDIUM",
                           mining_key ? mining_key : "");
    if (req_len <= 0 || (size_t)req_len >= sizeof(req)) {
        snprintf(err_buf, err_len, "JOB request too long");
        return false;
    }

    double t0 = now_ms();
    if (!send_all(fd, req, (size_t)req_len)) {
        snprintf(err_buf, err_len, "send JOB failed: %s", strerror(errno));
        return false;
    }

    char resp[256];
    ssize_t n = recv_msg(fd, resp, sizeof(resp));
    if (rtt_ms_out) *rtt_ms_out = now_ms() - t0;

    if (n <= 0) {
        snprintf(err_buf, err_len, "recv JOB failed: %s", n == 0 ? "EOF" : strerror(errno));
        return false;
    }

    if (strstr(resp, "doesn't exist") || strstr(resp, "Too many workers")) {
        if (fatal_out) *fatal_out = true;
        snprintf(err_buf, err_len, "pool fatal: %s", resp);
        return false;
    }

    char *c1 = strchr(resp, ',');
    char *c2 = c1 ? strchr(c1 + 1, ',') : NULL;
    if (!c1 || !c2) {
        snprintf(err_buf, err_len, "malformed job: %.80s", resp);
        return false;
    }

    size_t p_len = (size_t)(c1 - resp);
    size_t e_len = (size_t)(c2 - (c1 + 1));
    if (p_len != 40 || e_len != 40) {
        snprintf(err_buf, err_len, "unexpected hash lengths (%zu, %zu): %.80s", p_len, e_len, resp);
        return false;
    }

    memcpy(job_out->prefix, resp, 40);
    job_out->prefix[40] = '\0';
    memcpy(job_out->expected, c1 + 1, 40);
    job_out->expected[40] = '\0';

    char *endptr = NULL;
    unsigned long long diff = strtoull(c2 + 1, &endptr, 10);
    if (diff == 0 || endptr == c2 + 1) {
        snprintf(err_buf, err_len, "invalid difficulty in job: %.80s", resp);
        return false;
    }
    job_out->difficulty = (uint64_t)diff;
    return true;
}

duco_feedback_t duco_pool_submit_share(int fd,
                                       uint64_t nonce,
                                       double hashrate,
                                       const char *software,
                                       const char *rigid,
                                       const char *chip_id,
                                       uint32_t wallet_id,
                                       double *rtt_ms_out,
                                       char *reason_out, size_t reason_len) {
    if (reason_out && reason_len > 0) reason_out[0] = '\0';

    /* Never submit hashrate <= 0 (node rejects as "Invalid data") */
    if (hashrate < 1.0) hashrate = 1.0;

    char sub[256];
    int sub_len = snprintf(sub, sizeof(sub), "%llu,%.2f,%s,%s,%s,%u",
                           (unsigned long long)nonce,
                           hashrate,
                           software ? software : "DUCO-SHA-NI-Miner 1.0",
                           rigid ? rigid : "SHA-NI",
                           chip_id ? chip_id : "",
                           wallet_id);
    if (sub_len <= 0 || (size_t)sub_len >= sizeof(sub)) {
        if (reason_out) snprintf(reason_out, reason_len, "submit buffer overflow");
        return DUCO_FB_NET_ERR;
    }

    double t0 = now_ms();
    if (!send_all(fd, sub, (size_t)sub_len)) {
        if (reason_out) snprintf(reason_out, reason_len, "send share failed: %s", strerror(errno));
        return DUCO_FB_NET_ERR;
    }

    char resp[256];
    ssize_t n = recv_msg(fd, resp, sizeof(resp));
    if (rtt_ms_out) *rtt_ms_out = now_ms() - t0;

    if (n <= 0) {
        if (reason_out) snprintf(reason_out, reason_len, "recv feedback: %s", n == 0 ? "EOF" : strerror(errno));
        return DUCO_FB_NET_ERR;
    }

    if (strcmp(resp, "GOOD") == 0 || strncmp(resp, "GOOD,", 5) == 0) {
        return DUCO_FB_GOOD;
    }
    if (strstr(resp, "doesn't exist") || strstr(resp, "Too many workers")) {
        if (reason_out) snprintf(reason_out, reason_len, "%s", resp);
        return DUCO_FB_FATAL;
    }
    if (strcmp(resp, "BAD") == 0 || strncmp(resp, "BAD,", 4) == 0) {
        const char *r = (resp[3] == ',') ? resp + 4 : "Rejected by node";
        if (reason_out) snprintf(reason_out, reason_len, "%s", r);
        return DUCO_FB_BAD;
    }
    if (strcmp(resp, "ERR") == 0 || strncmp(resp, "ERR,", 4) == 0) {
        const char *r = (resp[3] == ',') ? resp + 4 : "Stale share";
        if (reason_out) snprintf(reason_out, reason_len, "%s", r);
        return DUCO_FB_ERR;
    }

    if (reason_out) snprintf(reason_out, reason_len, "unexpected: %.80s", resp);
    return DUCO_FB_BAD;
}
