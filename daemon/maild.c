/*
 * EmailBird mail daemon — low-footprint IMAP IDLE / POP3 / SMTP bridge.
 *
 * Single small C process linked against libc + libssl/libcrypto only.
 *   - IMAP: one long-lived TLS connection using IDLE (RFC 2177) so the
 *     server pushes new-message notifications — no polling.
 *   - POP3: documented fallback (RFC 1939 has no push), interval check.
 *   - Control: Unix domain socket, line-delimited JSON commands in/out.
 *   - Events: stdout line-delimited JSON, consumed by the Luau service.
 *
 * Build: gcc -O2 -Os -o maild maild.c -lssl -lcrypto
 * License: GPL-3.0
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <iconv.h>
#include <stdint.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <poll.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <time.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#include "oauth2.h"

/* ------------------------------------------------------------------ */
/* Config                                                              */
/* ------------------------------------------------------------------ */

typedef struct {
    char id[64];                      /* account id, used for command routing */
    char alias[128];                  /* display alias (e.g. "126邮箱") */
    char imap_host[256];
    int  imap_port;
    char pop3_host[256];
    int  pop3_port;
    char smtp_host[256];
    int  smtp_port;
    char email[256];
    char password[256];
    char smtp_user[256];
    char mailbox[128];
    char protocol[16];
    int  pop3_interval;
    int  days;                        /* preferred window: N days */
    int  max_mails;                   /* hard cap on listed messages */
    int  insecure_tls;
    char auth_mode[16];       /* "password" or "oauth2" */
    char client_id[256];
    char tenant_id[256];
    char oauth_scope[1024];
    char token_cache[512];
} Config;

/* OpenSSL 4.0 marks SSL_set1_host deprecated but it remains the hostname
 * verification API available across 3.x/4.x; suppress the deprecation note. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
static int maild_set_host(SSL *ssl, const char *host) {
    return SSL_set1_host(ssl, host);
}
#pragma GCC diagnostic pop

/* ------------------------------------------------------------------ */
/* Tiny JSON helpers (flat objects)                                    */
/* ------------------------------------------------------------------ */

static int json_get_str(const char *json, const char *key, char *out, size_t n) {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    size_t nlen = strlen(needle);
    /* A key may also appear as a string VALUE (e.g. "auth_mode":"password").
     * Only accept matches that are followed by ':' (skipping whitespace),
     * i.e. the token is actually used as a key. */
    const char *p = json;
    for (;;) {
        p = strstr(p, needle);
        if (!p) return 0;
        const char *colon = p + nlen;
        while (*colon == ' ' || *colon == '\t' || *colon == '\n' || *colon == '\r') colon++;
        if (*colon == ':') { p = colon; break; }
        p += nlen;  /* value occurrence, keep searching */
    }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return 0;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < n) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') out[i++] = '\n';
            else if (*p == 't') out[i++] = '\t';
            else if (*p == 'r') out[i++] = '\r';
            else out[i++] = *p;
            p++;
        } else {
            out[i++] = *p++;
        }
    }
    out[i] = '\0';
    return 1;
}

static int json_get_int(const char *json, const char *key, int def) {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    size_t nlen = strlen(needle);
    const char *p = json;
    for (;;) {
        p = strstr(p, needle);
        if (!p) return def;
        const char *colon = p + nlen;
        while (*colon == ' ' || *colon == '\t' || *colon == '\n' || *colon == '\r') colon++;
        if (*colon == ':') { p = colon; break; }
        p += nlen;
    }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return (int)strtol(p, NULL, 10);
}

/* Number of bytes in a valid UTF-8 sequence starting at c, or 0 if invalid. */
static int utf8_seq_len(unsigned char c) {
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) return 2;
    if (c >= 0xE0 && c <= 0xEF) return 3;
    if (c >= 0xF0 && c <= 0xF4) return 4;
    return 0;
}

/* Escape a string into a JSON value. Any byte sequence that is not valid
 * UTF-8 is replaced with U+FFFD so the emitted line is always parseable by
 * json.decode. Raw non-UTF-8 bytes (e.g. an unconverted GBK charset) would
 * otherwise produce an invalid JSON event that the Luau layer drops, making
 * the affected mail impossible to open. */
static void json_escape(const char *src, char *dst, size_t n) {
    size_t i = 0;
    const unsigned char *p = (const unsigned char *)src;
    while (*p && i + 2 < n) {
        unsigned char c = *p;
        int slen = utf8_seq_len(c);
        if (slen > 1) {
            /* Validate continuation bytes and overlong/surrogate/out-of-range. */
            int ok = 1;
            for (int k = 1; k < slen; k++)
                if (!p[k] || (p[k] & 0xC0) != 0x80) { ok = 0; break; }
            if (ok && slen == 3 && c == 0xE0 && p[1] < 0xA0) ok = 0;   /* overlong */
            if (ok && slen == 3 && c == 0xED && p[1] >= 0xA0) ok = 0;  /* surrogate */
            if (ok && slen == 4 && c == 0xF0 && p[1] < 0x90) ok = 0;   /* overlong */
            if (ok && slen == 4 && c == 0xF4 && p[1] >= 0x90) ok = 0;  /* > U+10FFFF */
            if (ok) {
                for (int k = 0; k < slen && i + 2 < n; k++) dst[i++] = (char)p[k];
                p += slen;
                continue;
            }
            /* Invalid sequence: emit replacement char, skip one byte. */
            if (i + 4 < n) { dst[i++]=(char)0xEF; dst[i++]=(char)0xBF; dst[i++]=(char)0xBD; }
            p++;
            continue;
        }
        if (slen == 0) {  /* stray continuation / 0xC0 / 0xC1 / 0xF5+ */
            if (i + 4 < n) { dst[i++]=(char)0xEF; dst[i++]=(char)0xBF; dst[i++]=(char)0xBD; }
            p++;
            continue;
        }
        p++;  /* ASCII */
        if (c == '"') { dst[i++]='\\'; dst[i++]='"'; }
        else if (c == '\\') { dst[i++]='\\'; dst[i++]='\\'; }
        else if (c == '\n') { dst[i++]='\\'; dst[i++]='n'; }
        else if (c == '\r') { dst[i++]='\\'; dst[i++]='r'; }
        else if (c == '\t') { dst[i++]='\\'; dst[i++]='t'; }
        else dst[i++] = (char)c;
    }
    dst[i] = '\0';
}

/* Account context for event emission. In the single-threaded event loop we
 * set this before handling each account's I/O so every emitted event carries
 * the originating account id + alias, letting the Luau layer route it. */
static const Config *g_emit_account = NULL;

static void emit_account_prefix(void) {
    if (g_emit_account && g_emit_account->id[0]) {
        char eid[256], ealias[256];
        json_escape(g_emit_account->id, eid, sizeof(eid));
        json_escape(g_emit_account->alias, ealias, sizeof(ealias));
        printf(",\"account\":\"%s\",\"alias\":\"%s\"", eid, ealias);
    }
}

static void emit(const char *type, const char *field, const char *value) {
    /* mail_list items can be tens of KB (40 headers); escape into a buffer
     * sized to the payload instead of a fixed 2KB one that would truncate. */
    char esc_small[2048];
    char *esc = esc_small;
    size_t need = value ? strlen(value) * 6 + 1 : 0;  /* worst case: every byte escaped */
    if (need > sizeof(esc_small)) esc = malloc(need);
    if (value) json_escape(value, esc, need > sizeof(esc_small) ? need : sizeof(esc_small));
    printf("{\"type\":\"%s\"", type);
    emit_account_prefix();
    if (field && value)
        printf(",\"%s\":\"%s\"", field, esc);
    printf("}\n");
    fflush(stdout);
    if (esc != esc_small) free(esc);
}

static void emit_count(const char *type, int count) {
    printf("{\"type\":\"%s\"", type);
    emit_account_prefix();
    printf(",\"count\":%d}\n", count);
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* TLS connection + buffered line reader                               */
/* ------------------------------------------------------------------ */

typedef struct {
    int fd;
    SSL *ssl;
    char rbuf[16384];
    int rlen;
    int rpos;
} Conn;

static SSL_CTX *g_ctx = NULL;
static SSL_CTX *g_ctx_insecure = NULL;

static void tls_init(void) {
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    g_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(g_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_default_verify_paths(g_ctx);
    /* Context for users with self-signed / internal mail servers. */
    g_ctx_insecure = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(g_ctx_insecure, SSL_VERIFY_NONE, NULL);
}

static SSL_CTX *ctx_for(int insecure) {
    return insecure ? g_ctx_insecure : g_ctx;
}

/* Non-blocking TCP connect with a deadline, so an unreachable host fails
 * fast instead of blocking the whole daemon (and freezing the UI on
 * "connecting") for the kernel's ~2min SYN retry. */
static int tcp_connect_deadline(int fd, const struct sockaddr *addr,
                                socklen_t addrlen, int deadline_ms) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    int rc = connect(fd, addr, addrlen);
    if (rc == 0) { fcntl(fd, F_SETFL, fl); return 0; }
    if (errno != EINPROGRESS && errno != EAGAIN) { fcntl(fd, F_SETFL, fl); return -1; }

    for (;;) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long now_ms = now.tv_sec * 1000L + now.tv_nsec / 1000000L;
        int remain = deadline_ms - (int)now_ms;
        if (remain <= 0) { fcntl(fd, F_SETFL, fl); errno = ETIMEDOUT; return -1; }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, remain);
        if (pr < 0) { if (errno == EINTR) continue; fcntl(fd, F_SETFL, fl); return -1; }
        if (pr == 0) { fcntl(fd, F_SETFL, fl); errno = ETIMEDOUT; return -1; }
        int soerr = 0;
        socklen_t slen = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0 || soerr != 0) {
            fcntl(fd, F_SETFL, fl);
            errno = soerr ? soerr : ECONNREFUSED;
            return -1;
        }
        fcntl(fd, F_SETFL, fl);
        return 0;
    }
}

/* Non-blocking TLS handshake bounded by the same absolute deadline. */
static int ssl_connect_deadline(SSL *ssl, int fd, int deadline_ms) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    for (;;) {
        int rc = SSL_connect(ssl);
        if (rc == 1) break;
        int err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            ERR_clear_error(); fcntl(fd, F_SETFL, fl); return -1;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long now_ms = now.tv_sec * 1000L + now.tv_nsec / 1000000L;
        int remain = deadline_ms - (int)now_ms;
        if (remain <= 0) { ERR_clear_error(); fcntl(fd, F_SETFL, fl); errno = ETIMEDOUT; return -1; }
        struct pollfd pfd = { .fd = fd,
            .events = (err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, remain);
        if (pr <= 0) { ERR_clear_error(); fcntl(fd, F_SETFL, fl); errno = ETIMEDOUT; return -1; }
    }
    fcntl(fd, F_SETFL, fl);
    return 0;
}

static int tls_connect_ex(Conn *c, const char *host, int port, int insecure) {
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return -1;

    /* Try every resolved address, IPv4 first. Many ISPs return unreachable
     * IPv6 addresses ahead of working IPv4 ones; a dead IPv6 address with a
     * long timeout can consume the whole budget before IPv4 is ever tried.
     * So: two passes (IPv4 then IPv6), each address gets a short deadline.
     * Successful TCP connects in practice take <100ms, so 3s is generous. */
    int connected = 0;
    for (int pass = 0; pass < 2 && !connected; pass++) {
        int want_family = pass == 0 ? AF_INET : AF_INET6;
        int per_timeout = pass == 0 ? 3000 : 2000;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            if (ai->ai_family != want_family) continue;
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            long now_ms = now.tv_sec * 1000L + now.tv_nsec / 1000000L;
            int per_deadline = (int)now_ms + per_timeout;
            int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) continue;
            if (tcp_connect_deadline(fd, ai->ai_addr, ai->ai_addrlen, per_deadline) == 0) {
                c->fd = fd;
                connected = 1;
                break;
            }
            close(fd);
        }
    }
    freeaddrinfo(res);
    if (!connected) return -1;

    /* TLS handshake gets a fresh bounded budget from the point of connection. */
    struct timespec hs;
    clock_gettime(CLOCK_MONOTONIC, &hs);
    int hs_deadline = (int)(hs.tv_sec * 1000L + hs.tv_nsec / 1000000L) + 10000;
    c->ssl = SSL_new(ctx_for(insecure));
    if (!c->ssl) { close(c->fd); c->fd = -1; return -1; }
    SSL_set_tlsext_host_name(c->ssl, host);
    if (!insecure) maild_set_host(c->ssl, host);
    SSL_set_fd(c->ssl, c->fd);
    if (ssl_connect_deadline(c->ssl, c->fd, hs_deadline) != 0) {
        ERR_clear_error();
        SSL_free(c->ssl); c->ssl = NULL; close(c->fd); c->fd = -1; return -1;
    }
    return 0;
}

static void tls_close(Conn *c) {
    if (c->ssl) { SSL_shutdown(c->ssl); SSL_free(c->ssl); c->ssl = NULL; }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
    c->rlen = c->rpos = 0;
}

static int tls_write(Conn *c, const char *data) {
    size_t len = strlen(data), off = 0;
    while (off < len) {
        int n = SSL_write(c->ssl, data + off, (int)(len - off));
        if (n <= 0) { ERR_clear_error(); return -1; }
        off += (size_t)n;
    }
    return 0;
}

/* Pull more bytes from TLS into the read buffer. Returns >0 bytes read,
 * 0 on timeout/no data, -1 on error/EOF. */
static int tls_fill(Conn *c, int timeout_ms) {
    /* OpenSSL may already hold decrypted bytes in its own buffer while the
     * underlying fd shows no POLLIN. Drain those first, otherwise we stall. */
    if (SSL_pending(c->ssl) > 0) timeout_ms = 0;
    if (timeout_ms > 0) {
        struct pollfd p = { c->fd, POLLIN, 0 };
        int pr = poll(&p, 1, timeout_ms);
        if (pr <= 0) return pr;
    }
    if (c->rpos > 0) {
        memmove(c->rbuf, c->rbuf + c->rpos, c->rlen - c->rpos);
        c->rlen -= c->rpos;
        c->rpos = 0;
    }
    int room = (int)sizeof(c->rbuf) - c->rlen;
    if (room <= 0) return -1;
    int n = SSL_read(c->ssl, c->rbuf + c->rlen, room);
    if (n > 0) { c->rlen += n; return n; }
    ERR_clear_error();
    return -1;
}

/* Return a malloc'd CRLF/LF-terminated line from the buffer, reading more
 * with the given timeout when needed. NULL on timeout/error. */
static char *tls_readline(Conn *c, int timeout_ms) {
    int waited = 0;
    while (1) {
        for (int i = c->rpos; i < c->rlen; i++) {
            if (c->rbuf[i] == '\n') {
                int end = i;
                if (end > c->rpos && c->rbuf[end-1] == '\r') end--;
                int len = end - c->rpos;
                char *s = malloc((size_t)len + 1);
                if (!s) return NULL;
                memcpy(s, c->rbuf + c->rpos, (size_t)len);
                s[len] = '\0';
                c->rpos = i + 1;
                return s;
            }
        }
        int step = timeout_ms > 0 ? (timeout_ms > 500 ? 500 : timeout_ms) : 0;
        int r = tls_fill(c, step);
        if (r < 0) return NULL;
        if (r == 0) {
            if (timeout_ms <= 0) return NULL;
            waited += step;
            if (waited >= timeout_ms) return NULL;
        } else {
            waited = 0;
        }
    }
}

/* Read the buffered bytes already available (no blocking) as one line. */
static char *tls_readline_noblock(Conn *c) {
    return tls_readline(c, 0);
}

/* Read until a tagged completion line (tag + space). */
static char *imap_read_until_tag(Conn *c, const char *tag, int timeout_ms) {
    size_t cap = 8192, len = 0;
    char *all = malloc(cap);
    if (!all) return NULL;
    if (all) all[0] = '\0';
    size_t tlen = strlen(tag);
    while (1) {
        char *line = tls_readline(c, timeout_ms);
        if (!line) { free(all); return NULL; }
        size_t ll = strlen(line);
        if (len + ll + 2 >= cap) {
            while (len + ll + 2 >= cap) cap *= 2;
            char *nb = realloc(all, cap);
            if (!nb) { free(line); free(all); return NULL; }
            all = nb;
        }
        memcpy(all + len, line, ll);
        len += ll;
        all[len++] = '\n';
        all[len] = '\0';
        int done = (tlen == 0) ? 0 :
                   (strncmp(line, tag, tlen) == 0 && (line[tlen] == ' ' || line[tlen] == '\0'));
        free(line);
        if (done) return all;
    }
}

/* Growable JSON string buffer. */
typedef struct { char *p; size_t len, cap; } StrBuf;
static void sb_init(StrBuf *b) { b->cap = 8192; b->len = 0; b->p = malloc(b->cap); }
static void sb_add(StrBuf *b, const char *fmt, ...) {
    if (!b->p) return;
    va_list ap;
    va_start(ap, fmt);
    int need = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (need < 0) return;
    if ((size_t)need >= b->cap - b->len) {
        while ((size_t)need >= b->cap - b->len) b->cap *= 2;
        b->p = realloc(b->p, b->cap);
        if (!b->p) return;
        va_start(ap, fmt);
        vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
        va_end(ap);
    }
    b->len += (size_t)need;
}

/* Append one byte to a StrBuf (no printf overhead; keeps NUL terminated). */
static void sb_putc(StrBuf *b, char c) {
    if (!b || !b->p) return;
    if (b->len + 2 > b->cap) {
        size_t nc = b->cap ? b->cap : 8192;
        while (b->len + 2 > nc) nc *= 2;
        char *np = realloc(b->p, nc);
        if (!np) return;
        b->p = np; b->cap = nc;
    }
    b->p[b->len++] = c;
    b->p[b->len] = '\0';
}

/* Dynamic variant of json_get_str() for large values (message bodies). */
static char *json_get_str_alloc(const char *json, const char *key, size_t *outlen) {
    if (outlen) *outlen = 0;
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    size_t nlen = strlen(needle);
    const char *p = json;
    for (;;) {
        p = strstr(p, needle);
        if (!p) return NULL;
        const char *colon = p + nlen;
        while (*colon == ' ' || *colon == '\t' || *colon == '\n' || *colon == '\r') colon++;
        if (*colon == ':') { p = colon; break; }
        p += nlen;
    }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return NULL;
    p++;
    StrBuf b;
    sb_init(&b);
    if (!b.p) return NULL;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
            case 'n': sb_putc(&b, '\n'); break;
            case 't': sb_putc(&b, '\t'); break;
            case 'r': sb_putc(&b, '\r'); break;
            case 'b': sb_putc(&b, '\b'); break;
            case 'f': sb_putc(&b, '\f'); break;
            case 'u': {
                /* Basic BMP \uXXXX -> UTF-8 (surrogate pairs are rare here). */
                unsigned cp = 0;
                int ok = 1;
                for (int k = 1; k <= 4; k++) {
                    unsigned char h = (unsigned char)p[k];
                    if (!isxdigit(h)) { ok = 0; break; }
                    cp = (cp << 4) | (unsigned)(h <= '9' ? h - '0' : (tolower(h) - 'a' + 10));
                }
                if (ok) {
                    if (cp < 0x80) sb_putc(&b, (char)cp);
                    else if (cp < 0x800) {
                        sb_putc(&b, (char)(0xC0 | (cp >> 6)));
                        sb_putc(&b, (char)(0x80 | (cp & 0x3F)));
                    } else {
                        sb_putc(&b, (char)(0xE0 | (cp >> 12)));
                        sb_putc(&b, (char)(0x80 | ((cp >> 6) & 0x3F)));
                        sb_putc(&b, (char)(0x80 | (cp & 0x3F)));
                    }
                    p += 4;
                } else {
                    sb_putc(&b, 'u');
                }
                break;
            }
            default: sb_putc(&b, *p); break;
            }
            p++;
        } else {
            sb_putc(&b, *p++);
        }
    }
    if (outlen) *outlen = b.len;
    return b.p;
}

/* Parse a JSON string array (e.g. "attachments": ["/a", "/b"]). */
static int json_get_str_array(const char *json, const char *key,
                              char out[][1024], int maxn) {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    size_t nlen = strlen(needle);
    const char *p = json;
    for (;;) {
        p = strstr(p, needle);
        if (!p) return 0;
        const char *colon = p + nlen;
        while (*colon == ' ' || *colon == '\t' || *colon == '\n' || *colon == '\r') colon++;
        if (*colon == ':') { p = colon + 1; break; }
        p += nlen;
    }
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '[') return 0;
    p++;
    int count = 0;
    while (*p && count < maxn) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',') p++;
        if (*p != '"') break;
        p++;
        size_t oi = 0;
        while (*p && *p != '"') {
            if (*p == '\\' && p[1]) {
                p++;
                char c = *p;
                if (c == 'n') c = '\n';
                else if (c == 't') c = '\t';
                else if (c == 'r') c = '\r';
                if (oi + 1 < 1024) out[count][oi++] = c;
                p++;
            } else {
                if (oi + 1 < 1024) out[count][oi++] = *p;
                p++;
            }
        }
        out[count][oi] = '\0';
        if (*p == '"') p++;
        if (oi > 0) count++;
    }
    return count;
}

/* ------------------------------------------------------------------ */
/* Base64                                                              */
/* ------------------------------------------------------------------ */

static const char b64tab[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_encode(const char *in) {
    size_t n = strlen(in);
    size_t outlen = ((n + 2) / 3) * 4 + 1;
    char *out = malloc(outlen);
    if (!out) return NULL;
    size_t i = 0, j = 0;
    while (i + 2 < n) {
        unsigned v = ((unsigned char)in[i]<<16) | ((unsigned char)in[i+1]<<8) | (unsigned char)in[i+2];
        out[j++]=b64tab[(v>>18)&63]; out[j++]=b64tab[(v>>12)&63];
        out[j++]=b64tab[(v>>6)&63];  out[j++]=b64tab[v&63];
        i += 3;
    }
    if (n - i == 1) {
        unsigned v = (unsigned char)in[i]<<16;
        out[j++]=b64tab[(v>>18)&63]; out[j++]=b64tab[(v>>12)&63]; out[j++]='='; out[j++]='=';
    } else if (n - i == 2) {
        unsigned v = ((unsigned char)in[i]<<16) | ((unsigned char)in[i+1]<<8);
        out[j++]=b64tab[(v>>18)&63]; out[j++]=b64tab[(v>>12)&63]; out[j++]=b64tab[(v>>6)&63]; out[j++]='=';
    }
    out[j] = '\0';
    return out;
}

/* ------------------------------------------------------------------ */
/* SMTP send (text + optional multipart/mixed base64 attachments)      */
/* ------------------------------------------------------------------ */

#define SMTP_MAX_ATTACH 10
#define SMTP_MAX_ATTACH_BYTES (10 * 1024 * 1024)
#define SMTP_MAX_TOTAL_BYTES  (20 * 1024 * 1024)

static int conn_write_bin(Conn *c, const void *data, size_t len) {
    const char *p = (const char *)data;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off > 60000 ? 60000 : len - off;
        int n = SSL_write(c->ssl, p + off, (int)chunk);
        if (n <= 0) { ERR_clear_error(); return -1; }
        off += (size_t)n;
    }
    return 0;
}

/* Stream body converting every line ending to CRLF and dot-stuffing lines
 * that start with '.'. Each source line is written with a trailing CRLF. */
static int smtp_write_body_crlf(Conn *c, const char *body) {
    const char *p = body ? body : "";
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0 && p[len - 1] == '\r') len--;
        if (len > 0 && p[0] == '.') {
            if (conn_write_bin(c, ".", 1) != 0) return -1;
        }
        if (len > 0 && conn_write_bin(c, p, len) != 0) return -1;
        if (conn_write_bin(c, "\r\n", 2) != 0) return -1;
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

/* Base64 encode binary data into `out` (size >= ((n+2)/3)*4). No NUL. */
static void b64_encode_raw(const unsigned char *in, size_t n, char *out) {
    size_t i = 0, j = 0;
    while (i + 2 < n) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8) | in[i + 2];
        out[j++] = b64tab[(v >> 18) & 63];
        out[j++] = b64tab[(v >> 12) & 63];
        out[j++] = b64tab[(v >> 6) & 63];
        out[j++] = b64tab[v & 63];
        i += 3;
    }
    if (n - i == 1) {
        unsigned v = (unsigned)in[i] << 16;
        out[j++] = b64tab[(v >> 18) & 63];
        out[j++] = b64tab[(v >> 12) & 63];
        out[j++] = '=';
        out[j++] = '=';
    } else if (n - i == 2) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8);
        out[j++] = b64tab[(v >> 18) & 63];
        out[j++] = b64tab[(v >> 12) & 63];
        out[j++] = b64tab[(v >> 6) & 63];
        out[j++] = '=';
    }
}

static const char *smtp_mime_by_ext(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (!strcasecmp(dot, ".pdf")) return "application/pdf";
    if (!strcasecmp(dot, ".zip")) return "application/zip";
    if (!strcasecmp(dot, ".jpg") || !strcasecmp(dot, ".jpeg")) return "image/jpeg";
    if (!strcasecmp(dot, ".png")) return "image/png";
    if (!strcasecmp(dot, ".gif")) return "image/gif";
    if (!strcasecmp(dot, ".webp")) return "image/webp";
    if (!strcasecmp(dot, ".txt") || !strcasecmp(dot, ".log")) return "text/plain";
    if (!strcasecmp(dot, ".csv")) return "text/csv";
    if (!strcasecmp(dot, ".html") || !strcasecmp(dot, ".htm")) return "text/html";
    if (!strcasecmp(dot, ".json")) return "application/json";
    if (!strcasecmp(dot, ".xml")) return "application/xml";
    if (!strcasecmp(dot, ".doc")) return "application/msword";
    if (!strcasecmp(dot, ".docx")) return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    if (!strcasecmp(dot, ".xls")) return "application/vnd.ms-excel";
    if (!strcasecmp(dot, ".xlsx")) return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
    if (!strcasecmp(dot, ".ppt")) return "application/vnd.ms-powerpoint";
    if (!strcasecmp(dot, ".pptx")) return "application/vnd.openxmlformats-officedocument.presentationml.presentation";
    if (!strcasecmp(dot, ".mp3")) return "audio/mpeg";
    if (!strcasecmp(dot, ".mp4")) return "video/mp4";
    if (!strcasecmp(dot, ".md")) return "text/markdown";
    return "application/octet-stream";
}

static void rfc2231_encode(const char *in, StrBuf *out) {
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        unsigned char c = *p;
        int safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
        if (safe) sb_putc(out, (char)c);
        else {
            sb_putc(out, '%');
            sb_putc(out, hex[c >> 4]);
            sb_putc(out, hex[c & 15]);
        }
    }
}

static void ascii_filename_fallback(const char *src, char *out, size_t outsz) {
    size_t oi = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && oi + 1 < outsz; p++) {
        unsigned char c = *p;
        if (c < 32 || c >= 127 || c == '"' || c == '\\') out[oi++] = '_';
        else out[oi++] = (char)c;
    }
    out[oi] = '\0';
    if (!out[0]) snprintf(out, outsz, "attachment");
}

/* Encode a header value (e.g. Subject) as RFC 2047 UTF-8 base64 when it
 * contains non-ASCII or control bytes; pure ASCII passes through with CR/LF
 * flattened to spaces (prevents header injection). Chunks are split on
 * UTF-8 boundaries at <= 45 raw bytes and emitted as adjacent encoded-words
 * on one line, so no header folding is needed. */
static void rfc2047_encode_header(const char *in, StrBuf *out) {
    if (!in) return;
    int need = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        if (*p >= 0x80 || *p < 0x20 || *p == 0x7f) { need = 1; break; }
    }
    if (!need) {
        for (const char *p = in; *p; p++)
            sb_putc(out, (*p == '\r' || *p == '\n') ? ' ' : *p);
        return;
    }
    size_t n = strlen(in);
    size_t i = 0;
    int first = 1;
    while (i < n) {
        size_t end = i + 45;
        if (end > n) end = n;
        while (end > i && end < n && ((unsigned char)in[end] & 0xC0) == 0x80) end--;
        if (end == i) end = (i + 1 < n) ? i + 1 : n;
        char chunk[64];
        size_t clen = 0;
        for (size_t k = i; k < end; k++) {
            unsigned char c = (unsigned char)in[k];
            if (c == '\r' || c == '\n') c = ' ';
            chunk[clen++] = (char)c;
        }
        chunk[clen] = '\0';
        char *enc = b64_encode(chunk);
        if (!first) sb_putc(out, ' ');
        first = 0;
        sb_add(out, "=?UTF-8?B?%s?=", enc ? enc : "");
        free(enc);
        i = end;
    }
}

typedef struct {
    char path[1024];
    char name[512];
    char ascii[512];
    char mime[128];
    off_t size;
} SmtpAttach;

static int smtp_prepare_attachments(char paths[][1024], int nattach, SmtpAttach *atts) {
    if (nattach < 0 || nattach > SMTP_MAX_ATTACH) return -1;
    off_t total = 0;
    for (int i = 0; i < nattach; i++) {
        struct stat st;
        if (stat(paths[i], &st) != 0 || !S_ISREG(st.st_mode)) return -2 - i;
        if (st.st_size > SMTP_MAX_ATTACH_BYTES) return -20 - i;
        total += st.st_size;
        if (total > SMTP_MAX_TOTAL_BYTES) return -40;
        snprintf(atts[i].path, sizeof(atts[i].path), "%.1023s", paths[i]);
        const char *base = strrchr(paths[i], '/');
        base = base ? base + 1 : paths[i];
        snprintf(atts[i].name, sizeof(atts[i].name), "%.511s", base);
        for (char *q = atts[i].name; *q; q++) {
            if ((unsigned char)*q < 32) *q = '_';
        }
        ascii_filename_fallback(atts[i].name, atts[i].ascii, sizeof(atts[i].ascii));
        snprintf(atts[i].mime, sizeof(atts[i].mime), "%s", smtp_mime_by_ext(atts[i].name));
        atts[i].size = st.st_size;
    }
    return 0;
}

static int smtp_send(const Config *cfg, const char *to, const char *subject,
                     const char *body, char paths[][1024], int nattach) {
    SmtpAttach *atts = NULL;
    if (nattach > 0) {
        atts = calloc((size_t)nattach, sizeof(SmtpAttach));
        if (!atts) return -1;
        if (smtp_prepare_attachments(paths, nattach, atts) != 0) {
            free(atts);
            return -1;
        }
    }
    Conn c;
    if (tls_connect_ex(&c, cfg->smtp_host, cfg->smtp_port, cfg->insecure_tls) != 0) {
        free(atts);
        return -1;
    }
    int rc = -1;
    char cmd[2048];
    char *l = NULL;
    snprintf(cmd, sizeof(cmd), "EHLO %s\r\n", cfg->smtp_host[0] ? cfg->smtp_host : "localhost");
    if (tls_write(&c, cmd) != 0) goto done;
    while ((l = tls_readline(&c, 10000)) != NULL) {
        int last = (strncmp(l, "250 ", 4) == 0);
        free(l);
        if (last) break;
    }

    if (cfg->smtp_port == 587) {
        if (tls_write(&c, "STARTTLS\r\n") != 0) goto done;
        l = tls_readline(&c, 10000); free(l);
        SSL_free(c.ssl);
        c.ssl = SSL_new(ctx_for(cfg->insecure_tls));
        if (!cfg->insecure_tls) maild_set_host(c.ssl, cfg->smtp_host);
        SSL_set_fd(c.ssl, c.fd);
        if (SSL_connect(c.ssl) != 1) { ERR_clear_error(); goto done; }
        c.rlen = c.rpos = 0;
        snprintf(cmd, sizeof(cmd), "EHLO %s\r\n", cfg->smtp_host[0] ? cfg->smtp_host : "localhost");
        if (tls_write(&c, cmd) != 0) goto done;
        while ((l = tls_readline(&c, 10000)) != NULL) {
            int last = (strncmp(l, "250 ", 4) == 0);
            free(l);
            if (last) break;
        }
    }

    const char *user = cfg->smtp_user[0] ? cfg->smtp_user : cfg->email;
    int auth_ok = 0;
    if (strcmp(cfg->auth_mode, "oauth2") == 0) {
        char *token = oauth2_access_token(cfg->tenant_id, cfg->client_id,
                                          cfg->oauth_scope, cfg->token_cache);
        if (!token) goto done;
        char *xo = oauth2_xoauth2_string(user, token);
        free(token);
        if (!xo) goto done;
        if (tls_write(&c, "AUTH XOAUTH2\r\n") != 0) { free(xo); goto done; }
        l = tls_readline(&c, 10000); free(l);   /* 334 */
        if (xo[0]) {
            snprintf(cmd, sizeof(cmd), "%s\r\n", xo);
            if (tls_write(&c, cmd) != 0) { free(xo); goto done; }
        }
        free(xo);
        l = tls_readline(&c, 15000);
        auth_ok = l && strncmp(l, "235", 3) == 0;
        free(l);
    } else {
        char *u = b64_encode(user);
        char *pw = b64_encode(cfg->password);
        tls_write(&c, "AUTH LOGIN\r\n"); l = tls_readline(&c, 10000); free(l);
        snprintf(cmd, sizeof(cmd), "%s\r\n", u ? u : ""); tls_write(&c, cmd); free(u);
        l = tls_readline(&c, 10000); free(l);
        snprintf(cmd, sizeof(cmd), "%s\r\n", pw ? pw : ""); tls_write(&c, cmd); free(pw);
        l = tls_readline(&c, 10000);
        auth_ok = l && strncmp(l, "235", 3) == 0;
        free(l);
    }
    if (!auth_ok) goto done;

    snprintf(cmd, sizeof(cmd), "MAIL FROM:<%s>\r\n", cfg->email); tls_write(&c, cmd);
    l = tls_readline(&c, 10000); free(l);
    snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>\r\n", to); tls_write(&c, cmd);
    l = tls_readline(&c, 10000); free(l);
    if (tls_write(&c, "DATA\r\n") != 0) goto done;
    l = tls_readline(&c, 10000);
    if (!l || l[0] != '3') { free(l); goto done; }
    free(l);

    char boundary[80];
    if (nattach > 0)
        snprintf(boundary, sizeof(boundary), "----=_EmailBird_%ld_%d",
                 (long)time(NULL), (int)(getpid() % 10000));

    StrBuf hdr;
    sb_init(&hdr);
    if (!hdr.p) goto done;
    sb_add(&hdr, "From: %s\r\nTo: %s\r\nSubject: ", cfg->email, to);
    rfc2047_encode_header(subject, &hdr);
    sb_add(&hdr, "\r\nMIME-Version: 1.0\r\n");
    if (nattach == 0) {
        sb_add(&hdr, "Content-Type: text/plain; charset=utf-8\r\n"
                     "Content-Transfer-Encoding: 8bit\r\n\r\n");
    } else {
        sb_add(&hdr, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n"
                     "--%s\r\n"
                     "Content-Type: text/plain; charset=utf-8\r\n"
                     "Content-Transfer-Encoding: 8bit\r\n\r\n",
               boundary, boundary);
    }
    int wr = conn_write_bin(&c, hdr.p, hdr.len);
    free(hdr.p);
    if (wr != 0) goto done;
    if (smtp_write_body_crlf(&c, body ? body : "") != 0) goto done;

    for (int i = 0; i < nattach; i++) {
        FILE *f = fopen(atts[i].path, "rb");
        if (!f) goto done;
        StrBuf h;
        sb_init(&h);
        if (!h.p) { fclose(f); goto done; }
        sb_add(&h, "--%s\r\nContent-Type: %s; name=\"%s\"\r\n"
                   "Content-Transfer-Encoding: base64\r\n"
                   "Content-Disposition: attachment; filename=\"%s\"; filename*=UTF-8''",
               boundary, atts[i].mime, atts[i].ascii, atts[i].ascii);
        rfc2231_encode(atts[i].name, &h);
        sb_add(&h, "\r\n\r\n");
        wr = conn_write_bin(&c, h.p, h.len);
        free(h.p);
        if (wr != 0) { fclose(f); goto done; }
        unsigned char inbuf[57 * 64];   /* 3648 bytes, multiple of 3 */
        char enc[76 * 64 + 4];
        int failed = 0;
        size_t n;
        while ((n = fread(inbuf, 1, sizeof(inbuf), f)) > 0) {
            b64_encode_raw(inbuf, n, enc);
            size_t elen = ((n + 2) / 3) * 4;
            size_t off = 0;
            while (off < elen) {
                size_t chunk = elen - off > 76 ? 76 : elen - off;
                if (conn_write_bin(&c, enc + off, chunk) != 0 ||
                    conn_write_bin(&c, "\r\n", 2) != 0) { failed = 1; break; }
                off += chunk;
            }
            if (failed) break;
        }
        int rd_err = ferror(f);
        fclose(f);
        if (failed || rd_err) goto done;
    }
    if (nattach > 0) {
        char endb[128];
        snprintf(endb, sizeof(endb), "--%s--\r\n", boundary);
        if (conn_write_bin(&c, endb, strlen(endb)) != 0) goto done;
    }
    if (conn_write_bin(&c, ".\r\n", 3) != 0) goto done;
    l = tls_readline(&c, 15000);
    if (!l || l[0] != '2') { free(l); goto done; }
    free(l);
    tls_write(&c, "QUIT\r\n");
    rc = 0;
done:
    tls_close(&c);
    free(atts);
    return rc;
}

/* ------------------------------------------------------------------ */
/* IMAP session (state machine driven by the event loop)               */
/* ------------------------------------------------------------------ */

typedef struct {
    Conn c;
    int idle_active;
    time_t idle_started;
    int last_count;
    Config *cfg;
} ImapSession;

/* Forward decls (defined later in this file). */
static void imap_unread_count(ImapSession *s);
static int  imap_enter_idle(ImapSession *s);
static void imap_leave_idle(ImapSession *s);
static char *imap_cmd(ImapSession *s, const char *tag, const char *fmt, ...);
static char *mime_decode_header(const char *in);

/* Extract From/Subject from a FETCH BODY[HEADER.FIELDS] response.
 * RFC 5322 folded headers are unfolded: a line starting with WSP continues
 * the preceding field, so adjacent encoded-words stay adjacent and
 * mime_decode_header() can join them. `raw` is modified in place. */
static void unfold_header_fields(char *raw, char *from, size_t fcap,
                                 char *subj, size_t scap) {
    from[0] = 0; subj[0] = 0;
    char *save = NULL;
    int cur = 0;   /* 0 = none, 1 = From, 2 = Subject */
    char *ln = strtok_r(raw, "\n", &save);
    while (ln) {
        size_t ll = strlen(ln);
        while (ll > 0 && (ln[ll-1] == '\r' || ln[ll-1] == '\n')) ln[--ll] = 0;
        if (!strncmp(ln, "From:", 5)) {
            char *p = ln + 5; while (*p == ' ' || *p == '\t') p++;
            snprintf(from, fcap, "%s", p);
            cur = 1;
        } else if (!strncmp(ln, "Subject:", 8)) {
            char *p = ln + 8; while (*p == ' ' || *p == '\t') p++;
            snprintf(subj, scap, "%s", p);
            cur = 2;
        } else if (cur != 0 && ll > 0 && (ln[0] == ' ' || ln[0] == '\t')) {
            char *p = ln; while (*p == ' ' || *p == '\t') p++;
            char *dst = (cur == 1) ? from : subj;
            size_t cap = (cur == 1) ? fcap : scap;
            size_t used = strlen(dst), add = strlen(p);
            if (used + add + 1 < cap) memcpy(dst + used, p, add + 1);
        } else if (ll == 0) {
            cur = 0;   /* blank line ends the header block */
        }
        ln = strtok_r(NULL, "\n", &save);
    }
}

/* Emit new-mail event plus a best-effort header (from/subject) so Luau can
 * show a meaningful notification. Works for both IDLE (QQ) and no-IDLE (126)
 * sessions: leave IDLE before FETCH, then resume it. */
static void imap_send_newmail(ImapSession *s, int count) {
    if (count <= 0) return;

    int was_idle = s->idle_active;
    if (was_idle) imap_leave_idle(s);

    /* Standard FETCH syntax: "FETCH <n> (...)". The earlier "<n>:(+0)" form
     * is invalid and 126/Coremail rejects it with "BAD Parse command error". */
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "A9 FETCH %d (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])\r\n", count);
    char *r = imap_cmd(s, "A9", "%s", cmd);
    if (r) {
        char subj[1024] = "", from[1024] = "";
        unfold_header_fields(r, from, sizeof(from), subj, sizeof(subj));
        char *dec_from = mime_decode_header(from);
        char *dec_subj = mime_decode_header(subj);
        if (dec_subj && dec_subj[0]) emit("mail_info", "subject", dec_subj);
        if (dec_from && dec_from[0]) emit("mail_info", "from", dec_from);
        free(dec_from); free(dec_subj);
        free(r);
    }
    /* Emit new_mail LAST so service has already buffered mail_info fields
     * in pendingMailInfo when handleNewMail() consumes and clears them. */
    emit_count("new_mail", count);
    if (was_idle) imap_enter_idle(s);
}

/* Enter IDLE: send command, consume "+ idling" continuation. */
static int imap_enter_idle(ImapSession *s) {
    if (tls_write(&s->c, "A3 IDLE\r\n") != 0) return -1;
    char *l = tls_readline(&s->c, 10000);
    if (!l) return -1;
    int ok = (l[0] == '+');
    free(l);
    if (ok) { s->idle_active = 1; s->idle_started = time(NULL); }
    return ok ? 0 : -1;
}

/* Leave IDLE with DONE and drain until tagged A3. */
static void imap_leave_idle(ImapSession *s) {
    if (!s->idle_active) return;
    tls_write(&s->c, "DONE\r\n");
    char *r = imap_read_until_tag(&s->c, "A3", 10000);
    free(r);
    s->idle_active = 0;
}

/* Strict parser for untagged "* <n> EXISTS" lines. Plain
 * sscanf("* %d EXISTS") returns 1 even on "* 1 RECENT" because the trailing
 * literal mismatch happens after the conversion, which previously let RECENT
 * overwrite the real EXISTS count in baseline. Require EXISTS right after n. */
static int parse_exists_line(const char *ln, int *out) {
    int v = 0, n = 0;
    if (!ln) return 0;
    if (sscanf(ln, "* %d %n", &v, &n) != 1 || n <= 0) return 0;
    const char *p = ln + n;
    if (strncmp(p, "EXISTS", 6) != 0) return 0;
    if (p[6] != '\0' && p[6] != '\r' && p[6] != '\n' && p[6] != ' ') return 0;
    if (out) *out = v;
    return 1;
}

static int imap_login_select(ImapSession *s, const Config *cfg, int quiet) {
    s->cfg = (Config *)cfg;
    if (tls_connect_ex(&s->c, cfg->imap_host, cfg->imap_port, cfg->insecure_tls) != 0) {
        if (!quiet) emit("error", "message", "IMAP connect failed");
        return -1;
    }
    char *l = tls_readline(&s->c, 10000); free(l);

    char cmd[16384];
    char *r = NULL;
    int ok = 0;
    if (strcmp(cfg->auth_mode, "oauth2") == 0) {
        char *token = oauth2_access_token(cfg->tenant_id, cfg->client_id,
                                          cfg->oauth_scope, cfg->token_cache);
        if (!token) {
            if (!quiet) emit("error", "message", "OAuth2 token missing or expired; run oauth_login");
            tls_close(&s->c); return -1;
        }
        char *xo = oauth2_xoauth2_string(cfg->email, token);
        free(token);
        if (!xo) { tls_close(&s->c); return -1; }
        snprintf(cmd, sizeof(cmd), "A1 AUTHENTICATE XOAUTH2 %s\r\n", xo);
        free(xo);
        tls_write(&s->c, cmd);
        r = imap_read_until_tag(&s->c, "A1", 15000);
        ok = r && strncmp(r, "A1 OK", 5) == 0;
        free(r);
        if (!ok) { if (!quiet) emit("error", "message", "IMAP XOAUTH2 authentication failed"); tls_close(&s->c); return -1; }
    } else {
        snprintf(cmd, sizeof(cmd), "A1 LOGIN %s %s\r\n", cfg->email, cfg->password);
        tls_write(&s->c, cmd);
        r = imap_read_until_tag(&s->c, "A1", 10000);
        ok = r && strncmp(r, "A1 OK", 5) == 0;
        free(r);
        if (!ok) { if (!quiet) emit("error", "message", "IMAP login failed"); tls_close(&s->c); return -1; }
    }

    /* NetEase (126/163/yeah.net) rejects SELECT with "Unsafe Login" unless the
     * client identifies itself via the IMAP ID extension (RFC 2971). Sending
     * ID is harmless on servers that don't implement it (they reply BAD/NO). */
    snprintf(cmd, sizeof(cmd),
             "A2 ID (\"name\" \"EmailBird\" \"version\" \"1.0.0\" \"vendor\" \"local\")\r\n");
    tls_write(&s->c, cmd);
    r = imap_read_until_tag(&s->c, "A2", 10000);
    free(r);  /* ID failure is non-fatal; proceed to SELECT anyway */

    snprintf(cmd, sizeof(cmd), "S0 SELECT INBOX\r\n");
    tls_write(&s->c, cmd);
    r = imap_read_until_tag(&s->c, "S0", 10000);
    if (!r) { tls_close(&s->c); return -1; }
    /* SELECT may still fail (e.g. "Unsafe Login", missing folder). Detect the
     * tagged NO/BAD instead of silently treating it as an empty mailbox. */
    {
        const char *tail = strstr(r, "\nS0 ");
        if (!tail) tail = r;
        if ((tail == r && strncmp(r, "S0 ", 3) == 0) ||
            (strncmp(tail + 1, "S0 NO", 5) == 0) ||
            (strncmp(tail + 1, "S0 BAD", 6) == 0)) {
            if (!quiet) emit("error", "message", "IMAP SELECT failed");
            free(r); tls_close(&s->c); return -1;
        }
    }
    int base = 0;
    {
        /* Scan every line for "* <n> EXISTS". */
        char tmp[8192];
        snprintf(tmp, sizeof(tmp), "%s", r);
        char *save = NULL;
        char *ln = strtok_r(tmp, "\n", &save);
        while (ln) {
            int v = 0;
            if (parse_exists_line(ln, &v) && v > 0) base = v;
            ln = strtok_r(NULL, "\n", &save);
        }
    }
    free(r);
    s->last_count = base;
    emit_count("baseline", base);
    /* Publish true unseen count so the badge reflects already-unread mail
     * that arrived before startup (IDLE EXISTS-delta would miss it). */
    imap_unread_count(s);
    return 0;
}

/* Update the EXISTS high-water mark. Returns 1 only when the count grew
 * (a genuinely new arrival). A decrease rebases the mark so later arrivals
 * are not swallowed by a stale peak after external deletions. */
static int imap_note_exists(ImapSession *s, int m) {
    if (m > s->last_count) {
        s->last_count = m;
        return 1;
    }
    if (m < s->last_count) s->last_count = m;
    return 0;
}

/* Process one untagged line seen while IDLE. */
static void imap_on_idle_line(ImapSession *s, const char *line) {
    int m = 0;
    if (!parse_exists_line(line, &m)) return;
    if (imap_note_exists(s, m)) imap_send_newmail(s, m);
}

/* ------------------------------------------------------------------ */
/* IMAP one-shot commands (executed with IDLE suspended)               */
/* ------------------------------------------------------------------ */

/* Read IMAP response into a heap buffer with a given tag. */
static char *imap_cmd(ImapSession *s, const char *tag, const char *fmt, ...) {
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    if (tls_write(&s->c, cmd) != 0) return NULL;
    return imap_read_until_tag(&s->c, tag, 15000);
}

/* Emit the authoritative number of unseen (\Unseen) messages in INBOX.
 * Unlike IMAP IDLE's EXISTS-delta (which only fires for mail arriving while
 * connected), SEARCH UNSEEN reflects the true unread state even for mail that
 * arrived before the daemon started or after a reload re-baselined the folder.
 * Emitted with the account prefix via emit_count(). */
static void imap_unread_count(ImapSession *s) {
    char *r = imap_cmd(s, "U1", "U1 SEARCH UNSEEN\r\n");
    int n = 0;
    if (r) {
        /* Response: "* SEARCH 3 7 12\r\nU1 OK SEARCH completed". Count tokens. */
        char *p = strstr(r, "* SEARCH");
        if (p) {
            p += strlen("* SEARCH");
            while (*p) {
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
                if (*p >= '0' && *p <= '9') {
                    n++;
                    while (*p >= '0' && *p <= '9') p++;
                } else {
                    break;
                }
            }
        }
        free(r);
    }
    emit_count("unread_count", n);
}

/* RFC 3501 section 9: date-text = date-day "-" date-month "-" date-year,
 * date-month = "Jan"/"Feb"/...  Build the date N days ago (local time). */
static void rfc3501_date(int days_ago, char *buf, size_t cap) {
    static const char *mon[12] = { "Jan","Feb","Mar","Apr","May","Jun",
                                   "Jul","Aug","Sep","Oct","Nov","Dec" };
    time_t t = time(NULL) - (time_t)days_ago * 86400;
    struct tm tm;
    localtime_r(&t, &tm);
    snprintf(buf, cap, "%d-%s-%04d", tm.tm_mday, mon[tm.tm_mon], tm.tm_year + 1900);
}

/* Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
 * civil-from-days inverse). Independent of the host timezone, so we can
 * compute a true UTC epoch from a parsed date without timegm()/mktime(). */
static long long civil_days_from_epoch(int y, int m, int d) {
    y -= (m <= 2);
    long long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long long)doe - 719468;
}

/* Parse an RFC 2822 Date header into epoch seconds (UTC).
 * Handles "DD Mon YYYY HH:MM:SS ±HHMM" including the timezone offset;
 * returns 0 if unparseable. Used for newest-first sorting.  The old version
 * only read day/month/year and called mktime(), which (a) zeroed the time so
 * same-day mails sorted arbitrarily and (b) ignored ±HHMM, so mails from
 * other time zones were off by hours. */
static time_t parse_header_date(const char *s) {
    if (!s) return 0;
    static const char *mon[12] = { "Jan","Feb","Mar","Apr","May","Jun",
                                   "Jul","Aug","Sep","Oct","Nov","Dec" };
    /* Find "DD Mon YYYY HH:MM:SS TZ" anywhere (after optional weekday). */
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) continue;
        int day = atoi(p);
        if (day < 1 || day > 31) continue;
        const char *q = p;
        while (isdigit((unsigned char)*q)) q++;
        if (*q != ' ' && *q != '\t') continue;
        while (*q==' '||*q=='\t') q++;
        int m = -1;
        for (int i = 0; i < 12; i++) {
            if (strncasecmp(q, mon[i], 3) == 0) { m = i; break; }
        }
        if (m < 0) continue;
        q += 3;
        while (*q==' '||*q=='\t') q++;
        if (!isdigit((unsigned char)*q)) continue;
        int year = atoi(q);
        if (year < 1970 || year > 2200) continue;
        while (isdigit((unsigned char)*q)) q++;

        /* Optional HH:MM:SS. */
        int hh = 0, mi = 0, ss = 0;
        while (*q==' '||*q=='\t') q++;
        if (isdigit((unsigned char)*q) && isdigit((unsigned char)*(q+1)) && *(q+2)==':') {
            hh = (q[0]-'0')*10 + (q[1]-'0');  q += 3;
            mi = (q[0]-'0')*10 + (q[1]-'0');  q += 2;
            if (*q==':') { q++; ss = (q[0]-'0')*10 + (q[1]-'0'); q += 2; }
            if (hh > 23 || mi > 59 || ss > 59) { hh = mi = ss = 0; }
        }

        /* Timezone: ±HHMM (or ±HH:MM). RFC 2822 military/named zones are
         * rare in practice; absent TZ we fall back to local mktime(). */
        long tz_off = 0;              /* seconds EAST of UTC */
        int have_tz = 0;
        while (*q==' '||*q=='\t') q++;
        if (*q=='+' || *q=='-') {
            int sign = (*q=='+') ? 1 : -1; q++;
            int th = (isdigit((unsigned char)q[0]) ? (q[0]-'0')*10 : 0)
                   + (isdigit((unsigned char)q[1]) ? (q[1]-'0') : 0);
            q += 2;
            if (*q==':') q++;
            int tm_ = (isdigit((unsigned char)q[0]) ? (q[0]-'0')*10 : 0)
                    + (isdigit((unsigned char)q[1]) ? (q[1]-'0') : 0);
            if (th <= 23 && tm_ <= 59) {
                tz_off = (long)(th * 3600 + tm_ * 60) * sign;
                have_tz = 1;
            }
        }

        if (!have_tz) {
            /* 无时区：按本地挂钟时间解析（旧行为兜底）。 */
            struct tm tm;
            memset(&tm, 0, sizeof(tm));
            tm.tm_mday = day; tm.tm_mon = m; tm.tm_year = year - 1900;
            tm.tm_hour = hh; tm.tm_min = mi; tm.tm_sec = ss;
            return mktime(&tm);
        }
        /* 有时区：把挂钟时刻当作 UTC 直接换算，再减去邮件时区偏移。
         * 结果与本机时区无关，跨时区邮件排序正确。 */
        long long days = civil_days_from_epoch(year, m + 1, day);
        time_t as_utc = (time_t)(days * 86400LL + hh * 3600 + mi * 60 + ss);
        return as_utc - tz_off;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* MIME body decoding (RFC 2045/2046)                                  */
/* ------------------------------------------------------------------ */

static int b64val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Decode a base64 buffer into a NUL-terminated byte string.
 * Uses a raw byte buffer so NUL/high bytes are preserved verbatim. */
static char *b64_decode(const char *in, size_t n) {
    size_t cap = n * 3 / 4 + 8;
    char *out = malloc(cap);
    if (!out) return NULL;
    size_t olen = 0;
    int quad[4], qi = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=') break;                       /* padding: stop */
        int v = b64val(c);
        if (v < 0) continue;                       /* skip CRLF/space/invalid */
        quad[qi++] = v;
        if (qi == 4) {
            unsigned v3 = ((unsigned)quad[0] << 18) | ((unsigned)quad[1] << 12)
                        | ((unsigned)quad[2] << 6) | (unsigned)quad[3];
            out[olen++] = (char)((v3 >> 16) & 0xff);
            out[olen++] = (char)((v3 >> 8) & 0xff);
            out[olen++] = (char)(v3 & 0xff);
            qi = 0;
        }
    }
    if (qi >= 2) {                                 /* unpadded tail */
        unsigned v3 = ((unsigned)quad[0] << 18) | ((unsigned)quad[1] << 12);
        out[olen++] = (char)((v3 >> 16) & 0xff);
        if (qi == 3) {
            v3 |= ((unsigned)quad[2] << 6);
            out[olen++] = (char)((v3 >> 8) & 0xff);
        }
    }
    out[olen] = '\0';
    return out;
}

/* Decode quoted-printable: =XX -> byte, =\r\n / =\n soft line break -> nothing. */
static char *qp_decode(const char *in, size_t n) {
    StrBuf b; sb_init(&b);
    if (!b.p) return NULL;
    for (size_t i = 0; i < n; i++) {
        if (in[i] == '=') {
            if (i + 2 < n && isxdigit((unsigned char)in[i+1]) && isxdigit((unsigned char)in[i+2])) {
                char hex[3] = { in[i+1], in[i+2], 0 };
                unsigned char byte = (unsigned char)strtoul(hex, NULL, 16);
                if (b.len + 2 > b.cap) { while (b.len + 2 > b.cap) b.cap *= 2; b.p = realloc(b.p, b.cap); if (!b.p) return NULL; }
                b.p[b.len++] = (char)byte;
                i += 2;
                continue;
            }
            if (i + 1 < n && in[i+1] == '\r') {
                i += 1;
                if (i + 1 < n && in[i+1] == '\n') i += 1;  /* =\r\n soft break: drop all */
                continue;
            }
            if (i + 1 < n && in[i+1] == '\n') { i += 1; continue; } /* =\n soft break */
            /* lone '=' at line end: drop */
            continue;
        }
        if (b.len + 2 > b.cap) { while (b.len + 2 > b.cap) b.cap *= 2; b.p = realloc(b.p, b.cap); if (!b.p) return NULL; }
        b.p[b.len++] = in[i];
    }
    b.p[b.len] = '\0';
    return b.p;
}

/* Decode common HTML entities into UTF-8 bytes (in-place on a StrBuf). */
static void decode_entities(StrBuf *b) {
    if (!b || !b->p) return;
    /* Known numeric/ named entities -> UTF-8; unknown named ones left as-is. */
    struct { const char *ent; const char *utf; } map[] = {
        { "&nbsp;", " " }, { "&amp;", "&" }, { "&lt;", "<" }, { "&gt;", ">" },
        { "&quot;", "\"" }, { "&apos;", "'" }, { "&#39;", "'" }, { "&hellip;", "…" },
        { "&mdash;", "—" }, { "&ndash;", "–" }, { "&copy;", "©" }, { "&reg;", "®" },
    };
    for (size_t i = 0; i < sizeof(map)/sizeof(map[0]); i++) {
        size_t el = strlen(map[i].ent), ul = strlen(map[i].utf);
        char *p = b->p;
        while ((p = strstr(p, map[i].ent)) != NULL) {
            size_t pos = (size_t)(p - b->p);
            if (ul != el) {
                if (b->len + (ul - el) + 1 > b->cap) {
                    while (b->len + (ul - el) + 1 > b->cap) b->cap *= 2;
                    b->p = realloc(b->p, b->cap); if (!b->p) return;
                }
                memmove(b->p + pos + ul, b->p + pos + el, b->len - pos - el);
                memcpy(b->p + pos, map[i].utf, ul);
                b->len += (ul - el);
                p = b->p + pos + ul;
            } else {
                memcpy(p, map[i].utf, ul);
                p += ul;
            }
            b->p[b->len] = '\0';
        }
    }
}

static void decode_numeric_entities(StrBuf *b);  /* forward decl */

/* Break the output at an HTML block boundary. blank=1 leaves an empty line
 * (paragraph-level elements); subsequent normalize_body_text() collapses runs
 * of empty lines to at most one. */
static void html_break(StrBuf *b, int *pending_space, int blank) {
    if (!b || !b->p) return;
    *pending_space = 0;
    if (b->len == 0) return;
    if (b->p[b->len - 1] != '\n') sb_putc(b, '\n');
    if (blank) sb_putc(b, '\n');
}

/* Strip HTML tags and scripts/styles, keeping readable text.
 * Whitespace follows HTML layout rules: runs of spaces/tabs/newlines in the
 * source collapse to a single space, block elements produce line/paragraph
 * breaks, and leading/trailing spaces of every line are removed. This keeps
 * indented marketing HTML from turning into hundreds of blank lines. */
static char *html_to_text(const char *in) {
    StrBuf b; sb_init(&b);
    if (!b.p) return NULL;
    int skip = 0;   /* inside <script>/<style> */
    int pending_space = 0;
    for (const char *p = in; *p; ) {
        if (*p == '<') {
            const char *q = p + 1;
            while (*q == ' ' || *q == '\t') q++;
            int closing = (*q == '/');
            if (closing) q++;
            const char *name = q;
            while (isalpha((unsigned char)*q)) q++;
            size_t nlen = (size_t)(q - name);
            if ((nlen == 6 && strncasecmp(name, "script", 6) == 0) ||
                (nlen == 5 && strncasecmp(name, "style", 5) == 0)) {
                skip = closing ? 0 : 1;
            }
            if (!skip) {
                int is_br   = (nlen == 2 && strncasecmp(name, "br", 2) == 0);
                int is_cell = (nlen == 2 && (strncasecmp(name, "td", 2) == 0 ||
                                             strncasecmp(name, "th", 2) == 0));
                int is_para = (nlen == 1 && strncasecmp(name, "p", 1) == 0) ||
                              (nlen == 5 && strncasecmp(name, "table", 5) == 0) ||
                              (nlen == 2 && strncasecmp(name, "ul", 2) == 0) ||
                              (nlen == 2 && strncasecmp(name, "ol", 2) == 0) ||
                              (nlen == 2 && strncasecmp(name, "hr", 2) == 0) ||
                              (nlen == 2 && (name[0] | 32) == 'h' &&
                               strchr("123456", name[1]) != NULL) ||
                              (nlen == 10 && strncasecmp(name, "blockquote", 10) == 0) ||
                              (nlen == 7 && strncasecmp(name, "section", 7) == 0) ||
                              (nlen == 7 && strncasecmp(name, "article", 7) == 0) ||
                              (nlen == 6 && (strncasecmp(name, "header", 6) == 0 ||
                                             strncasecmp(name, "footer", 6) == 0)) ||
                              (nlen == 6 && strncasecmp(name, "center", 6) == 0) ||
                              (nlen == 3 && strncasecmp(name, "pre", 3) == 0);
                int is_line = (nlen == 3 && strncasecmp(name, "div", 3) == 0) ||
                              (nlen == 2 && strncasecmp(name, "tr", 2) == 0) ||
                              (nlen == 2 && strncasecmp(name, "li", 2) == 0) ||
                              (nlen == 2 && (strncasecmp(name, "dt", 2) == 0 ||
                                             strncasecmp(name, "dd", 2) == 0)) ||
                              (nlen == 7 && strncasecmp(name, "caption", 7) == 0);
                if (is_br) {
                    /* Each <br> forces a newline even if one is already pending,
                     * so <br><br> still yields a paragraph gap. */
                    pending_space = 0;
                    sb_putc(&b, '\n');
                } else if (is_para) {
                    html_break(&b, &pending_space, 1);
                } else if (is_line) {
                    html_break(&b, &pending_space, 0);
                } else if (is_cell) {
                    pending_space = 1;
                }
            }
            /* jump to '>' (respect quotes minimally) */
            const char *gt = strchr(p, '>');
            p = gt ? gt + 1 : p + 1;
            continue;
        }
        if (!skip) {
            unsigned char c = (unsigned char)*p;
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') {
                pending_space = 1;
            } else {
                if (pending_space && b.len > 0 &&
                    b.p[b.len - 1] != '\n' && b.p[b.len - 1] != ' ') {
                    sb_putc(&b, ' ');
                }
                pending_space = 0;
                sb_putc(&b, (char)c);
            }
        }
        p++;
    }
    if (b.p) b.p[b.len] = '\0';
    decode_entities(&b);
    decode_numeric_entities(&b);
    return b.p;
}

/* Decode RFC 2047 encoded-words in a header (subject/from).
 * Handles =?charset?B?...?= and =?charset?Q?...?=, including adjacent words
 * separated by whitespace. Charset is ignored: UTF-8/GBK bytes are emitted
 * verbatim; the panel renders them as UTF-8. */
/* Convert a byte string from a named charset to UTF-8 via iconv.
 * Returns a malloc'd UTF-8 string (caller frees), or a strdup of input if
 * charset is UTF-8/unknown/conversion fails. */
static char *charset_to_utf8(const char *in, const char *charset) {
    if (!in) return NULL;
    if (!charset || !*charset ||
        strcasecmp(charset, "UTF-8") == 0 || strcasecmp(charset, "UTF8") == 0 ||
        strcasecmp(charset, "US-ASCII") == 0 || strcasecmp(charset, "ASCII") == 0)
        return strdup(in);
    /* Map common aliases to names glibc iconv understands. */
    const char *from = charset;
    if (strcasecmp(charset,"GB2312")==0 || strcasecmp(charset,"GB-2312")==0 ||
        strcasecmp(charset,"GBK")==0 || strcasecmp(charset,"GB18030")==0 ||
        strcasecmp(charset,"CP936")==0) from = "GB18030";
    else if (strcasecmp(charset,"ISO-8859-1")==0 || strcasecmp(charset,"ISO8859-1")==0)
        from = "ISO-8859-1";
    iconv_t cd = iconv_open("UTF-8", from);
    if (cd == (iconv_t)-1) return strdup(in);
    size_t inlen = strlen(in);
    size_t outcap = inlen * 4 + 16;
    char *out = malloc(outcap);
    if (!out) { iconv_close(cd); return strdup(in); }
    char *ip = (char *)in, *op = out;
    size_t il = inlen, ol = outcap;
    size_t r = iconv(cd, &ip, &il, &op, &ol);
    iconv_close(cd);
    if (r == (size_t)-1) { free(out); return strdup(in); }
    *op = '\0';
    return out;
}

static char *mime_decode_header(const char *in) {
    if (!in) return NULL;
    StrBuf b; sb_init(&b);
    if (!b.p) return NULL;
    const char *p = in;
    while (*p) {
        if (*p == '=' && strncmp(p, "=?", 2) == 0) {
            const char *sep1 = strchr(p + 2, '?');          /* after charset */
            if (sep1) {
                const char *sep2 = strchr(sep1 + 1, '?');   /* after B/Q */
                if (sep2 && sep2 > sep1 + 1) {
                    char enc = sep1[1];
                    const char *end = strstr(sep2 + 1, "?=");
                    if (end) {
                        size_t n = (size_t)(end - (sep2 + 1));
                        char *dec = NULL;
                        if (enc == 'B' || enc == 'b') dec = b64_decode(sep2 + 1, n);
                        else if (enc == 'Q' || enc == 'q') dec = qp_decode(sep2 + 1, n);
                        if (dec) {
                            /* charset is between "=?" and the first '?' */
                            size_t cslen = (size_t)(sep1 - (p + 2));
                            char cs[64];
                            if (cslen > 0 && cslen < sizeof(cs)) {
                                memcpy(cs, p + 2, cslen); cs[cslen] = '\0';
                            } else cs[0] = '\0';
                            char *utf = charset_to_utf8(dec, cs);
                            free(dec);
                            if (utf) { sb_add(&b, "%s", utf); free(utf); }
                            p = end + 2;
                            /* skip one space between adjacent encoded-words */
                            if (*p == ' ' || *p == '\t') {
                                const char *nx = p;
                                while (*nx == ' ' || *nx == '\t') nx++;
                                if (strncmp(nx, "=?", 2) == 0) p = nx;
                            }
                            continue;
                        }
                    }
                }
            }
        }
        if (b.len + 2 > b.cap) { while (b.len + 2 > b.cap) b.cap *= 2; b.p = realloc(b.p, b.cap); if (!b.p) return NULL; }
        b.p[b.len++] = *p++;
    }
    b.p[b.len] = '\0';
    return b.p;
}

/* Decode numeric HTML entities (&#123; / &#x4F60;) into UTF-8 bytes,
 * appended into the buffer. Handles codepoints U+0000..U+FFFF. */
static void decode_numeric_entities(StrBuf *b) {
    if (!b || !b->p) return;
    const char *src = b->p;
    StrBuf out; sb_init(&out);
    if (!out.p) return;
    for (size_t i = 0; src[i]; ) {
        if (src[i] == '&' && src[i+1] == '#') {
            size_t j = i + 2;
            int hex = (src[j] == 'x' || src[j] == 'X');
            if (hex) j++;
            unsigned cp = 0;
            int digits = 0;
            while (isxdigit((unsigned char)src[j])) {
                cp = cp * (hex ? 16 : 10) + (hex
                    ? (isdigit((unsigned char)src[j]) ? src[j]-'0' : (src[j]|32)-'a'+10)
                    : (src[j]-'0'));
                j++; digits++;
            }
            if (digits && src[j] == ';') {
                if (cp >= 0x80 && cp <= 0x7FF) {
                    sb_add(&out, "%c%c", (char)(0xC0 | (cp >> 6)), (char)(0x80 | (cp & 0x3F)));
                } else if (cp > 0x7FF && cp <= 0xFFFF) {
                    sb_add(&out, "%c%c%c", (char)(0xE0 | (cp >> 12)),
                           (char)(0x80 | ((cp >> 6) & 0x3F)), (char)(0x80 | (cp & 0x3F)));
                } else if (cp < 0x80) {
                    sb_add(&out, "%c", (char)cp);
                }
                i = j + 1;
                continue;
            }
        }
        sb_add(&out, "%c", src[i]);
        i++;
    }
    if (out.p) out.p[out.len] = '\0';
    free(b->p);
    b->p = out.p; b->len = out.len; b->cap = out.cap;
}

/* Strip inline HTML tags embedded in a text/plain part (common in marketing
 * mail). Only a whitelist of known tag names is removed, so literal text like
 * "<https://go.jetbrains.com/...>" (a plain-text URL) is preserved verbatim. */
static char *strip_inline_html(const char *in) {
    if (!in) return NULL;
    static const char *tags[] = {
        "p", "br", "strong", "b", "i", "em", "a", "span", "div", "ul", "ol",
        "li", "table", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6",
        "html", "body", "head", "title", "font", "center", "hr", "img",
        "blockquote", "pre", "code", "small", "u", "s", "sub", "sup", NULL
    };
    StrBuf b; sb_init(&b);
    if (!b.p) return NULL;
    for (const char *p = in; *p; ) {
        if (*p == '<') {
            const char *q = p + 1;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '/') q++;                 /* closing tag */
            const char *name = q;
            while (isalpha((unsigned char)*q)) q++;
            size_t nlen = (size_t)(q - name);
            int known = 0;
            for (int t = 0; tags[t]; t++) {
                if (nlen == strlen(tags[t]) && strncasecmp(name, tags[t], nlen) == 0) {
                    known = 1; break;
                }
            }
            /* A real tag's name is followed by '>', '/', space or attribute.
             * "<https://..." has ':' after name -> not a tag -> keep as text. */
            if (known && (*q == '>' || *q == '/' || *q == ' ')) {
                /* block-level tags become a line break */
                int block = (nlen == 1 && (name[0]|32) == 'p') ||
                            (nlen == 2 && strncasecmp(name,"br",2)==0) ||
                            (nlen == 3 && strncasecmp(name,"div",3)==0);
                const char *gt = strchr(p, '>');
                p = gt ? gt + 1 : p + 1;
                if (block && (b.len == 0 || b.p[b.len-1] != '\n')) sb_add(&b, "\n");
                continue;
            }
        }
        if (b.len + 2 > b.cap) { while (b.len + 2 > b.cap) b.cap *= 2; b.p = realloc(b.p, b.cap); if (!b.p) return NULL; }
        b.p[b.len++] = *p++;
    }
    b.p[b.len] = '\0';
    decode_entities(&b);
    decode_numeric_entities(&b);
    return b.p;
}

/* Normalize extracted mail text for display:
 * - CRLF/CR -> LF
 * - trim spaces/tabs and UTF-8 NBSP at both ends of each line
 * - collapse runs of spaces/tabs/NBSP inside a line to one space
 * - collapse runs of blank lines to one and drop leading/trailing blank lines
 * Returns a malloc'd string and frees the input. */
static char *normalize_body_text(char *in) {
    if (!in) return NULL;
    StrBuf out; sb_init(&out);
    if (!out.p) { return in; }
    const char *p = in;
    int pending_blank = 0;
    int wrote_any = 0;
    while (*p) {
        const char *eol = strchr(p, '\n');
        const char *start = eol ? eol : p + strlen(p);
        const char *end = start;
        if (end > p && end[-1] == '\r') end--;
        /* trim leading whitespace (ASCII spaces/tabs, UTF-8 NBSP U+00A0) */
        const char *s = p;
        while (s < end) {
            unsigned char c = (unsigned char)*s;
            if (c == ' ' || c == '\t' || c == '\r') { s++; continue; }
            if (c == 0xC2 && s + 1 < end && (unsigned char)s[1] == 0xA0) { s += 2; continue; }
            break;
        }
        /* trim trailing whitespace */
        const char *e = end;
        while (e > s) {
            unsigned char c = (unsigned char)e[-1];
            if (c == ' ' || c == '\t' || c == '\r') { e--; continue; }
            if (e - s >= 2 && (unsigned char)e[-2] == 0xC2 &&
                (unsigned char)e[-1] == 0xA0) { e -= 2; continue; }
            break;
        }
        if (e <= s) {
            if (wrote_any) pending_blank = 1;
        } else {
            if (wrote_any) {
                sb_putc(&out, '\n');
                if (pending_blank) sb_putc(&out, '\n');
            }
            pending_blank = 0;
            int prev_space = 0;
            for (const char *q = s; q < e; ) {
                unsigned char c = (unsigned char)*q;
                if (c == ' ' || c == '\t') {
                    if (!prev_space) sb_putc(&out, ' ');
                    prev_space = 1; q++;
                } else if (c == 0xC2 && q + 1 < e && (unsigned char)q[1] == 0xA0) {
                    if (!prev_space) sb_putc(&out, ' ');
                    prev_space = 1; q += 2;
                } else {
                    sb_putc(&out, (char)c);
                    prev_space = 0; q++;
                }
            }
            wrote_any = 1;
        }
        if (!eol) break;
        p = eol + 1;
    }
    if (out.p) out.p[out.len] = '\0';
    free(in);
    return out.p;
}

/* One mail summary used for newest-first sorting. */
typedef struct {
    int uid;
    time_t date;
    char subject[1024], from[512], date_str[64];
    int unread;   /* 1 unless server FLAGS contain \Seen */
} MailSummary;
static int mail_cmp_newest(const void *a, const void *b) {
    const MailSummary *x = a, *y = b;
    if (x->date > y->date) return -1;
    if (x->date < y->date) return 1;
    return 0;
}

/* Parse an untagged "* SEARCH <n>..." response into a growing int array.
 * SEARCH reply numbers are ascending sequence numbers. */
static void parse_search_nums(const char *resp, int **seqs, int *nseq, int *seqcap) {
    if (!resp) return;
    char *copy = strdup(resp);  /* strtok_r needs a writable buffer */
    if (!copy) return;
    char *save = NULL;
    char *line = strtok_r(copy, "\n", &save);
    while (line) {
        if (!strncmp(line, "* SEARCH", 8)) {
            const char *q = line + 8;
            int v;
            while (*q) {
                while (*q==' '||*q=='\t') q++;
                if (!*q || sscanf(q, "%d", &v) != 1) break;
                if (*nseq >= *seqcap) {
                    *seqcap = *seqcap ? *seqcap * 2 : 64;
                    int *ns = realloc(*seqs, (size_t)*seqcap * sizeof(int));
                    if (!ns) { *nseq = 0; break; }
                    *seqs = ns;
                }
                (*seqs)[(*nseq)++] = v;
                while (*q && isdigit((unsigned char)*q)) q++;
            }
            break;
        }
        line = strtok_r(NULL, "\n", &save);
    }
    free(copy);
}

/* Build a JSON array of mail, newest first.
 * Time window is preferred: SEARCH SINCE <days>; when that window holds fewer
 * than max_mails, widen to SEARCH ALL so older mail fills up to the cap.
 * RFC 3501: SEARCH SINCE uses the server's internal date; its untagged
 * "* SEARCH <seq...>" response gives sequence numbers, which we FETCH. */
static void emit_mail_list(ImapSession *s, const Config *cfg) {
    char since[32];
    rfc3501_date(cfg->days, since, sizeof(since));
    int limit = cfg->max_mails > 0 ? cfg->max_mails : 40;

    /* Step 1: SEARCH SINCE <date> -> sequence numbers in the preferred range. */
    int *seqs = NULL;
    int nseq = 0, seqcap = 0;
    char *sr = imap_cmd(s, "S1", "S1 SEARCH SINCE %s\r\n", since);
    if (sr) { parse_search_nums(sr, &seqs, &nseq, &seqcap); free(sr); }

    /* Step 1b: range too sparse -> widen to the whole mailbox so older mail
     * fills the list up to the count limit. Imap SEARCH returns ascending
     * sequence numbers; the largest ones are the newest arrivals. */
    if (nseq < limit) {
        nseq = 0;  /* reuse the same buffer */
        char *ar = imap_cmd(s, "S2", "S2 SEARCH ALL\r\n");
        if (ar) { parse_search_nums(ar, &seqs, &nseq, &seqcap); free(ar); }
    }

    if (nseq == 0) {
        /* No mail at all, or SEARCH failed. Emit empty list. */
        emit("mail_list", "items", "[]");
        free(seqs);
        return;
    }

    /* Step 2: keep only the newest (largest) sequence numbers, up to limit.
     * FETCH headers only for these to keep memory/IO bounded. */
    int start = nseq > limit ? nseq - limit : 0;
    int want = nseq - start;
    StrBuf set;
    sb_init(&set);
    for (int i = start; i < nseq; i++) sb_add(&set, "%s%d", i > start ? "," : "", seqs[i]);
    char fetchcmd[4096];
    if (set.p && set.len + 128 < sizeof(fetchcmd)) {
        snprintf(fetchcmd, sizeof(fetchcmd),
                 "L1 FETCH %s (UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\n", set.p);
    } else {
        snprintf(fetchcmd, sizeof(fetchcmd),
                 "L1 FETCH 1:* (UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\n");
    }
    free(set.p);
    free(seqs);

    char *r = imap_cmd(s, "L1", "%s", fetchcmd);
    if (!r) { emit("error", "message", "list fetch failed"); return; }

    /* Step 3: parse FETCH blocks into summaries. */
    MailSummary *ms = calloc((size_t)want + 8, sizeof(MailSummary));
    int n = 0;
    if (ms) {
        MailSummary cur;
        memset(&cur, 0, sizeof(cur));
        cur.unread = 1;   /* default unseen; cleared below when \Seen present */
        int have = 0;
        char *save = NULL;
        char *line = strtok_r(r, "\n", &save);
        /* Submit the current block (call when a new block or EOF is reached). */
        #define SUBMIT_BLOCK() do { \
            if (have && cur.uid > 0 && n < want + 8) { ms[n++] = cur; } \
            memset(&cur, 0, sizeof(cur)); cur.unread = 1; have = 0; \
        } while (0)
        while (line) {
            int u = 0;
            if (sscanf(line, "* %d FETCH", &u) == 1) {
                SUBMIT_BLOCK();
                cur.uid = u;
            }
            if (strstr(line, "UID ")) {
                const char *q = strstr(line, "UID ") + 4;
                cur.uid = atoi(q);
            }
            /* Server authority: FLAGS line carries \Seen for already-read mail. */
            if (strstr(line, "FLAGS") && strstr(line, "\\Seen")) cur.unread = 0;
            if (!strncmp(line, "From:", 5)) {
                const char *q = line + 5;
                while (*q==' '||*q=='\t') q++;
                snprintf(cur.from, sizeof(cur.from), "%s", q);
                have = 1;
            } else if (!strncmp(line, "Subject:", 8)) {
                const char *q = line + 8;
                while (*q==' '||*q=='\t') q++;
                snprintf(cur.subject, sizeof(cur.subject), "%s", q);
                have = 1;
            } else if (!strncmp(line, "Date:", 5)) {
                const char *q = line + 5;
                while (*q==' '||*q=='\t') q++;
                snprintf(cur.date_str, sizeof(cur.date_str), "%s", q);
                cur.date = parse_header_date(q);
                have = 1;
            }
            line = strtok_r(NULL, "\n", &save);
        }
        SUBMIT_BLOCK();
        #undef SUBMIT_BLOCK
    }

    /* Step 4: newest first, capped at the count limit. */
    if (n > 1) qsort(ms, (size_t)n, sizeof(MailSummary), mail_cmp_newest);
    if (n > limit) n = limit;

    /* Step 5: emit JSON. */
    StrBuf b;
    sb_init(&b);
    sb_add(&b, "[");
    for (int i = 0; i < n; i++) {
        char es[2048], ef[1024], ed[256];
        char *subj = mime_decode_header(ms[i].subject);
        char *from = mime_decode_header(ms[i].from);
        json_escape(subj ? subj : ms[i].subject, es, sizeof(es));
        json_escape(from ? from : ms[i].from, ef, sizeof(ef));
        json_escape(ms[i].date_str, ed, sizeof(ed));
        sb_add(&b, "%s{\"uid\":%d,\"subject\":\"%s\",\"from\":\"%s\",\"date\":\"%s\","
                   "\"account\":\"%s\",\"alias\":\"%s\",\"email\":\"%s\",\"unread\":%s}",
               i ? "," : "", ms[i].uid, es, ef, ed, cfg->id, cfg->alias, cfg->email,
               ms[i].unread ? "true" : "false");
        free(subj);
        free(from);
    }
    sb_add(&b, "]");
    emit("mail_list", "items", b.p ? b.p : "[]");
    free(b.p);
    free(ms);
    free(r);
}

/* ------------------------------------------------------------------ */
/* Recursive MIME parser (RFC 2045/2046/2231)                          */
/* Handles nested multipart trees, selects the best body part,        */
/* collects HTML image URLs and lists/decodes attachments.            */
/* ------------------------------------------------------------------ */

typedef struct {
    char type[128];       /* lowercased "type/subtype" */
    char disp[32];        /* lowercased disposition type */
    char cte[24];         /* lowercased transfer encoding */
    char charset[64];     /* lowercased text charset, e.g. "gbk" */
    char boundary[256];
    char filename[512];   /* decoded UTF-8 basename ("" when absent) */
    int has_cid;
} MimeHeaders;

typedef struct {
    char name[512];
    size_t size;
    char mime[128];
} MimeAttachment;

typedef struct {
    char *plain;          /* decoded text/plain, inline HTML stripped */
    char *html_raw;       /* first decoded text/html */
    StrBuf img_arr;       /* JSON array string of image URLs */
    int img_count;
    MimeAttachment *atts;
    int att_count;
    int att_cap;
    int extract_index;    /* >= 0: capture that attachment's bytes */
    unsigned char *extracted;
    size_t extracted_len;
    int found;
} MimeCtx;

/* Locate the blank line separating headers from body. Accepts CRLF and LF.
 * Returns 1 and sets *hdrlen "bodyoffset when found. */
static int find_header_split(const char *buf, size_t len, size_t *hdrlen, size_t *bodyoff) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != '\n') continue;
        if (i + 1 < len && buf[i + 1] == '\n') {
            *hdrlen = i; *bodyoff = i + 2; return 1;
        }
        if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n') {
            *hdrlen = i; *bodyoff = i + 3; return 1;
        }
    }
    return 0;
}

/* Return a malloc'd, unfolded value of the named header (or NULL). */
static char *mime_header_raw(const char *hdr, size_t hlen, const char *name) {
    size_t nlen = strlen(name);
    size_t i = 0;
    while (i < hlen) {
        size_t ls = i;
        while (i < hlen && hdr[i] != '\n') i++;
        size_t le = i;
        if (i < hlen && hdr[i] == '\n') i++;
        if (le > ls && hdr[le - 1] == '\r') le--;
        if (le - ls > nlen && strncasecmp(hdr + ls, name, nlen) == 0 && hdr[ls + nlen] == ':') {
            StrBuf b; sb_init(&b);
            if (!b.p) return NULL;
            size_t vs = ls + nlen + 1;
            while (vs < le && (hdr[vs] == ' ' || hdr[vs] == '\t')) vs++;
            for (size_t k = vs; k < le; k++) sb_putc(&b, hdr[k]);
            /* Unfold continuation lines (leading WSP belongs to the header). */
            size_t j = i;
            while (j < hlen && (hdr[j] == ' ' || hdr[j] == '\t')) {
                size_t ce = j;
                while (ce < hlen && hdr[ce] != '\n') ce++;
                size_t cee = ce;
                if (cee > j && hdr[cee - 1] == '\r') cee--;
                sb_putc(&b, ' ');
                for (size_t k = j; k < cee; k++) sb_putc(&b, hdr[k]);
                j = (ce < hlen) ? ce + 1 : ce;
            }
            while (b.len > 0 && (b.p[b.len - 1] == ' ' || b.p[b.len - 1] == '\t' ||
                                 b.p[b.len - 1] == '\r' || b.p[b.len - 1] == '\n'))
                b.p[--b.len] = '\0';
            return b.p;
        }
    }
    return NULL;
}

/* Extract parameter `key` from a header value (params follow ';'). */
static int mime_param_raw(const char *val, const char *key, char *out, size_t outsz) {
    if (!val || !key || outsz == 0) return 0;
    size_t klen = strlen(key);
    const char *p = val;
    while ((p = strchr(p, ';')) != NULL) {
        p++;
        while (*p == ' ' || *p == '\t') p++;
        if (strncasecmp(p, key, klen) == 0) {
            const char *q = p + klen;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '=') {
                q++;
                while (*q == ' ' || *q == '\t') q++;
                size_t oi = 0;
                if (*q == '"') {
                    q++;
                    while (*q && *q != '"' && oi + 1 < outsz) {
                        if (*q == '\\' && q[1]) q++;
                        out[oi++] = *q++;
                    }
                } else {
                    while (*q && *q != ';' && *q != ' ' && *q != '\t' &&
                           *q != '\r' && *q != '\n' && oi + 1 < outsz)
                        out[oi++] = *q++;
                }
                out[oi] = '\0';
                return oi > 0;
            }
        }
    }
    return 0;
}

/* RFC 2231 extended parameter: charset'lang'percent-encoded bytes. */
static char *rfc2231_decode(const char *in) {
    const char *p = in;
    const char *q1 = strchr(p, '\'');
    if (q1) {
        const char *q2 = strchr(q1 + 1, '\'');
        if (q2) p = q2 + 1;
    }
    StrBuf b; sb_init(&b);
    if (!b.p) return NULL;
    while (*p) {
        if (*p == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
            char h[3] = { p[1], p[2], 0 };
            sb_putc(&b, (char)strtoul(h, NULL, 16));
            p += 3;
        } else {
            sb_putc(&b, *p++);
        }
    }
    return b.p;
}

static void sanitize_mime_filename(char *s) {
    if (!s || !s[0]) return;
    char *slash = strrchr(s, '/');
    char *bs = strrchr(s, '\\');
    char *base = s;
    if (slash && slash + 1 > base) base = slash + 1;
    if (bs && bs + 1 > base) base = bs + 1;
    if (base != s) memmove(s, base, strlen(base) + 1);
    char *w = s;
    for (char *r = s; *r; r++) {
        if ((unsigned char)*r >= 32 && (unsigned char)*r != 127) *w++ = *r;
    }
    *w = '\0';
}

static void mime_extract_filename(const char *ct, const char *cd, MimeHeaders *mh) {
    char raw[1024] = "";
    char *decoded = NULL;
    if (cd && mime_param_raw(cd, "filename*", raw, sizeof(raw))) {
        decoded = rfc2231_decode(raw);
    } else if (cd && mime_param_raw(cd, "filename", raw, sizeof(raw))) {
        if (strstr(raw, "=?")) decoded = mime_decode_header(raw);
        else decoded = strdup(raw);
    } else if (ct && mime_param_raw(ct, "name*", raw, sizeof(raw))) {
        decoded = rfc2231_decode(raw);
    } else if (ct && mime_param_raw(ct, "name", raw, sizeof(raw))) {
        if (strstr(raw, "=?")) decoded = mime_decode_header(raw);
        else decoded = strdup(raw);
    }
    if (decoded) {
        sanitize_mime_filename(decoded);
        if (decoded[0]) snprintf(mh->filename, sizeof(mh->filename), "%s", decoded);
        free(decoded);
    }
}

static void parse_mime_headers(const char *hdr, size_t hlen, MimeHeaders *mh) {
    memset(mh, 0, sizeof(*mh));
    strcpy(mh->type, "text/plain");
    char *ct = mime_header_raw(hdr, hlen, "Content-Type");
    char *cd = mime_header_raw(hdr, hlen, "Content-Disposition");
    char *ce = mime_header_raw(hdr, hlen, "Content-Transfer-Encoding");
    char *cid = mime_header_raw(hdr, hlen, "Content-ID");
    if (cid) { mh->has_cid = 1; free(cid); }
    if (ct) {
        const char *semi = strchr(ct, ';');
        size_t tlen = semi ? (size_t)(semi - ct) : strlen(ct);
        while (tlen > 0 && (ct[tlen - 1] == ' ' || ct[tlen - 1] == '\t')) tlen--;
        size_t ti = 0;
        while (ti < tlen && ti + 1 < sizeof(mh->type)) {
            mh->type[ti] = (char)tolower((unsigned char)ct[ti]);
            ti++;
        }
        mh->type[ti] = '\0';
        mime_param_raw(ct, "boundary", mh->boundary, sizeof(mh->boundary));
        /* Remember the text charset so body bytes can be converted to UTF-8
         * before being emitted as JSON. Without this, GBK/GB2312 messages
         * (common for system bounce notices from Chinese mail servers) carry
         * raw non-UTF-8 bytes into the JSON event, which the Luau json.decode
         * rejects — the event is dropped and the mail appears unopenable. */
        char cs[64] = "";
        if (mime_param_raw(ct, "charset", cs, sizeof(cs))) {
            size_t ci = 0;
            for (const char *q = cs; *q && ci + 1 < sizeof(mh->charset); q++)
                mh->charset[ci++] = (char)tolower((unsigned char)*q);
            mh->charset[ci] = '\0';
        }
    }
    if (cd) {
        const char *p = cd;
        while (*p == ' ' || *p == '\t') p++;
        size_t di = 0;
        while (*p && *p != ';' && *p != ' ' && *p != '\t' && di + 1 < sizeof(mh->disp))
            mh->disp[di++] = (char)tolower((unsigned char)*p++);
        mh->disp[di] = '\0';
    }
    if (ce) {
        const char *p = ce;
        while (*p == ' ' || *p == '\t') p++;
        size_t ei = 0;
        while (*p && *p != ';' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' &&
               ei + 1 < sizeof(mh->cte))
            mh->cte[ei++] = (char)tolower((unsigned char)*p++);
        mh->cte[ei] = '\0';
    }
    mime_extract_filename(ct, cd, mh);
    free(ct); free(cd); free(ce);
}

static unsigned char *bytes_to_cstr(const unsigned char *b, size_t n) {
    char *s = malloc(n + 1);
    if (!s) return NULL;
    memcpy(s, b, n);
    s[n] = '\0';
    return (unsigned char *)s;
}

/* Decode a leaf body according to Content-Transfer-Encoding. Binary safe. */
static unsigned char *mime_decode_bytes(const char *body, size_t blen, const char *cte, size_t *outlen) {
    *outlen = 0;
    if (strcasecmp(cte, "base64") == 0) {
        size_t cap = blen * 3 / 4 + 8;
        unsigned char *out = malloc(cap);
        if (!out) return NULL;
        size_t olen = 0;
        int quad[4], qi = 0;
        for (size_t i = 0; i < blen; i++) {
            unsigned char c = (unsigned char)body[i];
            if (c == '=') break;
            int v = b64val(c);
            if (v < 0) continue;
            quad[qi++] = v;
            if (qi == 4) {
                unsigned v3 = ((unsigned)quad[0] << 18) | ((unsigned)quad[1] << 12) |
                              ((unsigned)quad[2] << 6) | (unsigned)quad[3];
                out[olen++] = (unsigned char)((v3 >> 16) & 0xff);
                out[olen++] = (unsigned char)((v3 >> 8) & 0xff);
                out[olen++] = (unsigned char)(v3 & 0xff);
                qi = 0;
            }
        }
        if (qi >= 2) {
            unsigned v3 = ((unsigned)quad[0] << 18) | ((unsigned)quad[1] << 12);
            out[olen++] = (unsigned char)((v3 >> 16) & 0xff);
            if (qi == 3) {
                v3 |= ((unsigned)quad[2] << 6);
                out[olen++] = (unsigned char)((v3 >> 8) & 0xff);
            }
        }
        *outlen = olen;
        return out;
    }
    if (strcasecmp(cte, "quoted-printable") == 0) {
        unsigned char *out = malloc(blen + 4);
        if (!out) return NULL;
        size_t olen = 0;
        for (size_t i = 0; i < blen; i++) {
            if (body[i] == '=') {
                if (i + 2 < blen && isxdigit((unsigned char)body[i + 1]) &&
                    isxdigit((unsigned char)body[i + 2])) {
                    char h[3] = { body[i + 1], body[i + 2], 0 };
                    out[olen++] = (unsigned char)strtoul(h, NULL, 16);
                    i += 2;
                    continue;
                }
                if (i + 1 < blen && body[i + 1] == '\r') {
                    i += 1;
                    if (i + 1 < blen && body[i + 1] == '\n') i += 1;
                    continue;
                }
                if (i + 1 < blen && body[i + 1] == '\n') { i += 1; continue; }
                continue;
            }
            out[olen++] = (unsigned char)body[i];
        }
        *outlen = olen;
        return out;
    }
    unsigned char *out = malloc(blen + 1);
    if (!out) return NULL;
    memcpy(out, body, blen);
    out[blen] = 0;
    *outlen = blen;
    return out;
}

static void collect_html_images(const char *html, StrBuf *arr, int *count) {
    if (!html || !arr || !arr->p) return;
    const char *p = html;
    while ((p = strstr(p, "src")) != NULL) {
        const char *q = p + 3;
        while (*q == ' ' || *q == '=' || *q == '"' || *q == '\'') q++;
        if (strncmp(q, "http://", 7) && strncmp(q, "https://", 8)) { p = q; continue; }
        const char *e = q;
        while (*e && *e != '"' && *e != '\'' && *e != '>' && *e != ' ' && *e != '\r' && *e != '\n') e++;
        size_t ulen = (size_t)(e - q);
        if (ulen > 12 && ulen < 1024) {
            char url[1050];
            memcpy(url, q, ulen);
            url[ulen] = '\0';
            int skip = 0;
            if (strstr(url, "trk?") || strstr(url, "/track") || strstr(url, "pixel")) skip = 1;
            if (strstr(url, "1x1") || strstr(url, "1%78")) skip = 1;
            if (!skip) {
                int dup = 0;
                const char *existing = arr->p + 1;
                for (int k = 0; k < *count && existing; k++) {
                    if (strstr(existing, url)) { dup = 1; break; }
                    const char *cm = strchr(existing, ',');
                    existing = cm ? cm + 1 : NULL;
                }
                if (!dup && *count < 12) {
                    char eu[6300];
                    json_escape(url, eu, sizeof(eu));
                    sb_add(arr, "%s\"%s\"", *count ? "," : "", eu);
                    (*count)++;
                }
            }
        }
        p = e;
    }
}

static int find_boundary_line(const char *start, const char *end, const char *boundary,
                              const char **line_start, const char **next_line, int *closing) {
    size_t blen = strlen(boundary);
    const char *p = start;
    while (p < end) {
        const char *ls = p;
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        size_t ll = (size_t)(le - ls);
        if (ll > 0 && ls[ll - 1] == '\r') ll--;
        if (ll >= blen + 2 && ls[0] == '-' && ls[1] == '-' &&
            strncmp(ls + 2, boundary, blen) == 0) {
            const char *after = ls + 2 + blen;
            const char *line_end = ls + ll;
            while (after < line_end && (*after == ' ' || *after == '\t')) after++;
            int close = (after + 1 < line_end && after[0] == '-' && after[1] == '-');
            if (close || after == line_end) {
                *line_start = ls;
                *next_line = nl ? nl + 1 : end;
                *closing = close;
                return 1;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static const char *mime_ext_by_type(const char *type) {
    if (strstr(type, "pdf")) return ".pdf";
    if (strstr(type, "zip")) return ".zip";
    if (strstr(type, "jpeg") || strstr(type, "jpg")) return ".jpg";
    if (strstr(type, "png")) return ".png";
    if (strstr(type, "gif")) return ".gif";
    if (strstr(type, "webp")) return ".webp";
    if (strstr(type, "msword")) return ".doc";
    if (strstr(type, "spreadsheetml")) return ".xlsx";
    if (strstr(type, "presentationml")) return ".pptx";
    if (strstr(type, "text/plain")) return ".txt";
    if (strstr(type, "text/csv")) return ".csv";
    if (strstr(type, "text/html")) return ".html";
    return ".bin";
}

static void mime_walk(const char *hdr, size_t hlen, const char *body, size_t blen,
                      int depth, MimeCtx *ctx) {
    if (depth > 12 || ctx->found) return;
    MimeHeaders mh;
    parse_mime_headers(hdr, hlen, &mh);

    if (strncmp(mh.type, "multipart/", 10) == 0 && mh.boundary[0]) {
        const char *end = body + blen;
        const char *cur_ls = NULL, *cur_next = NULL;
        int closing = 0;
        if (!find_boundary_line(body, end, mh.boundary, &cur_ls, &cur_next, &closing))
            return;  /* malformed multipart: treat as empty */
        while (!closing && cur_next && cur_next <= end) {
            const char *part_start = cur_next;
            const char *next_ls = NULL, *next_next = NULL;
            int next_close = 0;
            if (!find_boundary_line(part_start, end, mh.boundary, &next_ls, &next_next, &next_close))
                break;
            const char *part_end = next_ls;
            if (part_end > part_start && part_end[-1] == '\n') part_end--;
            if (part_end > part_start && part_end[-1] == '\r') part_end--;
            size_t plen = (size_t)(part_end - part_start);
            size_t phlen = 0, pboff = 0;
            if (find_header_split(part_start, plen, &phlen, &pboff)) {
                mime_walk(part_start, phlen, part_start + pboff, plen - pboff, depth + 1, ctx);
            } else {
                mime_walk(part_start, 0, part_start, plen, depth + 1, ctx);
            }
            if (ctx->found) break;
            cur_ls = next_ls;
            cur_next = next_next;
            closing = next_close;
        }
        return;
    }

    size_t dlen = 0;
    unsigned char *dec = mime_decode_bytes(body, blen, mh.cte, &dlen);
    if (!dec) return;
    int is_plain = strcmp(mh.type, "text/plain") == 0;
    int is_html = strcmp(mh.type, "text/html") == 0;
    int is_image = strncmp(mh.type, "image/", 6) == 0;

    int is_attachment = 0;
    if (strcmp(mh.disp, "attachment") == 0) is_attachment = 1;
    else if (strcmp(mh.disp, "inline") == 0) is_attachment = 0;
    else if (mh.has_cid) is_attachment = 0;
    else if (mh.filename[0] && !is_plain && !is_html) is_attachment = 1;
    else if (!is_plain && !is_html && !is_image) is_attachment = 1;

    if (is_attachment) {
        int idx = ctx->att_count;
        if (ctx->att_cap <= ctx->att_count) {
            int nc = ctx->att_cap ? ctx->att_cap * 2 : 4;
            MimeAttachment *na = realloc(ctx->atts, (size_t)nc * sizeof(MimeAttachment));
            if (na) { ctx->atts = na; ctx->att_cap = nc; }
        }
        if (ctx->att_cap > ctx->att_count && ctx->atts) {
            MimeAttachment *a = &ctx->atts[ctx->att_count];
            if (mh.filename[0]) {
                snprintf(a->name, sizeof(a->name), "%s", mh.filename);
            } else {
                snprintf(a->name, sizeof(a->name), "attachment-%d%s", idx + 1,
                         mime_ext_by_type(mh.type));
            }
            snprintf(a->mime, sizeof(a->mime), "%s",
                     mh.type[0] ? mh.type : "application/octet-stream");
            a->size = dlen;
            ctx->att_count++;
            if (ctx->extract_index == idx) {
                ctx->extracted = dec;
                ctx->extracted_len = dlen;
                ctx->found = 1;
                dec = NULL;
            }
        }
        free(dec);
        return;
    }

    if (is_plain) {
        if (!ctx->plain || !ctx->plain[0]) {
            char *s = (char *)bytes_to_cstr(dec, dlen);
            if (s) {
                /* Convert charset (GBK/GB2312/etc.) to UTF-8 so the emitted
                 * JSON is valid; non-UTF-8 bytes make json.decode fail. */
                char *utf = charset_to_utf8(s, mh.charset);
                free(s);
                s = utf;
            }
            if (s) {
                char *txt = strip_inline_html(s);
                free(s);
                if (txt) {
                    if (txt[0]) { free(ctx->plain); ctx->plain = txt; }
                    else free(txt);
                }
            }
        }
    } else if (is_html) {
        char *s = (char *)bytes_to_cstr(dec, dlen);
        if (s) {
            char *utf = charset_to_utf8(s, mh.charset);
            free(s);
            s = utf;
        }
        if (s) {
            collect_html_images(s, &ctx->img_arr, &ctx->img_count);
            if (!ctx->html_raw || !ctx->html_raw[0]) {
                free(ctx->html_raw);
                ctx->html_raw = s;
            } else {
                free(s);
            }
        }
    }
    free(dec);
}

static void mime_ctx_start(MimeCtx *ctx, int extract_index) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->extract_index = extract_index;
    sb_init(&ctx->img_arr);
    if (ctx->img_arr.p) sb_add(&ctx->img_arr, "[");
}

static void mime_ctx_free(MimeCtx *ctx) {
    free(ctx->plain);
    free(ctx->html_raw);
    free(ctx->atts);
    free(ctx->img_arr.p);
    free(ctx->extracted);
}

/* Core parser: `msg` is a bare RFC822 message starting at its headers.
 * Prefers text/plain; falls back to text/html stripped of tags. */
static char *extract_mail_body_msg(const char *msg) {
    if (!msg) return NULL;
    MimeCtx ctx;
    mime_ctx_start(&ctx, -1);
    size_t blen = strlen(msg);
    size_t hlen = 0, boff = 0;
    if (!find_header_split(msg, blen, &hlen, &boff)) { mime_ctx_free(&ctx); return NULL; }
    const char *body = msg + boff;
    blen -= boff;
    mime_walk(msg, hlen, body, blen, 0, &ctx);
    char *result = NULL;
    if (ctx.plain && ctx.plain[0]) {
        result = ctx.plain;
        ctx.plain = NULL;
    } else if (ctx.html_raw && ctx.html_raw[0]) {
        result = html_to_text(ctx.html_raw);
    }
    mime_ctx_free(&ctx);
    return result ? normalize_body_text(result) : NULL;
}

/* IMAP FETCH literals wrap the RFC822 source in "* n FETCH (... {len}\n" ...
 * "\n)\n<TAG>". Strip that framing into a malloc'd bare message. */
static char *imap_fetch_clean(const char *fetch) {
    if (!fetch) return NULL;
    const char *msg = strchr(fetch, '\n');
    if (!msg) return NULL;
    char *clean = strdup(msg + 1);
    if (!clean) return NULL;
    char *close = strstr(clean, "\n)\n");
    if (close) *close = '\0';
    return clean;
}

static char *extract_mail_body(const char *fetch) {
    char *clean = imap_fetch_clean(fetch);
    if (!clean) return NULL;
    char *result = extract_mail_body_msg(clean);
    free(clean);
    return result;
}

/* POP3 RETR returns the RFC822 message directly (no IMAP framing). */
static char *extract_raw_mail_body(const char *raw) {
    return extract_mail_body_msg(raw);
}

/* Image URLs (JSON array string) from all HTML parts. */
static char *extract_image_urls_msg(const char *msg) {
    MimeCtx ctx;
    mime_ctx_start(&ctx, -1);
    if (msg) {
        size_t blen = strlen(msg);
        size_t hlen = 0, boff = 0;
        if (find_header_split(msg, blen, &hlen, &boff)) {
            mime_walk(msg, hlen, msg + boff, blen - boff, 0, &ctx);
        }
    }
    if (!ctx.img_arr.p) { mime_ctx_free(&ctx); return NULL; }
    sb_add(&ctx.img_arr, "]");
    char *res = ctx.img_arr.p;
    ctx.img_arr.p = NULL;
    mime_ctx_free(&ctx);
    return res;
}

static char *extract_image_urls(const char *fetch) {
    char *clean = imap_fetch_clean(fetch);
    if (!clean) return NULL;
    char *result = extract_image_urls_msg(clean);
    free(clean);
    return result;
}

static char *extract_raw_image_urls(const char *raw) {
    return extract_image_urls_msg(raw);
}

/* Attachment metadata as JSON array string (always at least "[]"). */
static char *extract_attachments_meta_msg(const char *msg) {
    StrBuf b;
    sb_init(&b);
    if (!b.p) return NULL;
    sb_add(&b, "[");
    if (msg) {
        MimeCtx ctx;
        mime_ctx_start(&ctx, -1);
        size_t blen = strlen(msg);
        size_t hlen = 0, boff = 0;
        if (find_header_split(msg, blen, &hlen, &boff)) {
            mime_walk(msg, hlen, msg + boff, blen - boff, 0, &ctx);
        }
        for (int i = 0; i < ctx.att_count; i++) {
            char ename[3200], emime[512];
            json_escape(ctx.atts[i].name, ename, sizeof(ename));
            json_escape(ctx.atts[i].mime, emime, sizeof(emime));
            sb_add(&b, "%s{\"index\":%d,\"name\":\"%s\",\"size\":%zu,\"mime\":\"%s\"}",
                   i ? "," : "", i, ename, ctx.atts[i].size, emime);
        }
        mime_ctx_free(&ctx);
    }
    sb_add(&b, "]");
    return b.p;
}

static char *extract_attachments_meta(const char *fetch) {
    char *clean = imap_fetch_clean(fetch);
    if (!clean) return NULL;
    char *result = extract_attachments_meta_msg(clean);
    free(clean);
    return result;
}

static char *extract_raw_attachments_meta(const char *raw) {
    return extract_attachments_meta_msg(raw);
}

/* Decode attachment `index` (DFS order) to a malloc'd binary buffer. */
static unsigned char *extract_attachment_msg(const char *msg, int index, size_t *outlen) {
    if (outlen) *outlen = 0;
    if (!msg || index < 0) return NULL;
    MimeCtx ctx;
    mime_ctx_start(&ctx, index);
    size_t blen = strlen(msg);
    size_t hlen = 0, boff = 0;
    if (!find_header_split(msg, blen, &hlen, &boff)) { mime_ctx_free(&ctx); return NULL; }
    const char *body = msg + boff;
    blen -= boff;
    mime_walk(msg, hlen, body, blen, 0, &ctx);
    unsigned char *res = ctx.extracted;
    if (outlen) *outlen = ctx.extracted_len;
    ctx.extracted = NULL;
    mime_ctx_free(&ctx);
    return res;
}

/* Decode attachment `index` from a bare RFC822 message and write it to dest.
 * Returns 0 on success and stores the decoded byte count in *outsize. */
static int save_attachment_msg(const char *msg, int index, const char *dest, size_t *outsize) {
    if (outsize) *outsize = 0;
    size_t len = 0;
    unsigned char *buf = extract_attachment_msg(msg, index, &len);
    if (!buf) return -1;
    FILE *f = fopen(dest, "wb");
    if (!f) { free(buf); return -2; }
    size_t w = len ? fwrite(buf, 1, len, f) : 0;
    int ok = (fclose(f) == 0) && (w == len);
    free(buf);
    if (!ok) return -3;
    if (outsize) *outsize = len;
    return 0;
}

/* Fetch a header-only list from the currently selected archive folder (\Sent
 * or \Trash) and emit it as <event_type>. Entries are marked archive:true so
 * the UI stores them as sent/deleted and does not try to read their body from
 * INBOX by uid. Bounded to 100 headers to keep memory/IO small. */
static void emit_archive_list(ImapSession *s, const Config *cfg,
                              const char *tag, const char *event_type) {
    const int limit = 100;
    char fetchcmd[128];
    snprintf(fetchcmd, sizeof(fetchcmd),
             "%s FETCH 1:* (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\n", tag);
    char *r = imap_cmd(s, tag, "%s", fetchcmd);
    if (!r) { emit(event_type, "items", "[]"); return; }

    MailSummary *ms = calloc((size_t)limit + 64, sizeof(MailSummary));
    int n = 0;
    if (ms) {
        MailSummary cur;
        memset(&cur, 0, sizeof(cur));
        int have = 0;
        char *save = NULL;
        char *line = strtok_r(r, "\n", &save);
        #define SUBMIT_BLOCK() do { \
            if (have && cur.uid > 0 && n < limit + 64) { ms[n++] = cur; } \
            memset(&cur, 0, sizeof(cur)); have = 0; \
        } while (0)
        while (line) {
            int u = 0;
            if (sscanf(line, "* %d FETCH", &u) == 1) { SUBMIT_BLOCK(); cur.uid = u; }
            if (strstr(line, "UID ")) {
                const char *q = strstr(line, "UID ") + 4;
                cur.uid = atoi(q);
            }
            if (!strncmp(line, "From:", 5)) {
                const char *q = line + 5;
                while (*q==' '||*q=='\t') q++;
                snprintf(cur.from, sizeof(cur.from), "%s", q);
                have = 1;
            } else if (!strncmp(line, "Subject:", 8)) {
                const char *q = line + 8;
                while (*q==' '||*q=='\t') q++;
                snprintf(cur.subject, sizeof(cur.subject), "%s", q);
                have = 1;
            } else if (!strncmp(line, "Date:", 5)) {
                const char *q = line + 5;
                while (*q==' '||*q=='\t') q++;
                snprintf(cur.date_str, sizeof(cur.date_str), "%s", q);
                cur.date = parse_header_date(q);
                have = 1;
            }
            line = strtok_r(NULL, "\n", &save);
        }
        SUBMIT_BLOCK();
        #undef SUBMIT_BLOCK
    }

    if (n > 1) qsort(ms, (size_t)n, sizeof(MailSummary), mail_cmp_newest);
    if (n > limit) n = limit;

    StrBuf b;
    sb_init(&b);
    sb_add(&b, "[");
    for (int i = 0; i < n; i++) {
        char es[2048], ef[1024], ed[256];
        char *subj = mime_decode_header(ms[i].subject);
        char *from = mime_decode_header(ms[i].from);
        json_escape(subj ? subj : ms[i].subject, es, sizeof(es));
        json_escape(from ? from : ms[i].from, ef, sizeof(ef));
        json_escape(ms[i].date_str, ed, sizeof(ed));
        sb_add(&b, "%s{\"uid\":%d,\"subject\":\"%s\",\"from\":\"%s\",\"date\":\"%s\","
                   "\"account\":\"%s\",\"alias\":\"%s\",\"email\":\"%s\","
                   "\"archive\":true,\"folder\":\"%s\"}",
               i ? "," : "", ms[i].uid, es, ef, ed, cfg->id, cfg->alias, cfg->email,
               event_type);
        free(subj);
        free(from);
    }
    sb_add(&b, "]");
    emit(event_type, "items", b.p ? b.p : "[]");
    free(b.p);
    free(ms);
    free(r);
}

/* Emit true sent/deleted counts by selecting the server's \Sent and \Trash
 * folders. Folder names come from LIST (modified UTF-7, used verbatim).
 * Always returns to INBOX so IDLE keeps working on the inbox. */
static void imap_folder_stats(ImapSession *s, const Config *cfg) {
    (void)cfg;
    char *lr = imap_cmd(s, "F0", "F0 LIST \"\" \"*\"\r\n");
    if (!lr) return;
    char sent[256] = "", trash[256] = "";
    char *save = NULL;
    char *line = strtok_r(lr, "\n", &save);
    while (line) {
        int is_sent = strstr(line, "(\\Sent") || strstr(line, " \\Sent");
        int is_trash = strstr(line, "(\\Trash") || strstr(line, " \\Trash");
        if (is_sent || is_trash) {
            /* folder name is the last quoted token on the line */
            char *q = strrchr(line, '"');
            if (q && q > line) {
                char *q0 = q - 1;
                while (q0 > line && *q0 != '"') q0--;
                if (*q0 == '"') {
                    size_t flen = (size_t)(q - q0 - 1);
                    if (flen > 0 && flen < sizeof(sent) - 1) {
                        char folder[256];
                        memcpy(folder, q0 + 1, flen); folder[flen] = '\0';
                        if (is_sent) snprintf(sent, sizeof(sent), "%s", folder);
                        else snprintf(trash, sizeof(trash), "%s", folder);
                    }
                }
            }
        }
        line = strtok_r(NULL, "\n", &save);
    }
    free(lr);

    for (int k = 0; k < 2; k++) {
        const char *folder = k == 0 ? sent : trash;
        const char *type = k == 0 ? "sent_count" : "deleted_count";
        const char *list_type = k == 0 ? "sent_list" : "deleted_list";
        const char *list_tag = k == 0 ? "A1" : "A2";
        if (!folder[0]) { emit_count(type, 0); emit(list_type, "items", "[]"); continue; }
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "F%d SELECT \"%s\"\r\n", k + 1, folder);
        char *sr = imap_cmd(s, (k == 0 ? "F1" : "F2"), "%s", cmd);
        int count = 0;
        if (sr) {
            char *sv = sr, *svsave = NULL;
            char *sl = strtok_r(sv, "\n", &svsave);
            while (sl) {
                int e = 0;
                if (parse_exists_line(sl, &e)) { count = e; break; }
                sl = strtok_r(NULL, "\n", &svsave);
            }
            free(sr);
        }
        emit_count(type, count);
        /* Fetch header-only list from this folder while it is selected. */
        emit_archive_list(s, cfg, list_tag, list_type);
    }
    /* Return to INBOX so IDLE / normal sync keep working. */
    char *ir = imap_cmd(s, "F3", "F3 SELECT INBOX\r\n");
    free(ir);
    /* handle_command() wraps this call between imap_leave_idle/imap_enter_idle,
     * so IDLE is resumed by the caller. Do not touch idle_active here. */
}

/* Locate the server's \Sent or \Trash folder by LIST flags. Used by the
 * read_archive command: archive lists are header-only, so opening a sent or
 * deleted mail must re-fetch the full message from its real folder. */
static void imap_find_archive_folder(ImapSession *s, int want_trash,
                                     char *out, size_t cap) {
    out[0] = '\0';
    char *lr = imap_cmd(s, "FA", "FA LIST \"\" \"*\"\r\n");
    if (!lr) return;
    char *save = NULL;
    for (char *line = strtok_r(lr, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        int hit = want_trash
            ? (strstr(line, "(\\Trash") || strstr(line, " \\Trash"))
            : (strstr(line, "(\\Sent") || strstr(line, " \\Sent"));
        if (!hit) continue;
        char *q = strrchr(line, '"');
        if (!q || q <= line) continue;
        char *q0 = q - 1;
        while (q0 > line && *q0 != '"') q0--;
        if (*q0 != '"') continue;
        size_t flen = (size_t)(q - q0 - 1);
        if (flen == 0 || flen >= cap) continue;
        memcpy(out, q0 + 1, flen); out[flen] = '\0';
        break;
    }
    free(lr);
}

/* Fetch and emit one message by uid. Returns 1 when the message actually
 * existed, 0 when it was not found (deleted/list stale). A missing uid must
 * NOT be emitted as a fake "（无法解析正文）" body with ok:true, otherwise a
 * deleted mail opens as a phantom detail page. */
static int emit_mail_read(ImapSession *s, int uid) {
    char *r = imap_cmd(s, "R1", "R1 UID FETCH %d (BODY.PEEK[])\r\n", uid);
    if (!r) { emit("error", "message", "read fetch failed"); return 0; }
    /* An existing message always produces a "* <n> FETCH (...)" untagged line
     * carrying the raw RFC822 message. A nonexistent uid replies only with
     * "R1 OK FETCH completed" and no FETCH data line. */
    int found = 0;
    char *p = strstr(r, "FETCH (");
    if (p && strchr(p, '\n')) found = 1;   /* data line has a body payload */
    if (!found) { free(r); return 0; }
    char *text = extract_mail_body(r);
    if (text) {
        /* emit() escapes internally with dynamic sizing; pass raw text. */
        emit("mail_body", "text", text);
        free(text);
    } else {
        /* Message exists but has no textual part (e.g. attachment-only). */
        emit("mail_body", "text", "");
    }
    /* Emit image URLs found in the HTML part for the panel to render. */
    char *imgs = extract_image_urls(r);
    if (imgs) {
        emit("mail_images", "images", imgs);
        free(imgs);
    }
    char *attmeta = extract_attachments_meta(r);
    if (attmeta) {
        emit("mail_attachments", "attachments", attmeta);
        free(attmeta);
    }
    free(r);
    return 1;
}

static void imap_delete(ImapSession *s, int uid) {
    char *r = imap_cmd(s, "D1", "D1 UID STORE %d +FLAGS (\\Deleted)\r\n", uid);
    free(r);
    r = imap_cmd(s, "D2", "D2 UID EXPUNGE %d\r\n", uid);
    free(r);
    emit_count("deleted", uid);
}

/* Delete one message from the real \Sent / \Trash folder. This is intentionally
 * separate from imap_delete(): deleting an archive entry must NOT emit the
 * INBOX "deleted" event, otherwise the service adds a fresh local-deleted
 * record and the 已删除 list grows every time an old entry is deleted. */
static int imap_delete_archive(ImapSession *s, int uid, int want_trash) {
    char folder[256] = "";
    imap_find_archive_folder(s, want_trash, folder, sizeof(folder));
    if (!folder[0]) return 0;
    char sel[512];
    snprintf(sel, sizeof(sel), "DA SELECT \"%s\"\r\n", folder);
    char *r = imap_cmd(s, "DA", "%s", sel);
    if (!r) return 0;
    free(r);
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "DS UID STORE %d +FLAGS (\\Deleted)\r\n", uid);
    r = imap_cmd(s, "DS", "%s", cmd);
    free(r);
    snprintf(cmd, sizeof(cmd), "DX UID EXPUNGE %d\r\n", uid);
    r = imap_cmd(s, "DX", "%s", cmd);
    free(r);
    r = imap_cmd(s, "DR", "DR SELECT INBOX\r\n");
    free(r);
    return 1;
}

/* Delete many archive messages in ONE IMAP session switch. The service used
 * to issue one delete_archive command per uid over a serial callback chain;
 * under concurrent sync/IDLE a lost or reordered callback truncated the chain
 * ("全选只删了几条"). One command that selects the folder once, expunges every
 * uid, then returns to INBOX removes that fragility entirely. Uids already
 * gone (BAD STORE/EXPUNGE) are simply skipped, not treated as fatal. */
static int imap_delete_archive_batch(ImapSession *s, char uids[][1024], int n,
                                     int want_trash) {
    if (n <= 0) return 1;
    char folder[256] = "";
    imap_find_archive_folder(s, want_trash, folder, sizeof(folder));
    if (!folder[0]) return 0;
    char sel[512];
    snprintf(sel, sizeof(sel), "BX SELECT \"%s\"\r\n", folder);
    char *r = imap_cmd(s, "BX", "%s", sel);
    if (!r) return 0;
    free(r);
    for (int i = 0; i < n; i++) {
        int uid = atoi(uids[i]);
        if (uid <= 0) continue;
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "BY UID STORE %d +FLAGS (\\Deleted)\r\n", uid);
        r = imap_cmd(s, "BY", "%s", cmd);
        free(r);
        snprintf(cmd, sizeof(cmd), "BZ UID EXPUNGE %d\r\n", uid);
        r = imap_cmd(s, "BZ", "%s", cmd);
        free(r);
    }
    r = imap_cmd(s, "BR", "BR SELECT INBOX\r\n");
    free(r);
    return 1;
}

static void imap_mark_read(ImapSession *s, int uid) {
    char *r = imap_cmd(s, "M1", "M1 UID STORE %d +FLAGS (\\Seen)\r\n", uid);
    free(r);
    emit_count("marked_read", uid);
}

static void imap_sync(ImapSession *s) {
    char *r = imap_cmd(s, "S1", "S1 NOOP\r\n");
    free(r);
    emit("status", "state", "synced");
}

/* ------------------------------------------------------------------ */
/* POP3 client (RFC 1939) — no push, checked on an interval.            */
/* ------------------------------------------------------------------ */

typedef struct {
    Conn c;
    int logged_in;
} Pop3Session;

/* Read one POP3 response line. */
static char *pop3_line(Pop3Session *p, int timeout_ms) {
    return tls_readline(&p->c, timeout_ms);
}

/* Send a command, expect a single +OK/-ERR line. */
static int pop3_cmd(Pop3Session *p, const char *cmd, int timeout_ms) {
    if (tls_write(&p->c, cmd) != 0) return -1;
    char *r = pop3_line(p, timeout_ms);
    if (!r) return -1;
    int ok = (strncmp(r, "+OK", 3) == 0);
    free(r);
    return ok ? 0 : -1;
}

/* Connect + USER/PASS login over implicit TLS (port 995). */
static int pop3_login(Pop3Session *p, const Config *cfg) {
    memset(p, 0, sizeof(*p));
    if (tls_connect_ex(&p->c, cfg->pop3_host, cfg->pop3_port, cfg->insecure_tls) != 0)
        return -1;
    char *greet = pop3_line(p, 10000);
    if (!greet) { tls_close(&p->c); return -1; }
    free(greet);
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "USER %s\r\n", cfg->email);
    if (pop3_cmd(p, cmd, 10000) != 0) { tls_close(&p->c); return -1; }
    snprintf(cmd, sizeof(cmd), "PASS %s\r\n", cfg->password);
    if (pop3_cmd(p, cmd, 10000) != 0) { tls_close(&p->c); return -1; }
    p->logged_in = 1;
    return 0;
}

/* Send a command and read a multi-line response terminated by a dot line.
 * Handles dot-stuffing (".." -> "."). Returns malloc'd text or NULL. */
static char *pop3_multiline(Pop3Session *p, const char *cmd, int timeout_ms) {
    if (tls_write(&p->c, cmd) != 0) return NULL;
    char *first = pop3_line(p, timeout_ms);
    if (!first || strncmp(first, "+OK", 3) != 0) { free(first); return NULL; }
    free(first);
    size_t cap = 16384, len = 0;
    char *out = malloc(cap);
    if (!out) return NULL;
    out[0] = '\0';
    while (1) {
        char *l = pop3_line(p, timeout_ms);
        if (!l) { free(out); return NULL; }
        if (strcmp(l, ".") == 0) { free(l); break; }
        const char *src = (l[0] == '.') ? l + 1 : l;   /* de-stuff */
        size_t ll = strlen(src);
        if (len + ll + 2 >= cap) {
            while (len + ll + 2 >= cap) cap *= 2;
            char *nb = realloc(out, cap);
            if (!nb) { free(l); free(out); return NULL; }
            out = nb;
        }
        memcpy(out + len, src, ll);
        len += ll;
        out[len++] = '\n';
        out[len] = '\0';
        free(l);
    }
    return out;
}

/* STAT: return number of messages in the drop. */
static int pop3_stat(Pop3Session *p) {
    if (tls_write(&p->c, "STAT\r\n") != 0) return -1;
    char *r = pop3_line(p, 10000);
    if (!r || strncmp(r, "+OK", 3) != 0) { free(r); return -1; }
    int count = 0;
    sscanf(r, "+OK %d", &count);
    free(r);
    return count;
}

/* UIDL: return a malloc'd map "msgnum uid\n..." for change detection. */
static char *pop3_uidl(Pop3Session *p) {
    return pop3_multiline(p, "UIDL\r\n", 15000);
}

/* Extract the UID of a given message number from a UIDL map. */
static void pop3_uid_of(const char *uidl, int msgnum, char *out, size_t n) {
    out[0] = '\0';
    char line[512];
    const char *cur = uidl;
    while (cur && *cur) {
        const char *eol = strchr(cur, '\n');
        size_t l = eol ? (size_t)(eol - cur) : strlen(cur);
        if (l >= sizeof(line)) l = sizeof(line) - 1;
        memcpy(line, cur, l); line[l] = '\0';
        int num = 0; char uid[256] = "";
        if (sscanf(line, "%d %255s", &num, uid) == 2 && num == msgnum) {
            snprintf(out, n, "%s", uid);
            return;
        }
        cur = eol ? eol + 1 : NULL;
    }
}

/* Resolve a stable UIDL to the server's *current* message number. POP3
 * renumbers messages after a deletion (RFC 1939), so cached sequence numbers
 * from an earlier LIST become stale; UIDL stays constant for the message's
 * lifetime and is the only safe handle for read/delete. Returns -1 if absent. */
static int pop3_find_msgnum(Pop3Session *p, const char *key) {
    if (!key || !key[0]) return -1;
    char *uidl = pop3_uidl(p);
    if (!uidl) return -1;
    int found = -1;
    char line[512];
    const char *cur = uidl;
    while (cur && *cur) {
        const char *eol = strchr(cur, '\n');
        size_t l = eol ? (size_t)(eol - cur) : strlen(cur);
        if (l >= sizeof(line)) l = sizeof(line) - 1;
        memcpy(line, cur, l); line[l] = '\0';
        int num = 0; char uid[256] = "";
        if (sscanf(line, "%d %255s", &num, uid) == 2 && strcmp(uid, key) == 0) {
            found = num;
            break;
        }
        cur = eol ? eol + 1 : NULL;
    }
    free(uidl);
    return found;
}

/* RETR one message, return raw text. */
static char *pop3_retr(Pop3Session *p, int msgnum) {
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "RETR %d\r\n", msgnum);
    return pop3_multiline(p, cmd, 20000);
}

/* TOP msgnum 0: headers only (RFC 2449 extension), fall back to RETR if -ERR. */
static char *pop3_headers(Pop3Session *p, int msgnum) {
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "TOP %d 0\r\n", msgnum);
    char *r = pop3_multiline(p, cmd, 15000);
    if (!r) return pop3_retr(p, msgnum);
    return r;
}

static void pop3_quit(Pop3Session *p) {
    if (p->c.fd >= 0) {
        pop3_cmd(p, "QUIT\r\n", 5000);
        tls_close(&p->c);
    }
    p->logged_in = 0;
}

/* Emit a mail_list event from a POP3 drop's headers. */
/* POP3 has no SEARCH (RFC 1939): fetch headers and filter by Date locally. */
static void pop3_emit_list(Pop3Session *p, const Config *cfg) {
    int count = pop3_stat(p);
    if (count < 0) { emit("error", "message", "POP3 STAT failed"); return; }
    char *uidl = pop3_uidl(p);
    (void)cfg->days;  /* POP3 has no SEARCH; newest-first walk + count limit
                       * supersedes the day filter (older mail fills the gap). */

    int limit = cfg->max_mails > 0 ? cfg->max_mails : 40;
    MailSummary *ms = calloc((size_t)count + 8, sizeof(MailSummary));
    char (*keys)[256] = calloc((size_t)count + 8, 256);
    int n = 0;
    /* Walk newest-first (POP3 sequence numbers grow with arrival time). Collect
     * mail in the preferred window first; if that yields fewer than `limit`,
     * also collect older mail until the count limit is reached. */
    if (ms && keys) {
        for (int i = count; i >= 1 && n < limit; i--) {
            char *hdr = pop3_headers(p, i);
            if (!hdr) continue;
            char subj[1024] = "", from[512] = "", dates[64] = "";
            const char *sp = strstr(hdr, "Subject:");
            if (sp) {
                sp += 8; while (*sp==' '||*sp=='\t') sp++;
                const char *e = strchr(sp, '\n');
                size_t l = e ? (size_t)(e-sp) : strlen(sp);
                if (l > 1023) l = 1023;
                memcpy(subj, sp, l); subj[l] = 0;
            }
            const char *fp = strstr(hdr, "From:");
            if (fp) {
                fp += 5; while (*fp==' '||*fp=='\t') fp++;
                const char *e = strchr(fp, '\n');
                size_t l = e ? (size_t)(e-fp) : strlen(fp);
                if (l > 511) l = 511;
                memcpy(from, fp, l); from[l] = 0;
            }
            const char *dp = strstr(hdr, "Date:");
            time_t dt = 0;
            if (dp) {
                dp += 5; while (*dp==' '||*dp=='\t') dp++;
                const char *e = strchr(dp, '\n');
                size_t l = e ? (size_t)(e-dp) : strlen(dp);
                if (l > 63) l = 63;
                memcpy(dates, dp, l); dates[l] = 0;
                dt = parse_header_date(dates);
            }
            /* Newest-first with a count cap: in-range mail is picked first,
             * older mail fills any shortfall up to `limit`. */
            if (n < count + 8) {
                ms[n].uid = i; ms[n].date = dt;
                snprintf(ms[n].subject, sizeof(ms[n].subject), "%s", subj);
                snprintf(ms[n].from, sizeof(ms[n].from), "%s", from);
                snprintf(ms[n].date_str, sizeof(ms[n].date_str), "%s", dates);
                if (uidl) pop3_uid_of(uidl, i, keys[n], sizeof(keys[n]));
                else keys[n][0] = 0;
                n++;
            }
            free(hdr);
        }
    }
    if (n > 1) qsort(ms, (size_t)n, sizeof(MailSummary), mail_cmp_newest);
    if (n > limit) n = limit;

    StrBuf b;
    sb_init(&b);
    sb_add(&b, "[");
    for (int i = 0; i < n; i++) {
        char es[2048], ef[1024], ed[256], eu[512];
        char *subj = mime_decode_header(ms[i].subject);
        char *from = mime_decode_header(ms[i].from);
        json_escape(subj ? subj : ms[i].subject, es, sizeof(es));
        json_escape(from ? from : ms[i].from, ef, sizeof(ef));
        json_escape(ms[i].date_str, ed, sizeof(ed));
        json_escape(keys[i], eu, sizeof(eu));
        sb_add(&b, "%s{\"uid\":%d,\"key\":\"%s\",\"subject\":\"%s\",\"from\":\"%s\","
                   "\"date\":\"%s\",\"account\":\"%s\",\"alias\":\"%s\",\"email\":\"%s\"}",
               i ? "," : "", ms[i].uid, eu, es, ef, ed, cfg->id, cfg->alias, cfg->email);
        free(subj);
        free(from);
    }
    sb_add(&b, "]");
    emit("mail_list", "items", b.p ? b.p : "[]");
    free(b.p);
    free(keys);
    free(ms);
    free(uidl);
}

/* POP3 interval check: connect, compare UIDL with previous snapshot, and
 * emit new_mail for any newly seen UIDs. last_uidl is owned by the caller. */
static void pop3_check(const Config *cfg, char **last_uidl) {
    Pop3Session p;
    if (pop3_login(&p, cfg) != 0) {
        emit("error", "message", "POP3 login failed");
        return;
    }
    emit("status", "state", "pop3_mode");
    int count = pop3_stat(&p);
    char *uidl = pop3_uidl(&p);
    if (!uidl || count < 0) {
        free(uidl); pop3_quit(&p); return;
    }
    int new_count = 0;
    if (*last_uidl == NULL || strcmp(*last_uidl, uidl) != 0) {
        if (*last_uidl != NULL) {
            /* Count UIDs present now but not in the previous snapshot. */
            char line[512];
            const char *cur = uidl;
            while (cur && *cur) {
                const char *eol = strchr(cur, '\n');
                size_t l = eol ? (size_t)(eol-cur) : strlen(cur);
                if (l >= sizeof(line)) l = sizeof(line)-1;
                memcpy(line, cur, l); line[l] = 0;
                char uid[256] = "";
                if (sscanf(line, "%*d %255s", uid) == 1) {
                    char needle[300];
                    snprintf(needle, sizeof(needle), " %s\n", uid);
                    if (!strstr(*last_uidl, needle)) new_count++;
                }
                cur = eol ? eol+1 : NULL;
            }
        }
        /* First ever check: do not notify for mail already on the server. */
        if (*last_uidl == NULL) {
            emit_count("baseline", count);
        }
        free(*last_uidl);
        *last_uidl = uidl;
        uidl = NULL;
        if (new_count > 0) {
            emit_count("new_mail", new_count);
            /* Rich header for the newest message. */
            if (count > 0) {
                char *hdr = pop3_headers(&p, count);
                if (hdr) {
                    const char *sp = strstr(hdr, "Subject:");
                    if (sp) { sp += 8; while (*sp==' '||*sp=='\t') sp++;
                              char subj[512]=""; const char *e=strchr(sp,'\n');
                              size_t l=e?(size_t)(e-sp):strlen(sp); if(l>511)l=511;
                              memcpy(subj,sp,l); subj[l]=0; emit("mail_info","subject",subj); }
                    const char *fp = strstr(hdr, "From:");
                    if (fp) { fp += 5; while (*fp==' '||*fp=='\t') fp++;
                              char from[512]=""; const char *e=strchr(fp,'\n');
                              size_t l=e?(size_t)(e-fp):strlen(fp); if(l>511)l=511;
                              memcpy(from,fp,l); from[l]=0; emit("mail_info","from",from); }
                    free(hdr);
                }
            }
        }
    }
    free(uidl);
    pop3_quit(&p);
}

/* ------------------------------------------------------------------ */
/* Multi-account state                                                 */
/* ------------------------------------------------------------------ */

#define MAX_ACCOUNTS 16

typedef struct {
    Config cfg;
    ImapSession sess;
    int imap_online;
    int pop3_mode;
    char *last_uidl;
    time_t last_pop3_check;
    time_t next_reconnect;   /* earliest time to retry a dead IMAP session */
    time_t last_imap_poll;   /* last periodic NOOP/UNSEEN poll for no-IDLE servers */
} Account;

/* Periodic poll for servers without IDLE (e.g. 126/Coremail). A NOOP makes
 * the server push any pending "* N EXISTS"; if the count grew since the last
 * observation we emit new_mail, then refresh the authoritative unseen count. */
static void imap_poll_no_idle(Account *a) {
    ImapSession *s = &a->sess;
    char *r = imap_cmd(s, "U2", "U2 NOOP\r\n");
    int new_arrival = 0;
    if (r) {
        char *cpy = strdup(r);
        char *save = NULL;
        char *ln = strtok_r(cpy, "\n", &save);
        while (ln) {
            int m = 0;
            if (parse_exists_line(ln, &m) && imap_note_exists(s, m)) {
                new_arrival = 1;
                imap_send_newmail(s, m);
            }
            ln = strtok_r(NULL, "\n", &save);
        }
        free(cpy);
        free(r);
    }
    /* SEARCH UNSEEN is only needed after a real arrival: it resets the badge
     * estimate emitted by imap_send_newmail (which carries total EXISTS).
     * Skipping it on idle polls halves no-IDLE traffic (NOOP alone detects
     * new mail). Other clients' read-state changes are re-synced on panel sync. */
    if (new_arrival) imap_unread_count(s);
}

static Account g_accounts[MAX_ACCOUNTS];
static int g_account_count = 0;

/* Re-establish an IMAP session for an offline account. `force` bypasses the
 * retry throttle so a user-initiated sync/list recovers immediately.
 * Returns 1 when the session (including IDLE) is usable. */
static int imap_reconnect(Account *a, int force) {
    if (a->pop3_mode) return 0;
    if (a->imap_online && a->sess.c.fd >= 0) return 1;
    time_t now = time(NULL);
    if (!force && now < a->next_reconnect) return 0;

    g_emit_account = &a->cfg;
    if (a->sess.c.fd >= 0) tls_close(&a->sess.c);
    a->sess.idle_active = 0;
    /* quiet=1: a failed background reconnect is a transient state, reported
     * via "disconnected"; do NOT emit an error that pins the UI / pops a notice. */
    if (imap_login_select(&a->sess, &a->cfg, 1) != 0) {
        a->imap_online = 0;
        a->next_reconnect = now + 10;
        emit("status", "state", "disconnected");
        return 0;
    }
    a->imap_online = 1;
    a->sess.cfg = &a->cfg;
    a->last_imap_poll = time(NULL);
    /* Coremail (126/163/yeah.net) answers IDLE with "BAD command not support".
     * That is a capability gap, not a connection failure: keep the logged-in
     * session usable for sync/list instead of dropping it offline. */
    if (imap_enter_idle(&a->sess) != 0) {
        a->sess.idle_active = 0;
    }
    emit("status", "state", "idle");
    return 1;
}

/* ------------------------------------------------------------------ */
/* Unix socket command channel                                         */
/* ------------------------------------------------------------------ */

static int send_reply(int fd, const char *msg) {
    size_t n = strlen(msg);
    return (send(fd, msg, n, MSG_NOSIGNAL) == (ssize_t)n) ? 0 : -1;
}

/* Handle a control command, routing to the account named in the request.
 * IMAP commands suspend IDLE first. g_emit_account is set to the selected
 * account so emitted events carry its id/alias. */
static char *g_req_buf = NULL;
static size_t g_req_cap = 0;

/* Read one whole request from the socket until the peer half-closes. The
 * command client sends the full JSON then shutdown(SHUT_WR), so large
 * bodies (and attachment path arrays) are never truncated by a fixed buffer. */
static char *recv_request(int cfd) {
    if (!g_req_buf) {
        g_req_cap = 262144;
        g_req_buf = malloc(g_req_cap);
    }
    if (!g_req_buf) return NULL;
    size_t len = 0;
    for (;;) {
        if (len + 4096 + 1 > g_req_cap) {
            if (g_req_cap >= 4 * 1024 * 1024) break;
            size_t nc = g_req_cap * 2;
            char *nb = realloc(g_req_buf, nc);
            if (!nb) break;
            g_req_buf = nb;
            g_req_cap = nc;
        }
        ssize_t n = recv(cfd, g_req_buf + len, g_req_cap - len - 1, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    g_req_buf[len] = '\0';
    return g_req_buf;
}

static void handle_command(int cfd, Account *accounts, int count) {
    char *buf = recv_request(cfd);
    if (!buf) { close(cfd); return; }
    char action[64] = "";
    json_get_str(buf, "action", action, sizeof(action));

    /* ping / oauth_login / reply don't need an account session. */
    if (strcmp(action, "ping") == 0 || strcmp(action, "oauth_login") == 0 ||
        strcmp(action, "reply") == 0) {
        char req_account[64] = "";
        json_get_str(buf, "account", req_account, sizeof(req_account));
        Account *chosen = NULL;
        for (int i = 0; i < count; i++) {
            if (req_account[0] && strcmp(accounts[i].cfg.id, req_account) == 0) {
                chosen = &accounts[i]; break;
            }
        }
        if (!chosen && count > 0) chosen = &accounts[0];
        g_emit_account = chosen ? &chosen->cfg : NULL;
    }

    /* Select the target account for all account-scoped commands. */
    char req_account[64] = "";
    json_get_str(buf, "account", req_account, sizeof(req_account));
    Account *acct = NULL;
    for (int i = 0; i < count; i++) {
        if (req_account[0] && strcmp(accounts[i].cfg.id, req_account) == 0) {
            acct = &accounts[i]; break;
        }
    }
    if (!acct && count > 0) acct = &accounts[0];  /* backward compat: first account */
    if (!acct) { send_reply(cfd, "{\"ok\":false,\"error\":\"no account\"}\n"); close(cfd); return; }
    ImapSession *s = &acct->sess;
    const Config *cfg = &acct->cfg;
    g_emit_account = cfg;

    if (strcmp(action, "ping") == 0) {
        send_reply(cfd, "{\"ok\":true,\"pong\":true}\n");
        close(cfd);
        return;
    }
    if (strcmp(action, "oauth_login") == 0) {
        if (cfg->client_id[0] == '\0' || cfg->tenant_id[0] == '\0') {
            send_reply(cfd, "{\"ok\":false,\"error\":\"client_id/tenant_id not configured\"}\n");
            close(cfd); return;
        }
        /* Device-code flow emits events to stdout; this command runs up to
         * 5 minutes polling while the user authorizes in a browser. */
        int rc = oauth2_device_login(cfg->tenant_id, cfg->client_id,
                                     cfg->oauth_scope[0] ? cfg->oauth_scope
                                       : "offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send",
                                     cfg->token_cache, 300);
        send_reply(cfd, rc == 0 ? "{\"ok\":true}\n"
                                : "{\"ok\":false,\"error\":\"oauth login failed\"}\n");
        close(cfd); return;
    }
    if (strcmp(action, "reply") == 0) {
        char to[256] = "", subject[512] = "";
        json_get_str(buf, "to", to, sizeof(to));
        json_get_str(buf, "subject", subject, sizeof(subject));
        char *body = json_get_str_alloc(buf, "body", NULL);
        char att_paths[SMTP_MAX_ATTACH][1024];
        memset(att_paths, 0, sizeof(att_paths));
        int nattach = json_get_str_array(buf, "attachments", att_paths, SMTP_MAX_ATTACH);
        int rc = smtp_send(cfg, to, subject, body ? body : "", att_paths, nattach);
        free(body);
        send_reply(cfd, rc == 0 ? "{\"ok\":true}\n"
                                : "{\"ok\":false,\"error\":\"smtp failed\"}\n");
        close(cfd);
        return;
    }

    int uid = json_get_int(buf, "uid", 0);
    char req_key[512] = "";
    json_get_str(buf, "key", req_key, sizeof(req_key));

    /* ---- POP3 mode: each command uses a short-lived session ---- */
    if (strcmp(cfg->protocol, "pop3") == 0) {
        Pop3Session p;
        if (pop3_login(&p, cfg) != 0) {
            send_reply(cfd, "{\"ok\":false,\"error\":\"pop3 login failed\"}\n");
            close(cfd); return;
        }
        if (strcmp(action, "list") == 0) {
            pop3_emit_list(&p, cfg);
        } else if (strcmp(action, "read") == 0 && (uid > 0 || req_key[0])) {
            /* Prefer the stable UIDL: uid is a sequence number that shifts
             * after deletions or when another client removes mail. */
            int target = req_key[0] ? pop3_find_msgnum(&p, req_key) : uid;
            if (target <= 0) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"message not found\"}\n");
                pop3_quit(&p); close(cfd); return;
            }
            char *raw = pop3_retr(&p, target);
            if (!raw) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"retrieve failed\"}\n");
                pop3_quit(&p); close(cfd); return;
            }
            /* raw is a bare RFC822 message: parse MIME/HTML like IMAP and
             * pass the decoded text to emit() unescaped (emit escapes once). */
            char *text = extract_raw_mail_body(raw);
            if (text) {
                emit("mail_body", "text", text);
                free(text);
            } else {
                emit("mail_body", "text", "（无法解析正文）");
            }
            char *imgs = extract_raw_image_urls(raw);
            if (imgs) {
                emit("mail_images", "images", imgs);
                free(imgs);
            }
            char *attmeta = extract_raw_attachments_meta(raw);
            if (attmeta) {
                emit("mail_attachments", "attachments", attmeta);
                free(attmeta);
            }
            free(raw);
        } else if (strcmp(action, "attachment") == 0 && (uid > 0 || req_key[0])) {
            int index = json_get_int(buf, "index", -1);
            char dest[1024] = "";
            json_get_str(buf, "dest", dest, sizeof(dest));
            int target = req_key[0] ? pop3_find_msgnum(&p, req_key) : uid;
            if (target <= 0 || index < 0 || !dest[0]) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"invalid request\"}\n");
                pop3_quit(&p); close(cfd); return;
            }
            char *raw = pop3_retr(&p, target);
            if (!raw) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"retrieve failed\"}\n");
                pop3_quit(&p); close(cfd); return;
            }
            size_t sz = 0;
            int srv = save_attachment_msg(raw, index, dest, &sz);
            free(raw);
            pop3_quit(&p);
            if (srv != 0) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"attachment failed\"}\n");
                close(cfd); return;
            }
            char resp[128];
            snprintf(resp, sizeof(resp), "{\"ok\":true,\"size\":%zu}\n", sz);
            send_reply(cfd, resp);
            close(cfd);
            return;
        } else if (strcmp(action, "delete") == 0 && (uid > 0 || req_key[0])) {
            int target = req_key[0] ? pop3_find_msgnum(&p, req_key) : uid;
            if (target <= 0) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"message not found\"}\n");
                pop3_quit(&p); close(cfd); return;
            }
            char cmd[64];
            snprintf(cmd, sizeof(cmd), "DELE %d\r\n", target);
            if (pop3_cmd(&p, cmd, 10000) != 0) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"delete failed\"}\n");
                pop3_quit(&p); close(cfd); return;
            }
            int local_uid = uid > 0 ? uid : target;
            pop3_quit(&p);   /* QUIT commits the DELE (RFC 1939) */
            emit_count("deleted", local_uid);
            send_reply(cfd, "{\"ok\":true}\n");
            close(cfd);
            return;
        } else if (strcmp(action, "mark_read") == 0 && (uid > 0 || req_key[0])) {
            /* POP3 (RFC 1939) has no server-side read flag; the service keeps
             * the read state locally. Emit the event so IMAP/POP3 UI flows
             * stay identical and the command no longer reports unknown action. */
            emit_count("marked_read", uid);
        } else if (strcmp(action, "sync") == 0) {
            /* Opening the panel sends sync: refresh the list so the newest
             * mail shows up, not just a status ping. */
            emit("status", "state", "synced");
            pop3_emit_list(&p, cfg);
        } else {
            send_reply(cfd, "{\"ok\":false,\"error\":\"unknown action\"}\n");
            pop3_quit(&p); close(cfd); return;
        }
        pop3_quit(&p);
        send_reply(cfd, "{\"ok\":true}\n");
        close(cfd);
        return;
    }

    /* ---- IMAP / Exchange mode: suspend IDLE, run command, resume ---- */
    /* A long-lived IDLE session can die at any time (network blip, server
     * timeout, or a failed startup connect). Reconnect on demand so a user
     * sync/list never gets stuck returning "imap offline" forever. */
    if (!imap_reconnect(acct, 1)) {
        send_reply(cfd, "{\"ok\":false,\"error\":\"imap offline\"}\n");
        close(cfd);
        return;
    }
    imap_leave_idle(s);

    if (strcmp(action, "list") == 0) {
        emit_mail_list(s, cfg);
        send_reply(cfd, "{\"ok\":true}\n");
    } else if (strcmp(action, "read") == 0 && uid > 0) {
        if (emit_mail_read(s, uid))
            send_reply(cfd, "{\"ok\":true}\n");
        else
            send_reply(cfd, "{\"ok\":false,\"error\":\"message not found\"}\n");
    } else if (strcmp(action, "read_archive") == 0 && uid > 0) {
        /* Archive lists are header-only. Select the real Sent/Trash folder,
         * fetch the full message, then return to INBOX so IDLE keeps working. */
        char folder_arg[256] = "", archive_arg[32] = "", folder[256] = "";
        json_get_str(buf, "folder", folder_arg, sizeof(folder_arg));
        json_get_str(buf, "archive", archive_arg, sizeof(archive_arg));
        if (folder_arg[0] && strcmp(folder_arg, "sent_list") != 0 &&
            strcmp(folder_arg, "deleted_list") != 0) {
            snprintf(folder, sizeof(folder), "%s", folder_arg);
        } else {
            int want_trash = strcmp(folder_arg, "deleted_list") == 0 ||
                             strcmp(archive_arg, "deleted") == 0 ||
                             strcmp(archive_arg, "trash") == 0;
            imap_find_archive_folder(s, want_trash, folder, sizeof(folder));
        }
        if (!folder[0]) {
            send_reply(cfd, "{\"ok\":false,\"error\":\"archive folder not found\"}\n");
        } else {
            char sel[512];
            snprintf(sel, sizeof(sel), "RX SELECT \"%s\"\r\n", folder);
            char *sr = imap_cmd(s, "RX", "%s", sel);
            free(sr);
            int ok = emit_mail_read(s, uid);
            char *ir = imap_cmd(s, "RI", "RI SELECT INBOX\r\n");
            free(ir);
            if (ok) send_reply(cfd, "{\"ok\":true}\n");
            else send_reply(cfd, "{\"ok\":false,\"error\":\"message not found\"}\n");
        }
    } else if (strcmp(action, "delete") == 0 && uid > 0) {
        imap_delete(s, uid);
        send_reply(cfd, "{\"ok\":true}\n");
    } else if (strcmp(action, "delete_archive") == 0 && uid > 0) {
        /* Archive entries live in \Sent / \Trash, not INBOX. Deleting them
         * with the normal "delete" command would hit an unrelated INBOX uid
         * and emit a fake new deleted entry. */
        char folder_arg[256] = "", archive_arg[32] = "";
        json_get_str(buf, "folder", folder_arg, sizeof(folder_arg));
        json_get_str(buf, "archive", archive_arg, sizeof(archive_arg));
        int want_trash = strcmp(folder_arg, "deleted_list") == 0 ||
                         strcmp(archive_arg, "deleted") == 0 ||
                         strcmp(archive_arg, "trash") == 0;
        if (imap_delete_archive(s, uid, want_trash))
            send_reply(cfd, "{\"ok\":true}\n");
        else
            send_reply(cfd, "{\"ok\":false,\"error\":\"archive delete failed\"}\n");
    } else if (strcmp(action, "delete_archive_batch") == 0) {
        /* Batch-delete archive entries in one session switch. Robust against
         * the serial callback-chain truncation that made "全选" delete only a
         * few rows. */
        char folder_arg[256] = "", archive_arg[32] = "";
        json_get_str(buf, "folder", folder_arg, sizeof(folder_arg));
        json_get_str(buf, "archive", archive_arg, sizeof(archive_arg));
        int want_trash = strcmp(folder_arg, "deleted_list") == 0 ||
                         strcmp(archive_arg, "deleted") == 0 ||
                         strcmp(archive_arg, "trash") == 0;
        char uids[256][1024];
        memset(uids, 0, sizeof(uids));
        int n = json_get_str_array(buf, "uids", uids, 256);
        if (imap_delete_archive_batch(s, uids, n, want_trash)) {
            char reply[64];
            snprintf(reply, sizeof(reply), "{\"ok\":true,\"count\":%d}\n", n);
            send_reply(cfd, reply);
        } else {
            send_reply(cfd, "{\"ok\":false,\"error\":\"archive batch delete failed\"}\n");
        }
    } else if (strcmp(action, "mark_read") == 0 && uid > 0) {
        imap_mark_read(s, uid);
        send_reply(cfd, "{\"ok\":true}\n");
    } else if (strcmp(action, "attachment") == 0 && uid > 0) {
        int index = json_get_int(buf, "index", -1);
        char dest[1024] = "";
        json_get_str(buf, "dest", dest, sizeof(dest));
        if (index < 0 || !dest[0]) {
            send_reply(cfd, "{\"ok\":false,\"error\":\"invalid request\"}\n");
        } else {
            char *fr = imap_cmd(s, "R2", "R2 UID FETCH %d (BODY.PEEK[])\r\n", uid);
            if (!fr) {
                send_reply(cfd, "{\"ok\":false,\"error\":\"fetch failed\"}\n");
            } else {
                char *raw_msg = imap_fetch_clean(fr);
                free(fr);
                size_t sz = 0;
                int srv = raw_msg ? save_attachment_msg(raw_msg, index, dest, &sz) : -1;
                free(raw_msg);
                if (srv != 0) {
                    send_reply(cfd, "{\"ok\":false,\"error\":\"attachment failed\"}\n");
                } else {
                    char resp[128];
                    snprintf(resp, sizeof(resp), "{\"ok\":true,\"size\":%zu}\n", sz);
                    send_reply(cfd, resp);
                }
            }
        }
    } else if (strcmp(action, "sync") == 0) {
        imap_sync(s);
        /* Panel open triggers sync: also re-emit the list so the newest mail
         * is fetched, not only a NOOP/liveness check. */
        emit_mail_list(s, cfg);
        imap_folder_stats(s, cfg);   /* true sent/deleted counts from server */
        /* Refresh authoritative unseen count on every sync. Essential for
         * servers without IDLE (126/Coremail): new mail is only detected here. */
        imap_unread_count(s);
        send_reply(cfd, "{\"ok\":true}\n");
    } else {
        send_reply(cfd, "{\"ok\":false,\"error\":\"unknown action\"}\n");
    }
    close(cfd);
    imap_enter_idle(s);   /* Resume IDLE. */
}

/* ------------------------------------------------------------------ */
/* main event loop                                                     */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void parse_one_config(const char *json, Config *cfg, int idx) {
    memset(cfg, 0, sizeof(*cfg));
    json_get_str(json, "id", cfg->id, sizeof(cfg->id));
    json_get_str(json, "alias", cfg->alias, sizeof(cfg->alias));
    json_get_str(json, "imap_host", cfg->imap_host, sizeof(cfg->imap_host));
    cfg->imap_port = json_get_int(json, "imap_port", 993);
    json_get_str(json, "pop3_host", cfg->pop3_host, sizeof(cfg->pop3_host));
    cfg->pop3_port = json_get_int(json, "pop3_port", 995);
    json_get_str(json, "smtp_host", cfg->smtp_host, sizeof(cfg->smtp_host));
    cfg->smtp_port = json_get_int(json, "smtp_port", 587);
    json_get_str(json, "email", cfg->email, sizeof(cfg->email));
    json_get_str(json, "password", cfg->password, sizeof(cfg->password));
    json_get_str(json, "smtp_user", cfg->smtp_user, sizeof(cfg->smtp_user));
    json_get_str(json, "mailbox", cfg->mailbox, sizeof(cfg->mailbox));
    json_get_str(json, "protocol", cfg->protocol, sizeof(cfg->protocol));
    cfg->pop3_interval = json_get_int(json, "pop3_interval", 60);
    cfg->days = json_get_int(json, "days", 7);
    if (cfg->days < 1) cfg->days = 7;
    cfg->max_mails = json_get_int(json, "max_mails", 40);
    if (cfg->max_mails < 1) cfg->max_mails = 40;
    if (cfg->max_mails > 500) cfg->max_mails = 500;
    cfg->insecure_tls = json_get_int(json, "insecure_tls", 0);
    json_get_str(json, "auth_mode", cfg->auth_mode, sizeof(cfg->auth_mode));
    json_get_str(json, "client_id", cfg->client_id, sizeof(cfg->client_id));
    json_get_str(json, "tenant_id", cfg->tenant_id, sizeof(cfg->tenant_id));
    json_get_str(json, "oauth_scope", cfg->oauth_scope, sizeof(cfg->oauth_scope));
    json_get_str(json, "token_cache", cfg->token_cache, sizeof(cfg->token_cache));
    /* Fallback id/alias when not supplied (legacy single-account config). */
    if (!cfg->id[0]) snprintf(cfg->id, sizeof(cfg->id), "account%d", idx);
    if (!cfg->alias[0]) snprintf(cfg->alias, sizeof(cfg->alias), "%.127s", cfg->email);
}

/* Split the top-level "accounts" array into individual {...} objects.
 * Config values contain no nested braces, so tracking string/escape state
 * is enough to find each object boundary. */
static int load_accounts(const char *path, Account *out, int max) {
    FILE *f = fopen(path, "r");
    if (!f) { emit("error", "message", "config file missing"); return 0; }
    char buf[262144];
    size_t n = fread(buf, 1, sizeof(buf)-1, f);
    buf[n] = '\0';
    fclose(f);

    const char *arr = strstr(buf, "\"accounts\"");
    if (!arr) {
        /* Legacy flat single-account object. */
        if (max > 0) { parse_one_config(buf, &out[0].cfg, 0); return 1; }
        return 0;
    }
    const char *p = strchr(arr, '[');
    if (!p) return 0;
    p++;
    int count = 0;
    while (p && *p && count < max) {
        const char *start = strchr(p, '{');
        if (!start) break;
        int depth = 0, instr = 0, esc = 0;
        const char *end = start;
        for (; *end; end++) {
            char c = *end;
            if (instr) {
                if (esc) esc = 0;
                else if (c == '\\') esc = 1;
                else if (c == '"') instr = 0;
                continue;
            }
            if (c == '"') instr = 1;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) { end++; break; }
            }
        }
        size_t len = (size_t)(end - start);
        if (len >= sizeof(buf) || len == 0) break;
        char one[16384];
        if (len >= sizeof(one)) len = sizeof(one)-1;
        memcpy(one, start, len); one[len] = '\0';
        parse_one_config(one, &out[count].cfg, count);
        count++;
        p = end;
    }
    return count;
}

/* One-shot command mode: connect to the running daemon's socket, send the
 * JSON request from a file, print the single-line response to stdout. */
static int run_command_mode(const char *socket_path, const char *request_file) {
    FILE *f = fopen(request_file, "rb");
    if (!f) { printf("{\"ok\":false,\"error\":\"no request file\"}\n"); return 1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); printf("{\"ok\":false,\"error\":\"request seek\"}\n"); return 1; }
    long fsz = ftell(f);
    if (fsz < 0 || fsz > 4 * 1024 * 1024) { fclose(f); printf("{\"ok\":false,\"error\":\"request too large\"}\n"); return 1; }
    rewind(f);
    char *req = malloc((size_t)fsz + 1);
    if (!req) { fclose(f); printf("{\"ok\":false,\"error\":\"oom\"}\n"); return 1; }
    size_t n = fread(req, 1, (size_t)fsz, f);
    fclose(f);
    req[n] = '\0';

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { free(req); printf("{\"ok\":false,\"error\":\"socket create\"}\n"); return 1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path)-1);
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        free(req);
        printf("{\"ok\":false,\"error\":\"daemon offline\"}\n");
        close(fd); return 1;
    }
    size_t off = 0;
    int send_err = 0;
    while (off < n) {
        ssize_t s = send(fd, req + off, n - off, MSG_NOSIGNAL);
        if (s <= 0) { send_err = 1; break; }
        off += (size_t)s;
    }
    free(req);
    if (send_err) {
        printf("{\"ok\":false,\"error\":\"send failed\"}\n");
        close(fd); return 1;
    }
    shutdown(fd, SHUT_WR);
    StrBuf resp; sb_init(&resp);
    if (!resp.p) { close(fd); printf("{\"ok\":false,\"error\":\"oom\"}\n"); return 1; }
    for (;;) {
        if (resp.len + 4096 > resp.cap) {
            size_t nc = resp.cap * 2;
            char *nb = realloc(resp.p, nc);
            if (!nb) break;
            resp.p = nb; resp.cap = nc;
        }
        ssize_t r = recv(fd, resp.p + resp.len, resp.cap - resp.len - 1, 0);
        if (r <= 0) break;
        resp.len += (size_t)r;
        resp.p[resp.len] = '\0';
        if (resp.len + 4096 > resp.cap) continue;
        /* Response is one short JSON line ending in '\n'. */
        if (memchr(resp.p, '\n', resp.len) != NULL) break;
    }
    close(fd);
    if (resp.len == 0) { free(resp.p); printf("{\"ok\":false,\"error\":\"no response\"}\n"); return 1; }
    printf("%s", resp.p);
    free(resp.p);
    return 0;
}

int main(int argc, char **argv) {
    const char *config_path = NULL, *socket_path = NULL;
    const char *command_mode = NULL, *request_file = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i+1 < argc) config_path = argv[++i];
        else if (strcmp(argv[i], "--socket") == 0 && i+1 < argc) socket_path = argv[++i];
        else if (strcmp(argv[i], "command") == 0) command_mode = "command";
        else if (strcmp(argv[i], "--request-file") == 0 && i+1 < argc) request_file = argv[++i];
        else if (strcmp(argv[i], "--version") == 0) { printf("maild 1.0.0\n"); return 0; }
    }
    if (command_mode) {
        if (!socket_path || !request_file) {
            fprintf(stderr, "usage: maild command --socket <path> --request-file <file>\n");
            return 2;
        }
        return run_command_mode(socket_path, request_file);
    }
    if (!config_path || !socket_path) {
        fprintf(stderr, "usage: maild --config <file> --socket <path>\n");
        return 2;
    }

    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGPIPE, SIG_IGN);

    memset(g_accounts, 0, sizeof(g_accounts));
    g_account_count = load_accounts(config_path, g_accounts, MAX_ACCOUNTS);
    tls_init();

    unlink(socket_path);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) { return 1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path)-1);
    if (bind(srv, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(srv); return 1; }
    chmod(socket_path, 0600);
    listen(srv, 8);

    /* Write our PID next to the socket so the Luau service can terminate this
     * exact process on restart/recovery instead of pkill-ing every instance
     * (which can kill a just-started replacement). */
    {
        char pid_path[sizeof(addr.sun_path) + 8];
        snprintf(pid_path, sizeof(pid_path), "%s.pid", socket_path);
        FILE *pf = fopen(pid_path, "w");
        if (pf) { fprintf(pf, "%ld\n", (long)getpid()); fclose(pf); }
    }

    g_emit_account = NULL;
    emit("status", "state", "starting");

    /* Connect each account: IMAP IDLE session, or POP3 baseline check. */
    for (int i = 0; i < g_account_count; i++) {
        Account *a = &g_accounts[i];
        g_emit_account = &a->cfg;
        a->pop3_mode = (strcmp(a->cfg.protocol, "pop3") == 0);
        if (a->pop3_mode) {
            pop3_check(&a->cfg, &a->last_uidl);
            a->last_pop3_check = time(NULL);
        } else if (imap_login_select(&a->sess, &a->cfg, 0) == 0) {
            a->imap_online = 1;
            a->sess.cfg = &a->cfg;
            a->last_imap_poll = time(NULL);
            /* IDLE may be unsupported (Coremail); stay online regardless. */
            if (imap_enter_idle(&a->sess) != 0) a->sess.idle_active = 0;
            emit("status", "state", "idle");
        } else {
            a->imap_online = 0;
            a->next_reconnect = time(NULL) + 5;
            emit("status", "state", "disconnected");
        }
    }
    g_emit_account = NULL;

    while (!g_stop) {
        /* fd 0 = control socket; one fd per online IMAP account. */
        struct pollfd fds[MAX_ACCOUNTS + 1];
        int imap_slot[MAX_ACCOUNTS];       /* slot index -> account index */
        fds[0].fd = srv; fds[0].events = POLLIN; fds[0].revents = 0;
        int nfds = 1;
        for (int i = 0; i < g_account_count; i++) {
            Account *a = &g_accounts[i];
            if (a->imap_online && a->sess.c.fd >= 0) {
                imap_slot[nfds] = i;
                fds[nfds].fd = a->sess.c.fd;
                fds[nfds].events = POLLIN;
                fds[nfds].revents = 0;
                nfds++;
            }
        }
        int pr = poll(fds, (nfds_t)nfds, 1000);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) {
            /* 1s tick: renew IMAP IDLE / run POP3 interval per account. */
            time_t now = time(NULL);
            for (int i = 0; i < g_account_count; i++) {
                Account *a = &g_accounts[i];
                g_emit_account = &a->cfg;
                if (a->pop3_mode) {
                    int iv = a->cfg.pop3_interval > 0 ? a->cfg.pop3_interval : 60;
                    if (now - a->last_pop3_check >= iv) {
                        pop3_check(&a->cfg, &a->last_uidl);
                        a->last_pop3_check = now;
                    }
                } else if (!a->imap_online) {
                    /* Self-heal in the background: a session that failed at
                     * startup or dropped later recovers without user action. */
                    imap_reconnect(a, 0);
                } else if (!a->sess.idle_active &&
                    now - a->last_imap_poll >= 30) {
                    /* No IDLE (126/Coremail): poll for new mail + unseen count
                     * every 30s so the badge updates without a panel sync. */
                    imap_poll_no_idle(a);
                    a->last_imap_poll = now;
                } else if (a->sess.idle_active &&
                    now - a->sess.idle_started > 23 * 60) {
                    imap_leave_idle(&a->sess);
                    if (imap_enter_idle(&a->sess) == 0) {
                        emit("status", "state", "idle_renewed");
                    } else {
                        a->sess.idle_active = 0;  /* server dropped IDLE support */
                    }
                }
            }
            g_emit_account = NULL;
            continue;
        }
        if (fds[0].revents & POLLIN) {
            int cfd = accept(srv, NULL, NULL);
            if (cfd >= 0) handle_command(cfd, g_accounts, g_account_count);
        }
        for (int k = 1; k < nfds; k++) {
            if (!(fds[k].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) continue;
            Account *a = &g_accounts[imap_slot[k]];
            g_emit_account = &a->cfg;
            if (fds[k].revents & POLLIN) {
                if (a->sess.idle_active) {
                    char *line = tls_readline_noblock(&a->sess.c);
                    if (line) { imap_on_idle_line(&a->sess, line); free(line); }
                } else {
                    char *line = tls_readline_noblock(&a->sess.c);
                    free(line);
                }
            }
            if (fds[k].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                /* A dropped IMAP connection is a transient, self-healing
                 * event (Coremail closes idle sockets periodically). Do NOT
                 * emit an "error" here: that pinned the UI in an error state
                 * and popped a notification on every benign disconnect. Report
                 * "disconnected" and let the 5s background reconnect recover. */
                tls_close(&a->sess.c);
                a->imap_online = 0;
                a->sess.idle_active = 0;
                a->next_reconnect = time(NULL) + 5;
                emit("status", "state", "disconnected");
            }
        }
        g_emit_account = NULL;
    }

    for (int i = 0; i < g_account_count; i++) {
        if (g_accounts[i].imap_online) tls_close(&g_accounts[i].sess.c);
        free(g_accounts[i].last_uidl);
    }
    close(srv);
    unlink(socket_path);
    {
        char pid_path[sizeof(addr.sun_path) + 8];
        snprintf(pid_path, sizeof(pid_path), "%s.pid", socket_path);
        unlink(pid_path);
    }
    SSL_CTX_free(g_ctx);
    SSL_CTX_free(g_ctx_insecure);
    return 0;
}
