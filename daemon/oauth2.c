/* EmailBird OAuth2 implementation using libcurl + Microsoft identity platform.
 * Device authorization grant + refresh + XOAUTH2 string builder.
 * License: GPL-3.0 */
#include "oauth2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <curl/curl.h>

/* ---------------- base64 ---------------- */
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_enc(const unsigned char *in, size_t n) {
    size_t outlen = ((n + 2) / 3) * 4 + 1;
    char *out = malloc(outlen);
    if (!out) return NULL;
    size_t i = 0, j = 0;
    while (i + 2 < n) {
        unsigned v = ((unsigned)in[i]<<16)|((unsigned)in[i+1]<<8)|in[i+2];
        out[j++]=B64[(v>>18)&63]; out[j++]=B64[(v>>12)&63];
        out[j++]=B64[(v>>6)&63];  out[j++]=B64[v&63];
        i += 3;
    }
    if (n - i == 1) {
        unsigned v = (unsigned)in[i]<<16;
        out[j++]=B64[(v>>18)&63]; out[j++]=B64[(v>>12)&63]; out[j++]='='; out[j++]='=';
    } else if (n - i == 2) {
        unsigned v = ((unsigned)in[i]<<16)|((unsigned)in[i+1]<<8);
        out[j++]=B64[(v>>18)&63]; out[j++]=B64[(v>>12)&63]; out[j++]=B64[(v>>6)&63]; out[j++]='=';
    }
    out[j]=0;
    return out;
}

/* XOAUTH2 string: base64("user=" + user + \x01 + "auth=Bearer " + token + \x01\x01) */
char *oauth2_xoauth2_string(const char *user, const char *token) {
    size_t n = strlen("user=") + strlen(user) + 1
             + strlen("auth=Bearer ") + strlen(token) + 2;
    unsigned char *raw = malloc(n + 1);
    if (!raw) return NULL;
    size_t k = 0;
    memcpy(raw + k, "user=", 5); k += 5;
    memcpy(raw + k, user, strlen(user)); k += strlen(user);
    raw[k++] = 0x01;
    memcpy(raw + k, "auth=Bearer ", 12); k += 12;
    memcpy(raw + k, token, strlen(token)); k += strlen(token);
    raw[k++] = 0x01; raw[k++] = 0x01;
    raw[k] = 0;
    char *out = b64_enc(raw, k);
    free(raw);
    return out;
}

/* ---------------- tiny JSON string reader (flat) ---------------- */
static int json_str(const char *json, const char *key, char *out, size_t n) {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = strstr(json, needle);
    if (!p) return 0;
    p = strchr(p, ':'); if (!p) return 0; p++;
    while (*p==' '||*p=='\t'||*p=='\n'||*p=='\r') p++;
    if (*p != '"') return 0;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < n) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p=='n') out[i++]='\n';
            else if (*p=='t') out[i++]='\t';
            else if (*p=='r') out[i++]='\r';
            else if (*p=='/') out[i++]='/';
            else out[i++]=*p;
            p++;
        } else out[i++]=*p++;
    }
    out[i]=0;
    return 1;
}

static long json_int(const char *json, const char *key, long def) {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = strstr(json, needle);
    if (!p) return def;
    p = strchr(p, ':'); if (!p) return def; p++;
    while (*p==' '||*p=='\t'||*p=='\n'||*p=='\r') p++;
    return strtol(p, NULL, 10);
}

/* ---------------- HTTP via libcurl ---------------- */
typedef struct { char *data; size_t len, cap; } Buf;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    Buf *b = (Buf*)userdata;
    size_t add = size * nmemb;
    if (b->len + add + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 4096;
        while (nc < b->len + add + 1) nc *= 2;
        char *nb = realloc(b->data, nc);
        if (!nb) return 0;
        b->data = nb; b->cap = nc;
    }
    memcpy(b->data + b->len, ptr, add);
    b->len += add;
    b->data[b->len] = 0;
    return add;
}

/* URL-encode a string. Returns malloc'd. */
static char *url_encode(const char *s) {
    CURL *c = curl_easy_init();
    if (!c) return strdup(s ? s : "");
    char *out = curl_easy_escape(c, s ? s : "", 0);
    char *dup = out ? strdup(out) : strdup("");
    if (out) curl_free(out);
    curl_easy_cleanup(c);
    return dup;
}

/* POST form-encoded to url. Returns malloc'd response body or NULL. */
static char *http_post(const char *url, const char *postfields) {
    CURL *c = curl_easy_init();
    if (!c) return NULL;
    Buf b = {0};
    b.data = malloc(1); b.data[0] = 0; b.cap = 1;
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/x-www-form-urlencoded");
    headers = curl_slist_append(headers, "Accept: application/json");
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_POST, 1L);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, postfields);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &b);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "EmailBird/1.0");
    CURLcode rc = curl_easy_perform(c);
    curl_slist_free_all(headers);
    curl_easy_cleanup(c);
    if (rc != CURLE_OK) { free(b.data); return NULL; }
    return b.data;
}

/* Emit a device-code event so the UI can show it. */
static void emit_event(const char *key, const char *value) {
    char esc[2048]; size_t j = 0;
    for (const char *p = value; *p && j + 2 < sizeof(esc); p++) {
        if (*p=='"') { esc[j++]='\\'; esc[j++]='"'; }
        else if (*p=='\\') { esc[j++]='\\'; esc[j++]='\\'; }
        else esc[j++]=*p;
    }
    esc[j]=0;
    printf("{\"type\":\"oauth_device_code\",\"%s\":\"%s\"}\n", key, esc);
    fflush(stdout);
}

/* ---------------- token cache ---------------- */
static void save_token(const char *path, const OAuthToken *t) {
    /* 以 0600 原子创建：token 含敏感凭据，不能依赖 umask 的 fopen("w") 默认权限。
     * O_CREAT 的 mode 受 umask 收窄（只会更严），再对已存在的旧文件 chmod 0600，
     * 修复历史上可能以 0644 落盘的 token 缓存。 */
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    chmod(path, 0600);
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); return; }
    fprintf(f, "{\"access_token\":\"%s\",\"refresh_token\":\"%s\","
               "\"expires_at\":%ld,\"token_type\":\"%s\"}",
            t->access_token, t->refresh_token, t->expires_at, t->token_type);
    fclose(f);
}

int oauth2_load_token(const char *path, OAuthToken *t) {
    memset(t, 0, sizeof(*t));
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[32768];
    size_t n = fread(buf, 1, sizeof(buf)-1, f);
    buf[n]=0; fclose(f);
    if (!json_str(buf, "access_token", t->access_token, sizeof(t->access_token))) return 0;
    json_str(buf, "refresh_token", t->refresh_token, sizeof(t->refresh_token));
    t->expires_at = json_int(buf, "expires_at", 0);
    json_str(buf, "token_type", t->token_type, sizeof(t->token_type));
    return 1;
}

/* ---------------- device code flow ---------------- */
int oauth2_device_login(const char *tenant_id, const char *client_id,
                        const char *scope, const char *cache_path,
                        int timeout_seconds) {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    char *cid = url_encode(client_id);
    char *sc = url_encode(scope);

    char dev_url[1024];
    snprintf(dev_url, sizeof(dev_url),
             "https://login.microsoftonline.com/%s/oauth2/v2.0/devicecode",
             tenant_id);

    char post[8192];
    snprintf(post, sizeof(post), "client_id=%s&scope=%s", cid, sc);
    char *resp = http_post(dev_url, post);
    free(cid); free(sc);
    if (!resp) { curl_global_cleanup(); return -1; }

    char device_code[4096] = "", user_code[256] = "", verification_uri[1024] = "";
    long interval = 5, expires = 900;
    json_str(resp, "device_code", device_code, sizeof(device_code));
    json_str(resp, "user_code", user_code, sizeof(user_code));
    json_str(resp, "verification_uri", verification_uri, sizeof(verification_uri));
    interval = json_int(resp, "interval", 5);
    expires = json_int(resp, "expires_in", 900);
    free(resp);

    if (!device_code[0] || !user_code[0]) { curl_global_cleanup(); return -1; }

    emit_event("user_code", user_code);
    emit_event("verification_uri", verification_uri);
    emit_event("message", "请在浏览器打开上述地址并输入代码完成授权");

    char tok_url[1024];
    snprintf(tok_url, sizeof(tok_url),
             "https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenant_id);
    char *dc = url_encode(device_code);
    char *cid2 = url_encode(client_id);

    OAuthToken tok;
    memset(&tok, 0, sizeof(tok));
    int rc = -1;
    time_t start = time(NULL);
    long elapsed = 0;
    while (elapsed < expires && (timeout_seconds <= 0 || elapsed < timeout_seconds)) {
        sleep((unsigned)interval);
        elapsed = time(NULL) - start;
        char tpost[8192];
        snprintf(tpost, sizeof(tpost),
                 "grant_type=urn%%3Aietf%%3Aparams%%3Aoauth%%3Agrant-type%%3Adevice_code"
                 "&client_id=%s&device_code=%s",
                 cid2, dc);
        char *tresp = http_post(tok_url, tpost);
        if (tresp) {
            char access[8192] = "", refresh[4096] = "", ttype[32] = "";
            long exp_in = 3600;
            if (json_str(tresp, "access_token", access, sizeof(access))) {
                json_str(tresp, "refresh_token", refresh, sizeof(refresh));
                json_str(tresp, "token_type", ttype, sizeof(ttype));
                exp_in = json_int(tresp, "expires_in", 3600);
                snprintf(tok.access_token, sizeof(tok.access_token), "%s", access);
                snprintf(tok.refresh_token, sizeof(tok.refresh_token), "%s", refresh);
                snprintf(tok.token_type, sizeof(tok.token_type), "%s", ttype);
                tok.expires_at = time(NULL) + exp_in - 60;
                save_token(cache_path, &tok);
                emit_event("message", "授权成功，token 已缓存");
                rc = 0;
                free(tresp);
                break;
            }
            /* Check for errors that mean we should stop. */
            if (strstr(tresp, "expired_token") || strstr(tresp, "access_denied")) {
                free(tresp); break;
            }
            free(tresp);
        }
    }
    free(dc); free(cid2);
    curl_global_cleanup();
    return rc;
}

int oauth2_refresh_token(const char *tenant_id, const char *client_id,
                         const char *scope, const char *cache_path,
                         OAuthToken *tok) {
    (void)scope;
    curl_global_init(CURL_GLOBAL_DEFAULT);
    char *cid = url_encode(client_id);
    char *rt = url_encode(tok->refresh_token);
    char url[1024];
    snprintf(url, sizeof(url),
             "https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenant_id);
    char post[16384];
    snprintf(post, sizeof(post),
             "grant_type=refresh_token&client_id=%s&refresh_token=%s", cid, rt);
    char *resp = http_post(url, post);
    free(cid); free(rt);
    curl_global_cleanup();
    if (!resp) return -1;
    char access[8192] = "", refresh[4096] = "", ttype[32] = "";
    if (!json_str(resp, "access_token", access, sizeof(access))) { free(resp); return -1; }
    json_str(resp, "refresh_token", refresh, sizeof(refresh));
    json_str(resp, "token_type", ttype, sizeof(ttype));
    long exp_in = json_int(resp, "expires_in", 3600);
    snprintf(tok->access_token, sizeof(tok->access_token), "%s", access);
    if (refresh[0]) snprintf(tok->refresh_token, sizeof(tok->refresh_token), "%s", refresh);
    if (ttype[0]) snprintf(tok->token_type, sizeof(tok->token_type), "%s", ttype);
    tok->expires_at = time(NULL) + exp_in - 60;
    free(resp);
    save_token(cache_path, tok);
    return 0;
}

char *oauth2_access_token(const char *tenant_id, const char *client_id,
                          const char *scope, const char *cache_path) {
    OAuthToken tok;
    if (!oauth2_load_token(cache_path, &tok)) return NULL;
    if (tok.expires_at <= time(NULL)) {
        if (oauth2_refresh_token(tenant_id, client_id, scope, cache_path, &tok) != 0)
            return NULL;
    }
    return strdup(tok.access_token);
}
