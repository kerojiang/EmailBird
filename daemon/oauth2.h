/* EmailBird OAuth2 (Microsoft identity platform) helper.
 * Implements the device authorization grant and token refresh for XOAUTH2. */
#ifndef EMAILBIRD_OAUTH2_H
#define EMAILBIRD_OAUTH2_H

/* Token set returned by oauth2_get_token / oauth2_load_token. */
typedef struct {
    char access_token[8192];
    char refresh_token[4096];
    long expires_at;      /* epoch seconds */
    char token_type[32];
} OAuthToken;

/* Device-code login. Prints user_code + verification_uri to stdout as
 * {"type":"oauth_device_code",...} events so the Luau layer can show them.
 * Polls until the user authorizes or timeout. Returns 0 on success, -1 on
 * failure. On success, writes token to cache_path. */
int oauth2_device_login(const char *tenant_id, const char *client_id,
                        const char *scope, const char *cache_path,
                        int timeout_seconds);

/* Load a cached token from cache_path. Returns 1 if present (even if expired),
 * 0 if missing/unreadable. */
int oauth2_load_token(const char *cache_path, OAuthToken *tok);

/* Refresh an expired token using its refresh_token. Writes back to cache_path.
 * Returns 0 on success. */
int oauth2_refresh_token(const char *tenant_id, const char *client_id,
                         const char *scope, const char *cache_path,
                         OAuthToken *tok);

/* Return a valid access token: load cache, refresh if expired. Returns a
 * malloc'd token string (caller frees) or NULL. */
char *oauth2_access_token(const char *tenant_id, const char *client_id,
                          const char *scope, const char *cache_path);

/* Build the SASL XOAUTH2 base64 string:
 *   base64("user=" + user + \x01 + "auth=Bearer " + token + \x01\x01)
 * Returns malloc'd string (caller frees). */
char *oauth2_xoauth2_string(const char *user, const char *token);

#endif
