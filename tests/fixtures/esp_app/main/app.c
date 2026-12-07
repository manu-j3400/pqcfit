#include "mbedtls/ecdsa.h"
#include "esp_http_client.h"

// mbedtls_rsa_pkcs1_sign(ctx, ...) appears only in this comment and must be ignored
static int verify_ota(mbedtls_ecdsa_context *ctx, const unsigned char *h, size_t hl,
                      const unsigned char *sig, size_t sl) {
    return mbedtls_ecdsa_read_signature(ctx, h, hl, sig, sl);
}

void start(void) {
    esp_http_client_config_t cfg = { .url = "https://example.com" };
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    mbedtls_sha256(NULL, 0, NULL, 0);
    (void)c;
}
