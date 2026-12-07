#include "mbedtls/ecdsa.h"
/* Device attestation: the device signs a challenge with its own key. */
int attest(mbedtls_ecdsa_context *k, unsigned char *h, size_t hl, unsigned char *sig, size_t *sl) {
    return mbedtls_ecdsa_write_signature(k, MBEDTLS_MD_SHA256, h, hl, sig, 72, sl, NULL, NULL);
}
