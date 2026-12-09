#include "uECC.h"
int check(const uint8_t *pk, const uint8_t *h, const uint8_t *sig) {
    return uECC_verify(pk, h, 32, sig, uECC_secp256r1());
}
