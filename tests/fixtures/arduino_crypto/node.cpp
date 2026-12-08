#include <Curve25519.h>
#include <XEdDSA.h>
#include <CTR.h>
#include <AES.h>
static CTR<AES256> *ctr256 = nullptr;
void keys(uint8_t *pub, uint8_t *priv) { Curve25519::dh1(pub, priv); }
bool shared(uint8_t *k, uint8_t *f) { return Curve25519::dh2(k, f); }
bool check(const uint8_t *s, const uint8_t *pk, const uint8_t *m, size_t n) { return XEdDSA::verify(s, pk, m, n); }
static const char *PROTO = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
