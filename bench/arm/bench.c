// Peak stack per operation on Cortex-M by stack painting (QEMU mps2-an386).
// The region below the current stack pointer is painted, the operation runs,
// and the deepest overwritten byte gives the peak depth.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include "api.h"

#define PAINT_BYTES (300 * 1024)
#define MARGIN 512
#define PAT 0xA5u

static uint32_t rng = 0x12345678u;
int PQCLEAN_randombytes(uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; out[i] = (uint8_t)rng; }
    return 0;
}

static uint8_t *paint_lo, *paint_hi;
// The stack pointer is read with inline asm and the region is written through a
// volatile pointer, so the compiler cannot treat the painting as a dead store.
__attribute__((noinline)) static void paint(void) {
    uintptr_t sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    paint_hi = (uint8_t *)(sp - MARGIN);
    paint_lo = paint_hi - PAINT_BYTES;
    for (volatile uint8_t *p = paint_lo; p < paint_hi; p++) *p = PAT;
}
__attribute__((noinline)) static size_t used(void) {
    volatile uint8_t *p = paint_lo;
    while (p < paint_hi && *p == PAT) p++;
    return (size_t)(paint_hi - p) + MARGIN;
}

#ifdef KEM
static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES], ss[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
__attribute__((noinline)) static void op_k(void) { CAT(keypair)(pk, sk); }
__attribute__((noinline)) static void op_a(void) { CAT(enc)(ct, ss, pk); }
__attribute__((noinline)) static void op_b(void) { CAT(dec)(ss2, ct, sk); }
#define NA "encaps"
#define NB "decaps"
#define OPERANDS_A (CRYPTO_PUBLICKEYBYTES + CRYPTO_CIPHERTEXTBYTES + CRYPTO_BYTES)
#define OPERANDS_B (CRYPTO_SECRETKEYBYTES + CRYPTO_CIPHERTEXTBYTES + CRYPTO_BYTES)
#else
static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES], msg[32] = {1, 2, 3};
static size_t siglen;
static int vres = -1;
__attribute__((noinline)) static void op_k(void) { CAT(keypair)(pk, sk); }
__attribute__((noinline)) static void op_a(void) { CAT(signature)(sig, &siglen, msg, sizeof msg, sk); }
__attribute__((noinline)) static void op_b(void) { vres = CAT(verify)(sig, siglen, msg, sizeof msg, pk); }
#define NA "sign"
#define NB "verify"
#define OPERANDS_A (CRYPTO_SECRETKEYBYTES + CRYPTO_BYTES + 32)
#define OPERANDS_B (CRYPTO_PUBLICKEYBYTES + CRYPTO_BYTES + 32)
#endif

static size_t run(void (*fn)(void)) { paint(); fn(); return used(); }

int main(void) {
    size_t k = run(op_k), a = run(op_a), b = run(op_b);
#ifdef KEM
    int ok = memcmp(ss, ss2, CRYPTO_BYTES) == 0;
#else
    int ok = vres == 0;
#endif
    printf("{\"scheme\":\"%s\",\"cpu\":\"%s\",\"ok\":%d,\"keygen_stack\":%u,\"%s_stack\":%u,\"%s_stack\":%u,"
           "\"%s_operands\":%u,\"%s_operands\":%u}\n",
           NAME, CPU, ok, (unsigned)k, NA, (unsigned)a, NB, (unsigned)b, NA, (unsigned)OPERANDS_A, NB, (unsigned)OPERANDS_B);
    return ok ? 0 : 1;
}
