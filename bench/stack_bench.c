// Peak-stack measurement by stack painting: each op runs on its own thread
// with a pre-filled stack; bytes changed = peak stack depth of that op.
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"

#define STK (1024 * 1024)
#define PAINT 0xA5

#ifdef KEM
static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES];
static uint8_t ss[CRYPTO_BYTES], ss2[CRYPTO_BYTES];
static void *op_keygen(void *a) { (void)a; CAT(keypair)(pk, sk); return NULL; }
static void *op_a(void *a) { (void)a; CAT(enc)(ct, ss, pk); return NULL; }
static void *op_b(void *a) { (void)a; CAT(dec)(ss2, ct, sk); return NULL; }
static const char *NA = "encaps", *NB = "decaps";
#else
static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES];
static uint8_t msg[32] = {1, 2, 3};
static size_t siglen;
static int vres = -1;
static void *op_keygen(void *a) { (void)a; CAT(keypair)(pk, sk); return NULL; }
static void *op_a(void *a) { (void)a; CAT(signature)(sig, &siglen, msg, sizeof msg, sk); return NULL; }
static void *op_b(void *a) { (void)a; vres = CAT(verify)(sig, siglen, msg, sizeof msg, pk); return NULL; }
static const char *NA = "sign", *NB = "verify";
#endif

static size_t measure(void *(*fn)(void *)) {
    uint8_t *stk = aligned_alloc(4096, STK);
    memset(stk, PAINT, STK);
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstack(&at, stk, STK);
    pthread_t t;
    pthread_create(&t, &at, fn, NULL);
    pthread_join(t, NULL);
    size_t i = 0;
    while (i < STK && stk[i] == PAINT) i++;
    free(stk);
    return STK - i;
}

int main(void) {
    size_t k = measure(op_keygen), a = measure(op_a), b = measure(op_b);
#ifndef KEM
    if (vres != 0) { fprintf(stderr, "verify failed\n"); return 1; }
#else
    if (memcmp(ss, ss2, CRYPTO_BYTES)) { fprintf(stderr, "kem mismatch\n"); return 1; }
#endif
    printf("%s keygen=%.1fKB %s=%.1fKB %s=%.1fKB\n", NAME, k / 1024.0, NA, a / 1024.0, NB, b / 1024.0);
    return 0;
}
