# Verify-only RAM measurement

pqcfit's ML-DSA verify RAM figures come from this harness. Each operation runs on its own
thread with a pre-painted 1 MB stack; the bytes overwritten give that operation's peak stack.

```bash
git clone --depth 1 https://github.com/PQClean/PQClean.git
P=PQClean; v=65; d=$P/crypto_sign/ml-dsa-$v/clean; N=PQCLEAN_MLDSA${v}_CLEAN
gcc -O3 -I$d -I$P/common -DNAME='"ML-DSA-65"' "-DCAT(x)=${N}_crypto_sign_##x" \
  -DCRYPTO_PUBLICKEYBYTES=${N}_CRYPTO_PUBLICKEYBYTES -DCRYPTO_SECRETKEYBYTES=${N}_CRYPTO_SECRETKEYBYTES \
  -DCRYPTO_BYTES=${N}_CRYPTO_BYTES stack_bench.c $d/*.c $P/common/fips202.c $P/common/randombytes.c \
  -o dsa65 -lpthread && ./dsa65
```

Results (x86-64, gcc -O3, PQClean clean, Dec 2026):

| Algorithm | keygen | sign / encaps | verify / decaps |
|---|---|---|---|
| ML-DSA-44 | 41.9 KB | 56.1 KB | 39.9 KB |
| ML-DSA-65 | 63.9 KB | 82.1 KB | 60.7 KB |
| ML-DSA-87 | 99.9 KB | 124.1 KB | 95.0 KB |
| ML-KEM-512 | 11.0 KB | 13.5 KB | 14.3 KB |
| ML-KEM-768 | 15.0 KB | 18.0 KB | 19.1 KB |
| ML-KEM-1024 | 20.0 KB | 23.6 KB | 25.1 KB |

Cross-check: the sign peaks are within ~5% of the RP2040 totals in arXiv:2603.19340
(56.8 / 86.7 / 131.5 KB, which also count key buffers). pqcfit's verify figure adds the public
key and signature buffers to the measured verify stack. Stack use on a 32-bit MCU can differ
slightly from x86-64; confirm on target for tight budgets.
