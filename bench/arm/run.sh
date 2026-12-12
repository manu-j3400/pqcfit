#!/bin/sh
# Build every ML-DSA / ML-KEM parameter set for Cortex-M4 and Cortex-M0+ and run in QEMU.
# Usage: ./run.sh /path/to/PQClean > results.jsonl
set -e
PQ=$1; HERE=$(cd "$(dirname "$0")" && pwd); OUT=${OUT:-/tmp/pqarm}; mkdir -p "$OUT"
for cpu in cortex-m4 cortex-m0plus; do
 for s in sign/ml-dsa-44 sign/ml-dsa-65 sign/ml-dsa-87 kem/ml-kem-512 kem/ml-kem-768 kem/ml-kem-1024; do
  kind=${s%%/*}; name=${s#*/}; dir=$PQ/crypto_$kind/$name/clean
  ns=$(grep -o 'PQCLEAN_[A-Z0-9]*_CLEAN' "$dir/api.h" | head -1)
  def="-DCRYPTO_PUBLICKEYBYTES=${ns}_CRYPTO_PUBLICKEYBYTES -DCRYPTO_SECRETKEYBYTES=${ns}_CRYPTO_SECRETKEYBYTES -DCRYPTO_BYTES=${ns}_CRYPTO_BYTES"; [ "$kind" = kem ] && def="$def -DKEM -DCRYPTO_CIPHERTEXTBYTES=${ns}_CRYPTO_CIPHERTEXTBYTES"
  if [ "$kind" = kem ]; then cat="-DCAT(x)=${ns}_crypto_kem_##x"; else cat="-DCAT(x)=${ns}_crypto_sign_##x"; fi
  elf=$OUT/$name-$cpu.elf
  arm-none-eabi-gcc -mcpu=$cpu -mthumb -mfloat-abi=soft -O3 -std=c99 -ffunction-sections -fdata-sections \
    $def "$cat" -DNAME="\"$name\"" -DCPU="\"$cpu\"" -I"$dir" -I"$PQ/common" \
    "$HERE/startup.c" "$HERE/bench.c" "$dir"/*.c "$PQ/common/fips202.c" "$PQ/common/sha2.c" \
    -T "$HERE/link.ld" -nostartfiles --specs=nano.specs --specs=rdimon.specs -Wl,--gc-sections -o "$elf"
  timeout 600 qemu-system-arm -M mps2-an386 -nographic -semihosting-config enable=on,target=native -kernel "$elf"
 done
done
