# Changelog

## 0.5.0 (2026-12-09)

- Scan compiled firmware: pass a `.bin`, `.elf` or Intel `.hex` image. Finds curve and hash constants in both byte orders (they survive `strip`) and crypto function names in symbol tables.

## 0.4.0 (2026-12-09)

- LMS (L=1, H=20, W=8) for secure boot, from wolfBoot's Cortex-M0+ measurement (5.7 KB RAM). Recommended when ML-DSA doesn't fit comfortably.
- Signature checks in bootloader directories (`bootutil/`, `bootloader*/`, `wolfboot/`, `secure_boot*/`) count as secure boot.

## 0.3.0 (2026-12-09)

- `--sarif` writes SARIF 2.1.0 for GitHub code scanning, with the suggested replacement for your chip in each alert.

## 0.2.0 (2026-12-09)

- `--link` reports how many radio frames each post-quantum key, ciphertext and signature needs on LoRa, Meshtastic, LoRaWAN, BLE and 802.15.4.

## 0.1.1 (2026-12-09)

- Detect rweather's Arduino Crypto library (Curve25519, Ed25519/XEdDSA, AES), used by Meshtastic.
- Detect Noise protocol handshakes by protocol name.

## 0.1.0 (2026-12-07)

- First release: source scanning, chip profiles, ML-KEM/ML-DSA sizing, CycloneDX 1.6 CBOM.
