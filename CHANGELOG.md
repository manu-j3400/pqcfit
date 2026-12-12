# Changelog

## 0.6.1 (2026-12-12)

- Recognizes `BearSSLClient`, `WiFiBearSSLClient`, `WiFiSSLClient`, `GSMSSLClient` and `NBSSLClient` (Arduino TLS clients), and the ArduinoECCX08 / SE05x certificate helpers (`ECP256Certificate`, `SElementCSR`) as ECDSA P-256 device keys. Both gaps were found in a held-out evaluation.

## 0.6.0 (2026-12-12)

- Finds TLS through Arduino networking clients (`WiFiClientSecure`, BearSSL `WiFiClientSecure_light`, `ESP_SSLClient`, `NetworkClientSecure`), BearSSL trust anchors and X.509 decoding, esp32_https_server certificates, and Nordic CryptoCell / BLE LESC P-256.
- Flags project functions named after an algorithm (`xeddsa_verify`, `setDHPrivateKey`, `encryptCurve25519`) and Python build scripts that select secure-boot schemes or mbedTLS features, or load keys and certificates with pyca/cryptography.
- A Noise protocol name in a plain string (often only advertised over mDNS) no longer counts as a use; noise-c's `NOISE_DH_CURVE25519` does.
- Memory figures are now bare-metal Cortex-M4 measurements of PQClean (`bench/arm`, QEMU), in KiB to match chip SRAM sizes. ML-DSA-44/65/87 verify: 38.8 / 61.4 / 97.6 KiB.
- On seven firmware projects with hand-labeled ground truth, the share of crypto uses found rose from 25 of 47 (0.5.0) to 42 of 47, with no false positives.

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
