# Post-quantum readiness of four open-source firmware projects (December 2026)

pqcfit 0.5.0 run against Meshtastic, MCUboot, ESPHome and Tasmota. The short version: on the chips these projects target, the post-quantum replacements fit in RAM. The places where migration gets hard are radio packet size (Meshtastic) and the smallest parts (STM32F0-class), where only hash-based LMS signatures fit.

Timings are estimates scaled from published Cortex-M0+ measurements; RAM for ML-DSA verify and for LMS is measured. See [How the estimates work](../README.md#how-the-estimates-work).

## Summary

| Project (commit) | Chip | Quantum-broken crypto found | Recommended replacement | Fits? |
|---|---|---|---|---|
| [Meshtastic](https://github.com/meshtastic/firmware) `src` (4816713) | nRF52840 | X25519 DM key exchange, XEdDSA node signatures, P-256 + TLS 1.2 (Ethernet API) | ML-KEM-768 (~54 ms, 17.6 KiB); ML-DSA-65 verify (~69 ms, 61.4 KiB) and sign (~246 ms, 84.8 KiB) | RAM yes; LoRa frames no (below) |
| [MCUboot](https://github.com/mcu-tools/mcuboot) `boot` (e710785) | nRF52840 | ECDSA, RSA, Ed25519 image signatures; ECDH/X25519 for encrypted images | ML-DSA-65 verify; ML-KEM-768 | Yes |
| MCUboot `boot` | STM32F401 (96 KB) | same | LMS verify (5.7 KB); ML-KEM-768 | Yes. ML-DSA-44 verify would be tight (38.8 of 48 KiB) |
| MCUboot `boot` | STM32F0 | same | LMS verify (5.7 KB); ML-KEM-512 | Signatures: only LMS fits. Key exchange: tight |
| [ESPHome](https://github.com/esphome/esphome) `components` (2de71662) | ESP32 | TLS/MQTT, RSA, Noise_NNpsk0_25519 API encryption | ML-KEM-768 (~12 ms); ML-DSA-65 verify (~15 ms) | Yes |
| [Tasmota](https://github.com/arendst/Tasmota) `tasmota` (6e24d2e) | ESP32 | BearSSL ECDSA and RSA (TLS for MQTT, AWS IoT) | ML-DSA-65 verify | Yes, but BearSSL has no post-quantum algorithms, so it needs a library change |

## Meshtastic: the radio is the constraint

Meshtastic encrypts direct messages with keys from X25519 and signs node identity with XEdDSA (`src/mesh/CryptoEngine.cpp`). Both are broken by Shor's algorithm, and DMs are exposed to harvest-now-decrypt-later today.

On an nRF52840 the replacements are affordable in compute and RAM. The air interface is not. A LoRa frame carries 255 bytes; after Meshtastic's 16-byte header, 239 are left (`MAX_LORA_PAYLOAD_LEN`, `MESHTASTIC_HEADER_LENGTH` in `src/mesh/RadioInterface.h`).

| Item | Today | Post-quantum | Frames at 239 B |
|---|---|---|---|
| DM public key | 32 B (X25519) | 1,184 B (ML-KEM-768) | 5 |
| Key-exchange ciphertext | none (static DH) | 1,088 B (ML-KEM-768) | 5 |
| Node public key | 32 B | 1,952 B (ML-DSA-65) | 9 |
| Signature | 64 B (XEdDSA) | 3,309 B (ML-DSA-65); 2,420 B (ML-DSA-44) | 14; 11 |

Per-packet post-quantum signatures are not realistic on LoRa. A post-quantum KEM used once per peer, with the result cached, costs 10 frames per pair of nodes and then nothing. Channel traffic (AES with a pre-shared key) needs no new algorithm, only 256-bit keys where 128-bit ones are used.

```
pqcfit src --chip nrf52840 --link meshtastic
```

## MCUboot: LMS matters for small parts

MCUboot verifies images with ECDSA, RSA or Ed25519, and its encrypted-image option uses ECDH (P-256 or X25519) to wrap the image key. pqcfit classifies the checks in `bootutil/` as secure boot.

ML-DSA-65 verify fits comfortably on nRF52840-class parts (256 KB SRAM). On a 96 KB STM32F401, ML-DSA-44 verify needs 38.8 KiB of an assumed 48 KiB budget; on an STM32F0 no ML-DSA set fits. LMS verify needs about 5.7 KB (wolfBoot's Cortex-M0+ measurement), which is why MCUboot's LMS work ([#2707](https://github.com/mcu-tools/mcuboot/pull/2707)) matters for small parts. The encrypted-image key exchange has no post-quantum option yet.

## ESPHome and Tasmota

ESPHome's native API uses Noise `NNpsk0_25519`. The pre-shared key is mixed into the session keys, so recorded traffic stays safe unless the PSK leaks too; its TLS and MQTT paths are the real exposure. On an ESP32 every replacement fits with room to spare.

Tasmota's TLS comes from BearSSL (ECDSA and RSA). The chip has headroom, but BearSSL ships no post-quantum algorithms, so migrating means changing TLS libraries.

## Reproduce

```
pip install pqcfit==0.5.0
git clone --depth 1 https://github.com/meshtastic/firmware && pqcfit firmware/src --chip nrf52840 --link meshtastic
git clone --depth 1 https://github.com/mcu-tools/mcuboot && pqcfit mcuboot/boot --chip stm32f401
```

Results depend on each project's commit; the ones above are listed in the table.


> **Update (0.6.0):** memory figures now come from bare-metal Cortex-M4 measurements in QEMU (`bench/arm`), in KiB, replacing the earlier x86 stack measurements. Verdicts in this document are unchanged.
