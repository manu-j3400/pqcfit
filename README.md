# pqcfit

[![CI](https://github.com/manu-j3400/pqcfit/actions/workflows/ci.yml/badge.svg)](https://github.com/manu-j3400/pqcfit/actions/workflows/ci.yml)

**Will post-quantum cryptography fit on your microcontroller?**

pqcfit scans an embedded firmware project (ESP-IDF, PlatformIO, Zephyr, MCUboot, Arduino, plain C), finds every place it uses cryptography, and tells you:

1. which of it a quantum computer breaks (RSA, ECDSA, ECDH, Ed25519, DH),
2. what each use should become (ML-KEM for key exchange, ML-DSA or LMS for signatures),
3. **whether that replacement fits your chip's RAM and timing**, with estimates from published measurements,
4. a CycloneDX 1.6 **Cryptography Bill of Materials (CBOM)** you can hand to customers or auditors.

No dependencies. One command.

```bash
pip install pqcfit
pqcfit path/to/firmware --cbom cbom.json --md report.md
```

## Why

- NIST's final IR 8547 (Oct 2026) deprecates quantum-vulnerable public-key crypto after 2030 and disallows it after 2035. Federal contractors inherit the 2030 deadline through EO 14412.
- The EU Cyber Resilience Act requires vulnerability reporting since Sept 2026 and machine-readable SBOMs from Dec 2027.
- Devices you ship today will still be running in 2035.

Enterprise tools inventory cryptography in servers and, for big OEMs, in firmware binaries. None of them answers the question a small device team actually has: *can this chip even run the replacement, and what do I change?* ML-DSA-87 signing needs ~129 KiB of RAM. On many microcontrollers that is the whole budget.

## Example

```
$ pqcfit tests/fixtures/esp_app
Target: ESP32-C3 (RISC-V, 160 MHz, 400 KB SRAM)   [detected from sdkconfig: CONFIG_IDF_TARGET]
RAM budget for crypto: 200 KB (assumed 50% of SRAM free for crypto (override with --free-ram-kb))

VERDICT: FEASIBLE

== Key exchange (TLS / ECDH / DH)  [replaces TLS, ECDH]
Option       Op         Est. time  RAM      Code    Fit
ML-KEM-1024  handshake  26.1 ms    24.6 KB  6.7 KB  FITS
ML-KEM-768   handshake  17.3 ms    17.6 KB  5.2 KB  FITS <- recommended
ML-KEM-512   handshake  10.9 ms    11.7 KB  5.1 KB  FITS
  - Use hybrid X25519MLKEM768 in TLS 1.3 so classical security is kept during the transition.
  - The TLS key share grows from 32 to ~1216 bytes; raise the TLS I/O buffer sizes.
  - Espressif's esp-pqc component (ESP-IDF v6.0+) provides hybrid TLS 1.3 via an mbedTLS override.
```

## Real-world results

Full write-up with method and commits: [docs/findings-2026-12.md](docs/findings-2026-12.md).

| Project | Chip | Finds | Verdict |
|---|---|---|---|
| ESP-IDF `examples/protocols/https_request` | ESP32 | esp-tls client | FEASIBLE: ML-KEM-768 ~11.5 ms |
| ESP-IDF `components/bootloader_support` | ESP32 | ROM ECDSA + secure boot signature check | FEASIBLE: ML-DSA-65 verify ~14.7 ms |
| MCUboot `boot/bootutil` | nRF52840 | ECDSA/RSA/Ed25519 image verify, **ECDH for encrypted images** | FEASIBLE: ML-DSA-65 verify ~69 ms, 61 KiB; CNSA's ML-DSA-87 verify is TIGHT (98 KiB) |
| MCUboot `boot/bootutil` | STM32F401 (96 KB) | same | ML-DSA-44 verify is TIGHT (38.8 KiB); LMS verify FITS (5.7 KB) |
| MCUboot `boot/bootutil` | STM32F0 | same | No ML-DSA variant fits; LMS verify FITS |
| [Meshtastic](https://github.com/meshtastic/firmware) `src` | nRF52840, `--link meshtastic` | X25519 direct-message keys, XEdDSA node signatures (Arduino Crypto), P-256/TLS on the Ethernet API | FEASIBLE in RAM (ML-DSA-65 verify ~69 ms, 61 KiB), but an ML-DSA-65 signature takes 14 LoRa frames and an ML-KEM-768 ciphertext 5 |

## Compiled firmware

Point pqcfit at a `.bin`, `.elf` or Intel `.hex` image instead of a source tree when you only have the binary (vendor firmware, a supplier's module):

```
pqcfit build/zephyr/zephyr.elf --chip nrf52840
```

It looks for two things. First, curve and hash constants: NIST P-256/P-384, secp256k1, Curve25519 and Ed25519 parameters (in both byte orders, since MCU libraries store big numbers as little-endian limbs), the AES S-box, SHA-256 round constants, and the RSA, EC and Ed25519 DER identifiers. Second, crypto function names left in symbol tables and log strings. Constants survive `strip`; names often don't. A constant shows the code is linked in, not that it runs, so treat binary results as an inventory. A 15 MB OpenSSL build scans in under 2 seconds.

## Radio links

On low-bandwidth radios the packet, not the RAM, is often what breaks. `--link` adds how many frames each post-quantum public key, ciphertext and signature needs:

| `--link` | Payload per frame |
|---|---|
| `lora` | 255 B (SX126x/SX127x maximum) |
| `meshtastic` | 239 B (LoRa minus Meshtastic's 16-byte header) |
| `lorawan-eu868` | 51 B (DR0-2 maximum application payload) |
| `ble` | 244 B (Data Length Extension) |
| `ble-legacy` | 20 B (default ATT MTU) |
| `802154` | 102 B (Thread, Zigbee; before security headers) |

Frame counts ignore any fragmentation header, so real protocols need slightly more.

## What it detects

mbedTLS (classic and PSA Crypto API), wolfSSL/wolfCrypt, OpenSSL/BoringSSL, BearSSL, micro-ecc, TinyCrypt, Monocypher, libsodium, ESP-IDF (esp-tls, HTTPS OTA, HTTPS server, secure boot, DS peripheral, ROM verify), MCUboot and Zephyr Kconfig, ESP-IDF `sdkconfig`, rweather's Arduino Crypto (used by Meshtastic), Noise protocol handshakes, and existing post-quantum code (liboqs / esp-pqc, wolfSSL ML-KEM/ML-DSA/LMS). Comments are ignored.

Chip profiles: ESP32, -S2, -S3, -C3, -C5, -C6, -H2, RP2040, RP2350, STM32F0/F401/F411/L476, nRF52840, nRF5340. The chip is detected from `sdkconfig` or `platformio.ini`, or set with `--chip`. Override clock and RAM with `--mhz`, `--sram-kb`, `--free-ram-kb`.

## How the estimates work

Costs come from published measurements of the PQClean reference implementations:

- **RP2040 (Cortex-M0+)**: per-operation cycles and peak memory for every ML-KEM and ML-DSA parameter set (Chhetri, arXiv:2603.19340).
- **Cortex-M4/M33**: 2.0x fewer cycles than M0+ (same paper, Table X, vs pqm4).
- **Espressif RISC-V**: calibrated on Espressif's ESP32-C5 measurement (ML-DSA-65 verify = 3.53 Mcycles). pqcfit's estimate for that case is 44.0 ms at 80 MHz; Espressif measured ~44 ms. Xtensa cores (ESP32, -S3) are assumed to match.

- **LMS** (firmware signing only): LMS/HSS L=1, H=20, W=8 over SHA-256 as measured by wolfSSL for wolfBoot on a Cortex-M0+ (NXP KL26): 5.7 KB peak RAM, 14.9 KB code, 1,776 B signature ([source](https://www.wolfssl.com/?p=47977)). No per-chip timing is published, so pqcfit shows `n/a`. Signature checks in bootloader code (`bootutil/`, `bootloader*/`, `wolfboot/`, `secure_boot*/`) count as secure boot, and pqcfit recommends LMS there when ML-DSA doesn't fit comfortably.
- **Verify-only RAM** for ML-DSA: measured by pqcfit (see [`bench/`](bench/)). Verifying needs ~25% less RAM than signing (ML-DSA-65: 66 KB vs 87 KB), which is the difference between fitting and not on many 96-128 KB parts.

Time is `cycles x core factor / clock`. A replacement **FITS** if its RAM is under 70% of the crypto budget, is **TIGHT** up to 100%, and is **NO FIT** above.

These are first-order estimates for planning. Measure on your hardware before shipping.

## CI

```yaml
- run: pip install pqcfit
- run: pqcfit . --cbom cbom.json --fail-on blocked
```

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # only for sarif
steps:
  - uses: actions/checkout@v4
  - uses: manu-j3400/pqcfit@main
    with:
      chip: nrf52840          # optional; detected from sdkconfig/platformio.ini
      link: ble               # optional radio frame counts
      sarif: pqcfit.sarif     # optional: alerts in the Security tab
```

The report also lands in the job summary.

### GitHub code scanning

`--sarif` writes SARIF 2.1.0. Each quantum-vulnerable call site becomes an alert on its line, with the suggested replacement for your chip in the message. Run it from the repository root so paths match:

```yaml
permissions:
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: pip install pqcfit
  - run: pqcfit . --chip nrf52840 --sarif pqcfit.sarif --fail-on never
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: pqcfit.sarif
      category: pqcfit
```

`--fail-on blocked` (default) exits 1 when a needed replacement cannot fit. `--fail-on broken` exits 1 whenever quantum-vulnerable crypto exists. `--cnsa` restricts choices to the CNSA 2.0 level-5 sets (ML-KEM-1024, ML-DSA-87).

## Roadmap

- SBOM components alongside the CBOM for CRA submissions

## License

MIT
