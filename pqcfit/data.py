"""Measured costs of post-quantum algorithms and chip profiles.

Every number here comes from a published measurement. pqcfit scales them to
a target chip by clock speed and an architecture factor, so its estimates are
first-order: good for "fits / tight / does not fit" decisions, not for final
timing budgets. Run the real thing on hardware before shipping.

Sources
  [RP2040]  R. Chhetri, "Benchmarking NIST-Standardised ML-KEM and ML-DSA on
            ARM Cortex-M0+", arXiv:2603.19340 (2026). PQClean reference C,
            RP2040 @ 125 MHz. Tables VII-X.
  [ESP]     Espressif, "Post-Quantum Cryptography on ESP32" (Oct 2026),
            developer.espressif.com. ML-DSA-65 verify = 3,533,980 cycles on
            ESP32-C5; hybrid Secure Boot V2 adds ~78 ms at 80 MHz.
  [FIPS]    FIPS 203 / FIPS 204 parameter sets (key, ciphertext, signature sizes).
  [STACK]   pqcfit's own measurement (Dec 2026, bench/arm): PQClean "clean"
            (commit 0586a82) built with arm-none-eabi-gcc -O3 for Cortex-M4 and
            Cortex-M0+, run bare-metal in QEMU (mps2-an386); peak stack per
            operation by stack painting, plus the operand buffers the caller must
            hold. Cross-check: ML-DSA sign totals (56,808 / 86,817 / 132,007 B)
            match [RP2040]'s 56.8 / 86.7 / 131.5 KB to within 0.4%.

Memory is in KiB (1024 B) throughout, the unit of the chip SRAM sizes below.
"""

from __future__ import annotations

from dataclasses import dataclass

# --------------------------------------------------------------------------- #
# Algorithm costs, baseline = Cortex-M0+ cycles (kilocycles) and memory (KiB).
# kcycles = measured ms on RP2040 x 125 MHz.  [RP2040]
# ram_kb is the peak stack + operands over all operations (signing, or decapsulation
# for ML-KEM); verify_ram_kb is the verify-only peak. Both measured on Cortex-M4 [STACK].
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class PQAlgo:
    name: str
    kind: str  # "kem" | "sig"
    nist_level: int
    ops_kcycles: dict  # op -> kilocycles on Cortex-M0+
    ram_kb: float  # peak stack + key buffers
    code_kb: float
    sizes: dict  # bytes: public key, ciphertext / signature
    verify_ram_kb: float | None = None  # signatures only: verify-only peak [STACK]


ALGOS: dict[str, PQAlgo] = {
    "ML-KEM-512": PQAlgo("ML-KEM-512", "kem", 1,
                         {"keygen": 1242.5, "encaps": 1441.3, "decaps": 1778.8, "handshake": 4464},
                         11.7, 5.1, {"public_key": 800, "ciphertext": 768}),
    "ML-KEM-768": PQAlgo("ML-KEM-768", "kem", 3,
                         {"keygen": 2002.5, "encaps": 2322.5, "decaps": 2752.5, "handshake": 7077},
                         17.6, 5.2, {"public_key": 1184, "ciphertext": 1088}),
    "ML-KEM-1024": PQAlgo("ML-KEM-1024", "kem", 5,
                          {"keygen": 3147.5, "encaps": 3512.5, "decaps": 4056.3, "handshake": 10716},
                          24.6, 6.7, {"public_key": 1568, "ciphertext": 1568}),
    "ML-DSA-44": PQAlgo("ML-DSA-44", "sig", 2,
                        {"keygen": 4975, "sign": 19862.5, "verify": 5500},
                        55.5, 8.9, {"public_key": 1312, "signature": 2420}, 38.8),
    "ML-DSA-65": PQAlgo("ML-DSA-65", "sig", 3,
                        {"keygen": 8550, "sign": 32075, "verify": 9025},
                        84.8, 8.4, {"public_key": 1952, "signature": 3309}, 61.4),
    "ML-DSA-87": PQAlgo("ML-DSA-87", "sig", 5,
                        {"keygen": 14287.5, "sign": 44400, "verify": 15025},
                        128.9, 8.7, {"public_key": 2592, "signature": 4627}, 97.6),
}

# --------------------------------------------------------------------------- #
# Radio links: usable payload bytes per frame. Post-quantum keys, ciphertexts and
# signatures are kilobytes, so on low-bandwidth radios the frame count, not RAM,
# can be what blocks a migration.
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Link:
    name: str
    payload_bytes: int
    note: str


LINKS: dict[str, Link] = {
    "lora": Link("LoRa (raw)", 255, "SX126x/SX127x maximum payload"),
    "meshtastic": Link("Meshtastic LoRa", 239, "255-byte LoRa payload minus Meshtastic's 16-byte header"),
    "lorawan-eu868": Link("LoRaWAN EU868, DR0-2", 51, "maximum application payload at the slowest data rates"),
    "ble": Link("BLE with Data Length Extension", 244, "251-byte LL payload minus L2CAP and ATT headers"),
    "ble-legacy": Link("BLE, default ATT MTU", 20, "23-byte ATT MTU minus the 3-byte ATT header"),
    "802154": Link("IEEE 802.15.4 (Thread, Zigbee)", 102,
                   "127-byte frame minus up to 25 bytes of MAC overhead, before security headers"),
}

# Stateful hash-based signatures for firmware signing (CNSA 2.0 names LMS/XMSS for this).
# Verify-only figures for LMS/HSS L=1, H=20, W=8 over SHA-256, measured by wolfSSL for
# wolfBoot on a Cortex-M0+ (NXP KL26): 14.9 KB code, 5.7 KB peak RAM, 1776 B signature [WOLFBOOT-KL26].
# No per-chip timing is published, so pqcfit reports none.
LMS = PQAlgo("LMS-H20-W8", "sig", 5, {}, 5.7, 14.9, {"public_key": 60, "signature": 1776}, 5.7)

# Preferred order when picking the strongest variant that fits.
KEM_LADDER = ["ML-KEM-1024", "ML-KEM-768", "ML-KEM-512"]
SIG_LADDER = ["ML-DSA-87", "ML-DSA-65", "ML-DSA-44"]

# --------------------------------------------------------------------------- #
# Chip profiles. SRAM and clock are datasheet values; override with
# --sram-kb / --mhz for your exact part. cycle_factor scales Cortex-M0+
# cycle counts to this core:
#   Cortex-M4/M33/M7 : 0.49  ([RP2040] Table X: M0+ is 2.0x the cycles of M4)
#   Espressif RISC-V : 0.39  ([ESP] ML-DSA-65 verify 3.53 Mcycles vs 9.03 on M0+)
#   Xtensa LX6/LX7   : 0.39  (assumed equal to Espressif RISC-V; unmeasured)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Chip:
    name: str
    core: str
    mhz: float
    sram_kb: float
    cycle_factor: float
    factor_note: str


CHIPS: dict[str, Chip] = {
    "esp32": Chip("ESP32", "Xtensa LX6", 240, 520, 0.39, "assumed (Espressif RISC-V calibration)"),
    "esp32s2": Chip("ESP32-S2", "Xtensa LX7", 240, 320, 0.39, "assumed (Espressif RISC-V calibration)"),
    "esp32s3": Chip("ESP32-S3", "Xtensa LX7", 240, 512, 0.39, "assumed (Espressif RISC-V calibration)"),
    "esp32c3": Chip("ESP32-C3", "RISC-V", 160, 400, 0.39, "calibrated on ESP32-C5"),
    "esp32c5": Chip("ESP32-C5", "RISC-V", 240, 384, 0.39, "calibrated on ESP32-C5"),
    "esp32c6": Chip("ESP32-C6", "RISC-V", 160, 512, 0.39, "calibrated on ESP32-C5"),
    "esp32h2": Chip("ESP32-H2", "RISC-V", 96, 320, 0.39, "calibrated on ESP32-C5"),
    "rp2040": Chip("RP2040", "Cortex-M0+", 125, 264, 1.0, "measured baseline"),
    "rp2350": Chip("RP2350", "Cortex-M33", 150, 520, 0.49, "from Cortex-M4 ratio"),
    "stm32f0": Chip("STM32F0", "Cortex-M0", 48, 32, 1.0, "M0+ baseline"),
    "stm32f401": Chip("STM32F401", "Cortex-M4", 84, 96, 0.49, "from Cortex-M4 ratio"),
    "stm32f411": Chip("STM32F411", "Cortex-M4", 100, 128, 0.49, "from Cortex-M4 ratio"),
    "stm32l4": Chip("STM32L476", "Cortex-M4", 80, 128, 0.49, "from Cortex-M4 ratio"),
    "nrf52840": Chip("nRF52840", "Cortex-M4", 64, 256, 0.49, "from Cortex-M4 ratio"),
    "nrf5340": Chip("nRF5340", "Cortex-M33", 128, 512, 0.49, "from Cortex-M4 ratio"),
}

# platformio.ini `board =` / `platform =` hints -> chip key
BOARD_HINTS: list[tuple[str, str]] = [
    ("esp32-s3", "esp32s3"), ("esp32s3", "esp32s3"),
    ("esp32-s2", "esp32s2"), ("esp32s2", "esp32s2"),
    ("esp32-c3", "esp32c3"), ("esp32c3", "esp32c3"),
    ("esp32-c6", "esp32c6"), ("esp32c6", "esp32c6"),
    ("esp32", "esp32"),
    ("pico2", "rp2350"), ("rp2350", "rp2350"),
    ("pico", "rp2040"), ("rp2040", "rp2040"),
    ("nrf52840", "nrf52840"), ("nrf5340", "nrf5340"),
    ("blackpill_f411", "stm32f411"), ("nucleo_f411", "stm32f411"),
    ("blackpill_f401", "stm32f401"), ("nucleo_f401", "stm32f401"),
    ("nucleo_l476", "stm32l4"),
]


def estimate_ms(algo: PQAlgo, op: str, chip: Chip) -> float:
    """Milliseconds for one operation on `chip`, scaled from M0+ cycles."""
    return algo.ops_kcycles[op] * chip.cycle_factor / chip.mhz
