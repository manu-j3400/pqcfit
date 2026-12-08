"""Detection rules: crypto API calls and config flags in embedded C/C++ projects.

Each rule maps a regex to an algorithm family. Families carry the facts the
rest of pqcfit needs: what the primitive is, whether a quantum computer
breaks it, and what the post-quantum replacement is.

Quantum status:
  broken   - Shor's algorithm breaks it (RSA, ECC, DH). Must be replaced.
  weakened - Grover's algorithm halves its strength (AES-128, SHA-1).
             Usually fixed by a bigger key/hash, no new algorithm needed.
  safe     - Still fine post-quantum at this strength (AES-256, SHA-256+).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Family:
    name: str
    primitive: str  # "signature" | "key-agree" | "pke" | "block-cipher" | "ae" | "hash" | "mac" | "kdf"
    quantum: str  # "broken" | "weakened" | "safe"
    classical_bits: int
    note: str = ""


FAMILIES: dict[str, Family] = {
    "RSA": Family("RSA", "signature", "broken", 112,
                  "RSA signatures and RSA key transport are broken by Shor's algorithm."),
    "ECDSA": Family("ECDSA", "signature", "broken", 128,
                    "Elliptic-curve signatures are broken by Shor's algorithm."),
    "EdDSA": Family("EdDSA", "signature", "broken", 128,
                    "Ed25519 is elliptic-curve based and broken by Shor's algorithm."),
    "ECDH": Family("ECDH", "key-agree", "broken", 128,
                   "Elliptic-curve key agreement (incl. X25519) is broken by Shor's algorithm."),
    "DH": Family("DH", "key-agree", "broken", 112,
                 "Finite-field Diffie-Hellman is broken by Shor's algorithm."),
    "RSA/ECDSA": Family("RSA/ECDSA", "signature", "broken", 112,
                        "Classical signature (RSA or ECDSA, set by key/config); broken by Shor's algorithm."),
    "X.509": Family("X.509", "signature", "broken", 112,
                    "X.509 certificate chains are signed with RSA/ECDSA; broken by Shor's algorithm."),
    "ECC": Family("ECC", "key-agree", "broken", 128,
                  "Generic elliptic-curve use; role (signing vs key agreement) not determined."),
    "TLS": Family("TLS", "key-agree", "broken", 128,
                  "A TLS stack is in use; classical TLS key exchange is harvest-now-decrypt-later exposed."),
    "AES-128": Family("AES-128", "block-cipher", "weakened", 128,
                      "Grover's algorithm reduces AES-128 to ~64-bit strength; prefer AES-256."),
    "AES": Family("AES", "block-cipher", "safe", 256,
                  "AES is quantum-resistant at 256-bit keys; check key size where it is set."),
    "ChaCha20": Family("ChaCha20", "ae", "safe", 256, "256-bit key; quantum-resistant."),
    "3DES": Family("3DES", "block-cipher", "weakened", 112, "Legacy cipher; replace with AES-256."),
    "SHA-1": Family("SHA-1", "hash", "weakened", 63, "Classically broken for collisions; replace."),
    "MD5": Family("MD5", "hash", "weakened", 18, "Classically broken; replace."),
    "SHA-2": Family("SHA-2", "hash", "safe", 128, "SHA-256/384/512 remain fine post-quantum."),
    "SHA-3": Family("SHA-3", "hash", "safe", 128, "Quantum-resistant."),
    "HMAC": Family("HMAC", "mac", "safe", 128, "HMAC with SHA-2/3 remains fine."),
    "KDF": Family("KDF", "kdf", "safe", 128, "HKDF/PBKDF2 with SHA-2 remain fine."),
    "ML-KEM": Family("ML-KEM", "key-agree", "safe", 192, "Post-quantum KEM (FIPS 203). Already migrated."),
    "ML-DSA": Family("ML-DSA", "signature", "safe", 192, "Post-quantum signature (FIPS 204). Already migrated."),
    "LMS": Family("LMS", "signature", "safe", 192, "Stateful hash-based signature (SP 800-208)."),
}


@dataclass(frozen=True)
class Rule:
    family: str
    library: str
    pattern: re.Pattern
    role: str = ""  # optional hint: "sign" | "verify" | "kex" | "boot" | "tls"


def _r(family: str, library: str, regex: str, role: str = "") -> Rule:
    return Rule(family, library, re.compile(regex), role)


# Order matters only for readability; every matching rule fires.
SOURCE_RULES: list[Rule] = [
    # ---------------- mbedTLS (ESP-IDF, Zephyr, Arduino, STM32Cube) ----------------
    _r("RSA", "mbedTLS", r"\bmbedtls_rsa_\w*(?:sign|pkcs1_sign|rsassa_\w*_sign)\w*\s*\(", "sign"),
    _r("RSA", "mbedTLS", r"\bmbedtls_rsa_\w*(?:verify)\w*\s*\(", "verify"),
    _r("RSA", "mbedTLS", r"\bmbedtls_rsa_(?:init|gen_key|import\w*|public|private|pkcs1_\w+)\s*\("),
    _r("ECDSA", "mbedTLS", r"\bmbedtls_ecdsa_(?:sign\w*|write_signature\w*)\s*\(", "sign"),
    _r("ECDSA", "mbedTLS", r"\bmbedtls_ecdsa_(?:verify|read_signature)\w*\s*\(", "verify"),
    _r("ECDSA", "mbedTLS", r"\bmbedtls_ecdsa_(?:init|genkey|from_keypair)\s*\("),
    _r("ECDH", "mbedTLS", r"\bmbedtls_ecdh_\w+\s*\(", "kex"),
    _r("DH", "mbedTLS", r"\bmbedtls_dhm_\w+\s*\(", "kex"),
    _r("ECC", "mbedTLS", r"\bmbedtls_ecp_(?:group_load|gen_key|mul)\w*\s*\("),
    _r("RSA", "mbedTLS", r"\bmbedtls_pk_sign\w*\s*\(", "sign"),
    _r("RSA", "mbedTLS", r"\bmbedtls_pk_verify\w*\s*\(", "verify"),
    _r("TLS", "mbedTLS", r"\bmbedtls_ssl_(?:setup|handshake|conf_\w+|get_peer_cert)\s*\(", "tls"),
    _r("X.509", "mbedTLS", r"\bmbedtls_x509_crt_(?:parse\w*|verify\w*)\s*\(", "verify"),
    _r("AES", "mbedTLS", r"\bmbedtls_(?:aes|gcm|ccm)_\w+\s*\("),
    _r("ChaCha20", "mbedTLS", r"\bmbedtls_chacha\w*\s*\("),
    _r("SHA-1", "mbedTLS", r"\bmbedtls_sha1\w*\s*\("),
    _r("MD5", "mbedTLS", r"\bmbedtls_md5\w*\s*\("),
    _r("SHA-2", "mbedTLS", r"\bmbedtls_sha(?:256|512)\w*\s*\("),
    _r("SHA-3", "mbedTLS", r"\bmbedtls_sha3\w*\s*\("),
    _r("HMAC", "mbedTLS", r"\bmbedtls_md_hmac\w*\s*\("),
    _r("KDF", "mbedTLS", r"\bmbedtls_(?:hkdf|pkcs5_pbkdf2)\w*\s*\("),
    # mbedTLS 3.x PSA crypto API
    _r("ECDSA", "PSA Crypto", r"\bPSA_ALG_(?:DETERMINISTIC_)?ECDSA\b"),
    _r("RSA", "PSA Crypto", r"\bPSA_ALG_RSA_\w+\b"),
    _r("ECDH", "PSA Crypto", r"\bPSA_ALG_ECDH\b", "kex"),
    _r("EdDSA", "PSA Crypto", r"\bPSA_ALG_(?:PURE_EDDSA|ED25519PH)\b"),
    _r("RSA/ECDSA", "PSA Crypto", r"\bpsa_sign_(?:hash|message)\s*\(", "sign"),
    _r("RSA/ECDSA", "PSA Crypto", r"\bpsa_verify_(?:hash|message)\s*\(", "verify"),
    _r("ECDH", "PSA Crypto", r"\bpsa_raw_key_agreement\s*\(", "kex"),
    # ---------------- wolfSSL / wolfCrypt ----------------
    _r("RSA", "wolfSSL", r"\bwc_Rsa\w*Sign\w*\s*\(", "sign"),
    _r("RSA", "wolfSSL", r"\bwc_Rsa\w*Verify\w*\s*\(", "verify"),
    _r("RSA", "wolfSSL", r"\bwc_(?:InitRsaKey|MakeRsaKey|RsaPublicEncrypt|RsaPrivateDecrypt)\w*\s*\("),
    _r("ECDSA", "wolfSSL", r"\bwc_ecc_sign_hash\w*\s*\(", "sign"),
    _r("ECDSA", "wolfSSL", r"\bwc_ecc_verify_hash\w*\s*\(", "verify"),
    _r("ECDH", "wolfSSL", r"\bwc_ecc_shared_secret\w*\s*\(", "kex"),
    _r("ECC", "wolfSSL", r"\bwc_ecc_(?:init|make_key|import_\w+)\w*\s*\("),
    _r("EdDSA", "wolfSSL", r"\bwc_ed25519_\w+\s*\("),
    _r("ECDH", "wolfSSL", r"\bwc_curve25519_\w+\s*\(", "kex"),
    _r("DH", "wolfSSL", r"\bwc_Dh\w+\s*\(", "kex"),
    _r("TLS", "wolfSSL", r"\bwolfSSL_(?:new|connect|accept|CTX_new)\s*\(", "tls"),
    _r("AES", "wolfSSL", r"\bwc_Aes\w+\s*\("),
    _r("SHA-1", "wolfSSL", r"\bwc_(?:InitSha|ShaUpdate|ShaFinal)\s*\("),
    _r("SHA-2", "wolfSSL", r"\bwc_(?:InitSha256|Sha256\w*|InitSha512|Sha512\w*)\s*\("),
    _r("ML-KEM", "wolfSSL", r"\bwc_(?:MlKem|KyberKey)\w*\s*\("),
    _r("ML-DSA", "wolfSSL", r"\bwc_(?:MlDsa|dilithium)\w*\s*\("),
    _r("LMS", "wolfSSL", r"\bwc_(?:Lms|Xmss)\w*\s*\("),
    # ---------------- OpenSSL / BoringSSL (Linux-class devices) ----------------
    _r("RSA", "OpenSSL", r"\b(?:RSA_(?:sign|private_encrypt))\s*\(", "sign"),
    _r("RSA", "OpenSSL", r"\b(?:RSA_(?:verify|public_decrypt))\s*\(", "verify"),
    _r("RSA", "OpenSSL", r"\bRSA_(?:new|generate_key\w*)\s*\("),
    _r("ECDSA", "OpenSSL", r"\bECDSA_(?:do_)?sign\w*\s*\(", "sign"),
    _r("ECDSA", "OpenSSL", r"\bECDSA_(?:do_)?verify\s*\(", "verify"),
    _r("ECDH", "OpenSSL", r"\bECDH_compute_key\s*\(", "kex"),
    _r("RSA", "OpenSSL", r"\bEVP_PKEY_RSA\b"),
    _r("ECC", "OpenSSL", r"\bEVP_PKEY_EC\b"),
    _r("EdDSA", "OpenSSL", r"\bEVP_PKEY_ED25519\b"),
    _r("ECDH", "OpenSSL", r"\bEVP_PKEY_X25519\b", "kex"),
    _r("TLS", "OpenSSL", r"\bSSL_(?:CTX_new|connect|accept)\s*\(", "tls"),
    _r("AES-128", "OpenSSL", r"\bEVP_aes_128_\w+\s*\("),
    _r("AES", "OpenSSL", r"\bEVP_aes_256_\w+\s*\("),
    _r("SHA-1", "OpenSSL", r"\bEVP_sha1\s*\("),
    _r("MD5", "OpenSSL", r"\bEVP_md5\s*\("),
    # ---------------- Small-MCU libraries ----------------
    _r("ECDSA", "micro-ecc", r"\buECC_sign\w*\s*\(", "sign"),
    _r("ECDSA", "micro-ecc", r"\buECC_verify\s*\(", "verify"),
    _r("ECDH", "micro-ecc", r"\buECC_shared_secret\s*\(", "kex"),
    _r("ECC", "micro-ecc", r"\buECC_make_key\s*\("),
    _r("ECDSA", "TinyCrypt", r"\btc_ecdsa_\w+\s*\("),
    _r("AES-128", "TinyCrypt", r"\btc_aes(?:128)?_\w+\s*\("),
    _r("SHA-2", "TinyCrypt", r"\btc_sha256_\w+\s*\("),
    _r("EdDSA", "Monocypher", r"\bcrypto_(?:eddsa|ed25519)_\w+\s*\("),
    _r("ECDH", "Monocypher/libsodium", r"\bcrypto_(?:x25519|scalarmult)\w*\s*\(", "kex"),
    _r("EdDSA", "libsodium", r"\bcrypto_sign(?:_detached|_verify_detached|_keypair)?\s*\("),
    # rweather Arduino Crypto (arduinolibs; used by Meshtastic and many PlatformIO projects)
    _r("ECDH", "Arduino Crypto", r"\bCurve25519::(?:dh1|dh2|eval)\s*\(", "kex"),
    _r("EdDSA", "Arduino Crypto", r"\b(?:Ed25519|XEdDSA)::sign\s*\(", "sign"),
    _r("EdDSA", "Arduino Crypto", r"\b(?:Ed25519|XEdDSA)::verify\s*\(", "verify"),
    _r("ECDSA", "Arduino Crypto", r"\bP521::(?:sign|verify|dh1|dh2)\s*\("),
    _r("AES-128", "Arduino Crypto", r"<\s*AES128\s*>|\bAES128\s+\w+\s*;"),
    _r("AES", "Arduino Crypto", r"<\s*AES256\s*>|\bAES256\s+\w+\s*;"),
    # Noise protocol handshakes (noise-c and others) name their DH function in the protocol string
    _r("ECDH", "Noise protocol", r"[\"']Noise_\w*_(?:25519|448)_\w+[\"']", "kex"),
    _r("ECDSA", "BearSSL", r"\bbr_ecdsa_\w+\s*\("),
    _r("RSA", "BearSSL", r"\bbr_rsa_\w+\s*\("),
    _r("TLS", "BearSSL", r"\bbr_ssl_client_init_full\s*\(", "tls"),
    # ---------------- ESP-IDF platform APIs ----------------
    _r("TLS", "ESP-IDF esp-tls",
       r"\besp_tls_(?:conn_(?:http_)?new\w*|init|server_session_create)\s*\(|\besp_http_client_init\s*\(", "tls"),
    _r("TLS", "ESP-IDF HTTPS", r"\besp_https_ota\w*\s*\(|\bhttpd_ssl_start\s*\(", "tls"),
    _r("RSA/ECDSA", "ESP-IDF secure boot",
       r"\besp_secure_boot_(?:verify\w*|check_signature\w*)\s*\(", "boot"),
    _r("RSA", "ESP-IDF ROM", r"\bets_rsa_pss_verify\w*\s*\(", "boot"),
    _r("ECDSA", "ESP-IDF ROM", r"\bets_ecdsa_verify\w*\s*\(", "boot"),
    _r("TLS", "ESP-IDF MQTT", r"\besp_mqtt_client_init\s*\(", "tls"),
    _r("RSA", "ESP-IDF DS peripheral", r"\besp_ds_(?:sign|start_sign)\w*\s*\(", "sign"),
    _r("ML-KEM", "esp-pqc / liboqs", r"\bOQS_KEM_(?:new|keypair|encaps|decaps)\w*\s*\(|\bOQS_KEM_alg_ml_kem_\d+\b"),
    _r("ML-DSA", "esp-pqc / liboqs", r"\bOQS_SIG_(?:new|sign|verify)\w*\s*\(|\bOQS_SIG_alg_ml_dsa_\d+\b"),
]

# sdkconfig / Kconfig / defconfig flags (ESP-IDF, Zephyr).
CONFIG_RULES: list[Rule] = [
    _r("RSA", "ESP-IDF secure boot", r"^CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME=y", "boot"),
    _r("ECDSA", "ESP-IDF secure boot", r"^CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME=y", "boot"),
    _r("ECDSA", "ESP-IDF secure boot", r"^CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME=y", "boot"),
    _r("AES", "ESP-IDF flash encryption", r"^CONFIG_SECURE_FLASH_ENC_ENABLED=y"),
    _r("TLS", "mbedTLS config", r"^CONFIG_MBEDTLS_TLS_(?:CLIENT|SERVER)=y", "tls"),
    _r("ECDH", "mbedTLS config", r"^CONFIG_MBEDTLS_KEY_EXCHANGE_ECDHE_\w+=y", "kex"),
    _r("RSA", "mbedTLS config", r"^CONFIG_MBEDTLS_KEY_EXCHANGE_RSA=y", "kex"),
    _r("SHA-1", "mbedTLS config", r"^CONFIG_MBEDTLS_SHA1_C=y"),
    _r("TLS", "Zephyr", r"^CONFIG_NET_SOCKETS_SOCKOPT_TLS=y", "tls"),
    _r("ECDSA", "MCUboot", r"^CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y", "boot"),
    _r("RSA", "MCUboot", r"^CONFIG_BOOT_SIGNATURE_TYPE_RSA=y", "boot"),
    _r("EdDSA", "MCUboot", r"^CONFIG_BOOT_SIGNATURE_TYPE_ED25519=y", "boot"),
]

SOURCE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".ino"}
CONFIG_NAMES = {"sdkconfig", "sdkconfig.defaults", "prj.conf", "defconfig", ".config"}
SKIP_DIRS = {".git", "build", "managed_components", ".pio", "node_modules", "__pycache__", "venv", ".venv"}
