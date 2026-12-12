import json
from pathlib import Path

import pytest

from pqcfit.cbom import to_cbom
from pqcfit.cli import main
from pqcfit.data import ALGOS, CHIPS, estimate_ms
from pqcfit.plan import build_plan
from pqcfit.scan import scan

FIX = Path(__file__).parent / "fixtures" / "esp_app"
SIGNER = Path(__file__).parent / "fixtures" / "signer"


def test_scan_finds_expected_crypto_and_ignores_comments():
    r = scan(FIX)
    fams = {f.family for f in r.findings}
    assert {"ECDSA", "TLS", "RSA", "ECDH", "SHA-1", "SHA-2"} <= fams
    # mbedtls_rsa_pkcs1_sign only appears in a comment
    assert not any(f.family == "RSA" and f.path.endswith(".c") for f in r.findings)
    ecdsa = next(f for f in r.findings if f.family == "ECDSA")
    assert ecdsa.path == "main/app.c" and ecdsa.line == 7 and ecdsa.role == "verify"


def test_chip_detected_from_sdkconfig():
    r = scan(FIX)
    assert r.detected_chip == "esp32c3"
    assert "CONFIG_IDF_TARGET" in r.chip_source


def test_platformio_board_detection(tmp_path):
    (tmp_path / "platformio.ini").write_text("[env:x]\nplatform = raspberrypi\nboard = pico\n")
    (tmp_path / "main.c").write_text("void f(){ uECC_verify(a,b,c,d,e); }\n")
    r = scan(tmp_path)
    assert r.detected_chip == "rp2040"
    assert r.findings[0].family == "ECDSA"


def test_estimate_matches_espressif_measurement():
    # Espressif measured ML-DSA-65 verify at ~44 ms on ESP32-C5 @ 80 MHz.
    chip = CHIPS["esp32c5"]
    from dataclasses import replace

    ms = estimate_ms(ALGOS["ML-DSA-65"], "verify", replace(chip, mhz=80))
    assert 40 < ms < 48


def test_plan_prefers_level3_and_fits_on_esp32c3():
    plan = build_plan(scan(FIX))
    assert plan.verdict == "FEASIBLE"
    recs = {i.need.key: i.recommended.algo for i in plan.items}
    assert recs == {"boot": "ML-DSA-65", "kex": "ML-KEM-768", "verify": "ML-DSA-65"}
    assert [fam for fam, _ in plan.weak] == ["SHA-1"]


def test_tiny_chip_verify_is_blocked():
    plan = build_plan(scan(FIX), chip_key="stm32f0")
    assert plan.verdict == "BLOCKED"
    verify = next(i for i in plan.items if i.need.key == "verify")
    assert verify.recommended is None
    assert any("secure element" in t for t in verify.advice)


def test_signing_on_tiny_chip_is_blocked():
    plan = build_plan(scan(SIGNER), chip_key="stm32f0")
    assert plan.verdict == "BLOCKED"
    sign = plan.items[0]
    assert sign.need.key == "sign" and sign.recommended is None
    assert not any(o.ram_upper_bound for o in sign.options)


def test_cnsa_mode_only_level5():
    plan = build_plan(scan(FIX), cnsa=True)
    for item in plan.items:
        algos = [o.algo for o in item.options if not o.algo.startswith("LMS")]  # CNSA 2.0 allows LMS for firmware
        assert algos in (["ML-KEM-1024"], ["ML-DSA-87"])
        assert item.need.key == "boot" or len(algos) == len(item.options)


def test_free_ram_override_changes_verdict():
    plan = build_plan(scan(FIX), free_ram_kb=50)
    verify = next(i for i in plan.items if i.need.key == "verify")
    assert verify.recommended.algo == "ML-DSA-44"
    assert verify.recommended.verdict == "TIGHT"


def test_unknown_chip_raises():
    with pytest.raises(ValueError):
        build_plan(scan(FIX), chip_key="z80")


def test_cbom_is_cyclonedx_16():
    bom = to_cbom(scan(FIX))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    rsa = next(c for c in bom["components"] if c["name"] == "RSA")
    assert rsa["type"] == "cryptographic-asset"
    assert rsa["cryptoProperties"]["assetType"] == "algorithm"
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert rsa["evidence"]["occurrences"][0]["location"] == "sdkconfig"


def test_cli_outputs_and_exit_codes(tmp_path, capsys):
    cbom, js, md = tmp_path / "c.json", tmp_path / "s.json", tmp_path / "r.md"
    assert main([str(FIX), "--cbom", str(cbom), "--json", str(js), "--md", str(md)]) == 0
    out = capsys.readouterr().out
    assert "VERDICT: FEASIBLE" in out
    assert json.loads(js.read_text())["verdict"] == "FEASIBLE"
    assert json.loads(cbom.read_text())["specVersion"] == "1.6"
    assert "# Post-quantum readiness report" in md.read_text()
    assert main([str(SIGNER), "--chip", "stm32f0"]) == 1
    assert main([str(FIX), "--chip", "stm32f0"]) == 1
    assert main([str(FIX), "--fail-on", "broken"]) == 1
    assert main([str(SIGNER), "--chip", "stm32f0", "--fail-on", "never"]) == 0


def test_empty_project(tmp_path):
    (tmp_path / "main.c").write_text("int main(void){return 0;}\n")
    plan = build_plan(scan(tmp_path))
    assert plan.verdict == "NOTHING TO MIGRATE"


def test_measured_verify_ram_makes_blackpill_feasible(tmp_path):
    # STM32F401 (96 KB SRAM, 48 KB budget): ML-DSA-44 verify needs ~38.8 KiB (Cortex-M4 measurement).
    (tmp_path / "ota.c").write_text("int f(){ return mbedtls_ecdsa_read_signature(a,b,c,d,e); }\n")
    plan = build_plan(scan(tmp_path), chip_key="stm32f401")
    item = plan.items[0]
    assert item.recommended.algo == "ML-DSA-44" and item.recommended.verdict == "TIGHT"
    assert not any(o.ram_upper_bound for o in item.options)
    assert plan.verdict == "FEASIBLE, TIGHT"


def test_verify_uses_less_ram_than_sign():
    for name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        a = ALGOS[name]
        assert a.verify_ram_kb < a.ram_kb


def test_arduino_crypto_library_detected():
    """rweather Arduino Crypto (Meshtastic's library): X25519, XEdDSA and AES-256 are found."""
    found = scan(Path(__file__).parent / "fixtures" / "arduino_crypto")
    families = {f.family for f in found.findings if f.library == "Arduino Crypto"}
    assert {"ECDH", "EdDSA", "AES"} <= families


def test_noise_dh_constant_detected_but_not_bare_name(tmp_path):
    (tmp_path / "hs.c").write_text("static const NoiseProtocolId id = { .dh_id = NOISE_DH_CURVE25519 };\n")
    (tmp_path / "mdns.c").write_text('const char *proto = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";\n')
    found = scan(tmp_path)
    paths = {f.path for f in found.findings if f.library == "Noise protocol" and f.family == "ECDH"}
    assert paths == {"hs.c"}


def test_arduino_tls_client_detected(tmp_path):
    (tmp_path / "mqtt.ino").write_text("BearSSL::WiFiClientSecure_light *tls = new BearSSL::WiFiClientSecure_light(1024, 1024);\n")
    found = scan(tmp_path)
    assert any(f.family == "TLS" and f.library == "Arduino TLS client" for f in found.findings)


def test_algorithm_named_wrappers(tmp_path):
    (tmp_path / "node.cpp").write_text(
        "crypto->setDHPrivateKey(key);\nif (crypto->xeddsa_verify(pk, msg)) {}\nif (hasXeddsaSigned(n)) {}\n")
    found = scan(tmp_path)
    lines = {(f.family, f.line) for f in found.findings}
    assert ("ECDH", 1) in lines and ("EdDSA", 2) in lines
    assert not any(f.line == 3 for f in found.findings)  # reading a stored verdict is not a crypto use


def test_python_build_script_rules(tmp_path):
    (tmp_path / "gen.py").write_text(
        '# CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME in a comment does not count\n'
        'SCHEMES = {"ecdsa256": "CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME"}\n'
        "from cryptography import x509\n")
    found = scan(tmp_path)
    fams = {(f.family, f.line) for f in found.findings}
    assert ("ECDSA", 2) in fams and ("X.509", 3) in fams
    assert not any(f.line == 1 for f in found.findings)


def test_frames_needed_rounds_up():
    from pqcfit.data import LINKS
    from pqcfit.plan import frames_needed

    assert frames_needed(239, LINKS["meshtastic"]) == 1
    assert frames_needed(240, LINKS["meshtastic"]) == 2
    assert frames_needed(2420, LINKS["meshtastic"]) == 11  # ML-DSA-44 signature


def test_link_adds_frames_and_advice():
    plan = build_plan(scan(Path(__file__).parent / "fixtures" / "arduino_crypto"), "nrf52840", link_key="lorawan-eu868")
    assert plan.link is not None and plan.link.payload_bytes == 51
    kex = next(i for i in plan.items if i.need.key == "kex")
    assert kex.recommended is not None
    assert kex.recommended.frames["ciphertext"] == -(-kex.recommended.sizes["ciphertext"] // 51)
    assert any("fragmentation" in tip for tip in kex.advice)


def test_no_link_means_no_frames():
    plan = build_plan(scan(Path(__file__).parent / "fixtures" / "arduino_crypto"), "nrf52840")
    assert plan.link is None
    assert all(not o.frames for i in plan.items for o in i.options)


def test_unknown_link_is_rejected():
    with pytest.raises(ValueError):
        build_plan(scan(FIX), "esp32", link_key="carrier-pigeon")


def test_cli_link_json(tmp_path):
    out = tmp_path / "s.json"
    main([str(Path(__file__).parent / "fixtures" / "arduino_crypto"), "--chip", "nrf52840",
          "--link", "ble", "--json", str(out), "--fail-on", "never"])
    data = json.loads(out.read_text())
    assert data["link"]["payload_bytes"] == 244
    assert all("frames" in o for n in data["needs"] for o in n["options"])


def test_sarif_output(tmp_path):
    out = tmp_path / "r.sarif"
    main([str(Path(__file__).parent / "fixtures" / "arduino_crypto"), "--chip", "nrf52840",
          "--link", "meshtastic", "--sarif", str(out), "--fail-on", "never"])
    sarif = json.loads(out.read_text())
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "pqcfit"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= rule_ids
    ecdh = [r for r in run["results"] if r["ruleId"] == "pqcfit/ecdh"]
    assert ecdh and ecdh[0]["level"] == "error"
    assert "ML-KEM" in ecdh[0]["message"]["text"] and "frames on Meshtastic" in ecdh[0]["message"]["text"]
    loc = ecdh[0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"].endswith("node.cpp") and loc["region"]["startLine"] >= 1
    assert not any(r["ruleId"] == "pqcfit/aes" for r in run["results"])  # quantum-safe: not flagged


BOOTLOADER = Path(__file__).parent / "fixtures" / "bootloader"


def test_bootloader_paths_are_secure_boot():
    plan = build_plan(scan(BOOTLOADER), "nrf52840")
    assert [i.need.key for i in plan.items] == ["boot"]


def test_lms_recommended_when_ml_dsa_does_not_fit():
    plan = build_plan(scan(BOOTLOADER), "stm32f0")
    boot = plan.items[0]
    assert all(o.verdict == "NO FIT" for o in boot.options if o.algo.startswith("ML-DSA"))
    assert boot.recommended is not None and boot.recommended.algo.startswith("LMS")
    assert boot.recommended.ms is None
    assert plan.verdict == "FEASIBLE"


def test_ml_dsa_still_preferred_when_it_fits():
    boot = build_plan(scan(BOOTLOADER), "nrf52840").items[0]
    assert boot.recommended is not None and boot.recommended.algo == "ML-DSA-65"


def test_lms_without_timing_renders(tmp_path):
    out = tmp_path / "s.json"
    rc = main([str(BOOTLOADER), "--chip", "stm32f0", "--json", str(out), "--sarif", str(tmp_path / "r.sarif")])
    assert rc == 0
    rec = json.loads(out.read_text())["needs"][0]["recommended"]
    assert rec["algorithm"].startswith("LMS") and rec["est_ms"] is None


def _blob(*parts: bytes) -> bytes:
    return b"\x00" * 64 + b"\x00\xff".join(parts) + b"\x00" * 64


def test_binary_constants_both_byte_orders(tmp_path):
    from pqcfit.binscan import _BIG_NUMBERS

    p256 = next(be for fam, label, be in _BIG_NUMBERS if label == "NIST P-256 prime")
    c25519 = next(be for fam, label, be in _BIG_NUMBERS if label.startswith("Curve25519"))
    img = tmp_path / "fw.bin"
    img.write_bytes(_blob(p256[::-1], c25519))  # little-endian limbs, big-endian bytes
    found = scan(img)
    assert found.files_scanned == 1
    fams = {f.family: f for f in found.findings}
    assert "ECC" in fams and "little-endian" in fams["ECC"].snippet
    assert "ECDH" in fams and "big-endian" in fams["ECDH"].snippet
    assert all(f.path == "fw.bin" and f.line == 0 for f in found.findings)


def test_binary_symbol_names(tmp_path):
    img = tmp_path / "fw.elf"
    img.write_bytes(_blob(b"mbedtls_ecdsa_verify\x00", b"uECC_shared_secret\x00", b"wc_AesCbcEncrypt\x00"))
    found = {(f.family, f.library) for f in scan(img).findings}
    assert ("ECDSA", "mbedTLS") in found
    assert ("ECDH", "micro-ecc") in found
    assert ("AES", "wolfSSL") in found


def test_intel_hex_is_decoded(tmp_path):
    from pqcfit.binscan import load_image

    payload = b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76"  # AES S-box start
    rec = bytes([len(payload), 0x00, 0x00, 0x00]) + payload
    line = ":" + rec.hex().upper() + f"{(-sum(rec)) & 0xFF:02X}"
    img = tmp_path / "fw.hex"
    img.write_text(line + "\n:00000001FF\n")
    assert load_image(img) == payload
    assert any(f.family == "AES" for f in scan(img).findings)


def test_binary_cli_report(tmp_path):
    img = tmp_path / "fw.bin"
    img.write_bytes(_blob(b"mbedtls_ecdsa_verify\x00"))
    out = tmp_path / "s.json"
    main([str(img), "--chip", "nrf52840", "--json", str(out), "--sarif", str(tmp_path / "r.sarif"), "--fail-on", "never"])
    sites = json.loads(out.read_text())["needs"][0]["sites"]
    assert sites and sites[0].startswith("fw.bin (0x")


def test_arduino_bearssl_client_and_secure_element(tmp_path):
    (tmp_path / "cloud.ino").write_text(
        "BearSSLClient ssl(client);\nECP256Certificate cert;\nWiFiSSLClient plain;\n")
    found = scan(tmp_path)
    got = {(f.family, f.line) for f in found.findings}
    assert ("TLS", 1) in got and ("ECDSA", 2) in got and ("TLS", 3) in got
