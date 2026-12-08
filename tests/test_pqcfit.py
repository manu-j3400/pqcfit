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
        assert [o.algo for o in item.options] in (["ML-KEM-1024"], ["ML-DSA-87"])


def test_free_ram_override_changes_verdict():
    plan = build_plan(scan(FIX), free_ram_kb=60)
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
    # STM32F401 (96 KB SRAM, 48 KB budget): ML-DSA-44 verify needs ~43.5 KB measured.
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


def test_noise_protocol_name_detected():
    found = scan(Path(__file__).parent / "fixtures" / "arduino_crypto")
    assert any(f.library == "Noise protocol" and f.family == "ECDH" for f in found.findings)
