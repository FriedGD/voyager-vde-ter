"""Phase G profile·reference 검증과 `run <ID> --transport stage7` 계약 시험.

RF 없이 증명하는 것:
  - profile/reference SHA 변조·gain 불일치·비밀정보 표지는 거부
  - 단일 시나리오 `run <ID> --transport stage7` 계약 불변, `all` 없음
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from common.textout import ensure_utf8_output

ensure_utf8_output()

import apps.scenario_runner as runner
import apps.run_profile as run_profile
import apps.service_run as service_run


def _write_test_profile(tmp: str, *, mutate=None) -> str:
    """실험 기록 없이 임시 v1 프로파일을 만든다. 해시 계산 후에만 변조한다."""
    root = Path(tmp)
    endpoints = {role: {"serial": f"TEST-{role}"} for role in ("MASS-A", "MASS-B", "ROC")}
    gains = {"MASS-A": 1, "MASS-B": 2, "ROC": 3}
    artifact = root / "gain_artifact.json"
    gain_input = root / "gain_artifact_input.json"
    artifact.write_text(json.dumps({"endpoint_common_rx_gain_db": gains}), encoding="utf-8")
    artifact_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
    gain_input.write_text(json.dumps({
        "source_gain_artifact_sha256": artifact_sha,
        "endpoint_common_rx_gain_db": gains,
    }), encoding="utf-8")

    reference = {
        "artifact_type": run_profile.REFERENCE_ARTIFACT_TYPE,
        "schema_version": 1,
        "qualified_source_commit": "0" * 40,
        "qualification_critical_manifest": {"strict_files": {"test-only.py": "a" * 64}},
        "qualification": {
            "run_id": "synthetic-profile-test",
            "tc_results": {f"TC-STAGE7-RR-{n:03d}": {"status": "PASS"} for n in (2, 3, 4)},
        },
        "gain": {
            "artifact_sha256": artifact_sha,
            "artifact_input_sha256": hashlib.sha256(gain_input.read_bytes()).hexdigest(),
            "endpoint_common_rx_gain_db": gains,
        },
        "hardware": {"endpoints": endpoints, "forbidden_legacy_serial": "TEST-EXCLUDED"},
        "wiring_profile": "TEST-ONLY",
        "rf_settings": {"mode": "TEST-ONLY"},
    }
    reference_raw = json.dumps(reference, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(reference_raw).hexdigest()
    sidecar = f"{digest}  qualification-reference.json\n"
    profile = {
        "artifact_type": run_profile.PROFILE_ARTIFACT_TYPE,
        "schema_version": 1,
        "profile_id": "synthetic-profile-test",
        "qualification_reference": {"path": "qualification-reference.json", "sha256": digest},
        "gain": {"artifact_path": str(artifact), "artifact_input_path": str(gain_input)},
        "endpoints": endpoints,
        "wiring_profile": reference["wiring_profile"],
        "rf_settings": reference["rf_settings"],
        "orchestration": {},
        "pi": {"host": "test.invalid"},
        "config_preparation": {},
        "evidence_root": tmp,
        "trust": {
            "certificate_path": "test-only.crt",
            "trust_store_path": "test-only-store",
            "private_key_path": "test-only.key",
            "private_key_required_mode": "0600",
        },
    }
    if mutate:
        profile, reference_raw, sidecar = mutate(profile, reference_raw, sidecar)
    (root / "qualification-reference.json").write_bytes(reference_raw)
    (root / "qualification-reference.sha256").write_bytes(sidecar.encode("ascii"))
    path = root / "stage7-profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return str(path)


def test_profile_and_reference_load():
    with tempfile.TemporaryDirectory() as tmp:
        profile = run_profile.load_profile(_write_test_profile(tmp))
        checks = run_profile.validate_local_bindings(profile)
        assert checks["reference_sha256"]["pass"]
        assert profile["_reference"]["qualification"]["run_id"] == "synthetic-profile-test"


def test_tampered_reference_rejected_before_device_access():
    with tempfile.TemporaryDirectory() as tmp:
        def mutate(profile, reference_raw, sidecar):
            data = json.loads(reference_raw.decode("utf-8"))
            data["gain"]["endpoint_common_rx_gain_db"]["ROC"] = 70
            return profile, json.dumps(data).encode("utf-8"), sidecar
        path = _write_test_profile(tmp, mutate=mutate)
        try:
            run_profile.load_profile(path)
            raise AssertionError("변조된 reference가 통과했다")
        except run_profile.ProfileError as exc:
            assert "sidecar" in str(exc) or "SHA" in str(exc)


def test_tampered_sidecar_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        def mutate(profile, reference_raw, sidecar):
            return profile, reference_raw, "0" * 64 + "  qualification-reference.json\n"
        path = _write_test_profile(tmp, mutate=mutate)
        try:
            run_profile.load_profile(path)
            raise AssertionError("변조된 sidecar가 통과했다")
        except run_profile.ProfileError as exc:
            assert "sidecar SHA mismatch" in str(exc)


def test_profile_reference_sha_mismatch_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        def mutate(profile, reference_raw, sidecar):
            profile["qualification_reference"]["sha256"] = "1" * 64
            return profile, reference_raw, sidecar
        path = _write_test_profile(tmp, mutate=mutate)
        try:
            run_profile.load_profile(path)
            raise AssertionError("profile↔reference SHA 불일치가 통과했다")
        except run_profile.ProfileError as exc:
            assert "reference SHA" in str(exc)


def test_gain_artifact_mismatch_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        fake_gain = os.path.join(tmp, "gain.json")
        with open(fake_gain, "w", encoding="utf-8") as handle:
            json.dump({"endpoint_common_rx_gain_db": {"ROC": 69}}, handle)

        def mutate(profile, reference_raw, sidecar):
            profile["gain"]["artifact_path"] = fake_gain
            return profile, reference_raw, sidecar
        path = _write_test_profile(tmp, mutate=mutate)
        profile = run_profile.load_profile(path)
        try:
            run_profile.validate_local_bindings(profile)
            raise AssertionError("gain artifact 불일치가 통과했다")
        except run_profile.ProfileError as exc:
            assert "gain artifact" in str(exc)


def test_missing_gain_artifact_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        def mutate(profile, reference_raw, sidecar):
            profile["gain"]["artifact_path"] = os.path.join(tmp, "없음.json")
            return profile, reference_raw, sidecar
        profile = run_profile.load_profile(_write_test_profile(tmp, mutate=mutate))
        try:
            run_profile.validate_local_bindings(profile)
            raise AssertionError("없는 gain artifact가 통과했다")
        except run_profile.ProfileError as exc:
            assert "missing" in str(exc)


def test_profile_rejects_secret_markers():
    with tempfile.TemporaryDirectory() as tmp:
        def mutate(profile, reference_raw, sidecar):
            profile["trust"]["private_key_sha256"] = "a" * 64
            return profile, reference_raw, sidecar
        path = _write_test_profile(tmp, mutate=mutate)
        try:
            run_profile.load_profile(path)
            raise AssertionError("개인키 해시 필드가 통과했다")
        except run_profile.ProfileError as exc:
            assert "secret marker" in str(exc)


# ------------------------------------------- `run <ID> --transport stage7` 계약 불변

def test_run_service_session_contract_unchanged():
    """단일 시나리오 stage7 경로의 계약이 바뀌지 않았고 `all`은 받지 않는다."""
    assert callable(service_run.run_service_session)
    import inspect
    parameters = inspect.signature(service_run.run_service_session).parameters
    for name in ("scenario_id", "run_id", "configs_dir", "certificate_case",
                 "results_dir", "spawn", "timeout_s"):
        assert name in parameters, name
    # stage7 필수 인자 검증도 그대로다.
    assert runner.main(["run", "SC-VDE-005", "--transport", "stage7"]) == 2
    # `all` 일괄 실행은 없다.
    assert runner.main(["run", "all", "--transport", "stage7"]) == 2


if __name__ == "__main__":
    for name, value in sorted(globals().items()):
        if name.startswith("test_") and callable(value):
            value()
            print(f"  {name} OK")
    print("PASS: Phase G profile·stage7 run 계약")
