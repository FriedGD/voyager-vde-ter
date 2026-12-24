"""OTA 운영자 RX gain preset (사용자 확정 ROC 45 / MASS-A 45 / MASS-B 41) — CLI 계약.

증명하는 것
  선택      : 무선(OTA)은 활성 readiness release가 있든 없든, 직전 run이 cold였든 preset이었든
              **매 warm 시도에 preset**을 쓴다(seed phase, OPERATOR_PRESET). release·cold artifact의
              gain으로 바뀌지 않는다. cold는 `--cold-calibration`으로만 열린다.
  결속      : gain input은 preset 문서 digest·정책·문서 원문을 싣고, 봉인된 candidate·release는
              OPERATOR_PRESET 출처와 preset 재검증 정책으로 기록된다(측정·seed와 구분).
  실패      : preset 재검증 FAIL이면 workload 0·readiness 미발급으로 끝나고 같은 invocation에서
              cold를 열지 않는다. 다른 출처(seed) artifact로 위장한 candidate는 거부된다.
  동축 불변 : 동축 hub는 종전대로 host profile seed 69(PROFILE_SEED)다.
  소수 금지 : 소수 gain은 preset 문서·config 생성 어디서도 절삭 없이 거부된다.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import standalone_hub_fixtures as hub  # noqa: E402
import standalone_v2_fixtures as fx  # noqa: E402
import test_standalone_run_cli as harness  # noqa: E402
from apps.standalone import local_config, readiness, readiness_run, run_cmd  # noqa: E402
from vdeter.b210_system import host_profiles, rf_profiles  # noqa: E402

PRESET = {"MASS-A": 45, "MASS-B": 41, "ROC": 45}
PRESET_SHA = rf_profiles.rx_gain_operator_preset_document_sha256(rf_profiles.OTA_PROFILE)
SEED = {"MASS-A": 69, "MASS-B": 69, "ROC": 69}
COLD_FAKE = {"MASS-A": 66, "MASS-B": 63, "ROC": 72}   # harness cold path가 봉인하는 값


@pytest.fixture(autouse=True)
def _machine_id(monkeypatch):
    monkeypatch.setattr(local_config, "read_host_machine_id", lambda *a, **k: hub.MACHINE_ID)


def ota_environment(tmp):
    paths, _ = fx.prepare_environment(tmp, qualified=False)
    hardware_path = hub.write_hub_hardware_toml(Path(tmp) / "hardware.toml")
    text = hardware_path.read_text(encoding="utf-8")
    assert 'profile = "C1-C6-STANDARD"' in text
    hardware_path.write_text(text.replace('profile = "C1-C6-STANDARD"',
                                          'profile = "OTA-SINGLE-TX-RX-V1"'), encoding="utf-8")
    return paths


def run(paths, factory, *, serials=None, **overrides):
    kwargs = dict(preflight_fn=hub.hub_fake_preflight(serials),
                  usb_probe=lambda: hub.hub_usb_all(serials),
                  topology_probe=lambda: hub.hub_topology(serials))
    kwargs.update(overrides)
    return harness.run(paths, factory, **kwargs)


def summary_of(session):
    return json.loads((session.run_root / "summary.json").read_text("utf-8"))


def applied_of(session):
    return json.loads(Path(session.kwargs["gain_artifact_path"]).read_text("utf-8"))


def release_record(paths, release):
    return json.loads((paths.readiness_releases / release / readiness.RECORD_BASENAME)
                      .read_text("utf-8"))


def generation_of(paths):
    return json.loads(paths.readiness_state.read_text("utf-8"))["generation"]


# ---------------------------------------------------------------- preset declaration

def test_profile_declares_the_operator_preset_and_coax_has_none():
    document = rf_profiles.rx_gain_operator_preset_document(rf_profiles.OTA_PROFILE)
    assert document["endpoint_rx_gain_db"] == PRESET
    assert document["measured"] is False
    assert document["policy"] == "OPERATOR_PRESET"
    assert document["rf_profile_id"] == "OTA_SINGLE_TX_RX_V1"
    # 요청값 40.5와 1 dB 양자화 근거는 문서 provenance에 그대로 남는다 (값은 정수 41).
    assert document["provenance"]["requested_db"]["MASS-B"] == "40.5"
    assert "40.5" in document["provenance"]["quantization"]
    assert rf_profiles.rx_gain_operator_preset_document(rf_profiles.COAX_PROFILE) is None
    assert rf_profiles.OPERATOR_RX_GAIN_PRESET_POLICY == "OPERATOR_PRESET"
    assert host_profiles.GAIN_SEED_POLICY != rf_profiles.OPERATOR_RX_GAIN_PRESET_POLICY


def test_a_fractional_preset_value_is_refused_not_rounded(monkeypatch):
    broken = json.loads(json.dumps(rf_profiles.OTA_WARM_RX_GAIN_PRESET))
    broken["endpoint_rx_gain_db"]["MASS-B"] = 40.5
    monkeypatch.setitem(rf_profiles._OPERATOR_RX_GAIN_PRESETS,
                        rf_profiles.OTA_PROFILE.lane_map_profile, broken)
    with pytest.raises(ValueError, match="정수 dB"):
        rf_profiles.rx_gain_operator_preset_document(rf_profiles.OTA_PROFILE)


# ---------------------------------------------------------------- selection

def test_ota_selection_is_the_preset_regardless_of_releases_and_cold_results():
    with tempfile.TemporaryDirectory() as tmp:
        paths = ota_environment(tmp)

        def invoke(expected_phase, script=None, **overrides):
            factory = harness.make_session_factory(script)
            code, lines = run(paths, factory, **overrides)
            assert code == run_cmd.EXIT_PASS, lines
            assert len(factory.instances) == 1
            session = factory.instances[0]
            assert session.kwargs["phase"] == expected_phase
            return session, lines

        # 1) release가 없어도 cold가 아니라 preset(seed phase)이다.
        first, lines = invoke("mass-roc-session-seed")
        assert first.wait_ready_timeout_s == 3900.0
        applied = applied_of(first)
        assert applied["endpoint_common_rx_gain_db"] == PRESET
        assert applied["gain_source_policy"] == "OPERATOR_PRESET"
        assert applied["source_gain_artifact_sha256"] == PRESET_SHA
        assert applied["gain_seed_document"]["measured"] is False
        assert applied["gain_seed_document"]["preset_id"] == \
            rf_profiles.OTA_WARM_RX_GAIN_PRESET["preset_id"]
        assert any("[readiness] calibration: OPERATOR PRESET" in line for line in lines)
        assert any("OPERATOR PRESET path" in line and "NO cold session" in line for line in lines)
        plan = json.loads((first.run_root / "plans" / "readiness-plan.json").read_text("utf-8"))
        assert plan["mode"] == "seed"
        assert (plan["cfo"]["probe_tx_gain_db"], plan["cfo"]["probe_rx_gain_db"]) == (40, 60)
        assert plan["gain_revalidation"]["calibration_mode"] == "APPLY_AND_REVERIFY"
        assert plan["gain_revalidation"]["gain_source_policy"] == "OPERATOR_PRESET"
        assert plan["seed_fallback"]["mode"] == "none" and plan["seed_fallback"]["max_attempts"] == 0
        preparation = json.loads((first.run_root / "readiness" / "preparation.json")
                                 .read_text("utf-8"))
        selection = preparation["calibration_selection"]
        assert selection["mode"] == "seed" and "no active release" in selection["reason"]
        assert selection["calibration"]["source"].startswith("operator_preset:")
        block = summary_of(first)["readiness"]
        assert block["issue_status"] == "PROMOTED" and block["mode"] == "seed"
        record = release_record(paths, block["release"])
        calibration = record["binding"]["calibration"]
        assert calibration["source"] == "readiness_preset_revalidation:%s" % block["release"]
        assert calibration["gain_source_policy"] == "OPERATOR_PRESET"
        assert calibration["calibration_policy_id"] == \
            readiness_run.OPERATOR_PRESET_REVALIDATION_POLICY_ID
        assert calibration["seed_document_sha256"] == PRESET_SHA
        assert calibration["endpoint_common_rx_gain_db"] == PRESET
        artifact = json.loads((paths.readiness_releases / block["release"] / "evidence" / "run"
                               / "evidence" / "gain_artifact.json").read_text("utf-8"))
        assert artifact["artifact_type"] == "VDETER_GAIN_OPERATOR_PRESET_REVALIDATED_V1"
        assert artifact["gain_source_policy"] == "OPERATOR_PRESET"
        assert any("operator preset revalidation candidate sealed" in line for line in lines)

        # 2) 활성 release(preset 재검증 artifact)가 적용 가능해도 warm이 아니라 다시 preset이다.
        second, _ = invoke("mass-roc-session-seed")
        assert applied_of(second)["endpoint_common_rx_gain_db"] == PRESET
        assert applied_of(second)["source_gain_artifact_sha256"] == PRESET_SHA
        preparation = json.loads((second.run_root / "readiness" / "preparation.json")
                                 .read_text("utf-8"))
        assert block["release"] in preparation["calibration_selection"]["reason"]

        # 3) cold는 운영자 명시로만 — 자동 선택(seed/preset)과 이유가 override에 남는다.
        cold, _ = invoke("mass-roc-session-cold", cold_calibration=True)
        assert cold.kwargs["gain_artifact_path"] is None
        preparation = json.loads((cold.run_root / "readiness" / "preparation.json")
                                 .read_text("utf-8"))
        override = preparation["calibration_selection"]["operator_override"]
        assert override["automatic_mode"] == "seed"
        assert override["automatic_calibration_source"].startswith("operator_preset:")
        cold_block = summary_of(cold)["readiness"]
        assert cold_block["issue_status"] == "PROMOTED" and cold_block["mode"] == "cold"
        cold_record = release_record(paths, cold_block["release"])
        assert cold_record["binding"]["calibration"]["endpoint_common_rx_gain_db"] == COLD_FAKE

        # 4) cold가 봉인한 다른 gain이 활성 release가 됐어도 다음 warm 시도는 preset 그대로다.
        third, _ = invoke("mass-roc-session-seed")
        assert applied_of(third)["endpoint_common_rx_gain_db"] == PRESET
        assert applied_of(third)["gain_source_policy"] == "OPERATOR_PRESET"
        preparation = json.loads((third.run_root / "readiness" / "preparation.json")
                                 .read_text("utf-8"))
        assert cold_block["release"] in preparation["calibration_selection"]["reason"]
        assert preparation["calibration_selection"]["calibration"]["endpoint_common_rx_gain_db"] \
            == PRESET
        # preset 정의는 run 결과로 바뀌지 않는다.
        assert rf_profiles.OTA_WARM_RX_GAIN_PRESET["endpoint_rx_gain_db"] == PRESET


def test_coax_hub_keeps_the_profile_seed_and_never_sees_the_preset():
    with tempfile.TemporaryDirectory() as tmp:
        paths, _ = fx.prepare_environment(tmp, qualified=False)
        hub.write_hub_hardware_toml(Path(tmp) / "hardware.toml")
        factory = harness.make_session_factory()
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_PASS, lines
        session = factory.instances[0]
        assert session.kwargs["phase"] == "mass-roc-session-seed"
        applied = applied_of(session)
        assert applied["gain_source_policy"] == "PROFILE_SEED"
        assert applied["endpoint_common_rx_gain_db"] == SEED
        assert any("[readiness] calibration: SEED" in line for line in lines)
        plan = json.loads((session.run_root / "plans" / "readiness-plan.json").read_text("utf-8"))
        assert (plan["cfo"]["probe_tx_gain_db"], plan["cfo"]["probe_rx_gain_db"]) == (40, 40)
        assert plan["seed_fallback"]["mode"] == "cold"


# ---------------------------------------------------------------- preset FAIL

def test_preset_revalidation_fail_ends_without_workload_and_without_an_in_run_cold():
    with tempfile.TemporaryDirectory() as tmp:
        paths = ota_environment(tmp)
        generation = generation_of(paths)
        factory = harness.make_session_factory({"seed_fail": True})
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_FAIL
        assert [s.kwargs["phase"] for s in factory.instances] == ["mass-roc-session-seed"]
        session = factory.instances[0]
        assert session.submitted == []
        result = json.loads((session.run_root / "evidence" / "seed_revalidation.json")
                            .read_text("utf-8"))
        assert result["outcome"] == "FAIL" and result["gain_source_policy"] == "OPERATOR_PRESET"
        assert any("operator preset revalidation FAILED" in line
                   and "no cold session is opened in this run" in line for line in lines)
        assert any("No retry" in line for line in lines)
        assert not any("opening ONE cold calibration session" in line for line in lines)
        assert generation_of(paths) == generation
        summary = summary_of(session)
        assert summary["status"] == "FAIL"
        assert summary["attempts"][0]["mode"] == "seed"
        assert summary["attempts"][0].get("seed_revalidation") == "FAIL"
        assert summary["readiness"]["issue_status"] == "NOT_PROMOTED"
        # preset 정의는 실패로도 바뀌지 않는다.
        assert rf_profiles.OTA_WARM_RX_GAIN_PRESET["endpoint_rx_gain_db"] == PRESET


def test_preset_candidate_disguised_as_a_profile_seed_artifact_is_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        paths = ota_environment(tmp)
        generation = generation_of(paths)
        factory = harness.make_session_factory({"seed_type_masquerade": True})
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_FAIL
        session = factory.instances[0]
        assert session.submitted == []
        assert any("operator preset revalidation candidate rejected" in line for line in lines)
        assert generation_of(paths) == generation


# ---------------------------------------------------------------- fractional gain refusal

def test_a_fractional_gain_input_is_refused_at_config_generation(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        paths = ota_environment(tmp)
        real = readiness_run.declared_gain_input

        def fractional(calibration, hardware):
            payload = real(calibration, hardware)
            payload["endpoint_common_rx_gain_db"]["MASS-B"] = 40.5
            return payload

        monkeypatch.setattr(readiness_run, "declared_gain_input", fractional)
        factory = harness.make_session_factory()
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_CONFIG, lines
        assert factory.instances == []
        assert any("정수 dB가 아닙니다" in line for line in lines)
