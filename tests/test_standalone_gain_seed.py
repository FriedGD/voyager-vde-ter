"""RX gain seed 69 dB — `vdeter run` 계약 시험 (RF·SSH·Git 없음, fake coordinator session).

증명하는 것
  선택      : 적용 가능한 측정 gain이 없는 powered-hub root는 seed path(`mass-roc-session-seed`,
              OPERATIONAL config, cold 상한 3900 s)를 연다. gain input은 host profile의 PROFILE_SEED
              선언값(69/69/69)과 그 문서 digest이고, 측정 artifact로 표기되지 않는다.
              legacy Pi profile(seed 없음)은 종전처럼 cold다.
  PASS      : seed 재검증 candidate가 봉인·승격되고(root-local release), 다음 run은 그 artifact로
              warm이다. candidate 출처는 PROFILE_SEED·APPLY_AND_REVERIFY 그대로 남는다.
  FAIL      : seed session은 workload 0으로 끝나고 같은 invocation에서 cold session을 정확히 한 번
              연다. cold PASS면 그 측정 gain으로 workload를 진행하고, cold FAIL이면 fail-closed다
              (세 번째 session 없음). seed 재검증 FAIL이 아닌 bring-up 실패는 cold를 열지 않는다.
  봉인 검사 : 변조·quiescent 미확인·측정 artifact로 위장한 candidate는 거부(workload 0).
  재선택    : hardware(serial) binding이 바뀌면 이전 artifact를 쓰지 않고 seed를 다시 검증한다.
  root 격리 : 다른 deployment root의 release·artifact를 읽지 않는다 (동적 파일 접근 기록).
  경로 공통 : 정상·TBB replay·Type 0 준비가 같은 gain input을 쓴다.
"""

from __future__ import annotations

import builtins
import io
import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HERE = os.path.dirname(os.path.abspath(__file__))
for _entry in (_REPO, _HERE, os.path.join(_REPO, "VDETER"), os.path.join(_REPO, "VDETER", "src")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

import standalone_hub_fixtures as hub  # noqa: E402
import standalone_v2_fixtures as fx  # noqa: E402
import test_standalone_run_cli as harness  # noqa: E402
from apps.standalone import local_config, readiness, readiness_run, run_cmd  # noqa: E402
from vdeter.b210_system import host_profiles  # noqa: E402

SEED = {"MASS-A": 69, "MASS-B": 69, "ROC": 69}
SEED_SHA = host_profiles.rx_gain_seed_document_sha256(host_profiles.PI_POWERED_HUB_PROFILE)


@pytest.fixture(autouse=True)
def _machine_id(monkeypatch):
    """powered-hub template의 host_machine_id provisioning — /etc/machine-id 대신 고정값."""
    monkeypatch.setattr(local_config, "read_host_machine_id", lambda *a, **k: hub.MACHINE_ID)


def hub_environment(tmp):
    paths, _ = fx.prepare_environment(tmp, qualified=False)
    hub.write_hub_hardware_toml(Path(tmp) / "hardware.toml")
    return paths


def run(paths, factory, *, serials=None, **overrides):
    kwargs = dict(preflight_fn=hub.hub_fake_preflight(serials),
                  usb_probe=lambda: hub.hub_usb_all(serials),
                  topology_probe=lambda: hub.hub_topology(serials))
    kwargs.update(overrides)
    return harness.run(paths, factory, **kwargs)


def summary_of(session):
    return json.loads((session.run_root / "summary.json").read_text("utf-8"))


def release_record(paths, release):
    return json.loads((paths.readiness_releases / release / readiness.RECORD_BASENAME)
                      .read_text("utf-8"))


# ---------------------------------------------------------------- profile declaration

def test_profile_declares_seed_69_and_it_is_not_a_measurement():
    document = host_profiles.rx_gain_seed_document(host_profiles.PI_POWERED_HUB_PROFILE)
    assert document == {
        "artifact_type": "VDETER_HOST_PROFILE_RX_GAIN_SEED_V1", "schema_version": 1,
        "policy": "PROFILE_SEED", "host_profile": host_profiles.PI_POWERED_HUB_PROFILE,
        "measured": False, "endpoint_rx_gain_seed_db": SEED}
    assert document["artifact_type"] != "STAGE7_GAIN_ARTIFACT_V1"
    assert host_profiles.rx_gain_seed_document(host_profiles.LEGACY_PI_PROFILE) is None
    # 문서 digest는 canonical bytes에서 나온다 — profile·schema·값 어느 것이 바뀌어도 달라진다.
    import hashlib
    assert SEED_SHA == hashlib.sha256(host_profiles.rx_gain_seed_document_bytes(
        host_profiles.PI_POWERED_HUB_PROFILE)).hexdigest()


def test_selection_prefers_measured_artifacts_and_legacy_stays_cold():
    hardware = dict(hub.HUB_HARDWARE)
    kwargs = dict(reference=None, qualification_applicable=False,
                  readiness_snapshot={"active": None}, hardware=hardware, preflight={},
                  environment_manifest={}, installation_record={}, partial_binding={})
    selection = readiness_run.select_calibration_source(**kwargs)
    assert selection["mode"] == "seed"
    assert selection["calibration"]["gain_source_policy"] == "PROFILE_SEED"
    assert selection["calibration"]["endpoint_common_rx_gain_db"] == SEED
    assert selection["calibration"]["seed_document_sha256"] == SEED_SHA
    assert selection["calibration"]["artifact_sha256"] is None   # 측정 artifact가 아니다
    legacy = dict(kwargs, hardware=fx.HARDWARE)
    assert readiness_run.select_calibration_source(**legacy)["mode"] == "cold"


def test_seed_plan_is_cfo_plus_revalidation_without_search():
    plan = readiness_run.readiness_plan("seed", readiness_id="ready-20260929T000000Z-00000000",
                                        run_id="run-x", calibration=None, preparation_cap_s=3900)
    assert plan["phase"] == "CALIBRATION_PREPARATION" and plan["hard_cap_s"] == 3900
    assert plan["implicit_retry"] == 0 and "adaptive_gain" not in plan
    assert plan["gain_revalidation"]["calibration_mode"] == "APPLY_AND_REVERIFY"
    assert plan["gain_revalidation"]["planned_bursts"] == 6 * 103
    assert plan["host_time"]["acquisition_attempts"] == 2
    assert plan["seed_fallback"] == {"on": "SEED_REVALIDATION_FAILED", "mode": "cold",
                                     "max_attempts": 1, "new_session": True,
                                     "workload_before_gain_verified": 0}
    assert plan["explicit_planned_bursts_total"] == 30 + 618 + 120


def test_ota_hub_uses_the_operator_preset_and_profile_switch_never_reuses_gain():
    """The same powered-hub hardware uses the OTA operator preset (seed phase, OPERATOR_PRESET) for
    every OTA warm attempt, host-profile seed only for coax, and cold only on operator request.
    (OTA no longer starts cold nor reuses the active release gain for warm.)"""
    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        hardware_path = Path(tmp) / "hardware.toml"
        coax_text = hardware_path.read_text(encoding="utf-8")
        ota_text = coax_text.replace('profile = "C1-C6-STANDARD"',
                                    'profile = "OTA-SINGLE-TX-RX-V1"')
        assert ota_text != coax_text
        hardware_path.write_text(ota_text, encoding="utf-8")

        def invoke(expected_phase, **overrides):
            factory = harness.make_session_factory()
            code, lines = run(paths, factory, **overrides)
            assert code == run_cmd.EXIT_PASS, lines
            assert len(factory.instances) == 1
            session = factory.instances[0]
            assert session.kwargs["phase"] == expected_phase
            if expected_phase == "mass-roc-session-cold":
                assert session.kwargs["gain_artifact_path"] is None
            return session

        def applied_policy(session):
            return json.loads(Path(session.kwargs["gain_artifact_path"]).read_text("utf-8"))

        first = invoke("mass-roc-session-seed")
        assert summary_of(first)["readiness"]["mode"] == "seed"
        assert applied_policy(first)["gain_source_policy"] == "OPERATOR_PRESET"
        # 두 번째 OTA run: 활성 release가 있어도 warm(측정 재사용)이 아니라 다시 preset이다.
        second = invoke("mass-roc-session-seed")
        assert applied_policy(second)["gain_source_policy"] == "OPERATOR_PRESET"
        # cold는 운영자 명시로만.
        cold = invoke("mass-roc-session-cold", cold_calibration=True)
        assert summary_of(cold)["readiness"]["mode"] == "cold"

        hardware_path.write_text(coax_text, encoding="utf-8")
        seed = invoke("mass-roc-session-seed")
        assert summary_of(seed)["readiness"]["mode"] == "seed"
        assert applied_policy(seed)["gain_source_policy"] == "PROFILE_SEED"
        assert applied_policy(seed)["endpoint_common_rx_gain_db"] == SEED
        hardware_path.write_text(ota_text, encoding="utf-8")
        again = invoke("mass-roc-session-seed")
        assert applied_policy(again)["gain_source_policy"] == "OPERATOR_PRESET"


# ---------------------------------------------------------------- seed PASS

def test_seed_pass_seals_root_local_artifact_and_next_run_is_warm():
    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        factory = harness.make_session_factory()
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_PASS, lines
        assert len(factory.instances) == 1
        seed = factory.instances[0]
        assert seed.kwargs["phase"] == "mass-roc-session-seed"
        assert seed.wait_ready_timeout_s == 3900.0
        applied = json.loads(Path(seed.kwargs["gain_artifact_path"]).read_text("utf-8"))
        assert applied["endpoint_common_rx_gain_db"] == SEED
        assert applied["gain_source_policy"] == "PROFILE_SEED"
        assert applied["source_gain_artifact_sha256"] == SEED_SHA
        assert applied["gain_seed_document"]["measured"] is False
        roc = (seed.run_root / "resolved-configs" / "endpoints" / "roc.toml").read_text("utf-8")
        # gain은 TOML이 아니라 gain input으로 결속된다 (loader가 OperationalGainInput으로 읽는다).
        assert 'run_mode = "OPERATIONAL"' in roc
        plan = json.loads((seed.run_root / "plans" / "readiness-plan.json").read_text("utf-8"))
        assert plan["mode"] == "seed"
        block = summary_of(seed)["readiness"]
        assert block["issue_status"] == "PROMOTED" and block["mode"] == "seed"
        record = release_record(paths, block["release"])
        calibration = record["binding"]["calibration"]
        assert calibration["source"] == "readiness_seed_revalidation:%s" % block["release"]
        assert calibration["gain_source_policy"] == "PROFILE_SEED"
        assert calibration["calibration_policy_id"] == readiness_run.SEED_REVALIDATION_POLICY_ID
        assert calibration["seed_document_sha256"] == SEED_SHA
        assert calibration["endpoint_common_rx_gain_db"] == SEED
        artifact_path = (paths.readiness_releases / block["release"] / "evidence" / "run"
                         / "evidence" / "gain_artifact.json")
        artifact = json.loads(artifact_path.read_text("utf-8"))
        assert artifact["artifact_type"] == "VDETER_GAIN_SEED_REVALIDATED_V1"
        assert artifact["measurement"] == "APPLY_AND_REVERIFY"
        # root-local: release는 이 root의 var 아래에만 있다.
        assert str(artifact_path).startswith(str(Path(tmp)))
        assert any("seed revalidation candidate sealed" in line for line in lines)

        factory2 = harness.make_session_factory()
        code, lines2 = run(paths, factory2)
        assert code == run_cmd.EXIT_PASS, lines2
        warm = factory2.instances[0]
        assert warm.kwargs["phase"] == "mass-roc-session" and warm.wait_ready_timeout_s is None
        gain = json.loads(Path(warm.kwargs["gain_artifact_path"]).read_text("utf-8"))
        assert gain["endpoint_common_rx_gain_db"] == SEED
        assert gain["source_gain_artifact_sha256"] == calibration["artifact_sha256"]
        assert "gain_source_policy" not in gain   # 이제 seed가 아니라 재검증 artifact가 출처다
        assert any("[readiness] calibration: WARM — readiness_seed_revalidation:" in line
                   for line in lines2)


# ---------------------------------------------------------------- seed FAIL → cold once

def test_seed_fail_opens_exactly_one_cold_session_and_continues():
    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        factory = harness.make_session_factory({"seed_fail": True})
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_PASS, lines
        assert [s.kwargs["phase"] for s in factory.instances] == [
            "mass-roc-session-seed", "mass-roc-session-cold"]
        seed, cold = factory.instances
        # seed session: workload·probe 0, 정상 close, 결과 기록 보존.
        assert seed.submitted == [] and not getattr(seed, "probes", []) and seed.closed
        seed_summary = summary_of(seed)
        assert seed_summary["seed_revalidation_failed"] is True
        assert seed_summary["readiness"]["issue_status"] == "NOT_PROMOTED"
        assert (seed.run_root / "evidence" / "seed_revalidation.json").is_file()
        # cold session: GAIN_CALIBRATION, gain 없음, cold 상한 — workload는 여기서만.
        assert cold.kwargs["gain_artifact_path"] is None and cold.wait_ready_timeout_s == 3900.0
        assert cold.submitted and seed.run_root != cold.run_root
        summary = summary_of(cold)
        assert [a["mode"] for a in summary["attempts"]] == ["seed", "cold"]
        assert summary["attempts"][0]["seed_revalidation"] == "FAIL"
        assert summary["attempts"][1]["seed_fallback_from"] == seed.run_root.name
        record = release_record(paths, summary["readiness"]["release"])
        # cold가 측정한 다른 gain을 쓴다 — seed 69를 강제하지 않는다.
        assert record["binding"]["calibration"]["endpoint_common_rx_gain_db"] == {
            "MASS-A": 66, "MASS-B": 63, "ROC": 72}
        assert record["binding"]["calibration"]["calibration_policy_id"] == \
            readiness_run.CALIBRATION_POLICY_ID
        assert any("profile seed revalidation FAILED" in line for line in lines)
        # profile seed는 그대로다.
        assert host_profiles.PI_POWERED_HUB.rx_gain_seed_db == SEED


def test_seed_fail_then_cold_fail_is_fail_closed_without_a_third_session():
    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        generation = json.loads(paths.readiness_state.read_text("utf-8"))["generation"]
        factory = harness.make_session_factory({
            "seed_fail": True,
            "bringup_fail_console": [None, "[coordinator] phase 실패: readiness cold calibration "
                                           "FAIL (passed=False) — no workload\n"]})
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_FAIL
        assert len(factory.instances) == 2
        assert all(s.submitted == [] for s in factory.instances)
        assert json.loads(paths.readiness_state.read_text("utf-8"))["generation"] == generation
        assert any("No retry" in line for line in lines)


def test_non_seed_bringup_failure_does_not_open_cold():
    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        factory = harness.make_session_factory({
            "bringup_fail_console": ["[coordinator] phase 실패: MASS-A calibration host affine "
                                     "fit FAIL\n"]})
        code, _lines = run(paths, factory)
        assert code == run_cmd.EXIT_FAIL
        assert [s.kwargs["phase"] for s in factory.instances] == ["mass-roc-session-seed"]


@pytest.mark.parametrize("script", [{"seed_tamper_artifact": True}, {"seed_not_quiescent": True},
                                    {"seed_masquerade": True}])
def test_seed_candidate_rejected_closes_without_workload(script):
    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        factory = harness.make_session_factory(script)
        code, lines = run(paths, factory)
        assert code == run_cmd.EXIT_FAIL
        assert len(factory.instances) == 1
        session = factory.instances[0]
        assert session.submitted == [] and not getattr(session, "probes", [])
        assert summary_of(session)["readiness"]["issue_status"] == "NOT_PROMOTED"
        assert any("seed revalidation candidate rejected" in line for line in lines)


# ---------------------------------------------------------------- re-selection / isolation

def test_hardware_binding_change_revalidates_the_seed_instead_of_reusing():
    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        assert run(paths, harness.make_session_factory())[0] == run_cmd.EXIT_PASS
        swapped = {"MASS-A": "FA00003", "MASS-B": "FA00002", "ROC": "FA00001"}
        declaration = json.loads(json.dumps(hub.HUB_HARDWARE))
        for role, serial in swapped.items():
            declaration["endpoints"][role]["serial"] = serial
        hub.write_hub_hardware_toml(Path(tmp) / "hardware.toml", declaration)
        factory = harness.make_session_factory()
        code, lines = run(paths, factory, serials=swapped)
        assert code == run_cmd.EXIT_PASS, lines
        assert factory.instances[0].kwargs["phase"] == "mass-roc-session-seed"
        assert any("[readiness] calibration: SEED" in line for line in lines)


def test_a_new_root_never_reads_another_roots_artifacts():
    with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
        paths_a = hub_environment(tmp_a)
        assert run(paths_a, harness.make_session_factory())[0] == run_cmd.EXIT_PASS
        paths_b = hub_environment(tmp_b)
        opened = []
        real_open, real_io_open = builtins.open, io.open

        def recording_open(file, *args, **kwargs):
            opened.append(os.fspath(file) if isinstance(file, (str, os.PathLike)) else repr(file))
            return real_open(file, *args, **kwargs)

        def recording_io_open(file, *args, **kwargs):
            opened.append(os.fspath(file) if isinstance(file, (str, os.PathLike)) else repr(file))
            return real_io_open(file, *args, **kwargs)

        factory = harness.make_session_factory()
        builtins.open, io.open = recording_open, recording_io_open
        try:
            code, lines = run(paths_b, factory)
        finally:
            builtins.open, io.open = real_open, real_io_open
        assert code == run_cmd.EXIT_PASS, lines
        assert factory.instances[0].kwargs["phase"] == "mass-roc-session-seed"
        root_a, root_b = os.path.realpath(tmp_a), os.path.realpath(tmp_b)
        # 기록 장치가 실제로 동작한다 — 이 root의 state·release·run 파일을 읽고 썼다.
        assert any(os.path.realpath(p).startswith(root_b) for p in opened)
        assert [p for p in opened if os.path.realpath(p).startswith(root_a)] == []


def test_normal_tbb_and_type0_preparation_use_the_same_gain_input(monkeypatch):
    """gain input은 readiness mode만으로 정해진다 — scenario profile이 바꾸지 않는다."""
    from vdeter.b210_system.scenarios import tbb_replay_profile, type0_mac_profile

    with tempfile.TemporaryDirectory() as tmp:
        paths = hub_environment(tmp)
        context = run_cmd.prepare(
            paths, repo_root=_REPO, hardware_path=Path(tmp) / "hardware.toml",
            preflight_fn=hub.hub_fake_preflight(), environment_manifest=dict(fx.ENV_MANIFEST),
            machine_id=fx.MACHINE_ID)
        assert context["calibration"]["mode"] == "seed"
        captured = []

        def fake_generate(**kwargs):
            captured.append((kwargs["scenario_profile_id"], kwargs["run_mode"],
                             json.dumps(kwargs["gain_input"], sort_keys=True)))
            configs = Path(kwargs["run_root"]) / "resolved-configs"
            configs.mkdir(parents=True, exist_ok=True)
            return {"configs_dir": str(configs)}

        monkeypatch.setattr(local_config, "generate_run_configs", fake_generate)
        monkeypatch.setattr(run_cmd, "acquire_runtime_corpus",
                            lambda **kwargs: {"corpus_dir": str(Path(tmp) / "corpus")})
        phases = set()
        for profile_id in (None, tbb_replay_profile.PROFILE_ID, type0_mac_profile.PROFILE_ID):
            prepared = run_cmd.prepare_attempt_configs(
                context, paths, run_id=None, scenario_profile_id=profile_id)
            phases.add(prepared["phase"])
        assert phases == {"mass-roc-session-seed"}
        assert len({(mode, gain) for _profile, mode, gain in captured}) == 1
        assert captured[0][1] == "OPERATIONAL"
        assert json.loads(captured[0][2])["gain_source_policy"] == "PROFILE_SEED"
