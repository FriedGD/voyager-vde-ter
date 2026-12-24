"""무선(OTA) 운용 프로필 1단계 계약 시험 — P1·P2·P3·P12.

증명하는 것 (RF·UHD 없음)
  P1  profile   : 두 표준 profile의 값, 이름 조회, 알 수 없는 이름 거부, immutable,
                  측정 경로 lane 변환(동축 그대로 / 무선 lane 0), 단방향 의존.
  P2  선언·생성 : `wiring.profile` 두 표준 이름만 허용(누락·빈 값·대소문자·공백·기타 거부),
                  hardware schema 1/2 모두 지원, endpoint text 변환(동축 identity, 무선은
                  `[stage7]` 한 줄만), TBB·Type0 overlay 뒤 변환한 TOML로 raw/resolved/config-set
                  digest 일치, 동축 출력은 변환 단계가 없는 같은 입력·같은 runtime corpus와 byte 동일.
  P3  loader    : 무선 lane-map은 lane0 하나(RF_A, OTA 포트, endpoint 기본 MAC 채널),
                  `active_lanes`, 동축 canonical JSON 불변, 무선 digest 분리, 알 수 없는 이름 거부.
  P12 readiness : 같은 변환 결과로 digest·lane-map 기록, 무선만 RF 의미 필드 추가,
                  동축↔무선 보정 재사용은 기존 비교 경로에서 불가.

기대값은 명세 문구의 literal로 적는다 — 검증 대상의 출력을 기대값으로 재사용하지 않는다.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
for _entry in (os.path.join(_REPO, "VDETER"), os.path.join(_REPO, "VDETER", "src")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib

from apps.standalone import local_config, readiness_run  # noqa: E402
from vdeter.b210_system import configuration, host_profiles, rf_profiles  # noqa: E402
from vdeter.b210_system.scenarios import tbb_replay_profile as tbb_profile  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as type0_profile  # noqa: E402
from vdeter.common.errors import ErrorCode  # noqa: E402

REPO = Path(_REPO)
TEMPLATE_ROOT = REPO / "VDETER" / "configs" / "b210_system"
PROFILE_MODULE = REPO / "VDETER" / "src" / "vdeter" / "b210_system" / "rf_profiles.py"

# --- 명세 §2.1 literal (검증 대상과 독립) --------------------------------------
COAX_WIRING = "C1-C6-STANDARD"
OTA_WIRING = "OTA-SINGLE-TX-RX-V1"
COAX_LANE_MAP = "STAGE7_C1_C6_TRIANGLE_V1"
OTA_LANE_MAP = "OTA_SINGLE_TX_RX_V1"
COAX_LINE = 'lane_map_profile = "STAGE7_C1_C6_TRIANGLE_V1"'
OTA_LINE = 'lane_map_profile = "OTA_SINGLE_TX_RX_V1"'

LEGACY_HARDWARE = {
    "schema_version": 1,
    "platform_profile": "pi",
    "endpoints": {
        "MASS-A": {"serial": "FA00001"},
        "MASS-B": {"serial": "FA00002", "external_power_asset": "TEST-PSU-01"},
        "ROC": {"serial": "FA00003"},
    },
    "wiring": {"profile": COAX_WIRING, "approved": True},
}
HUB_HARDWARE = {
    "schema_version": 2,
    "platform_profile": "pi",
    "hardware_profile": host_profiles.PI_POWERED_HUB_PROFILE,
    "usb_hub": {
        "asset_id": "TEST-HUB-01",
        "vid_pid": "2109:0817",
        "self_powered": True,
        "self_powered_source": "operator_attested",
        "individual_b210_dc": False,
        "individual_b210_dc_source": "operator_attested",
    },
    "endpoints": {
        "MASS-A": {"serial": "FA00001"},
        "MASS-B": {"serial": "FA00002"},
        "ROC": {"serial": "FA00003"},
    },
    "wiring": {"profile": COAX_WIRING, "approved": True},
}
HARDWARE_BY_SCHEMA = {1: LEGACY_HARDWARE, 2: HUB_HARDWARE}

ENV_MANIFEST = {
    "manifest_type": "STAGE7_ENVIRONMENT_MANIFEST_V1",
    "uname": "unit-test",
    "usb_devices": "X",
    "numpy_version": "2.5.2",
    "cryptography_version": "50.0.0",
    "uhd_version": "4.6",
    "gnuradio_version": "3.10",
}
INSTALLATION = {
    "installation_sha256": "aa" * 32,
    "domains": {"rf": {"sha256": "bb" * 32}, "operation": {"sha256": "cc" * 32},
                "tooling": {"sha256": "dd" * 32}},
}
GAIN_INPUT = {"endpoint_common_rx_gain_db": {"MASS-A": 69, "MASS-B": 69, "ROC": 75},
              "source_gain_artifact_sha256": "ee" * 32}
USB_PATHS = {"MASS-A": "5-1.2", "MASS-B": "5-1.1", "ROC": "5-1.4"}
MACHINE_ID = "11112222333344445555666677778888"
RUN_ID = "ota-profile-test"


def with_wiring(hardware: dict, profile) -> dict:
    declaration = copy.deepcopy(hardware)
    declaration["wiring"]["profile"] = profile
    return declaration


def _toml_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)


def write_hardware_toml(tmp, declaration: dict) -> Path:
    """dict → hardware.toml (top-level scalar 먼저, 그다음 table)."""
    lines = []
    for key, value in declaration.items():
        if not isinstance(value, dict):
            lines.append("%s = %s" % (key, _toml_value(value)))
    for key, value in declaration.items():
        if key == "endpoints":
            for role, body in value.items():
                lines.append('[endpoints."%s"]' % role)
                for k, v in body.items():
                    lines.append("%s = %s" % (k, _toml_value(v)))
        elif isinstance(value, dict):
            lines.append("[%s]" % key)
            for k, v in value.items():
                lines.append("%s = %s" % (k, _toml_value(v)))
    path = Path(tmp) / "hardware.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def template_paths():
    for subdir in ("endpoints", "endpoints-pi-powered-usb3-hub"):
        for endpoint in local_config.ENDPOINTS:
            yield TEMPLATE_ROOT / subdir / (endpoint + ".toml")


def stage_runtime_corpus(run_root) -> Path:
    """시험용 runtime corpus — VDETER 시험 지원 모듈의 archive 배치(서명 bytes 그대로)."""
    spec = importlib.util.spec_from_file_location(
        "_ota_tbb_runtime_corpus",
        REPO / "VDETER" / "tests" / "support" / "tbb_runtime_corpus.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.stage_archived_corpus(run_root)
    return Path(run_root) / tbb_profile.RUNTIME_CORPUS_DIRNAME


def generate(tmp, name, hardware, *, scenario_profile_id=None, corpus=None):
    return local_config.generate_run_configs(
        repo_root=REPO, run_root=Path(tmp) / name, run_id=RUN_ID, rr_phase="rr-p0",
        hardware=hardware, installation=INSTALLATION, installation_verified=True,
        run_mode="OPERATIONAL", gain_input=GAIN_INPUT,
        environment_manifest=dict(ENV_MANIFEST), usb_paths=USB_PATHS,
        host_machine_id=MACHINE_ID, scenario_profile_id=scenario_profile_id,
        runtime_corpus_dir=corpus)


def config_bytes(generated, endpoint) -> bytes:
    return (Path(generated["configs_dir"]) / "endpoints" / (endpoint + ".toml")).read_bytes()


def snapshot(generated) -> dict:
    """생성 직후 세 endpoint 파일 bytes를 떠 둔다 — 같은 run root를 다음 생성이 덮어쓴다.

    생성 TOML에는 run root 절대경로(environment manifest 경로)가 들어가므로, 비교하는
    두 생성은 **같은 run root**를 차례로 쓴다.
    """
    return {endpoint: config_bytes(generated, endpoint) for endpoint in local_config.ENDPOINTS}


def differing_lines(a: str, b: str):
    left, right = a.splitlines(keepends=True), b.splitlines(keepends=True)
    assert len(left) == len(right)
    return [(x, y) for x, y in zip(left, right) if x != y]


def _gain(endpoint):
    return configuration.OperationalGainInput(
        endpoint_common_rx_gain_db=GAIN_INPUT["endpoint_common_rx_gain_db"][endpoint.upper()],
        source_gain_artifact_sha256=GAIN_INPUT["source_gain_artifact_sha256"])


# ============================================================ P1 — profile module

def test_two_standard_profiles_carry_the_spec_values():
    coax = rf_profiles.rf_profile_for_wiring(COAX_WIRING)
    ota = rf_profiles.rf_profile_for_wiring(OTA_WIRING)
    assert (coax.wiring_profile, coax.lane_map_profile, coax.active_lanes,
            coax.medium, coax.path_semantics) == (
        COAX_WIRING, COAX_LANE_MAP, (0, 1), "CONDUCTED", "PHYSICAL_CABLE")
    assert (ota.wiring_profile, ota.lane_map_profile, ota.active_lanes,
            ota.medium, ota.path_semantics) == (
        OTA_WIRING, OTA_LANE_MAP, (0,), "OTA", "LOGICAL_DIRECTED_LINK")
    # 두 조회 축이 같은 profile을 가리킨다.
    assert rf_profiles.rf_profile_for_lane_map(COAX_LANE_MAP) == coax
    assert rf_profiles.rf_profile_for_lane_map(OTA_LANE_MAP) == ota
    assert [f.name for f in dataclasses.fields(coax)] == [
        "wiring_profile", "lane_map_profile", "active_lanes", "medium", "path_semantics",
        "cfo_probe_gain_db", "data_tx_gain_db", "gain_step_rms_window_dbfs",
        "cfo_accept_bound_hz", "phy_cfo_search_max_hz"]
    # 동축 CFO probe gain은 TX 40 / RX 40으로 고정한다.
    assert coax.cfo_probe_gain_db == (40, 40)
    # 동축 평상시 장치 TX gain은 0 그대로다.
    assert coax.data_tx_gain_db == 0
    # gain 보정 RMS 허용 범위는 프로필별이다 — 동축은 §9.2 v0.8.20의 -32~-12 그대로,
    # 무선은 상한 -12를 두고 하한만 -42(실장비 후보 B, 잠정; 후보 A -37은 재검증 실패)이다.
    assert coax.gain_step_rms_window_dbfs == (-32.0, -12.0)
    assert ota.gain_step_rms_window_dbfs == (-42.0, -12.0)
    assert coax.gain_step_rms_window_dbfs[1] == ota.gain_step_rms_window_dbfs[1] == -12.0
    # 범위 분리는 CFO probe gain·평상시 TX gain을 바꾸지 않는다.
    assert ota.cfo_probe_gain_db == (40, 60)
    assert ota.data_tx_gain_db == 40
    # CFO 최종 합격 상한(b_cfo ≤ 상한)도 프로필별이다 — 동축 1800 그대로, 무선 3000(시험용 잠정).
    assert coax.cfo_accept_bound_hz == 1800.0
    assert ota.cfo_accept_bound_hz == 3000.0
    # PHY 수신 포락선: 동축 ±2200(종전), OTA ±3000 — 보정 합격 상한과 별개 필드다.
    assert coax.phy_cfo_search_max_hz == 2200.0
    assert ota.phy_cfo_search_max_hz == 3000.0


def test_profile_is_immutable():
    ota = rf_profiles.rf_profile_for_wiring(OTA_WIRING)
    with pytest.raises(dataclasses.FrozenInstanceError):
        ota.active_lanes = (0, 1)


@pytest.mark.parametrize("name", [
    None, "", " ", "c1-c6-standard", "C1-C6-STANDARD ", " C1-C6-STANDARD",
    "ota-single-tx-rx-v1", "OTA-SINGLE-TX-RX-V1\n", "C1-C6-ALT", "OTHER",
    COAX_LANE_MAP, OTA_LANE_MAP,
])
def test_unknown_wiring_names_are_rejected(name):
    with pytest.raises(ValueError):
        rf_profiles.rf_profile_for_wiring(name)


@pytest.mark.parametrize("name", [
    None, "", "stage7_c1_c6_triangle_v1", " OTA_SINGLE_TX_RX_V1",
    "OTA_SINGLE_TX_RX_V2", COAX_WIRING, OTA_WIRING,
])
def test_unknown_lane_map_names_are_rejected(name):
    with pytest.raises(ValueError):
        rf_profiles.rf_profile_for_lane_map(name)


# coordinator `SERVICE_RF_TIME_PATHS` 형태의 여섯 방향 (동축 lane 배치 그대로).
_SIX_PATHS = (
    ("C1", "ROC", "MASS-A", 0, 0),
    ("C2", "MASS-A", "ROC", 0, 0),
    ("C3", "ROC", "MASS-B", 1, 0),
    ("C4", "MASS-B", "ROC", 0, 1),
    ("C5", "MASS-A", "MASS-B", 1, 1),
    ("C6", "MASS-B", "MASS-A", 1, 1),
)


def test_map_measurement_paths_keeps_coax_and_zeroes_ota_lanes():
    coax = rf_profiles.rf_profile_for_wiring(COAX_WIRING)
    ota = rf_profiles.rf_profile_for_wiring(OTA_WIRING)
    assert tuple(tuple(p) for p in coax.map_measurement_paths(_SIX_PATHS)) == _SIX_PATHS
    mapped = tuple(tuple(p) for p in ota.map_measurement_paths(_SIX_PATHS))
    assert mapped == (
        ("C1", "ROC", "MASS-A", 0, 0),
        ("C2", "MASS-A", "ROC", 0, 0),
        ("C3", "ROC", "MASS-B", 0, 0),
        ("C4", "MASS-B", "ROC", 0, 0),
        ("C5", "MASS-A", "MASS-B", 0, 0),
        ("C6", "MASS-B", "MASS-A", 0, 0),
    )
    # 순서 의존이 아니라 입력 순서를 그대로 따른다.
    reversed_input = tuple(reversed(_SIX_PATHS))
    assert [p[0] for p in ota.map_measurement_paths(reversed_input)] == [
        "C6", "C5", "C4", "C3", "C2", "C1"]
    # 세 대표 CFO 경로(C1·C3·C5)도 같은 방식이다.
    cfo = (("C1", "ROC", "MASS-A", 0, 0), ("C3", "ROC", "MASS-B", 1, 0),
           ("C5", "MASS-A", "MASS-B", 1, 1))
    assert tuple(tuple(p) for p in ota.map_measurement_paths(cfo)) == (
        ("C1", "ROC", "MASS-A", 0, 0), ("C3", "ROC", "MASS-B", 0, 0),
        ("C5", "MASS-A", "MASS-B", 0, 0))


def test_profile_module_does_not_import_configuration_routing_or_apps():
    tree = ast.parse(PROFILE_MODULE.read_text(encoding="utf-8"))
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append(("." * node.level) + (node.module or ""))
    forbidden = [name for name in imported
                 if any(token in name for token in ("configuration", "routing", "apps"))
                 or name.startswith(".")]
    assert forbidden == [], forbidden


# ============================================================ P2 — hardware.toml 선언

@pytest.mark.parametrize("schema", [1, 2])
@pytest.mark.parametrize("wiring", [COAX_WIRING, OTA_WIRING])
def test_both_wiring_names_are_accepted_for_both_hardware_schemas(schema, wiring):
    with tempfile.TemporaryDirectory() as tmp:
        path = write_hardware_toml(tmp, with_wiring(HARDWARE_BY_SCHEMA[schema], wiring))
        declaration = local_config.parse_hardware_declaration(path)
    assert declaration["schema_version"] == schema
    assert declaration["wiring"]["profile"] == wiring


@pytest.mark.parametrize("schema", [1, 2])
@pytest.mark.parametrize("wiring", [
    "", "c1-c6-standard", "ota-single-tx-rx-v1", " C1-C6-STANDARD", "C1-C6-STANDARD ",
    "OTA-SINGLE-TX-RX-V1 ", "C1-C6-ALT", "OTHER", COAX_LANE_MAP, OTA_LANE_MAP, 1,
])
def test_bad_wiring_names_are_rejected_before_any_rf(schema, wiring):
    with tempfile.TemporaryDirectory() as tmp:
        path = write_hardware_toml(tmp, with_wiring(HARDWARE_BY_SCHEMA[schema], wiring))
        with pytest.raises(local_config.ConfigGenerationError) as caught:
            local_config.parse_hardware_declaration(path)
    assert "wiring.profile" in str(caught.value)


@pytest.mark.parametrize("schema", [1, 2])
def test_missing_wiring_profile_is_rejected(schema):
    declaration = copy.deepcopy(HARDWARE_BY_SCHEMA[schema])
    del declaration["wiring"]["profile"]
    with tempfile.TemporaryDirectory() as tmp:
        path = write_hardware_toml(tmp, declaration)
        with pytest.raises(local_config.ConfigGenerationError) as caught:
            local_config.parse_hardware_declaration(path)
    assert "wiring.profile" in str(caught.value)


def test_existing_host_checks_still_run_alongside_the_wiring_check():
    # 무선 이름이 유효해도 host/USB/serial/전원 검사는 그대로 남는다.
    declaration = with_wiring(LEGACY_HARDWARE, OTA_WIRING)
    del declaration["endpoints"]["MASS-B"]["external_power_asset"]
    declaration["endpoints"]["ROC"]["serial"] = "FA00001"
    declaration["wiring"]["approved"] = False
    with tempfile.TemporaryDirectory() as tmp:
        path = write_hardware_toml(tmp, declaration)
        with pytest.raises(local_config.ConfigGenerationError) as caught:
            local_config.parse_hardware_declaration(path)
    message = str(caught.value)
    assert "external_power_asset" in message
    assert "same serial" in message
    assert "wiring.approved" in message
    hub = with_wiring(HUB_HARDWARE, OTA_WIRING)
    hub["usb_hub"]["self_powered"] = False
    with tempfile.TemporaryDirectory() as tmp:
        path = write_hardware_toml(tmp, hub)
        with pytest.raises(local_config.ConfigGenerationError) as caught:
            local_config.parse_hardware_declaration(path)
    assert "self_powered" in str(caught.value)


# ============================================================ P2 — endpoint text 변환

@pytest.mark.parametrize("path", list(template_paths()), ids=lambda p: p.parent.name + "/" + p.name)
def test_coax_transform_returns_the_input_unchanged(path):
    text = path.read_bytes().decode("utf-8")
    assert local_config.apply_rf_profile_to_endpoint_text(text, COAX_WIRING) is text
    crlf = text.replace("\r\n", "\n").replace("\n", "\r\n")
    assert local_config.apply_rf_profile_to_endpoint_text(crlf, COAX_WIRING) is crlf


@pytest.mark.parametrize("path", list(template_paths()), ids=lambda p: p.parent.name + "/" + p.name)
def test_ota_transform_replaces_exactly_the_stage7_lane_map_line(path):
    text = path.read_bytes().decode("utf-8")
    result = local_config.apply_rf_profile_to_endpoint_text(text, OTA_WIRING)
    changed = differing_lines(text, result)
    assert len(changed) == 1
    before, after = changed[0]
    assert before.strip() == COAX_LINE and after.strip() == OTA_LINE
    # 나머지 TOML 의미는 그대로다 (재직렬화·전역 치환 없음).
    original, transformed = tomllib.loads(text), tomllib.loads(result)
    assert transformed["stage7"]["lane_map_profile"] == OTA_LANE_MAP
    transformed["stage7"]["lane_map_profile"] = COAX_LANE_MAP
    assert transformed == original
    # 줄바꿈 형식을 보존한다.
    crlf = text.replace("\r\n", "\n").replace("\n", "\r\n")
    crlf_result = local_config.apply_rf_profile_to_endpoint_text(crlf, OTA_WIRING)
    assert crlf_result == crlf.replace(COAX_LINE, OTA_LINE)
    assert crlf_result.count("\r\n") == crlf.count("\r\n")


def _legacy_mass_a_text() -> str:
    return (TEMPLATE_ROOT / "endpoints" / "mass-a.toml").read_bytes().decode("utf-8")


@pytest.mark.parametrize("mutate", [
    # [stage7]에 항목이 없다
    lambda t: t.replace(COAX_LINE + "\n", ""),
    # 이미 다른 값이다 (기존 값 확인 실패)
    lambda t: t.replace(COAX_LINE, OTA_LINE),
    lambda t: t.replace(COAX_LINE, 'lane_map_profile = "SOMETHING_ELSE"'),
    # 같은 key의 텍스트 중복 (TOML parse 단계에서 먼저 거부돼도 오류다)
    lambda t: t.replace(COAX_LINE, COAX_LINE + "\n" + COAX_LINE),
    # 다른 section으로 옮겨진 항목은 교체 대상이 아니다
    lambda t: t.replace(COAX_LINE + "\n", "") + "\n[extra_table]\n" + COAX_LINE + "\n",
    # TOML이 아니다
    lambda t: t + "\nthis is = = not toml\n",
], ids=["missing", "already-ota", "unknown-value", "duplicate", "other-section", "bad-toml"])
def test_ota_transform_refuses_zero_or_duplicate_or_foreign_matches(mutate):
    with pytest.raises(local_config.ConfigGenerationError):
        local_config.apply_rf_profile_to_endpoint_text(
            mutate(_legacy_mass_a_text()), OTA_WIRING)


@pytest.mark.parametrize("wiring", [None, "", "OTHER", "c1-c6-standard"])
def test_transform_rejects_non_standard_wiring_names(wiring):
    with pytest.raises(local_config.ConfigGenerationError):
        local_config.apply_rf_profile_to_endpoint_text(_legacy_mass_a_text(), wiring)


# ============================================================ P2 — generate_run_configs

@pytest.mark.parametrize("schema", [1, 2])
@pytest.mark.parametrize("scenario", [None, tbb_profile.PROFILE_ID, type0_profile.PROFILE_ID],
                         ids=["plain", "tbb-replay", "type0"])
def test_coax_output_is_byte_identical_to_the_same_input_without_rf_step(
        schema, scenario, monkeypatch):
    hardware = HARDWARE_BY_SCHEMA[schema]
    with tempfile.TemporaryDirectory() as tmp:
        corpus = None if scenario is None else stage_runtime_corpus(Path(tmp) / "corpus")
        current = generate(tmp, "run", hardware, scenario_profile_id=scenario, corpus=corpus)
        current_bytes = snapshot(current)
        # 같은 브랜치·같은 입력·같은 runtime corpus에서 RF 변환 단계만 뺀 생성.
        monkeypatch.setattr(local_config, "apply_rf_profile_to_endpoint_text",
                            lambda text, _wiring: text)
        without_step = generate(tmp, "run", hardware,
                                scenario_profile_id=scenario, corpus=corpus)
        without_bytes = snapshot(without_step)
        for endpoint in local_config.ENDPOINTS:
            assert current_bytes[endpoint] == without_bytes[endpoint]
            assert COAX_LINE in current_bytes[endpoint].decode("utf-8")
    for key in ("resolved_sha256", "resolved_config_raw_sha256",
                "resolved_config_set_sha256", "scenario_corpus_manifest_sha256"):
        assert current[key] == without_step[key]


@pytest.mark.parametrize("schema", [1, 2])
@pytest.mark.parametrize("scenario", [None, tbb_profile.PROFILE_ID, type0_profile.PROFILE_ID],
                         ids=["plain", "tbb-replay", "type0"])
def test_ota_digests_agree_after_overlay_and_rf_transform(schema, scenario):
    coax_hw = HARDWARE_BY_SCHEMA[schema]
    ota_hw = with_wiring(coax_hw, OTA_WIRING)
    loader = configuration.ConfigurationLoader()
    with tempfile.TemporaryDirectory() as tmp:
        corpus = None if scenario is None else stage_runtime_corpus(Path(tmp) / "corpus")
        coax = generate(tmp, "run", coax_hw, scenario_profile_id=scenario, corpus=corpus)
        coax_bytes = snapshot(coax)
        ota = generate(tmp, "run", ota_hw, scenario_profile_id=scenario, corpus=corpus)
        data_profile_text = (Path(ota["configs_dir"]) / "profiles"
                             / "data-profile.toml").read_text(encoding="utf-8")
        raw = {}
        for endpoint in local_config.ENDPOINTS:
            ota_bytes = config_bytes(ota, endpoint)
            text = ota_bytes.decode("utf-8")
            # 변환은 overlay 뒤 최종 TOML에 들어 있다 — 차이는 lane-map 한 줄뿐이다.
            changed = differing_lines(coax_bytes[endpoint].decode("utf-8"), text)
            assert [(a.strip(), b.strip()) for a, b in changed] == [(COAX_LINE, OTA_LINE)]
            parsed = tomllib.loads(text)
            assert parsed["stage7"]["lane_map_profile"] == OTA_LANE_MAP
            if scenario == tbb_profile.PROFILE_ID:
                assert "scenario_tbb_replay" in parsed and "tbb" in parsed
            elif scenario == type0_profile.PROFILE_ID:
                assert "scenario_type0_mac" in parsed and "tbb" in parsed
            # raw digest = 기록된 파일 bytes의 SHA-256.
            raw[endpoint] = hashlib.sha256(ota_bytes).hexdigest()
            assert ota["resolved_config_raw_sha256"][endpoint] == raw[endpoint]
            assert raw[endpoint] != coax["resolved_config_raw_sha256"][endpoint]
            # resolved digest = 같은 파일을 loader로 다시 읽은 결과.
            reloaded = loader.load_endpoint_configuration(
                text, data_profile_text, run_id=RUN_ID, operational_gain=_gain(endpoint),
                source_path="resolved-configs/endpoints/%s.toml" % endpoint)
            assert reloaded.is_ok, reloaded
            assert reloaded.value.resolved_sha256 == ota["resolved_sha256"][endpoint]
            assert reloaded.value.lane_map_profile == OTA_LANE_MAP
            assert ota["resolved_sha256"][endpoint] != coax["resolved_sha256"][endpoint]
        if scenario is None:
            assert ota["resolved_config_set_sha256"] is None
        else:
            manifest_sha = hashlib.sha256((corpus / "manifest.json").read_bytes()).hexdigest()
            assert ota["scenario_corpus_manifest_sha256"] == manifest_sha
            owner = type0_profile if scenario == type0_profile.PROFILE_ID else tbb_profile
            assert ota["resolved_config_set_sha256"] == owner.resolved_config_set_sha256(
                resolved_config_sha256=raw, manifest_sha256=manifest_sha)
            assert ota["resolved_config_set_sha256"] != coax["resolved_config_set_sha256"]


def test_generate_run_configs_rejects_a_non_standard_wiring_name():
    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(local_config.ConfigGenerationError):
            generate(tmp, "bad", with_wiring(LEGACY_HARDWARE, "C1-C6-ALT"))
        # 이름 거부는 설정 파일을 쓰기 전이다.
        assert not (Path(tmp) / "bad" / "resolved-configs").exists()


# ============================================================ P3 — loader

def _generated_configs(tmp, hardware):
    generated = generate(tmp, "run", hardware)
    out = {}
    for endpoint in local_config.ENDPOINTS:
        out[endpoint] = config_bytes(generated, endpoint).decode("utf-8")
    data_profile_text = (Path(generated["configs_dir"]) / "profiles"
                         / "data-profile.toml").read_text(encoding="utf-8")
    return out, data_profile_text


def _load(endpoint, text, data_profile_text):
    loaded = configuration.ConfigurationLoader().load_endpoint_configuration(
        text, data_profile_text, run_id=RUN_ID, operational_gain=_gain(endpoint))
    assert loaded.is_ok, loaded
    return loaded.value


# 명세 §2.3 3 — 동축 canonical lane map (기존 CANONICAL_LANE_MAP 표의 literal 사본).
_UPPER, _LOWER = "VDETER_UPPER_100_TEST", "VDETER_LOWER_100_TEST"
_COAX_LANES = {
    "ROC": (("C1", "C2", _UPPER, _LOWER), ("C3", "C4", _UPPER, _LOWER)),
    "MASS-A": (("C2", "C1", _LOWER, _UPPER), ("C5", "C6", _UPPER, _UPPER)),
    "MASS-B": (("C4", "C3", _LOWER, _UPPER), ("C6", "C5", _UPPER, _UPPER)),
}


@pytest.mark.parametrize("schema", [1, 2])
def test_ota_loader_builds_one_rf_a_lane_with_ota_ports_and_default_mac_channels(schema):
    with tempfile.TemporaryDirectory() as tmp:
        texts, data_profile_text = _generated_configs(
            tmp, with_wiring(HARDWARE_BY_SCHEMA[schema], OTA_WIRING))
    for endpoint, text in texts.items():
        mac = tomllib.loads(text)["mac"]
        resolved = _load(endpoint, text, data_profile_text)
        assert resolved.lane_map_profile == OTA_LANE_MAP
        assert resolved.active_lanes == (0,)
        assert len(resolved.lanes) == 1
        lane = resolved.lanes[0]
        assert (lane.lane_index, lane.lane_id, lane.tx_path, lane.rx_path,
                lane.tx_antenna, lane.rx_antenna) == (
            0, "RF_A", "OTA_RF_A_TX", "OTA_RF_A_RX", "TX/RX", "RX2")
        assert (lane.tx_channel, lane.rx_channel) == (mac["tx_channel"], mac["rx_channel"])
        canonical = json.loads(resolved.resolved_canonical_bytes)
        assert canonical["stage7"]["lane_map_profile"] == OTA_LANE_MAP
        assert canonical["lanes"] == [{
            "lane_index": 0, "lane_id": "RF_A", "tx_path": "OTA_RF_A_TX",
            "rx_path": "OTA_RF_A_RX", "tx_channel": mac["tx_channel"],
            "rx_channel": mac["rx_channel"], "tx_antenna": "TX/RX", "rx_antenna": "RX2"}]
        assert "active_lanes" not in canonical and "active_lanes" not in canonical["stage7"]


@pytest.mark.parametrize("schema", [1, 2])
def test_coax_canonical_json_is_unchanged_and_ota_digest_differs(schema):
    with tempfile.TemporaryDirectory() as tmp:
        coax_texts, data_profile_text = _generated_configs(tmp, HARDWARE_BY_SCHEMA[schema])
        ota_texts, _ = _generated_configs(
            tmp, with_wiring(HARDWARE_BY_SCHEMA[schema], OTA_WIRING))
    for endpoint in local_config.ENDPOINTS:
        coax = _load(endpoint, coax_texts[endpoint], data_profile_text)
        ota = _load(endpoint, ota_texts[endpoint], data_profile_text)
        assert coax.lane_map_profile == COAX_LANE_MAP
        assert coax.active_lanes == (0, 1)
        expected = _COAX_LANES[coax.endpoint_id]
        assert [(lane.lane_index, lane.lane_id, lane.tx_path, lane.rx_path,
                 lane.tx_channel, lane.rx_channel, lane.tx_antenna, lane.rx_antenna)
                for lane in coax.lanes] == [
            (index, ("RF_A", "RF_B")[index], *entry, "TX/RX", "RX2")
            for index, entry in enumerate(expected)]
        coax_json = json.loads(coax.resolved_canonical_bytes)
        ota_json = json.loads(ota.resolved_canonical_bytes)
        assert coax_json["stage7"]["lane_map_profile"] == COAX_LANE_MAP
        assert "active_lanes" not in coax_json
        # 동축과 무선의 canonical JSON 차이는 lane-map 선택값·CFO 최종 합격 상한·lanes·
        # source digest뿐이다. 상한은 실제 판정(프로필 값)을 그대로 적는다 — 동축 1800, 무선 3000.
        differing = sorted(k for k in coax_json if coax_json[k] != ota_json[k])
        assert differing == ["lanes", "source_sha256", "stage7"]
        assert coax_json["stage7"]["cfo_accept_bound_hz"] == 1800
        assert ota_json["stage7"]["cfo_accept_bound_hz"] == 3000
        coax_json["stage7"]["lane_map_profile"] = OTA_LANE_MAP
        coax_json["stage7"]["cfo_accept_bound_hz"] = 3000
        assert coax_json["stage7"] == ota_json["stage7"]
        assert coax.resolved_sha256 != ota.resolved_sha256
        assert sorted(coax_json) == sorted(ota_json)


def test_loader_rejects_unknown_lane_map_and_keeps_other_fixed_strings():
    with tempfile.TemporaryDirectory() as tmp:
        texts, data_profile_text = _generated_configs(tmp, LEGACY_HARDWARE)
    loader = configuration.ConfigurationLoader()
    for bad in ("STAGE7_C1_C6_TRIANGLE_V2", "ota_single_tx_rx_v1", OTA_WIRING, ""):
        loaded = loader.load_endpoint_configuration(
            texts["roc"].replace(COAX_LINE, 'lane_map_profile = "%s"' % bad),
            data_profile_text, run_id=RUN_ID, operational_gain=_gain("roc"))
        assert loaded.is_err
        assert loaded.error.code == ErrorCode.CONFIG_SEMANTIC_INVALID, loaded.error
    loaded = loader.load_endpoint_configuration(
        texts["roc"].replace('phy_facade = "STAGE7_DIAGNOSTIC_PHY_V1"',
                             'phy_facade = "OTHER"'),
        data_profile_text, run_id=RUN_ID, operational_gain=_gain("roc"))
    assert loaded.is_err
    assert loaded.error.code == ErrorCode.CONFIG_SEMANTIC_INVALID


# ============================================================ P12 — readiness binding

def hardware_subdir(hardware) -> str:
    return ("endpoints-pi-powered-usb3-hub" if hardware["schema_version"] == 2
            else "endpoints")


def _independent_template_digest(subdir, *, ota: bool) -> str:
    """readiness 산식을 시험 쪽에서 독립으로 다시 계산한다 (lane-map 한 줄 교체는 bytes 치환)."""
    files = {
        "VDETER/configs/b210_system/system.toml": TEMPLATE_ROOT / "system.toml",
        "VDETER/configs/b210_system/profiles/data-profile.toml":
            TEMPLATE_ROOT / "profiles" / "data-profile.toml",
    }
    endpoint_rels = set()
    for endpoint in local_config.ENDPOINTS:
        rel = "VDETER/configs/b210_system/%s/%s.toml" % (subdir, endpoint)
        files[rel] = TEMPLATE_ROOT / subdir / (endpoint + ".toml")
        endpoint_rels.add(rel)
    digests = {}
    for rel, path in sorted(files.items()):
        data = path.read_bytes()
        if ota and rel in endpoint_rels:
            assert data.count(COAX_LINE.encode()) == 1
            data = data.replace(COAX_LINE.encode(), OTA_LINE.encode())
        digests[rel] = hashlib.sha256(data).hexdigest()
    return hashlib.sha256(json.dumps(digests, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


_OTA_RF_FIELDS = {"rf_profile_id": OTA_LANE_MAP, "active_device_channels": [0],
                  "medium": "OTA", "path_semantics": "LOGICAL_DIRECTED_LINK"}


@pytest.mark.parametrize("schema", [1, 2])
def test_coax_readiness_rf_config_keeps_the_existing_formula(schema):
    hardware = HARDWARE_BY_SCHEMA[schema]
    binding = readiness_run.rf_config_binding(REPO, hardware)
    subdir = hardware_subdir(hardware)
    assert binding["template_digest_sha256"] == _independent_template_digest(subdir, ota=False)
    assert sorted(binding) == ["endpoints", "template_digest_sha256", "template_subdir"]
    assert {e["lane_map_profile"] for e in binding["endpoints"].values()} == {COAX_LANE_MAP}


@pytest.mark.parametrize("schema", [1, 2])
def test_ota_readiness_rf_config_binds_the_transformed_text_and_rf_fields(schema):
    coax_hw = HARDWARE_BY_SCHEMA[schema]
    ota_hw = with_wiring(coax_hw, OTA_WIRING)
    coax = readiness_run.rf_config_binding(REPO, coax_hw)
    ota = readiness_run.rf_config_binding(REPO, ota_hw)
    subdir = hardware_subdir(coax_hw)
    assert ota["template_subdir"] == subdir
    assert ota["template_digest_sha256"] == _independent_template_digest(subdir, ota=True)
    assert ota["template_digest_sha256"] != coax["template_digest_sha256"]
    for key, value in _OTA_RF_FIELDS.items():
        assert ota[key] == value
        assert key not in coax
    for endpoint in ("MASS-A", "MASS-B", "ROC"):
        assert ota["endpoints"][endpoint]["lane_map_profile"] == OTA_LANE_MAP
        # 다른 RF 값(center/sample rate/channel)은 동축과 같다.
        expected = dict(coax["endpoints"][endpoint], lane_map_profile=OTA_LANE_MAP)
        assert ota["endpoints"][endpoint] == expected
    # readiness가 기록한 lane-map은 실제 생성 설정의 lane-map과 같다.
    with tempfile.TemporaryDirectory() as tmp:
        generated = generate(tmp, "ota", ota_hw)
        for endpoint in local_config.ENDPOINTS:
            parsed = tomllib.loads(config_bytes(generated, endpoint).decode("utf-8"))
            assert (parsed["stage7"]["lane_map_profile"]
                    == ota["endpoints"][endpoint.upper()]["lane_map_profile"])


def _partial_binding(hardware) -> dict:
    return {
        "platform": readiness_run.platform_binding(hardware, "machine-x"),
        "hardware": {"endpoints": {}, "usb_topology": None},
        "wiring": {"profile": hardware["wiring"]["profile"], "approved": True},
        "rf_config": readiness_run.rf_config_binding(REPO, hardware),
        "installation": {"rf_critical_symbols_sha256": "ab" * 32},
    }


def _release_record(hardware) -> dict:
    binding = _partial_binding(hardware)
    binding["calibration"] = {"source": "readiness_calibration:r0",
                              "artifact_sha256": "12" * 32,
                              "artifact_input_sha256": "34" * 32,
                              "endpoint_common_rx_gain_db": {"MASS-A": 69, "MASS-B": 69,
                                                             "ROC": 75}}
    return {"readiness_id": "r0", "binding": binding}


@pytest.mark.parametrize("recorded_wiring,current_wiring", [
    (COAX_WIRING, OTA_WIRING), (OTA_WIRING, COAX_WIRING)])
def test_calibration_is_not_reused_across_coax_and_ota(recorded_wiring, current_wiring):
    recorded_hw = with_wiring(LEGACY_HARDWARE, recorded_wiring)
    current_hw = with_wiring(LEGACY_HARDWARE, current_wiring)
    # 대조군: 같은 profile이면 재사용 가능하다 (시험이 공허하지 않음).
    same = readiness_run.readiness_calibration_applicable(
        _release_record(recorded_hw), _partial_binding(recorded_hw))
    assert same["applicable"] is True, same
    check = readiness_run.readiness_calibration_applicable(
        _release_record(recorded_hw), _partial_binding(current_hw))
    assert check["applicable"] is False
    assert any(d.startswith("wiring.profile") for d in check["differences"])
    assert any(d.startswith("rf_config.template_digest_sha256") for d in check["differences"])
    assert any(d.startswith("rf_config.rf_profile_id") for d in check["differences"])


# ============================================================================
# P13 — 진단·qualification과 무선의 조합은 장치 open 전에 거부 (명세 §6.1, §8.1)
# ============================================================================
#
# 가짜인 것은 coordinator 세션(= endpoint worker를 여는 쪽)과 preflight뿐이다.
# 세션 factory의 인스턴스 수가 "worker open 횟수"다. installation·identity·
# authorization·config 생성은 실물 경로다.

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

import standalone_v2_fixtures as fx  # noqa: E402
import test_standalone_diag as dg  # noqa: E402  (authorization·diag run helper 재사용)
import test_standalone_run_cli as rc  # noqa: E402  (가짜 세션·run helper 재사용)
from apps.standalone import cli, installation_manifest, qualify_cmd, run_cmd, state  # noqa: E402

COAX_HARDWARE_LINE = 'profile = "C1-C6-STANDARD"'
OTA_HARDWARE_LINE = 'profile = "OTA-SINGLE-TX-RX-V1"'


def _rewrite_hardware_wiring(hardware_path: Path, line: str) -> None:
    """fixture의 hardware.toml에서 `[wiring].profile` 한 줄만 바꾼다."""
    text = hardware_path.read_text(encoding="utf-8")
    assert text.count(COAX_HARDWARE_LINE) == 1, text
    hardware_path.write_text(text.replace(COAX_HARDWARE_LINE, line), encoding="utf-8")


class _Calls:
    """호출 횟수만 세는 spy — 반환값은 원래 동작 또는 주어진 값에 위임한다."""

    def __init__(self, target=None, result=None):
        self.count = 0
        self._target = target
        self._result = result

    def __call__(self, *args, **kwargs):
        self.count += 1
        if self._target is not None:
            return self._target(*args, **kwargs)
        return self._result() if callable(self._result) else self._result


def _spy_installation_load(monkeypatch) -> _Calls:
    spy = _Calls(installation_manifest.load_installation)
    monkeypatch.setattr(installation_manifest, "load_installation", spy)
    return spy


def _bare_state(tmp, wiring_line) -> tuple:
    """installation이 없는 상태 — 검사가 installation보다 늦으면 다른 거부가 난다."""
    paths = state.StatePaths(tmp)
    paths.root = REPO
    paths.ensure_var()
    hardware_path = Path(tmp) / "hardware.toml"
    fx.write_hardware_toml(hardware_path)
    if wiring_line != COAX_HARDWARE_LINE:
        _rewrite_hardware_wiring(hardware_path, wiring_line)
    return paths, hardware_path


def test_ota_diagnostic_prepare_is_refused_right_after_the_hardware_declaration(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        paths, hardware_path = _bare_state(tmp, OTA_HARDWARE_LINE)
        installation = _spy_installation_load(monkeypatch)
        preflight = _Calls(result=fx.fake_preflight)
        loader = _Calls(result=None)
        critical = _Calls(result=lambda: [])
        with pytest.raises(run_cmd.RunRefusal) as refused:
            run_cmd.prepare(paths, repo_root=REPO, hardware_path=hardware_path,
                            preflight_fn=preflight, reference_loader=loader,
                            critical_check=critical, readiness_enabled=False,
                            environment_manifest=dict(fx.ENV_MANIFEST))
        assert refused.value.code == run_cmd.EXIT_CONFIG == 2
        assert OTA_WIRING in str(refused.value)
        assert (installation.count, loader.count, preflight.count, critical.count) == (
            0, 0, 0, 0)


def test_coax_diagnostic_prepare_still_reaches_the_installation_gate(monkeypatch):
    # 대조군: 동축 진단 경로는 새 검사에 걸리지 않고 종전처럼 installation 단계로 간다.
    with tempfile.TemporaryDirectory() as tmp:
        paths, hardware_path = _bare_state(tmp, COAX_HARDWARE_LINE)
        installation = _spy_installation_load(monkeypatch)
        with pytest.raises(run_cmd.RunRefusal) as refused:
            run_cmd.prepare(paths, repo_root=REPO, hardware_path=hardware_path,
                            preflight_fn=_Calls(result=fx.fake_preflight),
                            critical_check=_Calls(result=lambda: []),
                            readiness_enabled=False)
        assert installation.count == 1
        assert refused.value.code == run_cmd.EXIT_UNQUALIFIED
        assert "Installation manifest" in str(refused.value)


def test_ota_vdeter_diag_run_is_refused_with_zero_worker_open(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        paths, _record = fx.prepare_environment(tmp, qualified=False)
        dg.authorize(paths, tmp)  # 동축 선언으로 발급된 유효 authorization
        _rewrite_hardware_wiring(Path(tmp) / "hardware.toml", OTA_HARDWARE_LINE)
        installation = _spy_installation_load(monkeypatch)
        preflight = _Calls(result=fx.fake_preflight)
        factory = rc.make_session_factory()
        code, lines = dg.diag_run(paths, factory, ["SC-VDE-005"], preflight_fn=preflight)
        assert code == run_cmd.EXIT_CONFIG == 2, lines
        assert len(factory.instances) == 0          # fake worker open 0
        assert preflight.count == 0
        assert installation.count == 0
        assert any(OTA_WIRING in line for line in lines), lines


def test_coax_vdeter_diag_run_still_opens_the_session():
    # 대조군: 같은 authorization·같은 fixture의 동축 진단은 종전대로 세션을 연다.
    with tempfile.TemporaryDirectory() as tmp:
        paths, _record = fx.prepare_environment(tmp, qualified=False)
        dg.authorize(paths, tmp)
        preflight = _Calls(result=fx.fake_preflight)
        factory = rc.make_session_factory()
        code, lines = dg.diag_run(paths, factory, ["SC-VDE-005"], preflight_fn=preflight)
        assert code == run_cmd.EXIT_PASS, lines
        assert len(factory.instances) == 1
        assert preflight.count >= 1


def test_ota_normal_readiness_run_passes_the_diagnostic_check():
    # 정상 `vdeter run`(readiness 경로)은 무선 선언으로도 새 검사를 통과한다.
    with tempfile.TemporaryDirectory() as tmp:
        paths, _record = fx.prepare_environment(tmp, qualified=False)
        _rewrite_hardware_wiring(Path(tmp) / "hardware.toml", OTA_HARDWARE_LINE)
        preflight = _Calls(result=fx.fake_preflight)
        factory = rc.make_session_factory()
        code, lines = rc.run(paths, factory, preflight_fn=preflight)
        assert code == run_cmd.EXIT_PASS, lines
        assert preflight.count >= 1
        assert len(factory.instances) == 1
        session = factory.instances[0]
        for endpoint in ("mass-a", "mass-b", "roc"):
            text = (session.run_root / "resolved-configs" / "endpoints"
                    / ("%s.toml" % endpoint)).read_text("utf-8")
            assert OTA_LINE in text and COAX_LINE not in text


def _qualify_kwargs(tmp, phase_runner, suite_runner, preflight) -> dict:
    return dict(hardware_path=Path(tmp) / "hardware.toml", repo_root=REPO,
                phase_runner=phase_runner, suite_runner=suite_runner,
                preflight_fn=preflight, environment_manifest=dict(fx.ENV_MANIFEST))


def test_ota_qualify_is_refused_before_installation_preflight_or_phase(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        paths, _record = fx.prepare_environment(tmp, qualified=False)
        _rewrite_hardware_wiring(Path(tmp) / "hardware.toml", OTA_HARDWARE_LINE)
        installation = _spy_installation_load(monkeypatch)
        phase_runner, suite_runner = _Calls(result=0), _Calls(result=None)
        preflight = _Calls(result=fx.fake_preflight)
        kwargs = _qualify_kwargs(tmp, phase_runner, suite_runner, preflight)
        with pytest.raises(qualify_cmd.QualifyError) as refused:
            qualify_cmd.run_qualify(paths, **kwargs)
        assert OTA_WIRING in str(refused.value)
        assert (installation.count, preflight.count, phase_runner.count,
                suite_runner.count) == (0, 0, 0, 0)
        assert qualify_cmd.load_active_reference(paths) is None

        # CLI 표면: 기존 QualifyError → EXIT_CONFIG 경로로 끝난다.
        real_run_qualify = qualify_cmd.run_qualify
        monkeypatch.setattr(qualify_cmd, "run_qualify",
                            lambda p, progress=None: real_run_qualify(
                                p, progress=progress, **kwargs))
        lines = []
        args = type("Args", (), {"yes": True, "no_progress": True})()
        code = cli._cmd_qualify(args, paths, lines.append, lambda _prompt: "")
        assert code == cli.EXIT_CONFIG == 2, lines
        assert (installation.count, preflight.count, phase_runner.count,
                suite_runner.count) == (0, 0, 0, 0)


def test_ota_prepare_qualification_is_refused_right_after_the_hardware_declaration(
        monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        paths, hardware_path = _bare_state(tmp, OTA_HARDWARE_LINE)
        installation = _spy_installation_load(monkeypatch)
        preflight = _Calls(result=fx.fake_preflight)
        with pytest.raises(qualify_cmd.QualifyError) as refused:
            qualify_cmd.prepare_qualification(
                paths, hardware_path=hardware_path, repo_root=REPO,
                preflight_fn=preflight, environment_manifest=dict(fx.ENV_MANIFEST))
        assert OTA_WIRING in str(refused.value)
        assert (installation.count, preflight.count) == (0, 0)


def test_coax_prepare_qualification_still_reaches_the_installation_gate(monkeypatch):
    # 대조군: 동축 qualification은 새 검사에 걸리지 않고 종전 installation 거부로 간다.
    with tempfile.TemporaryDirectory() as tmp:
        paths, hardware_path = _bare_state(tmp, COAX_HARDWARE_LINE)
        installation = _spy_installation_load(monkeypatch)
        with pytest.raises(qualify_cmd.QualifyError) as refused:
            qualify_cmd.prepare_qualification(
                paths, hardware_path=hardware_path, repo_root=REPO,
                preflight_fn=_Calls(result=fx.fake_preflight),
                environment_manifest=dict(fx.ENV_MANIFEST))
        assert installation.count == 1
        assert "vdeter setup" in str(refused.value)
