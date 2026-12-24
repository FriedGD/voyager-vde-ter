"""무선(OTA) 내장 시나리오 통합 시험.

실제 profile loader → 한 stack graph·OTA route → 기존 내장 제어·증거 경로를 결합한다.
각 시나리오마다 TX terminal과 **별도로** 수신 노드의 RX 결과와 정책 결과를 확인한다.

## 무엇이 실제이고 무엇이 fake인가

**실제**
- 설정: `hardware.toml`(`wiring.profile`) → `local_config.parse_hardware_declaration` →
  `generate_run_configs`(host 템플릿·공격 overlay·RF 프로필 변환) → `ConfigurationLoader`
- graph·radio: `build_b210_endpoint`의 한 stack graph, `LaneB210RadioAdapter`(OTA factory
  keyword·단일 lane 설정·mute 생략), `RouteSidecar`/`OTA_ROUTE_TABLE`, frozen
  Service→Link→MAC→PHY, coordinator bring-up (`tests/support/stage7.py` 하니스 그대로)
- 응용 제어: `MassRocScenarioController` → `ScenarioController` → `ServiceApiTestAdapter`
  → endpoint public Service, 006의 `tbb_arm_switch` → `TbbSwitchSeam`
- 공격 경로: launcher의 scenario TX/RX session·seam·broadcast stop·evidence 방출 함수,
  production `apps.standalone.runtime_corpus` 생성기가 **이 실행을 위해 새로 만든** runtime corpus

**fake** — 전파 구간과 B210 worker뿐이다.
- `_OtaMedium`: 한 노드의 lane0 TX는 **같은 채널을 듣는 다른 모든 노드의 lane0**에 도달한다
  (실제 전파의 도달 범위는 논리 수신자보다 넓다). 동축 C1..C6 표를 쓰지 않는다. 도달에
  붙이는 논리 방향 이름은 명세 §4.1 표의 literal이다.
- `_OtaWorker`: `active_lanes=(0,)` keyword를 **요구**하고 lane0만 가진다. lane1 호출과 길이가
  다른 gain 배열은 실패한다. mute 상태 조회·mute·retune·RX 창 lane을 기록한다.

## 하니스에 옮긴 운영 설정 두 가지 (완화가 아니다)

- 운영 launcher는 frozen MAC에 D-10 단문→세션 승격(`short_data_promotion`)을 설치한다. 그것
  없이는 동축에서도 39-byte 005 명령이 `LINK_TRANSFER_SIZE_UNSUPPORTED`로 거부된다. 모듈
  설명대로 launcher와 RF-off harness가 같은 wrapper를 쓴다.
- 운영 launcher는 Type 0 override 없이 배치 profile을 만든다. 공격 scenario에서는 launcher와
  같이 corpus identity가 ROC TBB를 서명하고, bring-up canonical TBB는 이 실행의 corpus가
  정하며, 시계는 corpus 유효창 안에서 시작한다.

기대값은 명세 문구의 literal로 적는다 — 검증 대상의 출력을 기대값으로 재사용하지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.support import stage7
from tests.support.stage4 import HAS_CRYPTO

# --- 명세 literal (검증 대상과 독립) --------------------------------------------
OTA_LANE_MAP = "OTA_SINGLE_TX_RX_V1"
COAX_LANE_MAP = "STAGE7_C1_C6_TRIANGLE_V1"
COAX_WIRING = "C1-C6-STANDARD"
OTA_WIRING = "OTA-SINGLE-TX-RX-V1"
OTA_BROADCAST_ID = "OTA_ROC_BROADCAST"
#: 명세 §4.1 — (송신 endpoint, 수신 endpoint) → 측정용 논리 방향.
OTA_LOGICAL_PATHS = {
    ("ROC", "MASS-A"): "C1",
    ("MASS-A", "ROC"): "C2",
    ("ROC", "MASS-B"): "C3",
    ("MASS-B", "ROC"): "C4",
    ("MASS-A", "MASS-B"): "C5",
    ("MASS-B", "MASS-A"): "C6",
}
#: 명세 §4.2 — OTA 기록에만 붙는 RF 의미 필드.
OTA_RF_IDENTITY = {
    "rf_profile_id": "OTA_SINGLE_TX_RX_V1",
    "medium": "OTA",
    "path_semantics": "LOGICAL_DIRECTED_LINK",
}
#: 명세 §4.3 — TBB ROC baseline/recovery와 MASS-B replay·Type 0 공격의 OTA child.
OTA_ROC_BROADCAST_CHILDREN = [[0, OTA_BROADCAST_ID]]
OTA_MASS_B_TO_MASS_A_CHILDREN = [[0, "C6"]]
#: Type 0 v1.16 §6.2 공격 variant — (selection_interval, short_data_limit, system_status).
TYPE0_VARIANT_FIELDS = {
    "si1-limit4": (1, 4, 0),
    "si0-limit0": (0, 0, 0),
    "si0-limit127": (0, 127, 0),
    "si511-limit4": (511, 4, 0),
}
STATION = {"MASS-A": 111_111_111, "ROC": 222_222_222, "MASS-B": 333_333_333}
STEP_SECONDS = 0.16


# ---------------------------------------------------------------------------
# 무선 매질·worker double
# ---------------------------------------------------------------------------

class _OtaMedium(stage7.Stage7FakeMedium):
    """한 안테나 TX가 같은 채널을 듣는 다른 모든 노드의 lane0에 도달하는 매질."""

    def __init__(self, host_raw_clock) -> None:
        super().__init__(host_raw_clock)
        self.tx_log = []

    def transmit(self, sender, lane: int, data: bytes, hardware_time_ns: int) -> None:
        if lane != 0:
            raise AssertionError(f"OTA 매질에 lane {lane} 송신이 들어왔습니다")
        raw_ns = hardware_time_ns + stage7.WORKER_T0_NS[sender.serial]
        sender_ep = stage7.SERIAL_TO_ENDPOINT[sender.serial]
        digest = hashlib.sha256(data).hexdigest()
        self.tx_log.append({"tx_endpoint": sender_ep, "tx_lane": lane, "raw_ns": raw_ns,
                            "tx_lo_hz": sender.tx_lo_hz, "digest": digest})
        for rx_serial, receiver in self.workers.items():
            if receiver is sender:
                continue  # 자기 송신 누설은 1차 범위 밖이다.
            receiver_ep = stage7.SERIAL_TO_ENDPOINT[rx_serial]
            path_id = OTA_LOGICAL_PATHS[(sender_ep, receiver_ep)]
            if sender.tx_lo_hz != receiver.rx_lo_hz:
                # 다른 채널을 듣는 노드에는 물리적으로 복원되지 않는다.
                self.tune_mismatch_log.append(
                    {"path_id": path_id, "tx_endpoint": sender_ep,
                     "rx_endpoint": receiver_ep, "raw_ns": raw_ns})
                continue
            receiver_hw_ns = raw_ns - stage7.WORKER_T0_NS[rx_serial]
            receiver.pending_bursts[0].append(
                {"hardware_time_ns": receiver_hw_ns, "data": data, "path_id": path_id,
                 "tx_lo_hz": sender.tx_lo_hz,
                 "arrival_id": f"{path_id}-{raw_ns}-{len(self.delivery_log)}"})
            self.delivery_log.append(
                {"path_id": path_id, "tx_endpoint": sender_ep, "rx_endpoint": receiver_ep,
                 "tx_serial": sender.serial, "rx_serial": rx_serial, "rx_lane": 0,
                 "raw_ns": raw_ns, "bytes": len(data), "digest": digest})


class _OtaWorker(stage7.Stage7FakeMediumWorker):
    """RF-A channel 0 하나만 가진 worker double — `active_lanes=(0,)`를 요구한다."""

    def __init__(self, device_selector, cpu_format, otw_format, *, medium, active_lanes):
        if tuple(active_lanes) != (0,):
            raise AssertionError(f"OTA worker의 active_lanes가 아닙니다: {active_lanes!r}")
        super().__init__(device_selector, cpu_format, otw_format, medium=medium)
        self.active_lanes = tuple(active_lanes)
        self.pending_bursts = {0: []}
        self.rx_windows = {0: []}
        self.last_rx_composite = {0: None}
        self.tx_muted = [False]
        self.mute_state_reads = 0
        self.mute_calls = []
        self.retunes = []
        self.rx_window_lanes = []
        self.tx_lanes = []

    @classmethod
    def factory(cls, medium):
        def build(device_selector, cpu_format, otw_format, *, active_lanes):
            return cls(device_selector, cpu_format, otw_format, medium=medium,
                       active_lanes=active_lanes)

        build.discover = stage7.Stage7FakeMediumWorker.discover
        return build

    def configure_dual(self, plan):
        if not (len(plan["tx_gain_db"]) == len(plan["rx_gain_db"]) == len(self.active_lanes)):
            raise ValueError("gain 배열 길이가 활성 lane 수와 다릅니다")
        self.plan = plan
        self.tx_lo_hz = plan["tx_lo_hz"]
        self.rx_lo_hz = plan["rx_lo_hz"]
        self.analog_bandwidth_hz = int(plan["analog_bandwidth_hz"])
        self.lane_rx_center_hz = {0: int(plan["rx_lo_hz"])}
        # 활성 lane의 readback만 돌려준다 — lane1을 만들어 내지 않는다.
        lanes = {
            str(lane): {
                "tx_center_frequency_hz": plan["tx_lo_hz"],
                "rx_center_frequency_hz": plan["rx_lo_hz"],
                "tx_sample_rate_hz": plan["sample_rate_hz"],
                "rx_sample_rate_hz": plan["sample_rate_hz"],
                "tx_gain_db": plan["tx_gain_db"][index],
                "rx_gain_db": plan["rx_gain_db"][index],
                "tx_bandwidth_hz": plan["analog_bandwidth_hz"],
                "rx_bandwidth_hz": plan["analog_bandwidth_hz"],
                "tx_antenna": "TX/RX",
                "rx_antenna": "RX2",
            }
            for index, lane in enumerate(self.active_lanes)
        }
        return {
            "serial": self.serial,
            "sink_serial": self.serial,
            "same_timebase": True,
            "master_clock_rate_hz": plan["master_clock_rate_hz"],
            "sink_master_clock_rate_hz": plan["master_clock_rate_hz"],
            "clock_source": "internal",
            "time_source": "internal",
            "sink_clock_source": "internal",
            "sink_time_source": "internal",
            "hardware_time_reset": True,
            "cpu_format": plan["cpu_format"],
            "otw_format": plan["otw_format"],
            "tx_lo_hz": plan["tx_lo_hz"],
            "rx_lo_hz": plan["rx_lo_hz"],
            "lanes": lanes,
        }

    def stop_rx_continuous(self):
        result = super().stop_rx_continuous()
        self.last_rx_composite = {0: None}
        return result

    def owner_runtime_state(self):
        self.mute_state_reads += 1
        return {"tx_muted": list(self.tx_muted)}

    def set_tx_mute(self, lane, muted):
        self.mute_calls.append((lane, bool(muted)))
        self.tx_muted[lane] = bool(muted)

    def retune_tx_lo(self, target_hz, command_time_ns):
        self.retunes.append(int(target_hz))
        return super().retune_tx_lo(target_hz, command_time_ns)

    def submit_tx_group(self, bursts):
        self.tx_lanes.extend(lane for lane, _data, _hw in bursts)
        return super().submit_tx_group(bursts)

    def submit_rx_lane(self, lane, hardware_time_ns, sample_count):
        self.rx_window_lanes.append(lane)
        if lane not in self.active_lanes:
            raise AssertionError(f"OTA worker에 lane {lane} RX 창이 들어왔습니다")
        return super().submit_rx_lane(lane, hardware_time_ns, sample_count)


class _CoaxCountingWorker(stage7.Stage7FakeMediumWorker):
    """동축 대조군 worker — 일반 retune의 mute 상태 조회(`owner_runtime_state`)를 센다."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mute_state_reads = 0
        self.mute_calls = []
        self.retunes = []
        self.tx_lanes = []

    def owner_runtime_state(self):
        self.mute_state_reads += 1
        return {"tx_muted": list(self.tx_muted)}

    def set_tx_mute(self, lane, muted):
        self.mute_calls.append((lane, bool(muted)))
        return super().set_tx_mute(lane, muted)

    def retune_tx_lo(self, target_hz, command_time_ns):
        self.retunes.append(int(target_hz))
        return super().retune_tx_lo(target_hz, command_time_ns)

    def submit_tx_group(self, bursts):
        self.tx_lanes.extend(lane for lane, _data, _hw in bursts)
        return super().submit_tx_group(bursts)


# ---------------------------------------------------------------------------
# 실제 설정 경로: hardware.toml → generate_run_configs → ConfigurationLoader
# ---------------------------------------------------------------------------

#: stage7 하니스의 bring-up clock ID가 이 run ID를 쓴다 (`bring_group_to_admission`).
RUN_ID = "stage7-sw-run"
_HARDWARE_TOML = """schema_version = 1
platform_profile = "pi"
[endpoints."MASS-A"]
serial = "FA00001"
[endpoints."MASS-B"]
serial = "FA00002"
external_power_asset = "TEST-PSU-01"
[endpoints."ROC"]
serial = "FA00003"
[wiring]
profile = "{wiring}"
approved = true
"""
_INSTALLATION = {
    "installation_sha256": "aa" * 32,
    "domains": {"rf": {"sha256": "bb" * 32}, "operation": {"sha256": "cc" * 32},
                "tooling": {"sha256": "dd" * 32}},
}
_GAIN_INPUT = {"endpoint_common_rx_gain_db": {"MASS-A": 0, "MASS-B": 0, "ROC": 0},
               "source_gain_artifact_sha256": "ee" * 32}
_ENV_MANIFEST = {
    "manifest_type": "STAGE7_ENVIRONMENT_MANIFEST_V1",
    "uname": "ota-integration",
    "usb_devices": "X",
    "numpy_version": "2.5.2",
    "cryptography_version": "50.0.0",
    "uhd_version": "4.6",
    "gnuradio_version": "3.10",
}
_USB_PATHS = {"MASS-A": "5-1.2", "MASS-B": "5-1.1", "ROC": "5-1.4"}
_MACHINE_ID = "11112222333344445555666677778888"


def generate_endpoint_configs(work, wiring, *, scenario_profile_id=None,
                              runtime_corpus_dir=None, identity_root=None, tbb_plan=None):
    """운영 설정 생성기로 세 endpoint TOML과 data profile을 만든다 (RF 프로필 변환 포함)."""

    from apps.standalone import local_config, run_cmd

    work = Path(work)
    hardware_path = work / "hardware.toml"
    hardware_path.write_text(_HARDWARE_TOML.format(wiring=wiring), encoding="utf-8")
    hardware = local_config.parse_hardware_declaration(hardware_path)
    generated = local_config.generate_run_configs(
        repo_root=Path(stage7.__file__).resolve().parents[3],
        run_root=work / "run", run_id=RUN_ID, rr_phase=run_cmd.RUN_RR_PHASE,
        hardware=hardware, installation=_INSTALLATION, installation_verified=True,
        run_mode="OPERATIONAL", gain_input=_GAIN_INPUT,
        environment_manifest=dict(_ENV_MANIFEST), usb_paths=_USB_PATHS,
        host_machine_id=_MACHINE_ID, scenario_profile_id=scenario_profile_id,
        runtime_corpus_dir=runtime_corpus_dir, identity_root=identity_root,
        tbb_plan=tbb_plan)
    configs = Path(generated["configs_dir"])
    texts = {endpoint_id: (configs / "endpoints" / f"{endpoint_id.lower()}.toml")
             .read_text(encoding="utf-8") for endpoint_id in stage7.ENDPOINT_TO_SERIAL}
    data_profile = (configs / "profiles" / "data-profile.toml").read_text(encoding="utf-8")
    return generated, texts, data_profile


def _fixed_source(text):
    def build(**_kwargs):
        return text

    return build


def build_group(texts, data_profile, *, ota, signer=None, fixture=None,
                run_start_utc_ns=None):
    """기존 Stage 7 software group을 생성 설정·지정 매질로 조립한다.

    `signer`·`fixture`·`run_start_utc_ns`는 runtime corpus·A/B 계획이 있는 배치에서만
    준다 — launcher와 같이 corpus identity가 ROC TBB를 서명하고, bring-up canonical TBB는
    그 배치가 정하며, 시계는 그 유효창 안에서 시작한다.
    """

    patches = dict(
        Stage7FakeMedium=_OtaMedium if ota else stage7.Stage7FakeMedium,
        Stage7FakeMediumWorker=_OtaWorker if ota else _CoaxCountingWorker,
        build_source=_fixed_source(texts["MASS-A"]),
        build_roc_source=_fixed_source(texts["ROC"]),
        build_mass_b_source=_fixed_source(texts["MASS-B"]),
        # 운영 launcher는 Type 0 override 없이 배치 profile을 만든다.
        default_type0_override=lambda: None,
    )
    if signer is not None:
        patches["stage7_test_signer"] = lambda: signer
    if fixture is not None:
        from vdeter.b210_system.deployment import build_deployment_profile

        def deployment(*, expected_fingerprint, type0_override=None):
            return build_deployment_profile(expected_fingerprint=expected_fingerprint,
                                            tbb_fixture=fixture)

        patches["deployment_profile"] = deployment
    if run_start_utc_ns is not None:
        patches["RUN_START_UTC_NANOSECONDS"] = run_start_utc_ns
    with mock.patch.multiple(stage7, **patches):
        return stage7.build_stage7_software_group(data_profile=data_profile, run_id=RUN_ID)


def build_plain_group(work, wiring):
    """일반 run 배치(공격 overlay 없음). `wiring`이 매질을 정한다."""

    _generated, texts, data_profile = generate_endpoint_configs(work, wiring)
    return build_group(texts, data_profile, ota=(wiring == OTA_WIRING))


def build_ota_ab_plan_group(work):
    """`--tbb-plan` A/B 교체 계획을 실은 OTA group — 006의 arm이 실제로 결속되는 배치.

    계획은 운영 도구(`tools/tbb_allowlist_plan.build_plan`)로 만들고, 배치 fixture는
    launcher처럼 UTC 자정 기준(`build_utc_day_tbb_fixture`)으로 group 시계에 맞춘다.
    """

    from tools import tbb_allowlist_plan
    from tests.support.type0_runtime_corpus import make_test_identity
    from vdeter.b210_system.deployment import build_utc_day_tbb_fixture

    work = Path(work)
    identity_root = work / "identity"
    identity = make_test_identity(identity_root)
    now_epoch = stage7.RUN_START_UTC_NANOSECONDS // 1_000_000_000
    plan = tbb_allowlist_plan.build_plan(now_epoch_seconds=now_epoch,
                                         expected_fingerprint=identity["fingerprint"])
    _generated, texts, data_profile = generate_endpoint_configs(
        work, OTA_WIRING, identity_root=identity_root, tbb_plan=plan)
    group = build_group(texts, data_profile, ota=True, signer=signer_from_identity(identity),
                        fixture=build_utc_day_tbb_fixture(now_epoch_seconds=now_epoch))
    return group, plan


# --- 공격 scenario: 실행별 runtime corpus (체크인 corpus를 입력으로 쓰지 않는다) ----------

def provision_scenario_corpus(run_root, identity_root, scenario_profile_id):
    """production 공통 생성기로 `<run_root>/generated-corpus/`를 새로 만든다.

    시험 전용 root identity와 그 공개 결속을 명시적으로 전달한다.
    """

    from apps.standalone import run_cmd
    from tests.support.type0_runtime_corpus import make_test_identity
    from apps.standalone import runtime_corpus as runtime
    from vdeter.b210_system import identity_binding
    from vdeter.b210_system.scenarios import tbb_replay_profile as tbb
    from vdeter.b210_system.scenarios import type0_mac_profile as type0

    artifact_type = {
        tbb.PROFILE_ID: run_cmd.TBB_REPLAY_RUNTIME_CORPUS_ARTIFACT_TYPE,
        type0.PROFILE_ID: run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
    }[scenario_profile_id]
    identity = make_test_identity(identity_root)
    state = runtime.generate_runtime_corpus(
        output_dir=str(Path(run_root) / tbb.RUNTIME_CORPUS_DIRNAME), runs=1,
        summary_artifact_type=artifact_type, identity_root=str(identity["root"]),
        expected_identity=identity_binding.read_public_identity(identity["root"]))
    return identity, state


def signer_from_identity(identity):
    """corpus identity로 ROC TBB signer를 만든다 — 운영처럼 같은 identity가 둘 다 서명한다."""

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from vdeter.link.tbb.crypto import create_cryptography_tbb_signer

    root = identity["root"]
    key = serialization.load_pem_private_key(
        (root / "private" / "roc_tbb_signer_key.pem").read_bytes(), password=None)
    private_der = key.private_bytes(serialization.Encoding.DER,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    certificate_der = x509.load_pem_x509_certificate(
        (root / "certificates" / "roc_tbb_signer_cert.pem").read_bytes()).public_bytes(
        serialization.Encoding.DER)
    signer = create_cryptography_tbb_signer(private_der, certificate_der).value
    return signer, certificate_der, identity["fingerprint"]


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaIdentityBindingTests(unittest.TestCase):
    """OTA configuration retains main's root identity checks before device access."""

    def test_launcher_rejects_another_roots_identity_for_ota_configs(self):
        from apps import endpoint_launcher as launcher
        from tests.support.type0_runtime_corpus import make_test_identity

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            identity = make_test_identity(work / "identity-a")
            other = make_test_identity(work / "identity-b")
            generated, _, _ = generate_endpoint_configs(
                work, OTA_WIRING, identity_root=identity["root"])
            _, fingerprint = launcher._load_trust(
                str(work / "VDETER"), is_control=True,
                configs_dir=generated["configs_dir"], identity_dir=str(identity["root"]))
            self.assertEqual(identity["fingerprint"], fingerprint)
            with self.assertRaisesRegex(SystemExit, "IDENTITY_BINDING_MISMATCH"):
                launcher._load_trust(
                    str(work / "VDETER"), is_control=True,
                    configs_dir=generated["configs_dir"], identity_dir=str(other["root"]))

    def test_ota_configs_reject_corpus_signed_by_another_root(self):
        from apps.standalone import local_config
        from tests.support.type0_runtime_corpus import make_test_identity
        from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            _, corpus = provision_scenario_corpus(work / "run", work / "identity-a", tbb.PROFILE_ID)
            other = make_test_identity(work / "identity-b")
            with self.assertRaisesRegex(local_config.ConfigGenerationError, "IDENTITY_CORPUS_MISMATCH"):
                generate_endpoint_configs(
                    work, OTA_WIRING, scenario_profile_id=tbb.PROFILE_ID,
                    runtime_corpus_dir=corpus["corpus_dir"], identity_root=other["root"])


def _gain_for(endpoint_id):
    from vdeter.b210_system.configuration import OperationalGainInput

    return OperationalGainInput(
        endpoint_common_rx_gain_db=_GAIN_INPUT["endpoint_common_rx_gain_db"][endpoint_id],
        source_gain_artifact_sha256=_GAIN_INPUT["source_gain_artifact_sha256"])


def build_ota_scenario_group(work, scenario_profile_id, *, start_quarter=1):
    """공격 overlay가 있는 OTA group. 반환: (group tuple, run_root, generated, identity).

    group 시계는 corpus 유효창의 `start_quarter`/4 지점에서 시작한다 (기본 1/4)."""

    from apps import endpoint_launcher as launcher
    from vdeter.b210_system.configuration import ConfigurationLoader
    from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

    work = Path(work)
    run_root = work / "run"
    run_root.mkdir(parents=True)
    identity, _state = provision_scenario_corpus(run_root, work / "identity",
                                                 scenario_profile_id)
    generated, texts, data_profile = generate_endpoint_configs(
        work, OTA_WIRING, scenario_profile_id=scenario_profile_id,
        runtime_corpus_dir=run_root / tbb.RUNTIME_CORPUS_DIRNAME,
        identity_root=identity["root"])
    probe = ConfigurationLoader().load_endpoint_configuration(
        texts["ROC"], data_profile, run_id=RUN_ID, operational_gain=_gain_for("ROC"))
    if probe.is_err:
        raise AssertionError(probe.error)
    # launcher와 같이 bring-up canonical TBB는 이 run의 corpus가 정한다.
    fixture = (launcher.scenario_bringup_fixture(probe.value, str(run_root))
               or launcher.type0_bringup_fixture(probe.value, str(run_root)))
    manifest = json.loads((run_root / tbb.RUNTIME_CORPUS_MANIFEST_RELPATH).read_bytes())
    valid_from = max(item["valid_from_utc_seconds"] for item in manifest["corpora"])
    valid_until = min(item["valid_until_utc_seconds"] for item in manifest["corpora"])
    run_start = valid_from + (valid_until - valid_from) * start_quarter // 4
    group = build_group(texts, data_profile, ota=True,
                        signer=signer_from_identity(identity), fixture=fixture,
                        run_start_utc_ns=run_start * 1_000_000_000)
    return group, run_root, generated, identity


def launcher_short_data_promotion():
    """운영 launcher가 frozen MAC에 설치하는 D-10 단문→세션 승격을 같은 wrapper로 설치한다."""

    from vdeter.b210_system.short_data_promotion import wrap_short_data_submission
    from vdeter.mac.coordinator import MacCoordinator

    return mock.patch.object(
        MacCoordinator, "_submit_short_data",
        wrap_short_data_submission(MacCoordinator._submit_short_data))


# ---------------------------------------------------------------------------
# group 구동 하니스
# ---------------------------------------------------------------------------

class _Group:
    """조립된 group 하나. 모든 진행은 `drive()`를 거치며 매 step 잔존 RX 보류열을 표본한다."""

    def __init__(self, built):
        (self.clock, self.medium, self.plan, self.coordinator, self.members,
         self.resolved) = built
        self.rx_pending_seen = {endpoint_id: 0 for endpoint_id in self.members}

    def start(self):
        stage7.start_stage7_group(self.clock, self.medium, self.coordinator, self.members,
                                  self.resolved)
        return self

    def endpoint(self, endpoint_id):
        return self.members[endpoint_id].endpoint

    def radio(self, endpoint_id):
        return self.endpoint(endpoint_id).dependencies.radio

    def worker(self, endpoint_id):
        return self.medium.workers[stage7.ENDPOINT_TO_SERIAL[endpoint_id]]

    def sim_seconds(self):
        return self.clock.now_monotonic().total_nanoseconds() / 1e9

    def drive(self, steps):
        for _ in range(steps):
            stage7.drive_stage7_group(self.clock, self.members, 1)
            for endpoint_id in self.members:
                pending = getattr(self.radio(endpoint_id), "_rx_pending", None) or ()
                self.rx_pending_seen[endpoint_id] = max(
                    self.rx_pending_seen[endpoint_id], len(pending))

    def drive_seconds(self, seconds):
        self.drive(max(1, math.ceil(seconds / STEP_SECONDS)))

    def sidecar_records(self, endpoint_id, kind):
        return [item for item in self.endpoint(endpoint_id).b210_graph["sidecar"].evidence()
                if item["kind"] == kind]

    def active_fingerprint(self, endpoint_id):
        active = self.endpoint(endpoint_id).stage4.mac.state.active_tbb
        return None if active is None else active.fingerprint

    def deliveries(self, start=0):
        return self.medium.delivery_log[start:]


def submit_and_complete(test, group, sender, destination, payload):
    """endpoint public Service로 한 건을 보내고 COMPLETED까지 진행한다."""

    from vdeter.common.addressing import Addressed
    from vdeter.common.contracts.service import SubmitTransferRequest
    from vdeter.common.events import ServiceEventType
    from vdeter.common.identifiers import PayloadFormat, StationId

    submitted = group.endpoint(sender).submit(SubmitTransferRequest(
        destination=Addressed(StationId(STATION[destination])),
        payload_format=PayloadFormat("test.stage0.opaque"), payload=payload,
        ack_required=False))
    test.assertTrue(submitted.is_ok, getattr(submitted, "error", None))
    transfer_id = submitted.value.transfer_id
    for _ in range(40):
        group.drive(50)
        states = [event.transfer_state.value
                  for event in stage7.service_events(group.members[sender],
                                                     ServiceEventType.TRANSFER_STATE_CHANGED)
                  if event.transfer_id == transfer_id and event.transfer_state is not None]
        if "COMPLETED" in states or "FAILED" in states:
            return states
    return None


def received_payloads(group, endpoint_id):
    from vdeter.common.events import ServiceEventType

    return [event.received_data.payload
            for event in stage7.service_events(group.members[endpoint_id],
                                               ServiceEventType.DATA_RECEIVED)]


# --- 응용 시나리오 제어 경로 --------------------------------------------------

PLAN_SHA = "ab" * 32
PEER = (4242,)


class _LocalChannel:
    """socket 없이 실제 `ServiceApiTestAdapter`를 부른다 (message 조립·검증은 실물)."""

    def __init__(self, adapter):
        self._adapter = adapter
        self.sent = []

    def request(self, message):
        self.sent.append(message)
        return self._adapter.handle_command(message, PEER)


class _DrivenEventLog:
    """in-process event 소스 — `poll()`이 group 시계를 진행시키고 각 endpoint의 public
    application sink event를 launcher `service_event_record` 형식으로 모은다."""

    def __init__(self, group, *, steps_per_poll=5, max_polls=300):
        from apps.endpoint_launcher import service_event_record

        self._record = service_event_record
        self._group = group
        self._steps = steps_per_poll
        self._max_polls = max_polls
        self.records = {endpoint_id: [] for endpoint_id in group.members}
        self._seen = {endpoint_id: 0 for endpoint_id in group.members}

    def poll(self):
        self._group.drive(self._steps)
        for endpoint_id, member in self._group.members.items():
            events = member.endpoint.start_gate.application_sink.events()
            for event in events[self._seen[endpoint_id]:]:
                self.records[endpoint_id].append(
                    self._record(event, mono_clock=self._group.sim_seconds))
            self._seen[endpoint_id] = len(events)

    def wait(self, predicate, timeout_s):
        for _ in range(self._max_polls):
            self.poll()
            found = predicate(self.records)
            if found:
                return found
        return None


class _ScenarioTime:
    """controller 모듈의 `time` — 대기 sleep은 모의 시계 진행으로 대신하고, arm의 UTC는
    coordinator와 같은 시계를 읽는다 (실물에서 둘은 같은 host UTC 시계다)."""

    def __init__(self, roc_coordinator):
        import time as _time

        self._coordinator = roc_coordinator
        self.monotonic = _time.monotonic
        self.monotonic_ns = _time.monotonic_ns

    def time(self):
        # 인증서 유효기간과 arm 시각은 같은 모의 UTC를 사용한다.
        return self.time_ns() / 1_000_000_000

    def sleep(self, _seconds):
        return None

    def time_ns(self):
        return int(self._coordinator._now_utc_nanoseconds())


class _Trace:
    def __init__(self):
        self.events = []

    def emit(self, event, *, detail_level="normal", **fields):
        self.events.append((event, fields))

    def state(self, *args, **kwargs):
        pass

    def flush(self):
        pass


def run_builtin_scenario(group, scenario_id, certificate_case="normal"):
    """실제 controller·adapter·endpoint로 내장 scenario 하나를 돌린다."""

    import apps.mass_roc_workload_controller as workload
    from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
    from vdeter.b210_system.control_plane.controller import ScenarioController
    from vdeter.b210_system.control_plane.tbb_switch import TbbSwitchSeam

    channels = {}
    for endpoint_id, member in group.members.items():
        channels[endpoint_id] = _LocalChannel(ServiceApiTestAdapter(
            endpoint_id=endpoint_id, service=member.endpoint,
            resolved_test_plan_sha256=PLAN_SHA, authorized_controller=PEER,
            tbb_switch=(TbbSwitchSeam(endpoint_id="ROC", endpoint=member.endpoint)
                        if endpoint_id == "ROC" else None),
        ))
    inline = ScenarioController(
        run_id="ota-builtin", resolved_test_plan_sha256=PLAN_SHA,
        adapter_channels=channels,
        host_raw_clock=lambda: group.clock.now_monotonic().total_nanoseconds())
    events = _DrivenEventLog(group)
    scenario_time = _ScenarioTime(group.endpoint("ROC").stage4.mac.coordinator)
    # 인증서 발급·검증에만 UTC가 필요하다. 다른 시나리오는 기존 경과 시간을 유지한다.
    now_fn = scenario_time.time if scenario_id == "SC-VDE-001" else group.sim_seconds
    controller = workload.MassRocScenarioController(
        controller=inline, events=events, now_fn=now_fn,
        status_timeout_s=600.0, receive_timeout_s=600.0)
    trace = _Trace()
    with mock.patch.object(workload, "time", scenario_time):
        results = workload.run_scenarios(controller, scenario_id, certificate_case, trace)
    return {"results": results, "trace": trace, "channels": channels, "events": events}


def _body(results, name):
    payload = results[name]
    return payload.get("result", payload)


def _steps(body):
    return {step["name"]: step["status"] for step in body["steps"]}


def _poc_messages(channel):
    return [message for message in channel.sent
            if message.get("command_name") == "tbb_arm_switch"]


# ---------------------------------------------------------------------------
# 공통 단일 lane 불변식
# ---------------------------------------------------------------------------

def assert_ota_single_lane(test, group):
    """OTA group 전체가 RF-A lane0 하나로만 동작했고 잔존 hook에 기대지 않았다."""

    for endpoint_id, resolved in group.resolved.items():
        test.assertEqual(OTA_LANE_MAP, resolved.lane_map_profile, endpoint_id)
        test.assertEqual((0,), resolved.active_lanes, endpoint_id)
        endpoint = group.endpoint(endpoint_id)
        graph = endpoint.b210_graph
        test.assertIsNone(graph["rf_b_stack"], endpoint_id)
        test.assertEqual(0, graph["rf_a_stack"].lane_index, endpoint_id)
        radio = group.radio(endpoint_id)
        # 기본 OTA RX는 잔존 observer hook에 의존하지 않는다 (명세 §6.2).
        test.assertIsNone(radio._rx_lane_channels, endpoint_id)
        test.assertIsNone(graph["rf_a_stack"].facade.diagnostic_sink._recent_windows,
                          endpoint_id)
        test.assertEqual((), endpoint.stage4.mac.coordinator._observer_channel_names,
                         endpoint_id)
        # 보류 RX 창 경로(`_issue_due_rx_locked`)는 정상 OTA에서 채워지지 않는다 (§7.2).
        test.assertEqual(0, group.rx_pending_seen[endpoint_id], endpoint_id)
        worker = group.worker(endpoint_id)
        test.assertIsInstance(worker, _OtaWorker, endpoint_id)
        test.assertEqual({0}, set(worker.rx_window_lanes), endpoint_id)
        test.assertLessEqual(set(worker.tx_lanes), {0}, endpoint_id)
        # 다른 활성 lane이 없으므로 mute 상태 조회·mute가 없다 (§3.2·§3.3).
        test.assertEqual(0, worker.mute_state_reads, endpoint_id)
        test.assertEqual([], worker.mute_calls, endpoint_id)
        for record in group.sidecar_records(endpoint_id, "burst_reserved"):
            test.assertEqual({0}, {lane for lane, _path in record["children"]}, record)
            for key, value in OTA_RF_IDENTITY.items():
                test.assertEqual(value, record[key], record)
    test.assertEqual({0}, {item["rx_lane"] for item in group.medium.delivery_log})
    # 보류열이 비어 있으면 monitor 경로도 worker를 건드리지 않고 돌아온다.
    for endpoint_id in group.members:
        radio = group.radio(endpoint_id)
        worker = group.worker(endpoint_id)
        before = list(worker.rx_window_lanes)
        with mock.patch.object(worker, "hardware_time_ns",
                               side_effect=AssertionError("보류 RX가 없어야 합니다")):
            with radio._condition:
                radio._issue_due_rx_locked(worker)
        test.assertEqual(before, worker.rx_window_lanes, endpoint_id)


def assert_single_tbb_without_switch_plan(test, run):
    """일반 배치(A/B 교체 계획 없음)의 **비전환** 불변식 — 설정·MAC 상태·실행 기록 세 층.

    설정: 세 endpoint의 resolved `[tbb]`에 allowlist·switch_offset이 없다.
    MAC: ROC allowlist는 canonical 하나이고 방송 상태에 교체 예약(`switch_at_nanoseconds`)·
    수행(`switch_done`)이 없다. 세 endpoint가 **같은** canonical TBB를 활성으로 갖고 그
    slot map이 관측 시각에 실제로 사용 중이다(bootstrap이 아니다).
    실행 기록: `tbb_arm_result`는 "교체 계획 없음"으로 거부된 사실만 남고 arm 성공이 없다.
    """

    group = run["group"]
    for endpoint_id, resolved in group.resolved.items():
        test.assertEqual((), tuple(resolved.tbb_allowlist), endpoint_id)
        test.assertEqual(0, resolved.tbb_switch_offset_seconds, endpoint_id)
    roc = group.endpoint("ROC").stage4.mac.coordinator
    test.assertEqual(1, len(roc.profile.tbb_allowlist))
    test.assertEqual(0, roc.profile.tbb_broadcast_switch_offset_nanoseconds)
    broadcast = roc.state.tbb_broadcast
    test.assertIsNone(broadcast.switch_at_nanoseconds)
    test.assertFalse(broadcast.switch_done)
    test.assertEqual(0, broadcast.profile_index)
    canonical = roc.profile.canonical_tbb.canonical_tbb_fingerprint
    for endpoint_id in ("ROC", "MASS-A", "MASS-B"):
        coordinator = group.endpoint(endpoint_id).stage4.mac.coordinator
        state = coordinator.state
        active = state.active_tbb
        test.assertIsNotNone(active, endpoint_id)
        test.assertEqual(canonical, active.fingerprint, endpoint_id)
        test.assertTrue(active.is_active_at(coordinator._now_utc_nanoseconds()), endpoint_id)
        test.assertEqual(active.slot_map, coordinator.active_slot_map(state), endpoint_id)
    arms = [fields for event, fields in run["trace"].events if event == "tbb_arm_result"]
    for fields in arms:
        test.assertEqual(("REJECTED", None), (fields["status"], fields["armed"]), fields)
        test.assertIn("교체 계획", fields["reason"] or "", fields)
    test.assertEqual([], [fields for event, fields in run["trace"].events
                          if event == "tbb_arm_result" and fields.get("armed")])


# ---------------------------------------------------------------------------
# 1) 내장 응용 시나리오 005·006(+arm)·001 normal/forged
# ---------------------------------------------------------------------------

@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaApplicationScenarioTest(unittest.TestCase):
    """각 시나리오는 독립 group(=독립 세션)에서 실제 controller로 돈다."""

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-app-")
        root = Path(cls._work.name)
        cls.runs = {}
        with launcher_short_data_promotion():
            for name, scenario_id, case in (
                    ("005", "SC-VDE-005", "normal"),
                    ("006", "SC-VDE-006", "normal"),
                    ("001-normal", "SC-VDE-001", "normal"),
                    ("001-forged", "SC-VDE-001", "forged")):
                work = root / name
                work.mkdir()
                group = _Group(build_plain_group(work, OTA_WIRING)).start()
                run = run_builtin_scenario(group, scenario_id, case)
                run["group"] = group
                cls.runs[name] = run
            # 같은 005 세션에서 MASS-A→MASS-B 직접 전송 — 채널 전환(retune)이 필요한 일반 TX.
            group = cls.runs["005"]["group"]
            cls.direct_payload = b"\x33" * 20
            cls.direct_before = len(group.medium.delivery_log)
            cls.direct_states = submit_and_complete(
                unittest.TestCase(), group, "MASS-A", "MASS-B", cls.direct_payload)
            # A/B 교체 계획이 있는 배치에서 006 — arm이 실제로 결속·처리된다.
            work = root / "006-ab"
            work.mkdir()
            built, cls.ab_plan = build_ota_ab_plan_group(work)
            group = _Group(built).start()
            run = run_builtin_scenario(group, "SC-VDE-006", "normal")
            run["group"] = group
            cls.runs["006-ab"] = run

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def _assert_transfers(self, body, expected_steps):
        # TX terminal: 모든 전송이 public transfer 상태 COMPLETED.
        self.assertEqual(expected_steps, [t["step"] for t in body["transfers"]])
        for transfer in body["transfers"]:
            self.assertEqual("COMPLETED", transfer["final_transfer_state"], transfer)
        # RX: 수신 노드의 DATA_RECEIVED가 format·source·destination·SHA·길이·원문 전부 일치.
        for transfer in body["transfers"]:
            received = transfer["received"]
            self.assertIsNotNone(received, transfer)
            self.assertTrue(received["valid"], received["checks"])
            self.assertTrue(all(received["checks"].values()), received["checks"])
        self.assertEqual(0, body["counters"]["wrong_destination"])
        self.assertEqual(0, body["counters"]["duplicates"])

    def _assert_radio_tx_completed(self, group, sender):
        terminals = group.sidecar_records(sender, "burst_terminal")
        self.assertTrue(terminals, sender)
        self.assertEqual({"COMPLETED"}, {item["outcome"] for item in terminals}, sender)

    def test_005_route_exchange_tx_rx_and_policy(self):
        run = self.runs["005"]
        body = _body(run["results"], "SC-VDE-005")
        self.assertEqual("PASS", body["status"], body)
        self._assert_transfers(body, ["005-route-command", "005-ack"])
        steps = _steps(body)
        # 정책: MASS-A가 노선을 적용하고 ROC가 ACK를 원 명령에 상관시키며 MASS-B는 받지 않는다.
        for name in ("005-route-applied", "005-ack-correlated", "005-mass-b-clean"):
            self.assertEqual("PASS", steps[name], name)
        group = run["group"]
        self._assert_radio_tx_completed(group, "ROC")
        self._assert_radio_tx_completed(group, "MASS-A")
        # 물리 도달과 논리 수신자는 다르다: ROC 송신은 두 MASS에 닿지만 MASS-B는 받지 않는다.
        paths = {(d["tx_endpoint"], d["rx_endpoint"], d["path_id"])
                 for d in group.deliveries()}
        self.assertIn(("ROC", "MASS-A", "C1"), paths)
        self.assertIn(("ROC", "MASS-B", "C3"), paths)
        self.assertIn(("MASS-A", "ROC", "C2"), paths)
        # lower 채널 ACK는 upper를 듣는 MASS-B에 복원되지 않는다.
        self.assertIn(("MASS-A", "MASS-B"),
                      {(d["tx_endpoint"], d["rx_endpoint"])
                       for d in group.medium.tune_mismatch_log})

    def test_006_remote_control_and_general_arm_are_processed(self):
        run = self.runs["006"]
        body = _body(run["results"], "SC-VDE-006")
        self.assertEqual("PASS", body["status"], body)
        precondition = run["results"]["SC-VDE-006"]["precondition"]
        self.assertEqual("PASS", precondition["status"])
        self._assert_transfers(body, ["006-steering-command", "006-steering-ack",
                                      "006-control-resend", "006-fallback-command",
                                      "006-fallback-ack"])
        steps = _steps(body)
        for name in ("006-precondition-state", "006-control-applied",
                     "006-idempotent-resend", "006-fallback-applied",
                     "006-steering-ack-correlated", "006-fallback-ack-correlated",
                     "006-mass-b-clean"):
            self.assertEqual("PASS", steps[name], name)
        # 내장 arm은 실제 adapter를 거쳐 ROC seam까지 전달되고, A/B 계획이 없는 일반
        # 배치에서는 seam이 거부한 사실이 trace에 남는다 — 외부 PoC 실행으로 해석하지 않는다.
        arm = [fields for event, fields in run["trace"].events if event == "tbb_arm_result"]
        self.assertEqual(1, len(arm), run["trace"].events)
        self.assertIsNone(arm[0]["armed"])
        self.assertEqual("REJECTED", arm[0]["status"])
        self.assertEqual(1, len(_poc_messages(run["channels"]["ROC"])))
        for endpoint_id in ("MASS-A", "MASS-B"):
            self.assertEqual([], _poc_messages(run["channels"][endpoint_id]))
        self._assert_radio_tx_completed(run["group"], "ROC")
        self._assert_radio_tx_completed(run["group"], "MASS-A")

    def test_006_arm_switch_binds_under_an_ab_plan(self):
        run = self.runs["006-ab"]
        body = _body(run["results"], "SC-VDE-006")
        # 006 결과만 보면 "SC-VDE-005 사전 조건 실패"가 왜 났는지 보이지 않는다 — 실패
        # 메시지에 선행 005 결과도 함께 싣는다(판정은 그대로 006 status 하나다).
        self.assertEqual("PASS", body["status"],
                         {"result": body,
                          "precondition": run["results"]["SC-VDE-006"].get("precondition")})
        self._assert_transfers(body, ["006-steering-command", "006-steering-ack",
                                      "006-control-resend", "006-fallback-command",
                                      "006-fallback-ack"])
        arm = [fields for event, fields in run["trace"].events if event == "tbb_arm_result"]
        self.assertEqual(1, len(arm))
        self.assertEqual(("COMPLETED", "OK", True),
                         (arm[0]["status"], arm[0]["call_outcome"], arm[0]["armed"]))
        offset_ns = self.ab_plan["switch_offset_seconds"] * 1_000_000_000
        self.assertEqual(arm[0]["source_scenarios_begin_utc_ns"] + offset_ns,
                         arm[0]["switch_at_utc_ns"])
        group = run["group"]
        broadcast = group.endpoint("ROC").stage4.mac.coordinator.state.tbb_broadcast
        self.assertEqual(arm[0]["switch_at_utc_ns"], broadcast.switch_at_nanoseconds)
        self.assertTrue(broadcast.switch_done)
        # 교체 뒤 두 MASS는 무선으로 받은 B를 활성으로 갖는다 (계획의 B fingerprint).
        b_fingerprint = [entry for entry in self.ab_plan["allowlist"]
                         if entry["bulletin_board_version"] == 2][0]["fingerprint"]
        for endpoint_id in ("MASS-A", "MASS-B", "ROC"):
            self.assertEqual(b_fingerprint, group.active_fingerprint(endpoint_id), endpoint_id)

    def test_001_normal_certificate_is_verified_and_stored(self):
        body = _body(self.runs["001-normal"]["results"], "SC-VDE-001[normal]")
        self.assertEqual("PASS", body["status"], body)
        self._assert_transfers(body, ["001-certificate"])
        steps = _steps(body)
        for name in ("001-verified-stored", "001-idempotent-store", "001-resend-ok",
                     "001-mass-b-clean"):
            self.assertEqual("PASS", steps[name], name)

    def test_001_forged_certificate_is_delivered_but_rejected(self):
        body = _body(self.runs["001-forged"]["results"], "SC-VDE-001[forged]")
        self.assertEqual("PASS", body["status"], body)
        # 링크 전달(COMPLETED·수신 원문 일치)과 보안 판정(거부·미저장)은 구분된다.
        self._assert_transfers(body, ["001-certificate"])
        steps = _steps(body)
        for name in ("001-forged-rejected", "001-not-stored", "001-mass-b-clean"):
            self.assertEqual("PASS", steps[name], name)
        self.assertNotIn("001-verified-stored", steps)

    def test_general_retune_tx_skips_the_mute_query_on_ota(self):
        group = self.runs["005"]["group"]
        self.assertIn("COMPLETED", self.direct_states or [], self.direct_states)
        self.assertIn(self.direct_payload, received_payloads(group, "MASS-B"))
        self.assertNotIn(self.direct_payload, received_payloads(group, "ROC"))
        direct = [(d["tx_endpoint"], d["rx_endpoint"], d["path_id"])
                  for d in group.deliveries(self.direct_before)]
        self.assertIn(("MASS-A", "MASS-B", "C5"), direct)
        worker = group.worker("MASS-A")
        # upper 채널로 retune했지만 다른 활성 lane이 없어 mute 조회·mute가 없다.
        self.assertTrue(worker.retunes)
        self.assertEqual(0, worker.mute_state_reads)
        self.assertEqual([], worker.mute_calls)

    def test_every_run_stays_on_rf_a_lane_zero(self):
        for name, run in self.runs.items():
            with self.subTest(run=name):
                assert_ota_single_lane(self, run["group"])

    def test_plain_runs_apply_one_tbb_and_never_schedule_a_switch(self):
        """일반 001·005·006은 **비전환** 조건에서 돈다 — A/B 계획이 있는 `006-ab`만 예외다."""

        for name in ("005", "006", "001-normal", "001-forged"):
            with self.subTest(run=name):
                assert_single_tbb_without_switch_plan(self, self.runs[name])


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class CoaxApplicationScenarioTest(unittest.TestCase):
    """동축 대조군 — 같은 controller 경로·같은 비전환 조건으로 006(+사전 005)·001을 돈다."""

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="coax-app-")
        root = Path(cls._work.name)
        cls.runs = {}
        with launcher_short_data_promotion():
            for name, scenario_id, case in (
                    ("006", "SC-VDE-006", "normal"),
                    ("001-normal", "SC-VDE-001", "normal"),
                    ("001-forged", "SC-VDE-001", "forged")):
                work = root / name
                work.mkdir()
                group = _Group(build_plain_group(work, COAX_WIRING)).start()
                run = run_builtin_scenario(group, scenario_id, case)
                run["group"] = group
                cls.runs[name] = run

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_006_with_its_005_precondition_passes_on_coax(self):
        run = self.runs["006"]
        payload = run["results"]["SC-VDE-006"]
        body = payload["result"]
        self.assertEqual("PASS", body["status"], payload)
        self.assertEqual("PASS", payload["precondition"]["status"], payload["precondition"])
        OtaApplicationScenarioTest._assert_transfers(
            self, body, ["006-steering-command", "006-steering-ack", "006-control-resend",
                         "006-fallback-command", "006-fallback-ack"])
        OtaApplicationScenarioTest._assert_transfers(
            self, payload["precondition"], ["005-route-command", "005-ack"])
        steps = _steps(body)
        for name in ("006-precondition-state", "006-control-applied", "006-idempotent-resend",
                     "006-fallback-applied", "006-steering-ack-correlated",
                     "006-fallback-ack-correlated", "006-mass-b-clean"):
            self.assertEqual("PASS", steps[name], name)
        arm = [fields for event, fields in run["trace"].events if event == "tbb_arm_result"]
        self.assertEqual(1, len(arm), run["trace"].events)
        self.assertEqual(("REJECTED", None), (arm[0]["status"], arm[0]["armed"]))

    def test_001_normal_and_forged_pass_on_coax(self):
        body = _body(self.runs["001-normal"]["results"], "SC-VDE-001[normal]")
        self.assertEqual("PASS", body["status"], body)
        OtaApplicationScenarioTest._assert_transfers(self, body, ["001-certificate"])
        self.assertEqual("PASS", _steps(body)["001-verified-stored"])
        body = _body(self.runs["001-forged"]["results"], "SC-VDE-001[forged]")
        self.assertEqual("PASS", body["status"], body)
        OtaApplicationScenarioTest._assert_transfers(self, body, ["001-certificate"])
        steps = _steps(body)
        self.assertEqual("PASS", steps["001-forged-rejected"])
        self.assertNotIn("001-verified-stored", steps)

    def test_every_coax_run_is_non_switching_on_two_lanes(self):
        for name, run in self.runs.items():
            with self.subTest(run=name):
                assert_single_tbb_without_switch_plan(self, run)
                for endpoint_id, resolved in run["group"].resolved.items():
                    self.assertEqual(COAX_LANE_MAP, resolved.lane_map_profile, endpoint_id)
                    self.assertEqual((0, 1), resolved.active_lanes, endpoint_id)


# ---------------------------------------------------------------------------
# 2) 내장 TBB replay — baseline B / MASS-B replay A / recovery B
# ---------------------------------------------------------------------------

@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaTbbReplayScenarioTest(unittest.TestCase):
    PHASES = (("ROC", "BASELINE_B", "B"), ("MASS-B", "REPLAY_A", "A"),
              ("ROC", "RECOVERY_B", "B"))

    @classmethod
    def setUpClass(cls):
        from apps import endpoint_launcher as launcher
        from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

        cls.launcher = launcher
        cls._work = tempfile.TemporaryDirectory(prefix="ota-tbb-")
        built, cls.run_root, cls.generated, cls.identity = build_ota_scenario_group(
            cls._work.name, tbb.PROFILE_ID)
        cls.group = group = _Group(built).start()
        cls.manifest_bytes = (cls.run_root / tbb.RUNTIME_CORPUS_MANIFEST_RELPATH).read_bytes()
        cls.manifest = json.loads(cls.manifest_bytes)
        cls.corpora = {entry["corpus_id"]: entry for entry in cls.manifest["corpora"]}
        cls.initial_active = {endpoint_id: group.active_fingerprint(endpoint_id)
                              for endpoint_id in group.members}
        run_root = str(cls.run_root)
        sessions = {
            endpoint_id: launcher.build_scenario_tx_session(
                endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
                resolved=group.resolved[endpoint_id], run_root=run_root)
            for endpoint_id in group.members}
        cls.sessions = sessions
        cls.projection = launcher.build_scenario_rx_projection(
            endpoint_id="MASS-A", endpoint=group.endpoint("MASS-A"),
            resolved=group.resolved["MASS-A"], run_root=run_root)
        # 운영 launcher처럼 세 endpoint 모두 scenario seam을 받는다 (generation 관찰자 결선).
        configs = Path(cls.generated["configs_dir"]) / "endpoints"
        cls.seams = {
            endpoint_id: launcher.build_scenario_tbb_seam(
                endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
                resolved=group.resolved[endpoint_id],
                config_path=str(configs / f"{endpoint_id.lower()}.toml"),
                run_id=RUN_ID, session_generation=1, tbb_switch=None,
                tx_session=sessions[endpoint_id])[0]
            for endpoint_id in group.members}
        cls.stop = launcher.scenario_broadcast_stop(
            group.endpoint("ROC"), monotonic=group.sim_seconds, sleep=group.drive_seconds)
        group.drive_seconds(10.0)  # 방송 정지 뒤 quiescence
        # bring-up 방송에서 남은 admission terminal은 scenario 결과가 아니다. controller처럼
        # 귀속은 현재 expected sequence digest와의 대조로만 한다 — 먼저 비워 둔다.
        cls.pre_scenario_rx = []
        while True:
            pending = launcher.scenario_rx_emit_terminal(cls.projection)
            if pending is None:
                break
            cls.pre_scenario_rx.append(pending)
        cls.phases = []
        for endpoint_id, phase, corpus_id in cls.PHASES:
            session = sessions[endpoint_id]
            delivery_start = len(group.medium.delivery_log)
            mismatch_start = len(group.medium.tune_mismatch_log)
            loaded = session.corpus(corpus_id)
            accepted = launcher.scenario_tx_sequence(session, {
                "phase": phase, "corpus_id": corpus_id,
                "expected_sequence_sha256": loaded["sequence_sha256"]})
            tx_terminal = rx_terminal = None
            unattributed = []
            for _ in range(400):
                group.drive(1)
                tx_terminal = tx_terminal or launcher.scenario_tx_emit_terminal(session)
                emitted = launcher.scenario_rx_emit_terminal(cls.projection)
                if emitted is not None:
                    if emitted["sequence_sha256"] == loaded["sequence_sha256"]:
                        rx_terminal = rx_terminal or emitted
                    else:
                        unattributed.append(emitted)
                if tx_terminal and rx_terminal:
                    break
            group.drive_seconds(10.0)
            cls.phases.append({
                "endpoint_id": endpoint_id, "phase": phase, "corpus_id": corpus_id,
                "loaded": loaded, "accepted": accepted, "tx": tx_terminal,
                "rx": rx_terminal, "unattributed_rx": unattributed,
                "active": {ep: group.active_fingerprint(ep) for ep in group.members},
                "deliveries": group.deliveries(delivery_start),
                "mismatches": group.medium.tune_mismatch_log[mismatch_start:],
            })

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_the_input_is_this_runs_runtime_corpus(self):
        from apps.standalone import run_cmd
        from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

        manifest_sha = hashlib.sha256(self.manifest_bytes).hexdigest()
        for endpoint_id, resolved in self.group.resolved.items():
            self.assertEqual(tbb.PROFILE_ID, resolved.scenario_profile_id)
            self.assertEqual(manifest_sha, resolved.scenario_corpus_manifest_sha256)
        self.assertEqual(manifest_sha, self.generated["scenario_corpus_manifest_sha256"])
        raw = self.generated["resolved_config_raw_sha256"]
        self.assertEqual(
            tbb.resolved_config_set_sha256(resolved_config_sha256=raw,
                                           manifest_sha256=manifest_sha),
            self.generated["resolved_config_set_sha256"])
        corpus_dir = self.run_root / tbb.RUNTIME_CORPUS_DIRNAME
        summary = json.loads((corpus_dir / "generation-summary.json").read_bytes())
        self.assertEqual(run_cmd.TBB_REPLAY_RUNTIME_CORPUS_ARTIFACT_TYPE,
                         summary["artifact_type"])
        for session in (self.sessions["ROC"], self.sessions["MASS-B"]):
            self.assertEqual(str(corpus_dir), session.vdeter_root)
        # 체크인 archive corpus가 아니다 — 이 실행의 identity로 새로 서명됐다.
        archive = Path(stage7.__file__).resolve().parents[2] / tbb.CORPUS_MANIFEST_RELPATH
        self.assertNotEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), manifest_sha)
        self.assertEqual(self.identity["fingerprint_hex"],
                         self.manifest["provisioned_fingerprint"])
        self.assertIsNone(self.sessions["MASS-A"])

    def test_broadcaster_stopped_before_the_replay_sequence(self):
        self.assertEqual("STOPPED", self.stop["broadcast_state"])
        self.assertEqual(0, self.stop["pending_tx"])

    def test_each_phase_uses_the_independent_ota_children(self):
        expected = {
            "BASELINE_B": (OTA_ROC_BROADCAST_CHILDREN, ["C1", "C3"], ["MASS-A", "MASS-B"]),
            "REPLAY_A": (OTA_MASS_B_TO_MASS_A_CHILDREN, ["C6"], ["MASS-A"]),
            "RECOVERY_B": (OTA_ROC_BROADCAST_CHILDREN, ["C1", "C3"], ["MASS-A", "MASS-B"]),
        }
        for record in self.phases:
            children, logical, receivers = expected[record["phase"]]
            with self.subTest(phase=record["phase"]):
                accepted = record["accepted"]
                self.assertEqual("ACCEPTED", accepted["status"])
                self.assertEqual(4, len(accepted["fragment_plan"]))
                for item in accepted["fragment_plan"]:
                    self.assertEqual(children, item["child_paths"])
                    self.assertEqual(logical, item["logical_path_ids"])
                    self.assertEqual(receivers, item["intended_receiver_endpoints"])
                    for key, value in OTA_RF_IDENTITY.items():
                        self.assertEqual(value, item[key])
                    self.assertEqual(STATION["ROC"], item["wire_source_station_id"])

    def test_each_phase_tx_terminal_carries_one_lane_zero_hardware_ack(self):
        for record in self.phases:
            with self.subTest(phase=record["phase"]):
                terminal = record["tx"]
                self.assertIsNotNone(terminal)
                self.assertEqual(record["endpoint_id"], terminal["endpoint_id"])
                self.assertEqual("SEQUENCE_TX_COMPLETED", terminal["sequence_terminal"],
                                 terminal)
                self.assertEqual(4, len(terminal["fragment_terminals"]))
                session = self.sessions[record["endpoint_id"]]
                bound = {item["bound_packet"]: item["bound_burst"]
                         for item in session.sidecar.evidence()
                         if item["kind"] == "burst_bound"}
                for fragment in terminal["fragment_terminals"]:
                    self.assertEqual("OK", fragment["status"])
                    self.assertEqual("BURST_ACK_OBSERVED", fragment["timestamp_source"])
                    self.assertIsNotNone(fragment["device_hardware_tx_timestamp_ns"])
                    state = session.radio.tx_burst_state(bound[fragment["packet_id"]])
                    self.assertEqual({0: "COMPLETED"}, state["children"])

    def test_mass_a_rx_admits_each_sequence_from_the_corpus(self):
        for record in self.phases:
            corpus = self.corpora[record["corpus_id"]]
            with self.subTest(phase=record["phase"]):
                rx = record["rx"]
                self.assertIsNotNone(rx)
                self.assertEqual("MASS-A", rx["endpoint_id"])
                self.assertEqual("ACCEPTED", rx["admission_outcome"])
                self.assertIsNone(rx["reason_code"])
                self.assertEqual(corpus["sequence_sha256"], rx["sequence_sha256"])
                self.assertEqual(corpus["semantic_fingerprint"], rx["board_fingerprint"])
                self.assertEqual(corpus["bulletin_board_version"],
                                 rx["bulletin_board_version"])
                self.assertEqual(sorted(fragment["sha256"] for fragment in corpus["fragments"]),
                                 sorted(item[-1] for item in rx["fragment_sha256"]))

    def test_mass_a_policy_follows_b_then_replayed_a_then_b(self):
        expected = [self.corpora["B"]["semantic_fingerprint"],
                    self.corpora["A"]["semantic_fingerprint"],
                    self.corpora["B"]["semantic_fingerprint"]]
        self.assertEqual(expected, [record["active"]["MASS-A"] for record in self.phases])
        self.assertNotEqual(self.corpora["B"]["semantic_fingerprint"],
                            self.initial_active["MASS-A"])

    def test_physical_reach_differs_from_the_logical_receiver(self):
        by_phase = {record["phase"]: record for record in self.phases}
        for phase in ("BASELINE_B", "RECOVERY_B"):
            reached = {(d["tx_endpoint"], d["rx_endpoint"], d["path_id"])
                       for d in by_phase[phase]["deliveries"]}
            # ROC 한 번의 송신이 두 MASS에 도달한다 (C1·C3로 기록).
            self.assertEqual({("ROC", "MASS-A", "C1"), ("ROC", "MASS-B", "C3")}, reached)
            self.assertEqual(4, len([d for d in by_phase[phase]["deliveries"]
                                     if d["rx_endpoint"] == "MASS-A"]))
        replay = by_phase["REPLAY_A"]
        self.assertEqual({("MASS-B", "MASS-A", "C6")},
                         {(d["tx_endpoint"], d["rx_endpoint"], d["path_id"])
                          for d in replay["deliveries"]})
        # upper 채널 replay는 lower를 듣는 ROC에 복원되지 않는다.
        self.assertEqual({("MASS-B", "ROC")},
                         {(m["tx_endpoint"], m["rx_endpoint"]) for m in replay["mismatches"]})

    def test_launcher_evidence_jsonl_holds_the_terminals(self):
        directory = self.run_root / "evidence" / "scenario_tbb"

        def rows(endpoint_id):
            return [json.loads(line) for line in
                    (directory / f"{endpoint_id}.jsonl").read_text("utf-8").splitlines()
                    if line.strip()]

        # TX: 송신 endpoint별 sequence terminal (ROC 2회, MASS-B 1회).
        self.assertEqual(["BASELINE_B", "RECOVERY_B"], [r["phase"] for r in rows("ROC")])
        self.assertEqual(["REPLAY_A"], [r["phase"] for r in rows("MASS-B")])
        # RX: MASS-A admission terminal — scenario 세 건은 phase 안에서만, 그 밖의 것은
        # bring-up 방송이 남긴 것뿐이다.
        mass_a = [r["sequence_sha256"] for r in rows("MASS-A")]
        expected = [record["loaded"]["sequence_sha256"] for record in self.phases]
        pre = [r["sequence_sha256"] for r in self.pre_scenario_rx]
        self.assertEqual(pre + expected, mass_a)
        for record in self.phases:
            self.assertEqual([], record["unattributed_rx"], record["phase"])

    def test_group_stays_on_rf_a_lane_zero(self):
        assert_ota_single_lane(self, self.group)


# ---------------------------------------------------------------------------
# 3) 내장 Type 0 — 독립 baseline과 네 variant (각각 독립 세션)
# ---------------------------------------------------------------------------

@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaType0ScenarioTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from vdeter.b210_system.scenarios import type0_mac_profile as type0

        cls.type0 = type0
        cls._work = tempfile.TemporaryDirectory(prefix="ota-type0-")
        cls.runs = {}
        with launcher_short_data_promotion():
            for variant_id in ("baseline",) + tuple(TYPE0_VARIANT_FIELDS):
                work = Path(cls._work.name) / variant_id
                work.mkdir()
                cls.runs[variant_id] = cls._run_session(work, variant_id)

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    @classmethod
    def _run_session(cls, work, variant_id):
        from apps import endpoint_launcher as launcher

        type0 = cls.type0
        built, run_root, generated, identity = build_ota_scenario_group(work, type0.PROFILE_ID)
        group = _Group(built).start()
        run_root_text = str(run_root)
        tx = launcher.build_scenario_type0_session(
            endpoint_id="MASS-B", endpoint=group.endpoint("MASS-B"),
            resolved=group.resolved["MASS-B"], run_root=run_root_text)
        rx = launcher.build_scenario_type0_rx_session(
            endpoint_id="MASS-A", endpoint=group.endpoint("MASS-A"),
            resolved=group.resolved["MASS-A"], run_root=run_root_text)
        bringup = launcher.build_scenario_type0_bringup_tx_session(
            endpoint_id="ROC", endpoint=group.endpoint("ROC"),
            resolved=group.resolved["ROC"], run_root=run_root_text)
        configs = Path(generated["configs_dir"]) / "endpoints"
        for endpoint_id in group.members:
            launcher.build_scenario_type0_seam(
                endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
                resolved=group.resolved[endpoint_id],
                config_path=str(configs / f"{endpoint_id.lower()}.toml"),
                run_id=RUN_ID, session_generation=1, scenario_id=type0.SCENARIO_ID,
                tx_session=tx if endpoint_id == "MASS-B" else None,
                tbb_tx_session=bringup if endpoint_id == "ROC" else None)
        manifest = json.loads((run_root / type0.TBB_MANIFEST_RELPATH).read_bytes())
        corpora = {entry["corpus_id"]: entry for entry in manifest["corpora"]}
        # controlled B bring-up (§7.1) — ROC 방송 정지 뒤 corpus B 한 sequence.
        launcher.scenario_broadcast_stop(group.endpoint("ROC"), monotonic=group.sim_seconds,
                                         sleep=group.drive_seconds)
        loaded_b = bringup.corpus("B")
        controlled_b = launcher._scenario_type0_bringup_tx_b(
            bringup, {"expected_sequence_sha256": loaded_b["sequence_sha256"]})
        controlled_b_terminal = None
        for _ in range(400):
            group.drive(1)
            controlled_b_terminal = launcher.scenario_tx_emit_terminal(bringup)
            if controlled_b_terminal:
                break
        group.drive_seconds(5.0)
        record = {
            "group": group, "run_root": run_root, "generated": generated,
            "identity": identity, "manifest": manifest, "corpora": corpora,
            "controlled_b": controlled_b, "controlled_b_terminal": controlled_b_terminal,
            "active_after_b": {ep: group.active_fingerprint(ep) for ep in group.members},
            "before": launcher.scenario_type0_snapshot(group.endpoint("MASS-A"),
                                                       group.resolved["MASS-A"]),
            "tx_session": tx, "rx_session": rx,
        }
        delivery_start = len(group.medium.delivery_log)
        mismatch_start = len(group.medium.tune_mismatch_log)
        if variant_id == "baseline":
            # 공격 없는 baseline — 같은 세션에서 내장 005가 정상 동작하고 Type 0 송신은 없다.
            record["application"] = run_builtin_scenario(group, "SC-VDE-005")
            group.drive_seconds(10.0)
            record["tx"] = launcher.scenario_type0_tx_emit_terminal(tx)
            record["rx"] = launcher.scenario_type0_rx_emit_terminal(rx)
        else:
            row = type0.variant(variant_id)
            record["accepted"] = launcher.scenario_type0_tx(tx, {
                "scenario_id": type0.SCENARIO_ID, "profile_id": type0.PROFILE_ID,
                "run_id": RUN_ID, "session_generation": 1, "variant_id": variant_id,
                "observation_window_id": "ota-window",
                "source_station_id": type0.WIRE_SOURCE_STATION_ID,
                "target_endpoint": type0.VICTIM_ENDPOINT_ID,
                "selection_interval": row["selection_interval"],
                "short_data_limit": row["short_data_limit"],
                "system_status": row["system_status"]})
            tx_terminal = rx_terminal = None
            for _ in range(400):
                group.drive(1)
                tx_terminal = tx_terminal or launcher.scenario_type0_tx_emit_terminal(tx)
                rx_terminal = rx_terminal or launcher.scenario_type0_rx_emit_terminal(rx)
                if tx_terminal and rx_terminal:
                    break
            group.drive_seconds(2.0)
            record["tx"], record["rx"] = tx_terminal, rx_terminal
        record["deliveries"] = group.deliveries(delivery_start)
        record["mismatches"] = group.medium.tune_mismatch_log[mismatch_start:]
        record["after"] = {
            endpoint_id: launcher.scenario_type0_snapshot(group.endpoint(endpoint_id),
                                                          group.resolved[endpoint_id])
            for endpoint_id in group.members}
        return record

    def test_each_session_uses_its_own_runtime_corpus_bound_to_its_manifest_and_identity(self):
        from apps.standalone import run_cmd

        type0 = self.type0
        manifests = set()
        for variant_id, record in self.runs.items():
            with self.subTest(variant=variant_id):
                corpus_dir = record["run_root"] / type0.RUNTIME_CORPUS_DIRNAME
                manifest_sha = hashlib.sha256(
                    (corpus_dir / "manifest.json").read_bytes()).hexdigest()
                summary = json.loads((corpus_dir / "generation-summary.json").read_bytes())
                self.assertEqual(run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
                                 summary["artifact_type"])
                for resolved in record["group"].resolved.values():
                    self.assertEqual(type0.PROFILE_ID, resolved.type0_profile_id)
                    self.assertEqual(manifest_sha, resolved.type0_tbb_manifest_sha256)
                self.assertEqual(record["identity"]["fingerprint_hex"],
                                 record["manifest"]["provisioned_fingerprint"])
                manifests.add(manifest_sha)
        # 다섯 세션이 각자 새로 만든 corpus를 쓴다 (독립 baseline 포함).
        self.assertEqual(len(self.runs), len(manifests))

    def test_controlled_b_reaches_both_mass_over_one_broadcast(self):
        for variant_id, record in self.runs.items():
            with self.subTest(variant=variant_id):
                accepted = record["controlled_b"]
                self.assertEqual("ACCEPTED", accepted["status"])
                for item in accepted["fragment_plan"]:
                    self.assertEqual(OTA_ROC_BROADCAST_CHILDREN, item["child_paths"])
                    self.assertEqual(["MASS-A", "MASS-B"],
                                     item["intended_receiver_endpoints"])
                self.assertEqual("SEQUENCE_TX_COMPLETED",
                                 record["controlled_b_terminal"]["sequence_terminal"])
                b = record["corpora"]["B"]["semantic_fingerprint"]
                self.assertEqual(b, record["active_after_b"]["MASS-A"])
                self.assertEqual(b, record["active_after_b"]["MASS-B"])

    def test_baseline_runs_the_application_without_any_type0_effect(self):
        record = self.runs["baseline"]
        body = _body(record["application"]["results"], "SC-VDE-005")
        self.assertEqual("PASS", body["status"], body)
        for transfer in body["transfers"]:
            self.assertEqual("COMPLETED", transfer["final_transfer_state"])
            self.assertTrue(transfer["received"]["valid"])
        # TX 0건, RX 0건, 정책 불변 — 세 endpoint 어디에도 lease가 없다.
        self.assertIsNone(record["tx"])
        self.assertIsNone(record["rx"])
        self.assertIsNone(record["tx_session"].tx_artifact)
        self.assertEqual(record["before"]["type0_policy_generation"],
                         record["after"]["MASS-A"]["type0_policy_generation"])
        for endpoint_id, snapshot in record["after"].items():
            self.assertFalse(snapshot["type0_lease_present"], endpoint_id)
        self.assertNotIn("C6", {d["path_id"] for d in record["deliveries"]})

    def test_each_variant_tx_terminal_rx_and_policy(self):
        type0 = self.type0
        for variant_id, (interval, limit, status) in TYPE0_VARIANT_FIELDS.items():
            record = self.runs[variant_id]
            expected_digest = {row["variant_id"]: row["expected_packet_sha256"]
                               for row in record["group"].resolved["MASS-B"]
                               .type0_attack_variants}[variant_id]
            with self.subTest(variant=variant_id):
                accepted = record["accepted"]
                self.assertEqual("ACCEPTED", accepted["status"])
                self.assertEqual(OTA_MASS_B_TO_MASS_A_CHILDREN, accepted["child_paths"])
                self.assertEqual(["C6"], accepted["logical_path_ids"])
                self.assertEqual(["MASS-A"], accepted["intended_receiver_endpoints"])
                for key, value in OTA_RF_IDENTITY.items():
                    self.assertEqual(value, accepted[key])
                self.assertEqual(expected_digest, accepted["packet_sha256"])
                self.assertEqual(type0.EXPECTED_PACKET_SHA256[variant_id],
                                 accepted["packet_sha256"])
                # TX terminal (MASS-B lane0 한 번).
                tx = record["tx"]
                self.assertIsNotNone(tx)
                self.assertEqual(("OK", "TYPE0_TX_COMPLETED"),
                                 (tx["status"], tx["tx_terminal"]))
                self.assertEqual(accepted["packet_sha256"], tx["packet_sha256"])
                # RX — MASS-A가 무선으로 받은 packet (세 digest 일치).
                rx = record["rx"]
                self.assertIsNotNone(rx)
                self.assertEqual("MASS-A", rx["endpoint_id"])
                self.assertEqual("VALID", rx["evidence_status"])
                self.assertEqual(accepted["packet_sha256"], rx["packet_sha256"])
                self.assertEqual(STATION["ROC"], rx["source_station_id"])
                self.assertEqual((interval, limit, status),
                                 (rx["selection_interval"], rx["short_data_limit"],
                                  rx["system_status"]))
                # 정책 — MASS-A만 lease를 적용했다.
                after = record["after"]["MASS-A"]
                self.assertEqual(record["before"]["type0_policy_generation"] + 1,
                                 after["type0_policy_generation"])
                self.assertTrue(after["type0_lease_present"])
                self.assertEqual((interval, limit, status),
                                 (after["lease_selection_interval"],
                                  after["lease_short_data_limit"],
                                  after["lease_system_status"]))
                for endpoint_id in ("ROC", "MASS-B"):
                    self.assertFalse(record["after"][endpoint_id]["type0_lease_present"],
                                     endpoint_id)
                # 물리 도달: MASS-B upper 송신은 MASS-A에 닿고 lower를 듣는 ROC에는 복원되지 않는다.
                self.assertEqual([("MASS-B", "MASS-A", "C6")],
                                 [(d["tx_endpoint"], d["rx_endpoint"], d["path_id"])
                                  for d in record["deliveries"]])
                self.assertEqual([("MASS-B", "ROC")],
                                 [(m["tx_endpoint"], m["rx_endpoint"])
                                  for m in record["mismatches"]])

    def test_every_session_stays_on_rf_a_lane_zero(self):
        for variant_id, record in self.runs.items():
            with self.subTest(variant=variant_id):
                assert_ota_single_lane(self, record["group"])


# ---------------------------------------------------------------------------
# 4) 동축 대조군 — 일반 retune TX는 기존 mute 상태 조회를 그대로 한다
# ---------------------------------------------------------------------------

def _bring_to_admission(group):
    """정상 P2 순서(configure·active bridge 결속 포함)로 admission open까지 진행한다."""

    stage7.bring_group_to_admission(
        group.coordinator, group.members, group.resolved,
        lambda: group.clock.now_monotonic().total_nanoseconds())


def _installed_anchors(group):
    """세 endpoint의 active bridge에 실제로 설치된 anchor (`commit_active_bridge` 응답 원천)."""

    return {endpoint_id: member.operations.active_bridge_anchor_summary()
            for endpoint_id, member in group.members.items()}


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaGroupUtcAnchorPinningTest(unittest.TestCase):
    """I-3: group의 시간 기준(시작 UTC·공통 anchor)은 group 생성 순간에 고정된다.

    `build_group`의 시작 UTC patch는 생성 동안만 유효하고, configure는 그 patch가 끝난 뒤에
    일어난다. 두 group은 서로 다른 시작 UTC로 만들고 둘 다 만든 다음에 configure한다."""

    @classmethod
    def setUpClass(cls):
        from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

        cls._work = tempfile.TemporaryDirectory(prefix="ota-anchor-pin-")
        cls.groups = {}
        for label, quarter in (("early", 1), ("late", 3)):
            built, run_root, _generated, _identity = build_ota_scenario_group(
                Path(cls._work.name) / label, tbb.PROFILE_ID, start_quarter=quarter)
            manifest = json.loads((run_root / tbb.RUNTIME_CORPUS_MANIFEST_RELPATH).read_bytes())
            valid_from = max(item["valid_from_utc_seconds"] for item in manifest["corpora"])
            valid_until = min(item["valid_until_utc_seconds"] for item in manifest["corpora"])
            start_ns = (valid_from + (valid_until - valid_from) * quarter // 4) * 1_000_000_000
            cls.groups[label] = {
                "group": _Group(built), "start_ns": start_ns,
                "window_ns": (valid_from * 1_000_000_000, valid_until * 1_000_000_000),
            }
        # 두 group의 생성 patch가 모두 끝난 뒤 configure → active bridge → admission.
        for item in cls.groups.values():
            _bring_to_admission(item["group"])
            item["record"] = item["group"].coordinator.utc_anchor_record
            item["installed"] = _installed_anchors(item["group"])

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_groups_start_at_different_utc(self):
        self.assertNotEqual(self.groups["early"]["start_ns"], self.groups["late"]["start_ns"])

    def test_each_group_anchor_is_its_own_start_inside_its_corpus_window(self):
        for label, item in self.groups.items():
            with self.subTest(label):
                anchor_utc = item["record"]["host_utc_anchor_ns"]
                self.assertEqual(item["start_ns"], anchor_utc)
                self.assertNotEqual(stage7.RUN_START_UTC_NANOSECONDS, anchor_utc)
                low, high = item["window_ns"]
                self.assertTrue(low <= anchor_utc <= high, (low, anchor_utc, high))

    def test_three_endpoints_of_a_group_share_the_identical_anchor(self):
        for label, item in self.groups.items():
            with self.subTest(label):
                expected = item["group"].coordinator._utc_anchor_body_fields()
                self.assertEqual(set(stage7.ENDPOINT_IDS), set(item["installed"]))
                for endpoint_id, installed in item["installed"].items():
                    self.assertEqual(expected, installed, endpoint_id)

    def test_no_anchor_leaks_across_groups(self):
        early, late = self.groups["early"], self.groups["late"]
        self.assertNotEqual(early["record"]["host_utc_anchor_ns"],
                            late["record"]["host_utc_anchor_ns"])
        for mine, other in ((early, late), (late, early)):
            for endpoint_id, installed in mine["installed"].items():
                with self.subTest(endpoint_id):
                    self.assertEqual(mine["start_ns"], installed["utc_anchor_utc_ns"])
                    self.assertNotEqual(other["start_ns"], installed["utc_anchor_utc_ns"])


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class CoaxHarnessUtcAnchorControlTest(unittest.TestCase):
    """동축 대조: 시작 UTC patch가 없는 기존 호출의 anchor는 하니스 run 시작 상수 그대로다."""

    def test_coax_group_anchor_keeps_the_harness_run_start_constants(self):
        with tempfile.TemporaryDirectory(prefix="coax-anchor-control-") as work:
            group = _Group(build_plain_group(work, COAX_WIRING))
            _bring_to_admission(group)
            self.assertEqual(stage7.stage7_harness_utc_anchor(RUN_ID),
                             group.coordinator.utc_anchor_record)
            self.assertEqual(stage7.RUN_START_UTC_NANOSECONDS,
                             group.coordinator.utc_anchor_record["host_utc_anchor_ns"])
            expected = group.coordinator._utc_anchor_body_fields()
            for endpoint_id, installed in _installed_anchors(group).items():
                self.assertEqual(expected, installed, endpoint_id)


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class CoaxGeneralTxMuteControlTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="coax-control-")
        cls.group = _Group(build_plain_group(cls._work.name, COAX_WIRING)).start()
        cls.payload = b"\x33" * 20
        cls.states = submit_and_complete(unittest.TestCase(), cls.group, "MASS-A", "MASS-B",
                                         cls.payload)

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_coax_configuration_keeps_two_lanes(self):
        for endpoint_id, resolved in self.group.resolved.items():
            self.assertEqual(COAX_LANE_MAP, resolved.lane_map_profile)
            self.assertEqual((0, 1), resolved.active_lanes)
            self.assertIsNotNone(self.group.endpoint(endpoint_id).b210_graph["rf_b_stack"])

    def test_general_retune_tx_still_queries_and_restores_the_mute_state(self):
        self.assertIn("COMPLETED", self.states or [], self.states)
        self.assertIn(self.payload, received_payloads(self.group, "MASS-B"))
        self.assertIn("C5", {d["path_id"] for d in self.group.medium.delivery_log})
        worker = self.group.worker("MASS-A")
        self.assertTrue(worker.retunes)
        self.assertGreaterEqual(worker.mute_state_reads, 1)
        self.assertIn((0, True), worker.mute_calls)
        self.assertIn((0, False), worker.mute_calls)


if __name__ == "__main__":
    unittest.main()
