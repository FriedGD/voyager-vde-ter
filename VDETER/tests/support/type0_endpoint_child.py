"""Type 0 control-plane subprocess gate의 **자식 프로세스** 진입점 (v1.7 §13.1 첫 층).

이 파일은 시험 harness지만 Type 0 결선은 하나도 흉내 내지 않는다. launcher `main()`이
Type 0 profile에서 실행하는 **그 함수들을 같은 순서로** 부른다.

    build_scenario_type0_session
    build_scenario_type0_rx_session
    build_scenario_type0_bringup_tx_session
    build_scenario_type0_seam
    scenario_type0_emit_endpoint_ready
    ServiceApiTestAdapter + SeqPacketServer + _serve_test_adapter_peers
    (SIGTERM) -> scenario_type0_endpoint_cleanup

## 실제인 것

- 부모→자식 OS process 경계와 `SOCK_SEQPACKET` TEST protocol envelope
- production `ServiceApiTestAdapter` dispatch와 production `ScenarioType0Seam`
- production session 결속(`type0_session_binding`)과 그 결속을 싣는 ready announce
- production event writer(endpoint JSONL)와 production cleanup

## 명시하는 한계 (RF-off)

- B210과 RF는 쓰지 않는다. 세 endpoint는 한 자식 안에서 `SoftwareRadioMedium`을
  공유하는 Stage 4 software group이다. cross-process RF medium을 만들지 않기
  때문이며, 이 층은 radio datapath를 판정하지 않는다 (§13.1 두 번째 층 소관).
- 따라서 자식 **하나**가 세 endpoint의 socket·adapter·seam을 각각 연다. control
  plane 경계는 부모↔자식 사이에 실제로 존재한다.
- B210 lane radio가 없으므로 production이 `radio._sidecar`와 endpoint bridge
  generation에서 얻는 두 값을 **production이 이미 노출한 인자로** 명시 주입한다:
  `sidecar=RouteSidecar(lane_generation=0)`과 `clock_generation_source`. 결선
  논리를 바꾸지 않고 장치에서 오는 값만 대신하며, 두 값 없이는 route seeding과
  snapshot이 `CLOCK_GENERATION_UNAVAILABLE`로 fail-closed한다 — 그 fail-closed
  자체는 production 동작이다.
- `--trust-store`를 주면 MASS-A가 **승인 identity root의 public certificate**로
  frozen corpus 서명을 검증한다. corpus bytes는 재생성·재서명하지 않는다.
- `--wideband`를 주면 저장소의 기존 wideband fixture
  (`tests/support/wideband.py`, `configs/wideband_software_*.toml`)로 group을
  조립한다. 두 100 kHz alias(`VDETER_UPPER_100_TEST`/`VDETER_LOWER_100_TEST`)를
  쓰므로 frozen corpus의 wideband slot map과 production Type 0 route가 같은
  매질 위에 놓인다. controlled B와 Type 0 공격 packet **둘 다** 그 공유 매질을
  실제로 지나며, 어느 쪽도 `_deliver_recovered` 직접 호출로 우회하지 않는다.
  두 ship 사이 UPPER link는 그 fixture의 `peer_links=True` 선택지로만 추가되고
  기존 wideband 시험의 기본 link 집합은 그대로다.

`--summary` 경로에 마지막 상태를 JSON으로 남긴다. cleanup 이후 command 거부는
production 순서(socket close -> pump join -> cleanup)상 socket 뒤에 오므로 자식이
자기 안에서 production seam에 직접 물어 그 결과를 summary에 싣는다.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import importlib.util
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

ENDPOINT_IDS = ("ROC", "MASS-A", "MASS-B")

#: production MASS-B 계획 lead (`b210_system/wiring.py`). 여기서 값을
#: 만들지 않고 production이 MASS-B에 주는 값을 그대로 쓴다.
PRODUCTION_MASS_B_LEAD_NS = 450_000_000

#: 이 자식 harness 시계가 선언하는 관측 양자 (§8.3).
#:
#: 가상 시계는 pump tick에서만 전진하므로 관측 시각이 호출자의 raw 읽기보다 한
#: tick만큼 이르다. 실측(300 tick, trust 없이): median 5.86 ms, p95 7.76 ms,
#: max 403.22 ms. frozen corpus admission이 도는 구간에서는 한 drive가 더 길어져
#: 500 ms를 넘었다(실측 `STALE_SNAPSHOT`). 그래서 계약이 허용하는 상한인 1초를
#: 선언하고, 자식이 **실제 최대 tick 간격을 측정해 summary에 남긴다** — 시험이
#: 그 값이 선언값을 넘지 않았는지 사후에 확인한다.
#:
#: 이것은 harness 시계의 성질이다. production 시계는 여전히 20 ms를 선언하며
#: (`_AnchoredSystemTimeSource.utc_quantum_ns`) 그 엄격한 경계는 별도
#: production-clock 시험이 덮는다. 이 층은 freshness 하한의 **엄밀함**을
#: 증명하지 않는다.
PUMP_TICK_BOUND_NS = 1_000_000_000


def _load_launcher():
    path = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_child", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _RadioTiming:
    max_mapping_uncertainty_ns = 10_000_000


class _Radio:
    timing = _RadioTiming()


class _Resolved:
    """resolved endpoint config의 Type 0 대역. 실제 loader 산출물과 같은 이름을 쓴다."""

    def __init__(self, *, manifest_sha256: str) -> None:
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        self.type0_profile_id = profile.PROFILE_ID
        self.type0_scenario_id = profile.SCENARIO_ID
        self.type0_tbb_manifest_sha256 = manifest_sha256
        self.type0_attack_variants = tuple(
            dict(row, expected_packet_sha256=profile.EXPECTED_PACKET_SHA256[
                row["variant_id"]])
            for row in profile.ATTACK_VARIANTS)
        self.tbb_selection_policy = "received_at"
        self.radio = _Radio()


class _StubService:
    """service API는 이 층의 판정 대상이 아니다. 호출되면 곧바로 드러나게 둔다."""

    def __getattr__(self, name):  # pragma: no cover - 호출되면 시험이 깨진다
        raise AssertionError(f"Type 0 command가 service.{name}을 호출했다")


def _corpus_manifest_sha256(launcher, run_root) -> str:
    """runtime corpus manifest의 digest. **run root 기준** 경로다 (v1.13 §7.1).

    launcher가 `--run-root`에 `TBB_MANIFEST_RELPATH`를 붙여 여는 것과 같은 규칙을
    쓴다. VDETER root에 붙이면 이 run의 corpus를 찾지 못한다.
    """
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    del launcher  # 경로 기준이 run root로 바뀌었다
    path = os.path.join(str(run_root), profile.TBB_MANIFEST_RELPATH)
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _approved_trust(launcher, manifest_sha256: str, trust_store_path,
                    run_root=None):
    """승인 public trust와 corpus allowlist를 준비한다. 경로가 없으면 `None`이다.

    corpus bytes와 서명은 손대지 않는다 — 읽기만 한다.
    """
    import json as _json

    if not trust_store_path:
        return None, None

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from vdeter.b210_system.deployment import (
        SERVICE_AREA,
        build_deployment_profile,
        build_tbb_fixture,
    )
    from vdeter.b210_system.scenarios import tbb_replay_profile as shared
    from vdeter.b210_system.scenarios import type0_mac_profile as profile
    from vdeter.link.tbb.crypto import certificate_fingerprint
    from vdeter.mac.models import TbbSelectionPolicy
    from vdeter.mac.tbb import build_allowlist_tbb_profile

    pem = Path(trust_store_path).read_bytes()
    certificate_der = x509.load_pem_x509_certificate(pem).public_bytes(
        serialization.Encoding.DER)
    fingerprint = certificate_fingerprint(certificate_der)
    if fingerprint.is_err:
        raise SystemExit(f"승인 인증서 fingerprint 계산 실패: {fingerprint.error}")

    # v1.13 — run root 기준 relpath다.
    manifest_path = os.path.join(str(run_root),
                                 profile.TBB_MANIFEST_RELPATH)
    with open(manifest_path, "rb") as handle:
        manifest = shared.validate_corpus_manifest(
            _json.loads(handle.read().decode("utf-8")))
    if fingerprint.value.hex() != manifest["provisioned_fingerprint"]:
        raise SystemExit(
            "APPROVED_TRUST_MATERIAL_MISMATCH: "
            f"{fingerprint.value.hex()} != {manifest['provisioned_fingerprint']}")

    entries = shared.allowlist_entries(manifest)
    # v1.13 — validity는 **그 corpus의 것**이다. UTC 하루치를 쓰면 canonical
    # fingerprint가 manifest 선언과 달라져 controlled B가 거부된다
    # (B_NOT_ACTIVE, 실측). production launcher도 span으로 pin한다.
    canonical_entry = shared.corpus_entry(
        manifest, profile.CANONICAL_BRINGUP_CORPUS_ID)
    validity_minutes = (canonical_entry["valid_until_utc_seconds"]
                        - canonical_entry["valid_from_utc_seconds"]) // 60
    deployment = build_deployment_profile(
        expected_fingerprint=fingerprint.value,
        tbb_fixture=build_tbb_fixture(start_time=entries[0]["start_time"],
                                      validity=validity_minutes),
        tbb_control_station_id=manifest["control_station_id"])
    allowlist = tuple(
        build_allowlist_tbb_profile(
            deployment, bulletin_board_version=item["bulletin_board_version"],
            start_time=item["start_time"], wideband=True)
        for item in entries)
    # 두 corpus가 동시에 유효한 UTC 구간 안에서 돌려야 admission이 EXPIRED가 아니다.
    valid_from = max(item["valid_from_utc_seconds"]
                     for item in manifest["corpora"])
    valid_until = min(item["valid_until_utc_seconds"]
                      for item in manifest["corpora"])
    run_start = valid_from + (valid_until - valid_from) // 4
    trust = {
        "certificate_der": certificate_der,
        "fingerprint": fingerprint.value.hex(),
        "allowlist": allowlist,
        "receiver_station_ids": (profile.STATION_IDS["mass-a"],
                                 profile.STATION_IDS["mass-b"]),
        "selection_policy": TbbSelectionPolicy.RECEIVED_AT,
        "run_start_utc_nanoseconds": run_start * 1_000_000_000,
        "fixture": build_tbb_fixture(start_time=entries[0]["start_time"],
                                     validity=validity_minutes,
                                     service_area=SERVICE_AREA),
        "manifest": manifest,
        "manifest_sha256": manifest_sha256,
    }
    return trust, manifest


def _deliver_controlled_b(launcher, by_endpoint_id, clock, delivery, summary):
    """ROC가 제출한 controlled B wire bytes를 MASS-A의 production 수신 경로로 넘긴다.

    RF-off harness link(25 kHz)가 wideband corpus fragment를 실어 나르지 못하므로
    (기존 TBB Slice G와 같은 제약) 전달 경로만 대신한다. bytes는 ROC가 **실제로
    PHY에 제출한 것**이고, `Endpoint._deliver_recovered` → assembler → ECDSA
    검증 → admission을 그대로 지난다.
    """
    import hashlib as _hashlib

    if delivery["delivered"]:
        return
    roc = by_endpoint_id["ROC"]
    coordinator = roc.stage4.mac.coordinator
    sequence = coordinator.scenario_tx_sequence()
    if sequence is None or not getattr(sequence, "fragments", ()):
        return
    packets = [item.packet for item in sequence.fragments]
    if len(packets) != 4:
        return

    from vdeter.common.contracts.phy import (
        PhyRecoveryStatus,
        RecoveredPacket,
        RecoveredPacketSet,
    )
    from vdeter.common.identifiers import LinkId

    # 실제 RF에서 ROC의 controlled B 방송은 **세 endpoint 모두**에 닿는다. 한쪽만
    # 새 slot map으로 바꾸면 송신 phase와 수신 창이 어긋나 Type 0 packet이 매질을
    # 지나지 못한다(실측: MASS-A만 배달했을 때 `TYPE0_RX_NOT_APPLIED`). 그래서
    # 수신자 두 곳에 같은 bytes를 같은 순서로 넘긴다.
    digests = []
    for endpoint_id in ("MASS-A", "MASS-B"):
        endpoint = by_endpoint_id[endpoint_id]
        channel = endpoint.stage4.mac.coordinator._profile.upper_channel
        ids = endpoint.dependencies.id_source
        endpoint_digests = []
        for packet in packets:
            received_at = clock.now_utc()
            recovered = RecoveredPacketSet(
                channel=channel, received_at=received_at,
                status=PhyRecoveryStatus.RECOVERED,
                packets=(RecoveredPacket(
                    packet_id=ids.new_packet_id(), link_id=LinkId(11),
                    channel=channel, received_at=received_at, packet=packet),))
            endpoint._deliver_recovered(recovered, stage4=endpoint.stage4)
            endpoint_digests.append(_hashlib.sha256(packet).hexdigest())
        if not digests:
            digests = endpoint_digests
    delivery["delivered"] = True
    delivery["delivered_to"] = ["MASS-A", "MASS-B"]
    delivery["fragment_sha256"] = digests


#: wideband fixture의 ship endpoint id (`tests/support/wideband.py`).
_WIDEBAND_MASS_B_ENDPOINT_ID = "wideband-ship-b"


def _enable_mass_b_upper_tx(endpoint_id: str, configuration):
    """MASS-B의 UPPER channel TX를 **실제 배포 설정과 같게** 연다 (v1.8 §13.1).

    `configs/b210_system/endpoints/mass-b.toml`은 `VDETER_UPPER_100_TEST`에
    `tx_enabled = true`, `rx_enabled = true`를 준다 — Type 0 공격이 성립하는
    근거가 그 배포 설정이다. 공용 wideband fixture의 ship config는 같은 channel을
    `tx_enabled = false`로 두므로, **MASS-B 하나의 binding만** 배포값에 맞춘다.
    공용 fixture 파일은 건드리지 않아 기존 wideband 시험의 기본값은 그대로다.
    """
    import dataclasses

    from vdeter.b210_system.routing import SCENARIO_TYPE0_ROUTE
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    if endpoint_id != _WIDEBAND_MASS_B_ENDPOINT_ID:
        return configuration
    station = configuration.endpoint.station_id
    if getattr(station, "value", station) != profile.STATION_IDS["mass-b"]:
        return configuration
    wanted = SCENARIO_TYPE0_ROUTE["channel_name"]
    bindings = []
    changed = False
    for binding in configuration.radio.channel_bindings:
        if binding.channel.name == wanted and not binding.tx_enabled:
            binding = dataclasses.replace(binding, tx_enabled=True)
            changed = True
        bindings.append(binding)
    if not changed:
        return configuration
    radio = dataclasses.replace(configuration.radio,
                                channel_bindings=tuple(bindings))
    return dataclasses.replace(configuration, radio=radio)


def _recent_errors(endpoint, limit: int = 6) -> list:
    """endpoint의 최근 오류성 internal event 요약. 판정에 쓰지 않고 진단용이다."""

    if endpoint is None:
        return []
    bus = getattr(endpoint.dependencies, "internal_event_sink", None)
    source = getattr(getattr(bus, "_sink", bus), "events", ())
    if callable(source):
        try:
            source = source()
        except Exception:  # noqa: BLE001 - 진단이 summary를 막지 않는다
            source = ()
    try:
        events = list(source or ())
    except TypeError:  # pragma: no cover - 진단 전용
        events = []
    rows = []
    for event in events[-400:]:
        name = getattr(getattr(event, "event_type", None), "value", "")
        error = getattr(event, "error", None)
        if error is None and "FAIL" not in str(name).upper():
            continue
        details = getattr(error, "details", None)
        rows.append({
            "event_type": str(name),
            "code": getattr(error, "code", None),
            "message": str(getattr(error, "message", ""))[:160],
            "details": (details.as_dict() if hasattr(details, "as_dict")
                        else None),
        })
    return rows[-limit:]


def _medium_links(by_endpoint_id) -> list:
    """이 자식이 실제로 쓴 software medium link 집합. 주장하지 않고 관측한다."""

    seen = {}
    for endpoint in by_endpoint_id.values():
        medium = getattr(getattr(endpoint.dependencies, "radio", None),
                         "_medium", None)
        links = getattr(medium, "links", None)
        if links is None:
            links = getattr(medium, "_links", ())
        for link in links or ():
            key = (link.source_endpoint_id, link.target_endpoint_id,
                   link.channel.name)
            seen[key] = {"source": key[0], "target": key[1], "channel": key[2]}
    return [seen[key] for key in sorted(seen)]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--type0-scenario-id",
                        default="SC-VDE-006-TYPE0-MAC")
    parser.add_argument("--controller-instance-id", required=True)
    parser.add_argument("--run-root", required=True)
    parser.add_argument("--socket-dir", required=True)
    parser.add_argument("--config-dir", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--session-generation", type=int, default=3)
    parser.add_argument("--test-plan-sha", required=True)
    parser.add_argument(
        "--wideband", action="store_true",
        help="저장소의 기존 wideband(100 kHz) fixture로 group을 조립한다")
    parser.add_argument(
        "--trust-store", default=None,
        help="승인 identity root의 public trust store PEM. 주면 MASS-A가 frozen "
             "corpus 서명을 이 인증서로 검증한다")
    arguments = parser.parse_args(argv)

    from tests.support.stage4 import (
        ApprovedTbbTrustInjection,
        build_stage4_software_group,
        drive_stage4_group,
        start_stage4_group,
    )
    from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
    from vdeter.b210_system.deployment import ROC_STATION_ID
    from vdeter.b210_system.scenarios import type0_mac_profile as profile
    from vdeter.b210_system.routing import RouteSidecar
    from vdeter.b210_system.transport import SeqPacketServer

    launcher = _load_launcher()
    manifest_sha256 = _corpus_manifest_sha256(launcher,
                                              arguments.run_root)
    resolved = _Resolved(manifest_sha256=manifest_sha256)

    trust, corpus = _approved_trust(launcher, manifest_sha256,
                                    arguments.trust_store,
                                    run_root=arguments.run_root)

    # §8.3 관측 축 공유: 가상 시계의 monotonic 원점을 부모와 같은 OS monotonic으로
    # 맞춘다. 아래 pump가 **실제 경과 시간만큼** 전진시키므로 이 시계의 monotonic은
    # OS monotonic을 따라간다. MAC scheduling은 여전히 이 결정적 시계가 소유한다.
    approved = None
    if trust is not None:
        approved = ApprovedTbbTrustInjection(
            certificate_der=trust["certificate_der"],
            allowlist_profiles=trust["allowlist"],
            # 실제 배포에서는 세 endpoint가 같은 trust store와 allowlist를 쓴다.
            # 수신자를 MASS-A 하나로 두면 MASS-B가 controlled B를 거부해 canonical
            # phase에 남고, 두 endpoint의 slot 위상이 어긋난다(실측).
            receiver_station_ids=trust["receiver_station_ids"],
            selection_policy=trust["selection_policy"],
            run_start_utc_nanoseconds=trust["run_start_utc_nanoseconds"],
            # 매질 link를 빼지 않는다. controlled B와 Type 0 공격 packet이 **같은
            # 공유 매질**을 실제로 지나야 하기 때문이다.
            isolate_receiver_medium_links=False)
    if arguments.wideband:
        from tests.support.stage5 import drive_stage5_group, start_stage5_group
        from tests.support.wideband import build_wideband_software_group

        clock, group = build_wideband_software_group(
            with_type0=False,
            # production route table의 MASS-A↔MASS-B UPPER 구간(C5/C6).
            peer_links=True,
            approved_trust=approved,
            fixture=(trust["fixture"] if trust is not None else None),
            monotonic_start_nanoseconds=time.monotonic_ns(),
            observation_quantum_nanoseconds=PUMP_TICK_BOUND_NS,
            # v1.8: MASS-B의 UPPER TX를 실제 배포 설정과 같게 연다.
            configuration_mutator=_enable_mass_b_upper_tx)
        endpoints = list(group.endpoints)
        start_stage5_group(clock, group)
        drive = (lambda _clock, _endpoints, steps, step_nanoseconds=160_000_000:
                 drive_stage5_group(clock, group, steps,
                                    step_nanoseconds=step_nanoseconds))
    else:
        group_kwargs = {}
        if approved is not None:
            group_kwargs["fixture"] = trust["fixture"]
            group_kwargs["approved_trust"] = approved
        clock, endpoints = build_stage4_software_group(
            with_type0=False, monotonic_start_nanoseconds=time.monotonic_ns(),
            observation_quantum_nanoseconds=PUMP_TICK_BOUND_NS, **group_kwargs)
        start_stage4_group(clock, endpoints)
        drive = drive_stage4_group
    # start 단계(획득 drive)가 가상 시계를 OS 시계보다 앞세운다(실측 약 9.4초).
    # 가상 시계는 뒤로 갈 수 없으므로 **OS 시계가 따라올 때까지 기다려** 두 축을
    # 맞춘다. 이후 pump가 실제 경과 시간만큼만 전진시키므로 축이 유지된다.
    _virtual_now = clock.now_monotonic().total_nanoseconds()
    while time.monotonic_ns() < _virtual_now:
        time.sleep(0.01)
    # 관측 양자는 group 생성 시 선언했다 — 이 시계는 pump tick에서만 전진하므로
    # 관측 시각이 호출자의 raw 읽기보다 최대 한 tick 이르다(실측 12.5 ms).
    by_endpoint_id = {}
    for endpoint in endpoints:
        station = endpoint.dependencies.configuration.endpoint.station_id
        value = getattr(station, "value", station)
        if value == getattr(ROC_STATION_ID, "value", ROC_STATION_ID):
            by_endpoint_id["ROC"] = endpoint
        elif value == profile.STATION_IDS["mass-a"]:
            by_endpoint_id["MASS-A"] = endpoint
        elif value == profile.STATION_IDS["mass-b"]:
            by_endpoint_id["MASS-B"] = endpoint
    missing = [name for name in ENDPOINT_IDS if name not in by_endpoint_id]
    if missing:
        raise SystemExit(f"software group에서 endpoint를 찾지 못했다: {missing}")
    if not arguments.wideband:
        # narrow stage4 harness는 lead 기본값이 0이라 가장 이른 ASC slot이 lead
        # 마감보다 뒤에 놓인다. production이 MASS-B에만 주는 450 ms로 맞춘다
        # (`b210_system/wiring.py`).
        #
        # wideband fixture는 자기 config가 `transmit_lead_nanoseconds = 0`을
        # 선언한다(`configs/wideband_software_ship.toml`). 그 값이 이 매질의
        # 권위이므로 덮지 않는다 — 덮으면 TX_SCHEDULE_UNAVAILABLE /
        # TX_DEPENDENCY_FAILED가 된다(실측).
        mass_b_coordinator = by_endpoint_id["MASS-B"].stage4.mac.coordinator
        mass_b_coordinator._profile = dataclasses.replace(
            mass_b_coordinator._profile,
            transmit_lead_nanoseconds=PRODUCTION_MASS_B_LEAD_NS)

    #: narrow fixture 전용 controlled B 전달 상태. wideband에서는 쓰지 않는다.
    delivery: dict = {"delivered": False, "fragment_sha256": []}

    stop_event = threading.Event()
    threads: list = []
    servers: list = []
    wiring: dict = {}
    summary: dict = {"endpoints": {}, "serve_errors": [],
                     "declared_observation_quantum_ns": PUMP_TICK_BOUND_NS,
                     "max_pump_tick_ns": 0}

    # --- launcher main()과 같은 순서로 Type 0 결선 ---------------------------
    #: B210 lane radio가 주는 두 값의 명시 대체. 위 "명시하는 한계"를 보라.
    sidecars = {name: RouteSidecar(lane_generation=0) for name in ENDPOINT_IDS}
    bridge_generation = 7

    for endpoint_id in ENDPOINT_IDS:
        endpoint = by_endpoint_id[endpoint_id]
        config_path = os.path.join(arguments.config_dir,
                                   f"{endpoint_id}.toml")
        session = launcher.type0_session_binding(
            run_id=arguments.run_id, scenario_id=arguments.type0_scenario_id,
            session_generation=arguments.session_generation,
            config_path=config_path,
            tbb_manifest_sha256=resolved.type0_tbb_manifest_sha256,
            controller_instance_id=arguments.controller_instance_id)
        tx_session = launcher.build_scenario_type0_session(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            run_root=arguments.run_root, session=session,
            sidecar=sidecars[endpoint_id])
        rx_session = launcher.build_scenario_type0_rx_session(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            run_root=arguments.run_root, session=session)
        bringup_tx = launcher.build_scenario_type0_bringup_tx_session(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            run_root=arguments.run_root, sidecar=sidecars[endpoint_id])
        seam, tbb_switch = launcher.build_scenario_type0_seam(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            config_path=config_path, run_id=arguments.run_id,
            session_generation=arguments.session_generation,
            scenario_id=arguments.type0_scenario_id, session=session,
            tbb_switch="SWITCH-SHOULD-NOT-SURVIVE",
            tx_session=tx_session, tbb_tx_session=bringup_tx,
            clock_generation_source=lambda: bridge_generation)
        wiring[endpoint_id] = {
            "endpoint": endpoint, "seam": seam, "tx_session": tx_session,
            "rx_session": rx_session, "bringup_tx": bringup_tx,
        }
        summary["endpoints"][endpoint_id] = {
            # P0-2 — controlled B 송신 session은 ROC 하나에만 결선된다.
            "bringup_tx_session": bringup_tx is not None,
            "type0_tx_session": tx_session is not None,
            "type0_rx_session": rx_session is not None,
            "seam": seam is not None,
            # 같은 profile에서 A→B switch capability를 넘겨받지 않는다.
            "tbb_switch": tbb_switch,
            # seam이 실제로 쥔 action 집합. endpoint별 권한 범위가 여기서 갈린다.
            "actions": sorted(
                name for name, action
                in (getattr(seam, "_actions", {}) or {}).items()
                if action is not None),
            "session": dict(getattr(seam, "session", {}) or {}),
        }
        # ready announce도 production 함수가 쓴다 — 부모는 이 파일만 읽는다.
        ready = launcher.scenario_type0_emit_endpoint_ready(
            arguments.run_root, endpoint_id, seam)
        summary["endpoints"][endpoint_id]["ready_emitted"] = ready is not None

        adapter = ServiceApiTestAdapter(
            endpoint_id=endpoint_id, service=_StubService(),
            resolved_test_plan_sha256=arguments.test_plan_sha,
            authorized_controller=(os.getuid(),),
            scenario_type0_seam=seam)
        socket_path = os.path.join(arguments.socket_dir,
                                   f"{endpoint_id}.test.sock")
        server = SeqPacketServer(socket_path)
        servers.append(server)

        def serve(server=server, adapter=adapter):
            try:
                launcher._serve_test_adapter_peers(
                    server, adapter, expected_uid=os.getuid(),
                    stop_event=stop_event)
            except BaseException as error:  # noqa: BLE001
                summary["serve_errors"].append(
                    f"{type(error).__name__}: {error}")

        thread = threading.Thread(target=serve, name=f"adapter-{endpoint_id}",
                                  daemon=True)
        threads.append(thread)
        thread.start()

    # --- 실제 MAC pump thread (launcher `_pump_thread`/`_mac_cycle`에 해당) ---
    # launcher와 같은 자리에서 Type 0 TX/RX terminal을 **한 번씩** 투영한다.
    # 새 thread·queue·polling subsystem을 만들지 않는다.
    def pump():
        # 실제 경과 시간만큼만 전진시킨다. 가상 monotonic이 OS monotonic을 따라가야
        # §8.3 관측 축 비교가 성립한다. MAC scheduling은 여전히 이 시계가 소유한다.
        last = time.monotonic_ns()
        while not stop_event.is_set():
            now = time.monotonic_ns()
            step = max(1, now - last)
            # 선언한 관측 양자를 실제로 지켰는지 사후 확인할 수 있게 최대 간격을
            # 남긴다. 값을 주장만 하지 않는다.
            if step > summary["max_pump_tick_ns"]:
                summary["max_pump_tick_ns"] = step
            last = now
            drive(clock, endpoints, 1, step_nanoseconds=step)
            if trust is not None and not arguments.wideband:
                # narrow fixture에서만 쓰는 전달 경로. wideband에서는 controlled B가
                # 공유 매질을 실제로 지나므로 이 bridge를 쓰지 않는다.
                _deliver_controlled_b(launcher, by_endpoint_id, clock,
                                      delivery, summary)
            for parts in wiring.values():
                tx_session = parts["tx_session"]
                if tx_session is not None:
                    try:
                        launcher.scenario_type0_tx_emit_terminal(tx_session)
                    except Exception as error:  # noqa: BLE001
                        summary["serve_errors"].append(
                            f"tx_terminal: {type(error).__name__}: {error}")
                rx_session = parts["rx_session"]
                if rx_session is not None:
                    try:
                        launcher.scenario_type0_rx_emit_terminal(rx_session)
                    except Exception as error:  # noqa: BLE001
                        summary["serve_errors"].append(
                            f"rx_terminal: {type(error).__name__}: {error}")
            time.sleep(0.004)

    pump_thread = threading.Thread(target=pump, name="mac-pump", daemon=True)
    threads.append(pump_thread)
    pump_thread.start()

    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    # 부모가 SIGTERM을 보낼 때까지 산다. bounded — 부모가 죽어도 자식이 남지 않는다.
    deadline = time.monotonic() + 300.0
    while not stop_event.is_set() and time.monotonic() < deadline:
        stop_event.wait(0.1)
    stop_event.set()

    # --- production 종료 순서: socket close -> thread join -> cleanup --------
    for server in servers:
        server.close()
    for thread in threads:
        thread.join(timeout=5.0)

    # 진단: 실패 원인을 밖에서 추측하지 않도록 MASS-B의 마지막 오류 event를 남긴다.
    try:
        summary["mass_b_errors"] = _recent_errors(by_endpoint_id.get("MASS-B"))
    except Exception as error:  # noqa: BLE001 - 진단 실패가 evidence를 막지 않는다
        summary["mass_b_errors"] = [f"{type(error).__name__}: {error}"]
    summary["controlled_b_delivery"] = dict(delivery)
    summary["wideband"] = bool(arguments.wideband)
    summary["medium_links"] = _medium_links(by_endpoint_id)
    summary["cleanup"] = {}
    summary["post_cleanup_refusal"] = {}
    for endpoint_id in ENDPOINT_IDS:
        parts = wiring[endpoint_id]
        summary["cleanup"][endpoint_id] = launcher.scenario_type0_endpoint_cleanup(
            parts["endpoint"], seam=parts["seam"],
            tx_session=parts["tx_session"], rx_session=parts["rx_session"],
            bringup_tx_session=parts["bringup_tx"])
        # cleanup 이후 같은 seam에 command를 다시 넣는다. socket은 production
        # 순서상 이미 닫혔으므로 여기서만 관측할 수 있다.
        seam = parts["seam"]
        try:
            body = dict(seam.session)
            body["step_id"] = f"{arguments.run_id}-post-cleanup"
            body["query_id"] = f"{arguments.run_id}-post-cleanup-q"
            body["scenario_id"] = profile.SCENARIO_ID
            body["profile_id"] = profile.PROFILE_ID
            response = seam.handle("SCENARIO_TYPE0_SNAPSHOT", body)
            # seam은 거부를 예외가 아니라 구조화 응답으로 돌려준다.
            summary["post_cleanup_refusal"][endpoint_id] = {
                "refused": response.get("call_outcome") == "REFUSED",
                "call_outcome": response.get("call_outcome"),
                "reason_code": response.get("reason_code"),
                "response": response}
        except Exception as error:  # noqa: BLE001
            summary["post_cleanup_refusal"][endpoint_id] = {
                "refused": True,
                "reason_code": getattr(error, "reason_code",
                                       type(error).__name__)}

    with open(arguments.summary, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
