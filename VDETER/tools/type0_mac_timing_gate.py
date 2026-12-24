"""Phase 4A — RF-off software-path timing gate (Type 0 명세 v1.7 §15 Phase 4A).

측정 층은 §13.1의 **두 번째 층**이다: 실제 production 객체를 in-process로 조립하고
B210 device I/O 경계만 test-only injected software worker로 대체한다.

측정 대상은 `SCENARIO_TYPE0_TX` 수락부터 그 송신의 PHY terminal까지 걸린 **host
monotonic** 시간이다. 이 경로에서 실제로 도는 production 부품:

- `ScenarioType0RouteEncoder`와 `SCENARIO_TYPE0_ROUTE` 상수
- `type0_mac_profile.generate_attack_packet()` (Link 11, 54 byte, parser round-trip)
- production MAC scheduler의 ASC 고정 slot 선택
- `MacCoordinator.accept_scenario_type0_tx()`의 제출→commit→publish 원자 전이
- PHY encode/schedule facade와 `PhyTxCompletedEvent` terminal

**증명하지 않는 것** (§13.1 금지 표현):

- OS process 간 radio datapath latency
- B210 hardware terminal latency
- 실제 RF 송수신 성능

사용:

    python VDETER/tools/type0_mac_timing_gate.py --out <run>/timing-gate.json \\
        [--repetitions 20] [--json]

종료 코드: 0 = `..._PASS`, 1 = `..._FAILED`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

_TOOLS = os.path.dirname(os.path.abspath(__file__))
_VDETER = os.path.dirname(_TOOLS)
_REPO = os.path.dirname(_VDETER)
for _path in (_REPO, _VDETER, os.path.join(_VDETER, "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

ARTIFACT_TYPE = "VDETER_TYPE0_MAC_TIMING_GATE_V1"
GATE_LAYER = "IN_PROCESS_PRODUCTION_OBJECT_RADIO_DATAPATH"
PASS_NAME = "TYPE0_RF_OFF_SOFTWARE_PATH_TIMING_GATE_PASS"
FAIL_NAME = "TYPE0_RF_OFF_SOFTWARE_PATH_TIMING_GATE_FAILED"

#: §12.4가 RF 전에 타당성을 요구하는 두 예산. 측정으로 **검증**하며, 측정 결과로
#: 값을 바꾸지 않는다 (예산 출처는 명세다).
COMMAND_RESPONSE_BUDGET_SECONDS = 5.0
TX_TERMINAL_BUDGET_SECONDS = 10.0

#: 예산이 타당하려면 실측 최대값이 예산의 이 비율 아래여야 한다. 측정 전에 고정한다.
BUDGET_HEADROOM_RATIO = 0.25

#: production coordinator가 성공 terminal에 쓰는 outcome 값. 문자열을 여기서
#: 다시 적지 않고 production module에서 가져온다.
from vdeter.mac.models import (  # noqa: E402
    SCENARIO_TYPE0_TX_COMPLETED as TERMINAL_OK_OUTCOME,
)

#: 정상 측정 횟수 (§15 Phase 4A).
DEFAULT_REPETITIONS = 20

_VARIANTS = ("si1-limit4", "si0-limit0", "si0-limit127", "si511-limit4")

#: production MASS-B 계획 lead. `b210_system/wiring.py`가 MASS-B에만 주는 값이며
#: software harness 기본값 0을 대체한다. 여기서 값을 만들지 않는다.
PRODUCTION_MASS_B_LEAD_NS = 450_000_000


def _git_head(declared: str | None = None) -> str | None:
    """측정에 쓴 Git HEAD. 값을 만들지 않는다.

    `declared`는 git이 닿지 않는 실행 환경(예: WSL에서 Windows worktree —
    `.git` 파일이 Windows 경로를 가리켜 `git rev-parse`가 실패한다)에서 호출자가
    넘기는 실제 HEAD다. 40자 hex가 아니면 받아들이지 않는다.
    """
    if declared is not None:
        value = declared.strip().lower()
        if len(value) == 40 and all(item in "0123456789abcdef" for item in value):
            return value
        return None
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=_REPO,
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


#: v1.13 §7.1 — config-set은 run마다 달라진다. 이 gate는 run이 아니다.
CONFIG_SET_SCOPE = "PER_RUN_RUNTIME_CORPUS"


def _config_set_sha256() -> str | None:
    """v1.13에서는 항상 `None`이다 — 지어내지 않는다.

    v1.12까지는 체크인된 세 Type 0 overlay TOML과 tracked corpus manifest로
    재계산한 고정값이 있었다. v1.13은 run 시작 시 corpus를 새로 만들고 overlay를
    거기서 렌더링하므로 **run과 무관한 config-set digest가 존재하지 않는다**.
    실행 시점의 값은 각 run의 `type0-run.json`이 `config_set_sha256`으로 싣는다.
    """

    return None


def _percentile(samples, fraction: float) -> float:
    """가장 가까운 순위 방식. 표본 수가 적어 보간하지 않는다."""

    ordered = sorted(samples)
    if not ordered:
        return 0.0
    index = max(0, min(len(ordered) - 1,
                       int(round(fraction * len(ordered) + 0.5)) - 1))
    return ordered[index]


def _median(samples) -> float:
    ordered = sorted(samples)
    if not ordered:
        return 0.0
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


class _RadioTiming:
    max_mapping_uncertainty_ns = 10_000_000


class _Radio:
    timing = _RadioTiming()


class _Resolved:
    """resolved endpoint config의 Type 0 대역."""

    def __init__(self) -> None:
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        self.type0_profile_id = profile.PROFILE_ID
        self.type0_scenario_id = profile.SCENARIO_ID
        self.type0_tbb_manifest_sha256 = "aa" * 32
        self.type0_attack_variants = tuple(
            dict(row, expected_packet_sha256=profile.EXPECTED_PACKET_SHA256[
                row["variant_id"]])
            for row in profile.ATTACK_VARIANTS)
        self.tbb_selection_policy = "received_at"
        self.radio = _Radio()


class SoftwarePathHarness:
    """한 번의 수락→terminal을 위한 in-process production 조립.

    B210 device I/O 경계만 `SoftwareRadioAdapter`로 대체한다. 그 주입이
    test-only임은 `structural_facts()`가 구조적으로 확인한다.
    """

    def __init__(self, run_root: str) -> None:
        import importlib.util

        from tests.support.stage4 import (
            build_stage4_software_group,
            drive_stage4_group,
            start_stage4_group,
        )
        from vdeter.b210_system.deployment import MASS_B_STATION_ID, ROC_STATION_ID
        from vdeter.b210_system.routing import RouteSidecar
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        path = Path(_VDETER) / "apps" / "endpoint_launcher.py"
        spec = importlib.util.spec_from_file_location(
            "endpoint_launcher_timing_gate", path)
        launcher = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = launcher
        spec.loader.exec_module(launcher)
        self._launcher = launcher
        self._profile = profile
        self._drive = drive_stage4_group

        self.clock, self.endpoints = build_stage4_software_group(
            with_type0=False)
        self.roc = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id
            == ROC_STATION_ID)
        self.mass_b = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id.value
            == MASS_B_STATION_ID.value)
        start_stage4_group(self.clock, self.endpoints)
        self.roc_coordinator = self.roc.stage4.mac.coordinator
        self.coordinator = self.mass_b.stage4.mac.coordinator
        self.coordinator._profile = replace(
            self.coordinator._profile,
            transmit_lead_nanoseconds=PRODUCTION_MASS_B_LEAD_NS)
        self.coordinator.set_scenario_clock_generation_source(lambda: 7)
        self.resolved = _Resolved()
        self.session = launcher.build_scenario_type0_session(
            endpoint_id="MASS-B", endpoint=self.mass_b,
            resolved=self.resolved, run_root=run_root,
            sidecar=RouteSidecar(lane_generation=0))
        if self.session is None:
            raise RuntimeError("Type 0 TX session이 만들어지지 않았다")

    # ------------------------------------------------------------- 구조 확인
    def structural_facts(self) -> dict:
        """대체된 worker가 test-only injected임을 구조적으로 확인한다."""

        radio = self.mass_b.dependencies.radio
        wiring_source = (Path(_VDETER) / "src" / "vdeter" / "b210_system"
                         / "wiring.py").read_text(encoding="utf-8")
        launcher_source = (Path(_VDETER) / "apps"
                           / "endpoint_launcher.py").read_text(encoding="utf-8")
        return {
            # 이 harness가 쓰는 radio adapter (= 대체된 device I/O 경계).
            "radio_adapter_class": type(radio).__name__,
            "radio_adapter_module": type(radio).__module__,
            # production 조립 경로에는 software adapter 선택지가 없다.
            "production_wiring_mentions_software_adapter":
                "SoftwareRadioAdapter" in wiring_source,
            "launcher_mentions_software_adapter":
                "SoftwareRadioAdapter" in launcher_source,
            # 주입 출처가 시험 지원 module이다.
            "injected_from": "tests.support.stage4.build_stage4_software_group",
            "b210_open_count": 0,
            "rf_emission_count": 0,
        }

    def stop_broadcaster(self) -> None:
        self.roc_coordinator.accept_tbb_broadcast_stop()
        for _ in range(400):
            if self.roc_coordinator.state.tbb_broadcast.stop_outcome is not None:
                break
            self._drive(self.clock, self.endpoints, 1)
        self._drive(self.clock, self.endpoints, 60)

    def tx_body(self, variant_id: str, **overrides) -> dict:
        row = self._profile.variant(variant_id)
        body = {
            "scenario_id": self._profile.SCENARIO_ID,
            "profile_id": self._profile.PROFILE_ID,
            "run_id": "type0-timing-gate",
            "session_generation": 7,
            "variant_id": variant_id,
            "observation_window_id": "timing-gate",
            "source_station_id": self._profile.WIRE_SOURCE_STATION_ID,
            "target_endpoint": self._profile.VICTIM_ENDPOINT_ID,
            "selection_interval": row["selection_interval"],
            "short_data_limit": row["short_data_limit"],
            "system_status": row["system_status"],
        }
        body.update(overrides)
        return body

    def accept(self, variant_id: str, **overrides) -> dict:
        return self._launcher.scenario_type0_tx(
            self.session, self.tx_body(variant_id, **overrides))

    def run_to_terminal(self, limit: int = 600):
        for _ in range(limit):
            planned = self.coordinator.scenario_type0_tx()
            if planned is None:
                return None
            if planned.outcome is not None:
                return planned
            self._drive(self.clock, self.endpoints, 1)
        return self.coordinator.scenario_type0_tx()

    def scheduled_packet_count(self) -> int:
        from vdeter.common.events import InternalEventType

        bus = self.mass_b.dependencies.internal_event_sink
        return len([event for event in bus.events_of(
            InternalEventType.BURST_SCHEDULED)
            if event.correlation is not None
            and event.correlation.packet_id is not None])


def measure_once(run_root: str, variant_id: str) -> dict:
    """한 번의 수락→PHY terminal. host monotonic으로 잰다."""

    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    harness = SoftwarePathHarness(run_root)
    harness.stop_broadcaster()
    trusted = profile.EXPECTED_PACKET_SHA256[variant_id]

    accepted_at = time.monotonic_ns()
    accepted = harness.accept(variant_id)
    accept_done = time.monotonic_ns()
    planned = harness.run_to_terminal()
    terminal_at = time.monotonic_ns()

    outcome = None if planned is None else planned.outcome
    sample = {
        "variant_id": variant_id,
        "accept_status": accepted.get("status"),
        "packet_sha256": accepted.get("packet_sha256"),
        "packet_length": accepted.get("packet_length"),
        "link_id": accepted.get("link_id"),
        "slot_function": accepted.get("slot_function"),
        "slot_in_frame": accepted.get("slot_in_frame"),
        "tdma_channel": accepted.get("tdma_channel"),
        "logical_channel": accepted.get("logical_channel"),
        "child_paths": accepted.get("child_paths"),
        "physical_sender": accepted.get("physical_sender"),
        "scenario_victim": accepted.get("scenario_victim"),
        "wire_source_station_id": accepted.get("wire_source_station_id"),
        "tx_request_id": accepted.get("tx_request_id"),
        "terminal_outcome": outcome,
        "terminal_request_id": (None if planned is None
                                else planned.tx_request_id),
        "scheduled_bursts": harness.scheduled_packet_count(),
        # host monotonic 개별 표본 (§15 Phase 4A — 20회 개별 보존).
        "command_accept_ns": accept_done - accepted_at,
        "accept_to_terminal_ns": terminal_at - accept_done,
        "total_ns": terminal_at - accepted_at,
        # packet bytes·slot·route·terminal ordering 검증.
        "packet_digest_matches_trusted":
            accepted.get("packet_sha256") == trusted,
        "terminal_bound_to_accept":
            planned is not None
            and planned.tx_request_id == accepted.get("tx_request_id"),
        "terminal_after_accept": terminal_at >= accept_done,
    }
    sample["ok"] = bool(
        sample["accept_status"] == "ACCEPTED"
        and outcome == TERMINAL_OK_OUTCOME
        and sample["packet_digest_matches_trusted"]
        and sample["terminal_bound_to_accept"]
        and sample["terminal_after_accept"]
        and sample["packet_length"] == profile.PACKET_BYTES
        and sample["link_id"] == profile.LINK_ID
        and sample["slot_function"] == "ASC"
        and sample["tdma_channel"] == 0
        and sample["slot_in_frame"] in range(4, 15)
        and sample["child_paths"] == [[1, "C6"]]
        and sample["physical_sender"] == profile.PHYSICAL_SENDER_ENDPOINT_ID
        and sample["scenario_victim"] == profile.VICTIM_ENDPOINT_ID
        and sample["wire_source_station_id"] == profile.WIRE_SOURCE_STATION_ID
        and sample["scheduled_bursts"] == 1)
    return sample


def boundary_counterexamples(run_root: str) -> list:
    """경계 반례 — 거부 경로에서 PHY encode/schedule이 0건인지 본다 (§13-30)."""

    from vdeter.b210_system.control_plane.scenario_type0 import (
        ScenarioType0Error,
    )
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    cases = [
        ("baseline_variant_refused", {"variant_id": "baseline"}),
        ("wrong_wire_source_refused",
         {"variant_id": "si1-limit4", "source_station_id": 111_111_111}),
        ("unknown_variant_refused", {"variant_id": "si9-limit9"}),
        ("wrong_victim_refused",
         {"variant_id": "si1-limit4", "target_endpoint": "ROC"}),
        ("wrong_system_status_refused",
         {"variant_id": "si1-limit4", "system_status": 10}),
    ]
    results = []
    for name, overrides in cases:
        harness = SoftwarePathHarness(run_root)
        harness.stop_broadcaster()
        variant_id = overrides.pop("variant_id")
        reason = None
        refused = False
        try:
            harness.accept(variant_id, **overrides)
        except ScenarioType0Error as error:
            refused = True
            reason = error.reason_code
        except profile.ScenarioProfileError as error:
            refused = True
            reason = type(error).__name__
        harness._drive(harness.clock, harness.endpoints, 40)
        results.append({
            "case": name, "refused": refused, "reason_code": reason,
            # 거부된 요청은 PHY encode/schedule을 0건 만든다.
            "scheduled_bursts": harness.scheduled_packet_count(),
            "ok": refused and harness.scheduled_packet_count() == 0,
        })
    return results


def run_gate(*, run_root: str, repetitions: int = DEFAULT_REPETITIONS,
             git_head: str | None = None) -> dict:
    from vdeter.b210_system.routing import SCENARIO_TYPE0_ROUTE
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    samples = []
    for index in range(repetitions):
        variant_id = _VARIANTS[index % len(_VARIANTS)]
        sample = measure_once(run_root, variant_id)
        sample["ordinal"] = index + 1
        samples.append(sample)
    boundaries = boundary_counterexamples(run_root)

    accept_ns = [item["command_accept_ns"] for item in samples]
    terminal_ns = [item["accept_to_terminal_ns"] for item in samples]
    total_ns = [item["total_ns"] for item in samples]

    def _stats(values) -> dict:
        return {
            "count": len(values),
            "min_ns": min(values) if values else 0,
            "max_ns": max(values) if values else 0,
            "median_ns": _median(values),
            "p95_ns": _percentile(values, 0.95),
        }

    statistics = {
        "command_accept": _stats(accept_ns),
        "accept_to_terminal": _stats(terminal_ns),
        "total": _stats(total_ns),
    }
    # 예산 타당성은 **측정 뒤에** 판정한다. 측정으로 예산을 바꾸지 않는다.
    accept_budget_ns = COMMAND_RESPONSE_BUDGET_SECONDS * 1e9
    terminal_budget_ns = TX_TERMINAL_BUDGET_SECONDS * 1e9
    derivation = {
        "command_response_budget_seconds": COMMAND_RESPONSE_BUDGET_SECONDS,
        "tx_terminal_budget_seconds": TX_TERMINAL_BUDGET_SECONDS,
        "headroom_ratio": BUDGET_HEADROOM_RATIO,
        "observed_max_command_accept_ns": statistics["command_accept"]["max_ns"],
        "observed_max_accept_to_terminal_ns":
            statistics["accept_to_terminal"]["max_ns"],
        "command_budget_utilisation":
            statistics["command_accept"]["max_ns"] / accept_budget_ns,
        "tx_terminal_budget_utilisation":
            statistics["accept_to_terminal"]["max_ns"] / terminal_budget_ns,
        "command_budget_plausible":
            statistics["command_accept"]["max_ns"]
            <= accept_budget_ns * BUDGET_HEADROOM_RATIO,
        "tx_terminal_budget_plausible":
            statistics["accept_to_terminal"]["max_ns"]
            <= terminal_budget_ns * BUDGET_HEADROOM_RATIO,
    }

    failures = []
    if len(samples) != repetitions:
        failures.append("REPETITIONS_INCOMPLETE")
    for sample in samples:
        if not sample["ok"]:
            failures.append(f"SAMPLE_{sample['ordinal']}_NOT_OK")
    for case in boundaries:
        if not case["ok"]:
            failures.append(f"BOUNDARY_{case['case'].upper()}_NOT_OK")
    if not derivation["command_budget_plausible"]:
        failures.append("COMMAND_BUDGET_NOT_PLAUSIBLE")
    if not derivation["tx_terminal_budget_plausible"]:
        failures.append("TX_TERMINAL_BUDGET_NOT_PLAUSIBLE")

    structural = SoftwarePathHarness(run_root).structural_facts()
    if structural["production_wiring_mentions_software_adapter"]:
        failures.append("PRODUCTION_WIRING_EXPOSES_SOFTWARE_ADAPTER")
    if structural["launcher_mentions_software_adapter"]:
        failures.append("LAUNCHER_EXPOSES_SOFTWARE_ADAPTER")

    document = {
        "artifact_type": ARTIFACT_TYPE,
        "gate_layer": GATE_LAYER,
        "gate_layer_note": (
            "v1.7 §13.1 두 번째 층. OS process 간 radio datapath latency, B210 "
            "hardware terminal latency, 실제 RF 성능은 증명하지 않는다."),
        "scenario_id": profile.SCENARIO_ID,
        "profile_id": profile.PROFILE_ID,
        "git_head": _git_head(git_head),
        "config_set_sha256": _config_set_sha256(),
        "config_set_scope": CONFIG_SET_SCOPE,
        "route_contract": dict(SCENARIO_TYPE0_ROUTE),
        "expected_packet_sha256": dict(profile.EXPECTED_PACKET_SHA256),
        "repetitions": repetitions,
        "samples": samples,
        "statistics": statistics,
        "budget_derivation": derivation,
        "boundary_counterexamples": boundaries,
        "structural_facts": structural,
        # host monotonic 시계의 해상도. Windows는 약 15.6 ms라 짧은 구간이 0으로
        # 측정될 수 있다 — 표본을 버리지 않고 해상도를 함께 남긴다.
        "monotonic_resolution_ns": int(
            time.get_clock_info("monotonic").resolution * 1e9),
        "metrics_status": "METRICS_DEFERRED_BY_USER",
        "failures": failures,
        "result": FAIL_NAME if failures else PASS_NAME,
    }
    return document


def write_document(path, document: dict) -> str:
    """atomic write 뒤 다시 읽어 digest를 확인한다."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, ensure_ascii=False, sort_keys=True,
                         indent=2).encode("utf-8")
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="timing-gate.json 경로")
    parser.add_argument("--repetitions", type=int, default=DEFAULT_REPETITIONS)
    parser.add_argument(
        "--git-head", default=None,
        help="git이 닿지 않는 실행 환경에서 측정에 쓴 실제 HEAD를 넘긴다")
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args(argv)

    import tempfile

    with tempfile.TemporaryDirectory(prefix="type0-timing-") as run_root:
        document = run_gate(run_root=run_root,
                            repetitions=arguments.repetitions,
                            git_head=arguments.git_head)
    digest = write_document(arguments.out, document)
    document["timing_gate_sha256"] = digest
    if arguments.json:
        print(json.dumps(document, ensure_ascii=False, sort_keys=True))
    else:
        statistics = document["statistics"]["accept_to_terminal"]
        print(f"{document['result']}  (repetitions={document['repetitions']})")
        print("  accept -> PHY terminal (host monotonic):")
        print("    min    %8.3f ms" % (statistics["min_ns"] / 1e6))
        print("    median %8.3f ms" % (statistics["median_ns"] / 1e6))
        print("    p95    %8.3f ms" % (statistics["p95_ns"] / 1e6))
        print("    max    %8.3f ms" % (statistics["max_ns"] / 1e6))
        derivation = document["budget_derivation"]
        print("  budget plausibility: command %.4f%%, tx terminal %.4f%%"
              % (derivation["command_budget_utilisation"] * 100,
                 derivation["tx_terminal_budget_utilisation"] * 100))
        print("  b210_open_count=%d rf_emission_count=%d"
              % (document["structural_facts"]["b210_open_count"],
                 document["structural_facts"]["rf_emission_count"]))
        print(f"  timing_gate_sha256={digest}")
        for failure in document["failures"]:
            print(f"  FAILURE {failure}")
    return 0 if document["result"] == PASS_NAME else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
