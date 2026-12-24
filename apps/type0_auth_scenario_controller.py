"""`SC-VDE-TYPE0-AUTH` 기능 확인 시나리오의 단일 owner.

세 endpoint의 순서와 run-local evidence를 소유한다. transport(`client`)·event port·cleanup은
주입받으므로 production TEST socket 경로와 RF-off 시험이 같은 순서를 쓴다.

    PRECHECK → ROC 인증 송신 1회 시작 → Packet 0/1 TX terminal(기존 10초 예산 하나)
    → MASS-A 인증 완료 Type 0 적용(기존 30초 예산 하나) → 정책·lease/timer 결속 확인 → cleanup

기능 PASS 권위는 MASS-A에만 있다. MASS-B의 기능 결과는 기록만 하고, 공통 안전 불변식
(lease 없는 timer·timer 없는 lease·미정리 pending)만 run 합격을 막는다. 시나리오 대기
timeout은 pending deadline을 연장하거나 수신되지 않은 Packet을 합성하지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from vdeter.b210_system.control_plane.scenario_type0 import (
    AUTH_CLEANUP_FIELDS,
    AUTH_RESIDUAL_COUNT_FIELDS,
    LEASE_APPLY_SECONDS,
    LEASE_POLL_INTERVAL_SECONDS,
    TX_TERMINAL_CANDIDATE_SECONDS,
    TYPE0_AUTH_BINDING,
    TYPE0_AUTH_RX_TERMINAL_EVENT,
    TYPE0_AUTH_TX_TERMINAL_EVENT,
    ScenarioType0Client,
    ScenarioType0Error,
)
from vdeter.b210_system.scenarios import type0_auth_profile as profile

SCENARIO_ID = profile.SCENARIO_ID
PROFILE_ID = profile.PROFILE_ID
RUN_DETAIL_NAME = "type0-auth-run-detail.json"
VERDICT_NAME = "type0-auth-verdict.json"
EVENTS_NAME = "type0-auth-events.jsonl"
RUN_DETAIL_ARTIFACT = "VDETER_TYPE0_AUTH_RUN_DETAIL_V1"
VERDICT_ARTIFACT = "VDETER_TYPE0_AUTH_VERDICT_V1"
EVENT_DIRNAME = "scenario_type0"
READY_EVENT = "TYPE0_ENDPOINT_READY"
ENDPOINTS = ("ROC", "MASS-A", "MASS-B")
#: endpoint ready announce 대기 상한 — 기존 Type 0 family와 같은 bounded 대기.
READY_TIMEOUT_SECONDS = 30.0
TX_COMPLETED = "TYPE0_AUTH_SEQUENCE_TX_COMPLETED"

#: 시나리오 단계 (도달 순서). evidence에 마지막 도달 단계로 남는다.
STATES = (
    "ENDPOINTS_READY",
    "PRECHECK_PASSED",
    "AUTH_TX_ACCEPTED",
    "AUTH_TX_TERMINAL",
    "AUTH_RX_APPLIED",
    "POLICY_VERIFIED",
    "CLASSIFIED",
    "CLEANUP",
    "COMPLETE",
)


class Type0AuthScenarioError(RuntimeError):
    def __init__(self, reason_code: str, message: str, **detail) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.detail = dict(detail)


def canonical_bytes(payload) -> bytes:
    return json.dumps(payload, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def atomic_write_json(path, payload) -> str:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=1).encode("utf-8")
    temporary = path.with_suffix(path.suffix + ".tmp")
    with open(temporary, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    return hashlib.sha256(data).hexdigest()


class Type0AuthRun:
    """한 attempt의 사실 기록. 판정은 `classify()`가 이 값만 읽어서 한다."""

    def __init__(self, *, run_id: str) -> None:
        self.run_id = run_id
        self.scenario_id = SCENARIO_ID
        self.states: list = []
        self.endpoint_ready: dict = {}
        self.precheck_snapshots: dict = {}
        self.policy_snapshot_before: dict | None = None
        self.policy_snapshot_after: dict | None = None
        self.peer_snapshots_after: dict = {}
        self.trigger_count = 0
        self.trigger_accepted: dict | None = None
        self.trigger_accepted_monotonic_ns: int | None = None
        self.tx_terminal: dict | None = None
        self.tx_terminal_observed_monotonic_ns: int | None = None
        #: ROC endpoint가 기록한 마지막 Packet terminal의 monotonic 시각 — 30초 예산의 기준점.
        self.tx_last_terminal_monotonic_ns: int | None = None
        self.rx_terminal: dict | None = None
        self.rx_terminals_seen: list = []
        self.mass_b: dict = {"outcome": "NOT_OBSERVED", "terminals": []}
        self.residual: dict = {}
        #: scenario-local cleanup **뒤** endpoint가 실측한 잔류 (endpoint별).
        self.residual_after_cleanup: dict = {}
        self.wait_terminal: dict = {}
        self.reason_code: str | None = None
        self.reason_detail: dict = {}
        self.cleanup_terminal: dict | None = None
        self.classification: dict | None = None

    def reach(self, state: str) -> None:
        if state not in STATES:
            raise ValueError(state)
        if state not in self.states:
            self.states.append(state)

    @property
    def last_state(self) -> str | None:
        return self.states[-1] if self.states else None

    def to_dict(self) -> dict:
        return {
            "artifact_type": RUN_DETAIL_ARTIFACT,
            "scenario_id": self.scenario_id,
            "profile_id": PROFILE_ID,
            "run_id": self.run_id,
            "states": list(self.states),
            "last_state": self.last_state,
            "endpoint_ready": dict(self.endpoint_ready),
            "precheck_snapshots": dict(self.precheck_snapshots),
            "policy_snapshot_before": self.policy_snapshot_before,
            "policy_snapshot_after": self.policy_snapshot_after,
            "peer_snapshots_after": dict(self.peer_snapshots_after),
            "trigger_count": self.trigger_count,
            "trigger_accepted": self.trigger_accepted,
            "tx_terminal": self.tx_terminal,
            "tx_last_terminal_monotonic_ns": self.tx_last_terminal_monotonic_ns,
            "rx_terminal": self.rx_terminal,
            "rx_terminals_seen": list(self.rx_terminals_seen),
            "mass_b": dict(self.mass_b),
            "residual": dict(self.residual),
            "residual_after_cleanup": dict(self.residual_after_cleanup),
            "wait_terminal": dict(self.wait_terminal),
            "legacy_type0_tx_count": (
                None if self.tx_terminal is None
                else int(bool(self.tx_terminal.get("legacy_type0_transmitted")))),
            "reason_code": self.reason_code,
            "reason_detail": dict(self.reason_detail),
            "cleanup_terminal": self.cleanup_terminal,
            "classification": self.classification,
        }


class Type0AuthEventPort:
    """launcher가 쓴 `evidence/scenario_type0/<endpoint>.jsonl`을 증분으로 읽는다."""

    def __init__(self, session_run_root: str) -> None:
        self._directory = os.path.join(session_run_root, "evidence", EVENT_DIRNAME)
        self._offsets: dict = {}
        self._records: dict = {}
        self._consumed_rx: set = set()

    def _path(self, endpoint_id: str) -> str:
        return os.path.join(self._directory, f"{endpoint_id}.jsonl")

    def _drain(self, endpoint_id: str) -> None:
        path = self._path(endpoint_id)
        offset = self._offsets.get(endpoint_id, 0)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                handle.seek(offset)
                for line in handle:
                    if not line.endswith("\n"):
                        break
                    offset += len(line.encode("utf-8"))
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        record = json.loads(stripped)
                    except ValueError:
                        continue
                    self._records.setdefault(endpoint_id, []).append(record)
        except OSError:
            return
        self._offsets[endpoint_id] = offset

    def records(self, endpoint_id: str, event: str | None = None) -> list:
        self._drain(endpoint_id)
        items = list(self._records.get(endpoint_id, []))
        if event is None:
            return items
        return [item for item in items if item.get("event") == event]

    def ready_record(self, endpoint_id: str) -> dict | None:
        for record in reversed(self.records(endpoint_id, READY_EVENT)):
            if record.get("endpoint_id") == endpoint_id:
                return record
        return None

    def tx_terminal(self, endpoint_id: str, flow_id: str) -> dict | None:
        for record in self.records(endpoint_id, TYPE0_AUTH_TX_TERMINAL_EVENT):
            if record.get("flow_id") == flow_id:
                return record
        return None

    def new_rx_terminals(self, endpoint_id: str) -> list:
        fresh = []
        for record in self.records(endpoint_id, TYPE0_AUTH_RX_TERMINAL_EVENT):
            key = (endpoint_id, record.get("candidate_token"), record.get("outcome"),
                   record.get("observed_at_monotonic_ns"))
            if key in self._consumed_rx:
                continue
            self._consumed_rx.add(key)
            fresh.append(record)
        return fresh


def await_endpoints_ready(port: Type0AuthEventPort, *, run_id: str,
                          monotonic=None, sleep=None,
                          timeout_seconds: float = READY_TIMEOUT_SECONDS) -> dict:
    """세 endpoint의 ready announce를 bounded하게 기다리고 run-local 결속을 대조한다."""

    monotonic = monotonic or time.monotonic
    sleep = sleep or time.sleep
    deadline = monotonic() + timeout_seconds
    ready: dict = {}
    while True:
        for name in ENDPOINTS:
            if name in ready:
                continue
            record = port.ready_record(name)
            if record is not None:
                ready[name] = record
        if all(name in ready for name in ENDPOINTS):
            break
        if monotonic() >= deadline:
            raise Type0AuthScenarioError(
                "ENDPOINT_READY_TIMEOUT", "endpoint ready announce 미도착",
                observed=sorted(ready), expected=list(ENDPOINTS))
        sleep(0.2)
    for name in ENDPOINTS:
        record = ready[name]
        for field in ("scenario_id", "scenario_family_id", "run_id",
                      "endpoint_instance_id", "session_generation",
                      "resolved_config_sha256", "tbb_manifest_sha256"):
            if record.get(field) in (None, ""):
                raise Type0AuthScenarioError(
                    "READY_BINDING_INCOMPLETE", "ready record에 결속 field가 없다",
                    endpoint_id=name, field=field)
        if (record["scenario_id"] != SCENARIO_ID
                or record["scenario_family_id"] != SCENARIO_ID
                or record["run_id"] != run_id):
            raise Type0AuthScenarioError(
                "READY_BINDING_MISMATCH", "ready record의 run-local 결속이 다르다",
                endpoint_id=name)
    manifests = {record["tbb_manifest_sha256"] for record in ready.values()}
    if len(manifests) != 1:
        raise Type0AuthScenarioError(
            "READY_BINDING_MISMATCH", "세 endpoint의 corpus manifest digest가 다르다",
            manifests=sorted(manifests))
    return ready


def _expected_lease(vector) -> tuple:
    return (profile.ROC_STATION_ID, 0, int(vector[0]), int(vector[1]), int(vector[2]))


def _snapshot_lease(snapshot: dict) -> tuple:
    return (snapshot.get("lease_source_station_id"),
            snapshot.get("lease_media_access_priority_level"),
            snapshot.get("lease_selection_interval"),
            snapshot.get("lease_short_data_limit"),
            snapshot.get("lease_system_status"))


def _explicit_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def residual_counts(snapshot: dict) -> dict:
    """snapshot/cleanup 응답에서 이번 인증 흐름의 잔류 count 세 개만 그대로 옮긴다 (합성 없음)."""

    return {name: snapshot.get(name) for name in AUTH_RESIDUAL_COUNT_FIELDS}


def pending_problems(snapshot: dict, *, endpoint_id: str) -> list:
    """이번 인증 흐름의 잔류 — 세 count가 모두 **명시적 정수 0**이어야 한다 (세 endpoint 공통).

    누락·None·bool은 "잔류 불명"이며 0으로 읽지 않는다 — 명세의 "세 endpoint 모두 잔류 0"은
    존재하는 값으로만 입증한다.
    """

    problems = []
    for name in AUTH_RESIDUAL_COUNT_FIELDS:
        value = snapshot.get(name)
        if not _explicit_int(value):
            problems.append("%s: %s unknown (%r)" % (endpoint_id, name, value))
        elif value != 0:
            problems.append("%s: %s %r" % (endpoint_id, name, value))
    return problems


def _explicit_zero_counts(mapping) -> bool:
    return isinstance(mapping, dict) and all(
        _explicit_int(mapping.get(name)) and mapping.get(name) == 0
        for name in AUTH_RESIDUAL_COUNT_FIELDS)


def _within_budget(elapsed_ns, budget_ns) -> bool:
    return _explicit_int(elapsed_ns) and _explicit_int(budget_ns) and elapsed_ns <= budget_ns


def lease_pairing_problems(snapshot: dict, *, endpoint_id: str) -> list:
    """공통 안전 불변식 — timer 없는 lease·lease 없는 `LEASE_EXPIRY` timer 금지."""

    problems = []
    present = snapshot.get("type0_lease_present")
    count = snapshot.get("lease_expiry_timer_count")
    bound = snapshot.get("lease_timer_bound")
    if present:
        if count != 1 or bound is not True:
            problems.append("%s: lease present but LEASE_EXPIRY timers=%r bound=%r"
                            % (endpoint_id, count, bound))
    elif count not in (0, None):
        problems.append("%s: LEASE_EXPIRY timer without lease (%r)" % (endpoint_id, count))
    return problems


class Type0AuthScenarioController:
    """세 endpoint의 순서를 소유하는 **하나의** owner."""

    def __init__(self, *, client: ScenarioType0Client, event_port: Type0AuthEventPort,
                 run: Type0AuthRun, vector, workload_cleanup=None,
                 monotonic=None, sleep=None, trace=None, query_namespace=None) -> None:
        self._client = client
        self._events = event_port
        self._run = run
        self._vector = tuple(int(item) for item in vector)
        self._workload_cleanup = workload_cleanup
        self._monotonic = monotonic or time.monotonic
        self._sleep = sleep or time.sleep
        self._trace = trace
        self._query_ordinal = 0
        self._tx_digests: list = []
        #: endpoint issued-set(step/query ID) 접두사. 기본은 run ID다 — 같은 endpoint session에
        #: 두 attempt를 넣는 시험만 다른 값을 준다. binding run_id는 바꾸지 않는다.
        self._namespace = query_namespace or run.run_id

    # --- 보조 ---------------------------------------------------------------
    def _emit(self, name, **fields) -> None:
        if self._trace is not None:
            self._trace.emit(name, **fields)

    def _query_id(self, label: str) -> str:
        self._query_ordinal += 1
        return f"{self._namespace}-auth-{label}-{self._query_ordinal}"

    def _snapshot(self, endpoint_id: str, label: str) -> dict:
        return self._client.snapshot(endpoint_id, query_id=self._query_id(label))

    # --- PRECHECK --------------------------------------------------------------
    def precheck(self) -> dict:
        """활성 lease 0·`LEASE_EXPIRY` timer 0·인증 잔류 0·legacy Type 0 TX 0을 확인한다.

        거부되면 trigger를 보내지 않는다. 거부에 따른 scenario-local cleanup은 기존 lease·timer·
        정책을 바꾸지 않는다 — endpoint teardown만 lifecycle 규칙대로 정리한다.
        """
        snapshots = {}
        for endpoint_id in ENDPOINTS:
            snapshots[endpoint_id] = self._snapshot(endpoint_id, "precheck")
        self._run.precheck_snapshots = snapshots
        mass_a = snapshots["MASS-A"]
        problems = []
        if mass_a.get("type0_lease_present"):
            problems.append("MASS-A active Type 0 lease present")
        if mass_a.get("lease_expiry_timer_count") != 0:
            problems.append("MASS-A LEASE_EXPIRY timers=%r"
                            % mass_a.get("lease_expiry_timer_count"))
        if not mass_a.get("active_tbb_fingerprint"):
            problems.append("MASS-A has no active bring-up TBB")
        for endpoint_id, snapshot in snapshots.items():
            problems.extend(pending_problems(snapshot, endpoint_id=endpoint_id))
            if snapshot.get("type0_auth_tx_flow_present"):
                problems.append("%s: authentication TX flow already present" % endpoint_id)
            if snapshot.get("legacy_type0_transmitted"):
                problems.append("%s: legacy unsigned Type 0 already transmitted" % endpoint_id)
            if snapshot.get("type0_auth_terminal_count") not in (0, None):
                problems.append("%s: authentication terminals before trigger (%r)"
                                % (endpoint_id, snapshot.get("type0_auth_terminal_count")))
        if problems:
            raise Type0AuthScenarioError("PRECHECK_REFUSED",
                                         "PRECHECK 조건 미충족 — trigger를 보내지 않는다",
                                         problems=problems)
        self._run.policy_snapshot_before = mass_a
        self._run.reach("PRECHECK_PASSED")
        return snapshots

    # --- trigger ---------------------------------------------------------------
    def trigger(self) -> dict:
        if self._run.trigger_count:
            raise Type0AuthScenarioError("TRIGGER_ALREADY_SENT",
                                         "인증 송신 trigger는 한 번만 보낸다")
        self._run.trigger_count += 1
        accepted = self._client.type0_auth_tx(
            step_id=f"{self._namespace}-auth-tx", expected_vector=self._vector)
        self._run.trigger_accepted = dict(accepted)
        # 10초 예산은 trigger 수락 직후 한 번 시작한다 (controller monotonic).
        self._run.trigger_accepted_monotonic_ns = int(self._monotonic() * 1e9)
        self._run.reach("AUTH_TX_ACCEPTED")
        return accepted

    # --- TX terminal -----------------------------------------------------------
    def await_tx_terminal(self) -> dict:
        """trigger 수락부터 2-item sequence 전체 terminal까지 기존 10초 예산 하나."""

        accepted = self._run.trigger_accepted or {}
        flow_id = accepted.get("flow_id")
        # 대기 마감도 controller가 RPC 응답을 받은 시각이 아니라 **endpoint가 기록한** 수락 monotonic에서
        # 10초다(세 endpoint·controller는 같은 host monotonic 축). 응답이 늦어도 마감은 명세대로다.
        accepted_ns = accepted.get("trigger_accepted_monotonic_ns")
        if not _explicit_int(accepted_ns):
            raise Type0AuthScenarioError("AUTH_TX_TERMINAL_TIME_MISSING",
                                         "endpoint 수락 monotonic 시각이 없다")
        deadline = accepted_ns / 1e9 + TX_TERMINAL_CANDIDATE_SECONDS
        self._run.wait_terminal["tx_deadline_monotonic_ns"] = int(
            accepted_ns + TX_TERMINAL_CANDIDATE_SECONDS * 1e9)
        self._run.wait_terminal["tx_response_skew_ns"] = (
            int(self._run.trigger_accepted_monotonic_ns) - accepted_ns)
        while True:
            terminal = self._events.tx_terminal("ROC", flow_id)
            if terminal is not None:
                self._run.tx_terminal = dict(terminal)
                self._run.tx_terminal_observed_monotonic_ns = int(self._monotonic() * 1e9)
                self._run.reach("AUTH_TX_TERMINAL")
                self._check_tx_terminal(terminal)
                return terminal
            if self._monotonic() >= deadline:
                self._run.wait_terminal["tx"] = "TIMEOUT"
                raise Type0AuthScenarioError(
                    "AUTH_TX_TERMINAL_TIMEOUT",
                    "10초 예산 안에 2-item sequence terminal이 오지 않았다")
            self._sleep(LEASE_POLL_INTERVAL_SECONDS)

    def _check_tx_terminal(self, terminal: dict) -> None:
        self._run.wait_terminal["tx"] = terminal.get("tx_terminal")
        if terminal.get("legacy_type0_transmitted"):
            raise Type0AuthScenarioError("LEGACY_TYPE0_TX_OBSERVED",
                                         "legacy unsigned Type 0 TX가 관측됐다")
        if terminal.get("status") != "OK" or terminal.get("tx_terminal") != TX_COMPLETED:
            raise Type0AuthScenarioError(
                "AUTH_TX_FAILED", "인증 송신 sequence가 성공 terminal이 아니다",
                tx_terminal=terminal.get("tx_terminal"),
                endpoint_reason_code=terminal.get("reason_code"))
        fragments = terminal.get("fragments") or []
        if len(fragments) != profile.AUTH_PACKET_COUNT or terminal.get("packet_count") != 2:
            raise Type0AuthScenarioError("AUTH_TX_PACKET_COUNT_INVALID",
                                         "인증 Packet이 정확히 2건이 아니다",
                                         count=len(fragments))
        base = terminal.get("base_frame")
        frames = [item.get("frame_ordinal") for item in fragments]
        if frames != [base, base + 1]:
            raise Type0AuthScenarioError("AUTH_TX_FRAMES_INVALID",
                                         "두 Packet의 frame이 N/N+1이 아니다", frames=frames)
        for item in fragments:
            if item.get("terminal_status") != "PHY_TX_COMPLETED" or item.get("state") != "TERMINAL":
                raise Type0AuthScenarioError("AUTH_TX_FRAGMENT_NOT_COMPLETED",
                                             "Packet TX terminal이 COMPLETED가 아니다",
                                             fragment=item.get("fragment_index"))
            if item.get("packet_length") != profile.PACKET_BYTES:
                raise Type0AuthScenarioError("AUTH_TX_PACKET_LENGTH_INVALID",
                                             "TX Packet 길이가 54가 아니다")
            if not item.get("tx_packet_artifact_sha256") or \
                    item.get("tx_packet_artifact_sha256") != item.get("packet_sha256"):
                raise Type0AuthScenarioError("AUTH_TX_ARTIFACT_INVALID",
                                             "exact TX artifact digest가 Packet digest와 다르다",
                                             fragment=item.get("fragment_index"))
        for name in ("slot_map_digest", "clock_id", "clock_generation", "signed_timestamp",
                     "certificate_fingerprint", "canonical_type0_sha256"):
            if terminal.get(name) in (None, ""):
                raise Type0AuthScenarioError("AUTH_TX_CONTEXT_MISSING",
                                             "TX terminal에 고정 context가 없다", field=name)
        # 10초 예산의 기준점은 controller가 응답을 받은 시각이 아니라 **endpoint가 기록한**
        # trigger 수락 monotonic과 마지막 Packet terminal monotonic이다(같은 ROC endpoint 축).
        # controller 폴링이 늦게 발견한 terminal도 이 값으로 예산 초과면 실패다.
        accepted_ns = (self._run.trigger_accepted or {}).get("trigger_accepted_monotonic_ns")
        terminal_times = [item.get("terminal_monotonic_ns") for item in fragments]
        if not _explicit_int(accepted_ns) or not all(_explicit_int(v) for v in terminal_times):
            raise Type0AuthScenarioError("AUTH_TX_TERMINAL_TIME_MISSING",
                                         "endpoint 수락·terminal monotonic 시각이 없다")
        last_terminal = max(terminal_times)
        elapsed = last_terminal - accepted_ns
        self._run.tx_last_terminal_monotonic_ns = last_terminal
        self._run.wait_terminal["tx_elapsed_ns"] = elapsed
        self._run.wait_terminal["tx_budget_ns"] = int(TX_TERMINAL_CANDIDATE_SECONDS * 1e9)
        if elapsed > TX_TERMINAL_CANDIDATE_SECONDS * 1e9:
            raise Type0AuthScenarioError(
                "AUTH_TX_BUDGET_EXCEEDED",
                "endpoint 수락부터 마지막 Packet terminal까지 10초 예산을 넘었다",
                elapsed_ns=elapsed)
        self._tx_digests = [item["packet_sha256"] for item in fragments]

    # --- RX / 적용 ---------------------------------------------------------------
    def _bound_to_this_flow(self, record: dict) -> bool:
        digests = list(record.get("rx_packet_sha256") or [])
        details = record.get("details") or {}
        if digests and digests == self._tx_digests:
            return True
        canonical = (self._run.tx_terminal or {}).get("canonical_type0_sha256")
        return bool(canonical) and details.get("canonical_type0_sha256") == canonical

    def await_rx_applied(self) -> dict:
        """sequence 성공 terminal 직후 시작한 기존 30초 예산 하나로 MASS-A 적용을 기다린다."""

        # 대기 마감은 controller가 TX terminal을 **발견한** 시각이 아니라 ROC endpoint가 기록한 마지막
        # Packet terminal monotonic에서 30초다. 발견이 늦어도 마감은 명세대로다.
        last_tx = self._run.tx_last_terminal_monotonic_ns
        if not _explicit_int(last_tx):
            raise Type0AuthScenarioError("AUTH_RX_TERMINAL_TIME_MISSING",
                                         "ROC 마지막 Packet terminal monotonic 시각이 없다")
        deadline = last_tx / 1e9 + LEASE_APPLY_SECONDS
        self._run.wait_terminal["rx_deadline_monotonic_ns"] = int(last_tx + LEASE_APPLY_SECONDS * 1e9)
        self._run.wait_terminal["rx_discovery_skew_ns"] = (
            int(self._run.tx_terminal_observed_monotonic_ns) - last_tx)
        while True:
            for record in self._events.new_rx_terminals("MASS-A"):
                self._run.rx_terminals_seen.append(dict(record))
                if not self._bound_to_this_flow(record):
                    continue
                outcome = record.get("outcome")
                if outcome == "APPLIED":
                    self._run.rx_terminal = dict(record)
                    self._run.wait_terminal["rx"] = "APPLIED"
                    self._run.reach("AUTH_RX_APPLIED")
                    self._check_rx_applied(record)
                    return record
                # `EXPIRED` = Packet 1 없이 frame N+1 수신이 종결돼 후보가 정리됨 (timer 아님).
                if outcome in ("AUTH_FAILED", "INVALIDATED", "EXPIRED", "REJECTED",
                               "APPLY_FAILED", "DUPLICATE", "REPLACEMENT_FORBIDDEN"):
                    self._run.rx_terminal = dict(record)
                    self._run.wait_terminal["rx"] = outcome
                    raise Type0AuthScenarioError(
                        "AUTH_RX_%s" % outcome, "MASS-A 인증 candidate가 적용에 이르지 못했다",
                        endpoint_reason_code=record.get("reason_code"))
            if self._monotonic() >= deadline:
                self._run.wait_terminal["rx"] = "TIMEOUT"
                raise Type0AuthScenarioError(
                    "AUTH_RX_APPLY_TIMEOUT",
                    "30초 예산 안에 MASS-A 인증 완료 Type 0 적용이 관측되지 않았다")
            self._sleep(LEASE_POLL_INTERVAL_SECONDS)

    def _check_rx_applied(self, record: dict) -> None:
        details = record.get("details") or {}
        tx = self._run.tx_terminal or {}
        # 30초 예산의 기준점은 controller가 TX terminal을 발견한 시각이 아니라 ROC endpoint가
        # 기록한 마지막 Packet terminal monotonic이고, 끝점은 MASS-A endpoint가 기록한 APPLIED
        # terminal monotonic이다(세 endpoint는 같은 host monotonic 축). 늦게 발견돼도 초과면 실패다.
        observed = record.get("observed_at_monotonic_ns")
        last_tx = self._run.tx_last_terminal_monotonic_ns
        if not _explicit_int(observed) or not _explicit_int(last_tx):
            raise Type0AuthScenarioError("AUTH_RX_TERMINAL_TIME_MISSING",
                                         "MASS-A terminal 또는 ROC terminal monotonic 시각이 없다")
        rx_elapsed = observed - last_tx
        self._run.wait_terminal["rx_elapsed_ns"] = rx_elapsed
        self._run.wait_terminal["rx_budget_ns"] = int(LEASE_APPLY_SECONDS * 1e9)
        if rx_elapsed > LEASE_APPLY_SECONDS * 1e9:
            raise Type0AuthScenarioError(
                "AUTH_RX_BUDGET_EXCEEDED",
                "sequence terminal부터 MASS-A 적용까지 30초 예산을 넘었다",
                elapsed_ns=rx_elapsed)
        if list(record.get("rx_packet_sha256") or []) != self._tx_digests:
            raise Type0AuthScenarioError("AUTH_RX_DIGEST_MISMATCH",
                                         "MASS-A exact RX artifact digest가 TX와 다르다")
        artifacts = record.get("rx_packet_artifacts") or []
        if len(artifacts) != 2 or any(
                item.get("sha256") != digest or item.get("length") != profile.PACKET_BYTES
                for item, digest in zip(artifacts, self._tx_digests)):
            raise Type0AuthScenarioError("AUTH_RX_ARTIFACT_INVALID",
                                         "exact RX artifact가 54B 2건으로 기록되지 않았다")
        if details.get("canonical_type0_sha256") != tx.get("canonical_type0_sha256"):
            raise Type0AuthScenarioError("CANONICAL_DIGEST_MISMATCH",
                                         "canonical Type 0 digest가 송신·수신에서 다르다")
        if details.get("certificate_fingerprint") != tx.get("certificate_fingerprint"):
            raise Type0AuthScenarioError("FINGERPRINT_MISMATCH",
                                         "인증서 fingerprint가 송신·수신에서 다르다")
        if details.get("signed_timestamp") != tx.get("signed_timestamp"):
            raise Type0AuthScenarioError("TIMESTAMP_MISMATCH",
                                         "signed timestamp가 송신·수신에서 다르다")
        delta = details.get("freshness_delta_seconds")
        if not isinstance(delta, int) or not 0 <= delta <= profile.FRESHNESS_SECONDS:
            raise Type0AuthScenarioError("FRESHNESS_OUT_OF_RANGE",
                                         "freshness delta가 0..60초가 아니다", delta=delta)
        if details.get("distinct_key_successes") != 1:
            raise Type0AuthScenarioError("CERTIFICATE_SELECTION_INVALID",
                                         "distinct public key 성공 수가 1이 아니다")
        frames = (details.get("first_frame_ordinal"), details.get("verified_frame_ordinal"))
        base = tx.get("base_frame")
        if frames != (base, base + 1):
            raise Type0AuthScenarioError("AUTH_RX_FRAMES_INVALID",
                                         "MASS-A 수신 frame이 N/N+1이 아니다", frames=list(frames))
        if details.get("clock_id") != details.get("second_clock_id") or \
                details.get("mapping_generation") != details.get("second_mapping_generation") or \
                details.get("physical_channel") != details.get("second_physical_channel"):
            raise Type0AuthScenarioError("AUTH_RX_BINDING_INVALID",
                                         "두 Packet 수신의 channel·clock·mapping 결속이 다르다")
        before = self._run.policy_snapshot_before or {}
        if details.get("policy_generation_before") != before.get("type0_policy_generation"):
            raise Type0AuthScenarioError("POLICY_GENERATION_BASELINE_MISMATCH",
                                         "적용 전 generation이 PRECHECK 값과 다르다")
        if details.get("policy_generation_after") != details.get("policy_generation_before") + 1:
            raise Type0AuthScenarioError("POLICY_GENERATION_UNEXPECTED",
                                         "generation이 정확히 1 증가하지 않았다")

    # --- 정책·결속 확인 ------------------------------------------------------------
    def verify_policy(self) -> dict:
        after = self._snapshot("MASS-A", "post-apply")
        self._run.policy_snapshot_after = after
        before = self._run.policy_snapshot_before or {}
        problems = []
        if not after.get("type0_lease_present"):
            problems.append("MASS-A lease absent after apply")
        elif _snapshot_lease(after) != _expected_lease(self._vector):
            problems.append("MASS-A lease fields %r != %r"
                            % (_snapshot_lease(after), _expected_lease(self._vector)))
        if after.get("type0_policy_generation") != (before.get("type0_policy_generation") or 0) + 1:
            problems.append("MASS-A policy generation %r (before %r)"
                            % (after.get("type0_policy_generation"),
                               before.get("type0_policy_generation")))
        problems.extend(lease_pairing_problems(after, endpoint_id="MASS-A"))
        problems.extend(pending_problems(after, endpoint_id="MASS-A"))
        peers = {}
        for endpoint_id in ("ROC", "MASS-B"):
            snapshot = self._snapshot(endpoint_id, "post-apply")
            peers[endpoint_id] = snapshot
            problems.extend(pending_problems(snapshot, endpoint_id=endpoint_id))
            problems.extend(lease_pairing_problems(snapshot, endpoint_id=endpoint_id))
            if snapshot.get("legacy_type0_transmitted"):
                problems.append("%s: legacy unsigned Type 0 transmitted" % endpoint_id)
        roc = peers["ROC"]
        if roc.get("type0_auth_tx_flow_outcome") != TX_COMPLETED:
            problems.append("ROC flow outcome %r" % roc.get("type0_auth_tx_flow_outcome"))
        self._run.peer_snapshots_after = peers
        mass_b = peers["MASS-B"]
        mass_b_terminals = [dict(item) for item in self._events.new_rx_terminals("MASS-B")]
        self._run.mass_b = {
            "outcome": ("APPLIED" if mass_b.get("type0_lease_present")
                        else (mass_b_terminals[-1].get("outcome") if mass_b_terminals
                              else "NOT_OBSERVED")),
            "lease_present": mass_b.get("type0_lease_present"),
            "lease_timer_bound": mass_b.get("lease_timer_bound"),
            "lease_expiry_timer_count": mass_b.get("lease_expiry_timer_count"),
            "terminals": mass_b_terminals,
        }
        self._run.residual = {
            name: {
                "type0_auth_pending_candidate_count": snap.get("type0_auth_pending_candidate_count"),
                "type0_auth_link_candidate_count": snap.get("type0_auth_link_candidate_count"),
                "type0_auth_tx_pending_count": snap.get("type0_auth_tx_pending_count"),
            }
            for name, snap in (("MASS-A", after), ("ROC", roc), ("MASS-B", mass_b))
        }
        if problems:
            raise Type0AuthScenarioError("POLICY_VERIFY_FAILED",
                                         "적용 확인 조건 미충족", problems=problems)
        self._run.reach("POLICY_VERIFIED")
        return after

    def cleanup(self) -> dict:
        """scenario-local cleanup — 세 endpoint에 기존 취소·해제 경로를 명령하고 **실측**으로 기록한다.

        ROC: 인증 송신 흐름 취소(미제출 Packet 제출 중단). MASS-A/B: receiver capability 해제로
        pending 후보 제거. 정상 lease·`LEASE_EXPIRY` timer는 건드리지 않는다.
        PASS는 세 endpoint가 응답하고, cleanup 뒤 잔류 세 count가 명시적 0이며, lease/timer 1:1이
        유지되고, 송신 흐름이 terminal일 때만이다. 상수 PASS를 기록하지 않는다.
        """
        endpoints: dict = {}
        problems: list = []
        for endpoint_id in ENDPOINTS:
            try:
                response = self._client.type0_auth_cleanup(
                    endpoint_id, step_id=f"{self._namespace}-auth-cleanup-{endpoint_id}")
            except (Type0AuthScenarioError, ScenarioType0Error) as error:
                endpoints[endpoint_id] = {"status": "ERROR", "reason_code": error.reason_code,
                                          "message": str(error)}
                problems.append("%s: cleanup command failed (%s)"
                                % (endpoint_id, error.reason_code))
                continue
            except Exception as error:  # noqa: BLE001 - transport 사실을 숨기지 않는다
                endpoints[endpoint_id] = {"status": "ERROR", "reason_code": type(error).__name__,
                                          "message": str(error)}
                problems.append("%s: cleanup transport failed (%s)"
                                % (endpoint_id, type(error).__name__))
                continue
            endpoints[endpoint_id] = {name: response.get(name) for name in AUTH_CLEANUP_FIELDS}
            problems.extend(pending_problems(response, endpoint_id=endpoint_id))
            problems.extend(lease_pairing_problems(response, endpoint_id=endpoint_id))
            if (endpoint_id == "ROC" and response.get("type0_auth_tx_flow_present")
                    and response.get("type0_auth_tx_flow_outcome") is None):
                problems.append("ROC: authentication TX flow not terminal after cleanup")
        self._run.residual_after_cleanup = {
            name: residual_counts(entry) for name, entry in endpoints.items()}
        terminal = {
            "status": ("PASS" if not problems and len(endpoints) == len(ENDPOINTS)
                       else "FAIL"),
            "submissions_stopped": bool(endpoints) and all(
                _explicit_int(entry.get("type0_auth_tx_pending_count"))
                and entry.get("type0_auth_tx_pending_count") == 0
                for entry in endpoints.values()),
            "endpoints": endpoints,
            "problems": problems,
        }
        if self._workload_cleanup is not None:
            try:
                terminal["workload"] = dict(self._workload_cleanup() or {})
            except Exception as error:  # noqa: BLE001
                terminal["workload"] = {"status": "FAIL", "reason_code": type(error).__name__}
            # 선택적 workload cleanup이 PASS 아닌 status를 돌려주면 전체 cleanup도 PASS가 아니다.
            if terminal["workload"].get("status", "PASS") != "PASS":
                terminal["status"] = "FAIL"
        self._run.cleanup_terminal = terminal
        self._run.reach("CLEANUP")
        return terminal


def classify(run: Type0AuthRun) -> dict:
    """7.2 조건 중 소프트웨어가 판정할 수 있는 항목을 run 기록에서만 평가한다."""

    tx = run.tx_terminal or {}
    rx = run.rx_terminal or {}
    details = rx.get("details") or {}
    after = run.policy_snapshot_after or {}
    before = run.policy_snapshot_before or {}
    # 세 endpoint 모두 존재하고 세 count가 명시적 정수 0일 때만 "잔류 0"이다 (None은 불명).
    residual_zero = all(_explicit_zero_counts(run.residual.get(name)) for name in ENDPOINTS)
    wait = run.wait_terminal or {}
    conditions = {
        "precheck_passed": "PRECHECK_PASSED" in run.states,
        "trigger_exactly_once": run.trigger_count == 1,
        "legacy_type0_tx_zero": tx.get("legacy_type0_transmitted") is False,
        "auth_packets_exactly_two_completed": (
            tx.get("tx_terminal") == TX_COMPLETED and tx.get("packet_count") == 2),
        "frames_n_and_n_plus_one": "AUTH_TX_TERMINAL" in run.states and bool(tx),
        "rx_applied_bound_to_tx": rx.get("outcome") == "APPLIED",
        "canonical_digest_match": (
            bool(tx.get("canonical_type0_sha256"))
            and details.get("canonical_type0_sha256") == tx.get("canonical_type0_sha256")),
        "certificate_and_signature_verified": details.get("distinct_key_successes") == 1,
        "freshness_in_range": isinstance(details.get("freshness_delta_seconds"), int)
        and 0 <= details["freshness_delta_seconds"] <= profile.FRESHNESS_SECONDS,
        "no_apply_before_auth": before.get("type0_lease_present") is False,
        "policy_generation_plus_one": (
            after.get("type0_policy_generation")
            == (before.get("type0_policy_generation") or 0) + 1),
        "policy_fields_match": "POLICY_VERIFIED" in run.states,
        "lease_and_timer_pair": after.get("type0_lease_present") is True
        and after.get("lease_expiry_timer_count") == 1 and after.get("lease_timer_bound") is True,
        "residual_zero_all_endpoints": residual_zero,
        "mass_b_safety_invariants": not lease_pairing_problems(
            (run.peer_snapshots_after or {}).get("MASS-B") or {}, endpoint_id="MASS-B"),
        "cleanup_pass": (run.cleanup_terminal or {}).get("status") == "PASS",
        # endpoint 기록 시각으로 판정한 10초·30초 예산 (controller 발견 시각이 아님).
        "tx_within_budget": _within_budget(wait.get("tx_elapsed_ns"), wait.get("tx_budget_ns")),
        "rx_within_budget": _within_budget(wait.get("rx_elapsed_ns"), wait.get("rx_budget_ns")),
    }
    failed = sorted(name for name, value in conditions.items() if not value)
    return {"pass": not failed and run.reason_code is None, "conditions": conditions,
            "failed_conditions": failed, "reason_code": run.reason_code,
            "last_state": run.last_state}


def build_verdict(run: Type0AuthRun) -> dict:
    classification = run.classification or classify(run)
    return {
        "artifact_type": VERDICT_ARTIFACT,
        "verdict_scope": "RUN",
        "scenario_id": run.scenario_id,
        "profile_id": PROFILE_ID,
        "run_id": run.run_id,
        "authoritative_receiver": profile.AUTHORITATIVE_RECEIVER_ENDPOINT_ID,
        "pass": bool(classification["pass"]),
        "exit_code": 0 if classification["pass"] else 1,
        "policy_applied": (run.rx_terminal or {}).get("outcome") == "APPLIED",
        "conditions": classification["conditions"],
        "failed_conditions": classification["failed_conditions"],
        "reason_code": run.reason_code,
        "last_state": run.last_state,
        "wait_terminal": dict(run.wait_terminal),
        "mass_b_outcome": run.mass_b.get("outcome"),
        "not_a_qualification": True,
    }


def execute_attempt(*, client, event_port, run_root, run_id, vector,
                    workload_cleanup=None, monotonic=None, sleep=None,
                    trace=None, endpoint_ready=None, query_namespace=None) -> dict:
    """owner 순서 전체. 모든 종료 경로가 cleanup과 evidence 기록으로 들어간다."""

    run = Type0AuthRun(run_id=run_id)
    run.endpoint_ready = dict(endpoint_ready or {})
    run.reach("ENDPOINTS_READY")
    controller = Type0AuthScenarioController(
        client=client, event_port=event_port, run=run, vector=vector,
        workload_cleanup=workload_cleanup, monotonic=monotonic, sleep=sleep, trace=trace,
        query_namespace=query_namespace)
    started_utc_ns = int(time.time() * 1e9)
    try:
        controller.precheck()
        controller.trigger()
        controller.await_tx_terminal()
        controller.await_rx_applied()
        controller.verify_policy()
        run.classification = classify(run)
        run.reach("CLASSIFIED")
    except (Type0AuthScenarioError, ScenarioType0Error) as error:
        run.reason_code = error.reason_code
        run.reason_detail = dict(getattr(error, "detail", {}) or {})
        run.reason_detail.setdefault("message", str(error))
    finally:
        try:
            controller.cleanup()
        except Exception as error:  # noqa: BLE001 - cleanup 사실을 숨기지 않는다
            run.cleanup_terminal = {"status": "FAIL",
                                    "reason_code": type(error).__name__}
        run.reach("COMPLETE")
    # cleanup terminal까지 반영한 최종 분류 — CLASSIFIED 시점의 중간 분류를 덮어쓴다.
    run.classification = classify(run)
    verdict = build_verdict(run)
    document = run.to_dict()
    document["started_utc_ns"] = started_utc_ns
    document["ended_utc_ns"] = int(time.time() * 1e9)
    root = Path(run_root)
    atomic_write_json(root / RUN_DETAIL_NAME, document)
    atomic_write_json(root / VERDICT_NAME, verdict)
    with open(root / EVENTS_NAME, "w", encoding="utf-8") as handle:
        for endpoint_id in ENDPOINTS:
            for record in event_port.records(endpoint_id):
                handle.write(json.dumps(record, ensure_ascii=True, sort_keys=True))
                handle.write("\n")
    return {"run": run, "verdict": verdict, "reason_code": run.reason_code,
            "cleanup_terminal": (run.cleanup_terminal or {}).get("status")}


def run_type0_auth_scenario(controller, *, run_root, run_id, trace,
                            session_run_root) -> dict:
    """workload child 진입점 — transport·event port·session 결속을 붙여 owner를 한 번 부른다."""

    port = Type0AuthEventPort(session_run_root)
    ready = await_endpoints_ready(port, run_id=run_id)
    trace.emit("type0_auth_endpoints_ready", endpoints=sorted(ready))
    manifest_sha256 = ready["MASS-A"]["tbb_manifest_sha256"]
    observed = {name.lower(): record["resolved_config_sha256"]
                for name, record in ready.items()}
    config_set = profile.resolved_config_set_sha256(
        resolved_config_sha256=observed, manifest_sha256=manifest_sha256)
    session = {
        "scenario_id": SCENARIO_ID,
        "scenario_family_id": SCENARIO_ID,
        "run_id": run_id,
        "controller_instance_id": ready["MASS-A"].get("controller_instance_id") or "n/a",
        "resolved_config_set_sha256": config_set,
        "tbb_manifest_sha256": manifest_sha256,
    }
    endpoint_sessions = {
        name: {
            "endpoint_instance_id": record["endpoint_instance_id"],
            "session_generation": record["session_generation"],
            "resolved_config_sha256": record["resolved_config_sha256"],
        }
        for name, record in ready.items()
    }

    def _send(endpoint_id: str, command_name: str, body: dict) -> dict:
        return controller._controller.scenario_type0_command(endpoint_id, command_name, body)

    client = ScenarioType0Client(session, _send, endpoint_sessions=endpoint_sessions,
                                 binding=TYPE0_AUTH_BINDING)
    trace.emit("type0_auth_owner_begin", run_id=run_id, scenario_id=SCENARIO_ID,
               resolved_config_set_sha256=config_set, tbb_manifest_sha256=manifest_sha256)
    outcome = execute_attempt(
        client=client, event_port=port, run_root=session_run_root, run_id=run_id,
        vector=profile.type0_vector_tuple(), trace=trace, endpoint_ready=ready)
    run = outcome["run"]
    verdict = outcome["verdict"]
    payload = run.to_dict()
    payload["verdict"] = verdict
    payload["resolved_config_set_sha256"] = config_set
    payload["result"] = {
        "scenario_id": SCENARIO_ID,
        "scenario_family_id": SCENARIO_ID,
        "status": "PASS" if verdict.get("exit_code") == 0 else "FAIL",
        "reason": run.reason_code,
        "steps": [{"name": state, "status": "PASS"} for state in run.states],
    }
    trace.emit("type0_auth_owner_end", status=payload["result"]["status"],
               reason=run.reason_code, exit_code=verdict.get("exit_code"))
    return payload


__all__ = (
    "EVENTS_NAME",
    "RUN_DETAIL_NAME",
    "VERDICT_NAME",
    "Type0AuthEventPort",
    "Type0AuthRun",
    "Type0AuthScenarioController",
    "Type0AuthScenarioError",
    "await_endpoints_ready",
    "build_verdict",
    "classify",
    "execute_attempt",
    "run_type0_auth_scenario",
)
