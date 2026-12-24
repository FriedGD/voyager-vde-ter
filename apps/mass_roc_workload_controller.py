#!/usr/bin/env python3
"""Stage 7 MASS/ROC 업무 시나리오 controller (Phase B).

기존 RR scenario controller(`VDETER/apps/scenario_controller.py`)를 **덮어쓰지
않는다.** 그 controller는 정적 fixture로 전송 특성(단편화·ACK·방향)만 재현하고
판정은 SHA/길이로 한다. 이 controller는 별도 파일로, 실제 ``RocAgent`` /
``MassAgent`` / ``cert_flow`` 업무 흐름을 돌려 SC-VDE-001/005/006을 실증한다.

경로 (지시서 §4 목표 흐름)::

    scenario_runner
    → Stage 7 coordinator
    → 이 MASS/ROC scenario controller
    → endpoint TEST-only socket (inline SUBMIT/STATUS)
    → endpoint process 내부 실제 VdeService
    → public DATA_RECEIVED (launcher event JSONL)
    → 실제 RocAgent / MassAgent / cert_flow
    → MASS가 만든 application ACK 동적 제출
    → ROC가 받은 ACK를 RocAgent.receive()로 처리
    → transfer ID 기반 status와 evidence 기록

transport는 주입형이다. ``MassRocScenarioController``는 채널
(``request(message)->response``)과 event 소스(``poll()`` / ``records`` /
``wait(predicate, timeout)``)만 알며 SOCK_SEQPACKET·B210·소프트웨어 무선을
직접 알지 않는다. 실장비에서는 ``main()``이 launcher의 ``<endpoint>.test.sock``
소켓과 event JSONL을 붙인다. 단위·계약시험에서는 in-process 하네스를 붙인다.

경계 원칙
    - public VdeService API와 wire format을 바꾸지 않는다.
    - private repository/queue/MAC/PHY/Link 내부에 접근하지 않는다.
    - private key는 어떤 evidence에도 남기지 않는다.
    - application bytes만 기록한다. RF frame·Link/MAC/PHY 객체는 노출하지 않는다.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import signal
import sys
import time

APP_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (APP_ROOT, os.path.join(APP_ROOT, "VDETER", "src"),
              os.path.join(APP_ROOT, "VDETER")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from common.textout import ensure_utf8_output  # noqa: E402

ensure_utf8_output()

from common import codec, config  # noqa: E402
from common import vdeter_bridge as bridge  # noqa: E402
from common.messages import application_ack as ack  # noqa: E402
from common.messages import route_instruction as route  # noqa: E402
from common.outbound import (  # noqa: E402
    DATA_TYPE_ROUTE_CONTROL_ACK,
    DATA_TYPE_ROUTE_CONTROL_COMMAND,
    Outbound,
)
from common.security import certificate as cert  # noqa: E402
from common.security.cert_flow import (  # noqa: E402
    mass_receive_certificate_report,
    roc_issue_certificate_report,
)
from common.security.trust_store import TrustStore  # noqa: E402

from apps.console_transport import add_envelope, strip_envelope  # noqa: E402

from MASS import MassAgent, ShipState  # noqa: E402
from ROC import RocAgent  # noqa: E402


# --------------------------------------------------------------------------
# 주소 매핑 — 응용 MMSI ↔ Stage 7 endpoint/station. 번역은 이 경계에서만.
# --------------------------------------------------------------------------

#: Stage 7 endpoint id → station id (`scenario_controller.py`와 동일 값).
STATION_BY_ENDPOINT = {"MASS-A": 111_111_111, "MASS-B": 333_333_333, "ROC": 222_222_222}

#: 응용 MMSI ↔ endpoint. 행위자는 MMSI-공간, 전선은 station-공간으로 다룬다.
ENDPOINT_BY_MMSI = {
    config.ROC_MMSI: "ROC",
    config.MASS_MMSI: "MASS-A",
    config.INTRUDER_MMSI: "MASS-B",
}
MMSI_BY_ENDPOINT = {ep: mmsi for mmsi, ep in ENDPOINT_BY_MMSI.items()}
MMSI_BY_STATION = {
    STATION_BY_ENDPOINT[ep]: MMSI_BY_ENDPOINT[ep] for ep in STATION_BY_ENDPOINT
}
ENDPOINT_IDS = ("MASS-A", "MASS-B", "ROC")


class ScenarioError(RuntimeError):
    """시나리오 단계가 계약대로 진행되지 않았다.

    `response`는 거부한 endpoint가 실제로 돌려준 **원문 body**다. 예상된 거부가
    일어났을 때 그 사실을 상위 owner가 원문 그대로 받을 수 있어야 하므로 문자열
    메시지로만 남기지 않는다. 값을 합성하거나 추측해 채우지 않는다.
    """

    def __init__(self, message: str, *, response=None,
                 step: str | None = None, sender_ep: str | None = None,
                 receiver_ep: str | None = None) -> None:
        super().__init__(message)
        self.response = dict(response) if isinstance(response, dict) else None
        self.step = step
        self.sender_ep = sender_ep
        self.receiver_ep = receiver_ep


def _submit_rejection_details(error: ScenarioError) -> dict:
    """거부 원문에서 step evidence로 옮길 값을 고른다. 합성하지 않는다.

    endpoint가 실제로 돌려준 field만 옮기고, 없는 값은 만들지 않는다. 상위
    owner(§10.0)가 `procedure`/`slot_function`/`type0_policy_generation` 같은
    인과 field를 여기서 그대로 읽는다 — MAC이 ACK 계획 전이 안에서 details에
    실어 보낸 값이다.
    """
    body = error.response or {}
    details = body.get("error_details")
    if not isinstance(details, dict):
        details = {}
    evidence = {
        "sender_ep": error.sender_ep,
        "receiver_ep": error.receiver_ep,
        "submit_step_id": error.step,
        "call_outcome": body.get("call_outcome"),
        "response_status": body.get("status") or body.get("call_outcome"),
        "public_error_code": body.get("public_error_code"),
        "transfer_id": body.get("transfer_id"),
        "error_details": dict(details),
    }
    # MAC이 실은 인과 field를 **있는 그대로** 끌어올린다.
    for name in ("procedure", "slot_function", "physical_channel",
                 "type0_policy_generation", "selection_interval",
                 "selection_interval_source", "short_data_limit",
                 "minimum_candidates", "endpoint_instance_id",
                 "session_generation", "clock_generation"):
        if name in details:
            evidence[name] = details[name]
    return evidence


def _default_agents() -> tuple:
    """시나리오 기본 행위자 쌍 (ROC, MASS-A)."""
    return (
        RocAgent(),
        MassAgent(state=ShipState(latitude=35.0, longitude=129.0,
                                  heading=90.0, sog=12.0)),
    )


#: readiness 분류기(`VDETER_READINESS_FAILURE_CLASSIFIER_V1`)의 producer 측 code.
#: 자유 형식 `reason`은 code가 아니다 — 분류기는 이 구조화 필드만 읽는다.
READINESS_CLASSIFIER_POLICY_ID = "VDETER_READINESS_FAILURE_CLASSIFIER_V1"
CODE_SCENARIO_ASSERTION_FAILED = "SCENARIO_ASSERTION_FAILED"
CODE_EXPECTED_APPLICATION_OUTCOME_NOT_OBSERVED = "EXPECTED_APPLICATION_OUTCOME_NOT_OBSERVED"
#: step 이름 → 실패 시 application-only code. 표에 없는 실패 step은 assertion 실패다. transport·
#: 수신·주소 지정 실패는 `_deliver_command`가 별도 operational code로 적으므로 여기 오지 않는다.
_APPLICATION_OUTCOME_STEPS = frozenset({
    "005-ack-correlated", "006-idempotent-resend", "001-resend-ok", "001-idempotent-store",
})
#: transport/receive 단계의 step은 `_deliver_command`가 operational code를 이미 적었다 — 중복 없이
#: application code를 붙이지 않는다.
_TRANSPORT_STEPS = frozenset({
    "005-command-transfer", "005-ack-transfer", "001-transfer", "005-mass-b-clean",
    "006-mass-b-clean", "001-mass-b-clean", "006-control-resend",
})


class MassRocResult:
    """한 시나리오 실행의 evidence 누적기 — step·transfer·counter·readiness 분류 code."""

    def __init__(self, scenario_id: str) -> None:
        self.scenario_id = scenario_id
        self.steps: list[dict] = []
        self.transfers: list[dict] = []
        #: 이 시나리오가 제출한 payload sha 전부 — MASS-B 오수신 검사 대상.
        self.submitted_shas: list[str] = []
        self.counters = {
            "transfers_completed": 0,
            "transfers_failed": 0,
            "duplicates": 0,
            "wrong_destination": 0,
            "mismatched_ack": 0,
        }
        self.status = "PENDING"
        self.reason: str | None = None
        #: readiness 분류 code (구조화; 문자열 reason과 독립).
        self.codes: list[str] = []
        self.missing_data_received = 0
        self.non_terminal_transfers = 0

    def code(self, value: str) -> None:
        if value not in self.codes:
            self.codes.append(value)

    def step(self, name: str, ok: bool, **detail) -> None:
        # 판정 키(name/status)는 detail이 덮어쓸 수 없다.
        record = dict(detail)
        record["name"] = name
        record["status"] = "PASS" if ok else "FAIL"
        self.steps.append(record)
        if not ok and name not in _TRANSPORT_STEPS:
            self.code(CODE_EXPECTED_APPLICATION_OUTCOME_NOT_OBSERVED
                      if name in _APPLICATION_OUTCOME_STEPS
                      else CODE_SCENARIO_ASSERTION_FAILED)

    def transfer(self, record: dict) -> None:
        self.transfers.append(record)

    def readiness_classification(self) -> dict:
        """분류기 입력 — code 목록과 transfer health(구조화)."""
        return {
            "policy_id": READINESS_CLASSIFIER_POLICY_ID,
            "codes": list(self.codes),
            "transfers": {
                "all_terminal": self.non_terminal_transfers == 0,
                "failed": int(self.counters.get("transfers_failed", 0)),
                "wrong_destination": int(self.counters.get("wrong_destination", 0)),
                "missing_data_received": int(self.missing_data_received),
            },
        }

    def to_dict(self) -> dict:
        return {
            "scenario_id": self.scenario_id,
            "status": self.status,
            "reason": self.reason,
            "steps": self.steps,
            "transfers": self.transfers,
            "counters": self.counters,
            "readiness_classification": self.readiness_classification(),
        }


# --------------------------------------------------------------------------
# controller — transport 주입형 업무 흐름
# --------------------------------------------------------------------------

class MassRocScenarioController:
    """실제 RocAgent/MassAgent/cert_flow를 endpoint public Service로 돌린다.

    ``channels``: {endpoint_id: channel} — ``channel.request(message)``가
    endpoint test adapter의 response를 돌려준다.
    ``events``: launcher event JSONL 소스 — ``poll()``·``records``·
    ``wait(predicate, timeout)``. in-process 하네스에서는 poll()이 시계를
    진행시키며 DATA_RECEIVED를 수집한다.
    ``controller``: ``vdeter.b210_system.control_plane.controller.ScenarioController``
    (inline SUBMIT/STATUS 명령 발행자).
    """

    def __init__(self, *, controller, events, now_fn=None,
                 status_timeout_s: float = 120.0,
                 receive_timeout_s: float = 120.0,
                 workload_id: str = "single", trace=None) -> None:
        self._controller = controller
        self._events = events
        if trace is None:
            from apps.service_trace import NullTrace
            trace = NullTrace()
        #: 상위 계층 계측기. 계측 유무가 명령 순서·판정을 바꾸지 않는다.
        self._trace = trace
        #: 같은 hardware session에서 여러 workload가 돌 때 step/scenario ID가
        #: 겹치면 adapter replay cache가 이전 응답을 돌려줄 수 있다. 모든
        #: 식별자에 workload child ID를 결속해 namespace를 분리한다.
        self._workload_id = workload_id
        self._now = now_fn if now_fn is not None else time.time
        self._status_timeout_s = status_timeout_s
        self._receive_timeout_s = receive_timeout_s
        #: `_submit`이 SUBMIT 거부 code를 적을 현재 결과 (deliver 구간에서만 설정).
        self._current_result = None

    @property
    def workload_id(self) -> str:
        """이 child가 맡은 workload ID (coordinator가 argv로 준 값)."""
        return self._workload_id

    # ---- inline Service 호출 (public transfer ID / state) -------------------

    def _submit(self, endpoint_id: str, *, step_id: str, destination_station: int,
                payload_format: str, payload: bytes, ack_required: bool) -> tuple[str, dict]:
        """endpoint에서 canonical inline SUBMIT을 시키고 public transfer ID를 얻는다."""
        request = {
            "destination": destination_station,
            "payload_format": payload_format,
            "payload_base64": base64.b64encode(payload).decode("ascii"),
            "ack_required": ack_required,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
        }
        response = self._controller.invoke_service_inline(
            endpoint_id, scenario_id=f"mass-roc:{self._workload_id}",
            step_id=f"{self._workload_id}/{step_id}",
            service_operation="SUBMIT", request=request,
        )
        body = response.get("body") or {}
        if body.get("call_outcome") != "OK" or not body.get("transfer_id"):
            if self._current_result is not None:
                self._current_result.code("TRANSFER_SUBMIT_REJECTED")
            # 원문 body를 예외에 실어 보낸다. 이 함수는 판정하지 않고 Type 0
            # 전용 로직도 갖지 않는다 — 사실만 위로 올린다.
            raise ScenarioError(
                f"{step_id}: SUBMIT 실패 ({body.get('call_outcome')}, "
                f"{body.get('public_error_code')})",
                response=body, step=step_id,
            )
        return body["transfer_id"], body

    def _status(self, endpoint_id: str, transfer_id: str) -> str | None:
        response = self._controller.invoke_service_inline(
            endpoint_id, scenario_id=f"mass-roc:{self._workload_id}",
            step_id=f"{self._workload_id}/status/{transfer_id[:8]}",
            service_operation="STATUS",
            request={"transfer_id": transfer_id},
        )
        body = response.get("body") or {}
        if body.get("call_outcome") != "OK":
            return None
        return body.get("transfer_state")

    def _wait_terminal(self, endpoint_id: str, transfer_id: str) -> str | None:
        """transfer ID 기반 status가 terminal에 이를 때까지 대기(진행 급식)."""
        deadline = self._now() + self._status_timeout_s
        state = None
        while self._now() < deadline:
            state = self._status(endpoint_id, transfer_id)
            if state in ("COMPLETED", "FAILED", "CANCELLED"):
                return state
            self._events.poll()
            # STATUS 1건마다 endpoint의 TEST adapter가 replay 항목을 영구
            # 보관한다(command_id가 매번 새 uuid4라 재사용되지 않는다).
            # 상주 세션에서는 adapter 인스턴스 하나가 workload 4개·2시간을
            # 살므로 20ms 주기면 endpoint당 1만~1.5만 항목(수십 MB)이 쌓인다.
            # ACK 대기 하한이 65초라 폴링 총량이 그대로 누적량이다.
            # 0.5초로 낮추면 25배 줄고, terminal 감지는 최대 0.5초 늦어질 뿐
            # 판정 창(240초)에는 영향이 없다.
            time.sleep(0.5)
        return state

    def _wait_received(self, endpoint_id: str, payload_sha: str,
                       before: int = 0) -> dict | None:
        """DATA_RECEIVED가 도착할 때까지 대기하고 그 record를 돌려준다."""
        def predicate(records):
            hits = _received(records, endpoint_id, payload_sha)
            return hits[before:] if len(hits) > before else None

        found = self._events.wait(predicate, self._receive_timeout_s)
        return found[0] if found else None

    def _received_count(self, endpoint_id: str, payload_sha: str) -> int:
        self._events.poll()
        return len(_received(self._events.records, endpoint_id, payload_sha))

    # ---- 공통: 명령→수신→ACK→상관 왕복 ------------------------------------

    def _deliver_command(self, result: MassRocResult, *, step: str,
                         sender_ep: str, receiver_ep: str, payload_format: str,
                         app_payload: bytes, ack_required: bool) -> dict:
        """sender→receiver로 application bytes를 실어 나르고 evidence를 남긴다.

        수신 record는 format·source·destination·SHA·길이·원문 byte 일치를
        전부 대조한다(`received_valid`) — 판정은 호출측 step이 이 값을 쓴다.

        반환: {transfer_id, transfer_state, received(record|None), received_valid}.
        """
        sha = hashlib.sha256(app_payload).hexdigest()
        dest_station = STATION_BY_ENDPOINT[receiver_ep]
        before = self._received_count(receiver_ep, sha)
        result.submitted_shas.append(sha)
        self._current_result = result
        try:
            transfer_id, submit_body = self._submit(
                sender_ep, step_id=step, destination_station=dest_station,
                payload_format=payload_format, payload=app_payload,
                ack_required=ack_required,
            )
        except ScenarioError as error:
            # 어느 구간의 거부인지까지 원문에 남긴다. 판정은 하지 않는다.
            error.step = step
            error.sender_ep = sender_ep
            error.receiver_ep = receiver_ep
            raise
        finally:
            self._current_result = None
        self._trace.emit("submit", step=step, sender=sender_ep,
                         receiver=receiver_ep, transfer_id=transfer_id,
                         payload_format=payload_format,
                         payload_sha256=sha, payload_len=len(app_payload),
                         source_station=STATION_BY_ENDPOINT[sender_ep],
                         destination_station=dest_station,
                         ack_required=ack_required)
        # §10.0 인과 join이 방향을 **원문**으로 쓸 수 있게, 이 호출이 실제로
        # 쓴 sender/receiver/step을 결과에 그대로 싣는다. 소비자가 기본값으로
        # 채우면 값이 없는데 있는 것처럼 보인다.
        result_direction = {"sender_ep": sender_ep, "receiver_ep": receiver_ep,
                            "trace_step": step}
        # §10.5 지연 표본 — trace event를 내는 바로 이 두 지점의 시각이다.
        # 새 recorder·timer를 만들지 않고 같은 시계를 한 번 더 읽는다.
        submitted_at_monotonic_ns = time.monotonic_ns()
        state = self._wait_terminal(sender_ep, transfer_id)
        result_direction["submitted_at_monotonic_ns"] = (
            submitted_at_monotonic_ns)
        result_direction["terminal_at_monotonic_ns"] = time.monotonic_ns()
        self._trace.emit("transfer_terminal", step=step,
                         transfer_id=transfer_id, terminal_state=state)
        received = self._wait_received(receiver_ep, sha, before=before)
        self._trace.emit("data_received", step=step, receiver=receiver_ep,
                         present=received is not None,
                         received_at_ns=(received or {}).get("received_at_ns"),
                         t_mono=(received or {}).get("t_mono"),
                         original_source=(received or {}).get("original_source"),
                         original_destination=(received or {}).get(
                             "original_destination"))

        # 오목적지·중복 관측 (증분 기준).
        wrong = 0
        for endpoint_id in ENDPOINT_IDS:
            hits = self._received_count(endpoint_id, sha)
            if endpoint_id == receiver_ep:
                delta = hits - before
                if delta > 1:
                    result.counters["duplicates"] += delta - 1
            elif hits:
                wrong += hits
        result.counters["wrong_destination"] += wrong

        if state == "COMPLETED":
            result.counters["transfers_completed"] += 1
        else:
            result.counters["transfers_failed"] += 1
            if state is None:
                # STATUS가 terminal에 이르지 못함 — terminal 미확정(operational).
                result.non_terminal_transfers += 1
                result.code("TERMINAL_TRANSFER_UNCONFIRMED")
            else:
                result.code("TRANSFER_%s" % state)
        if received is None:
            result.missing_data_received += 1
            result.code("DATA_RECEIVED_MISSING")
        if wrong:
            result.code("DATA_RECEIVED_WRONG_DESTINATION")

        record = {
            "step": step,
            "scenario_id": result.scenario_id,
            "payload_format": payload_format,
            "payload_len": len(app_payload),
            "payload_sha256": sha,
            "source": MMSI_BY_ENDPOINT[sender_ep],
            "source_station": STATION_BY_ENDPOINT[sender_ep],
            "destination": MMSI_BY_ENDPOINT[receiver_ep],
            "destination_station": dest_station,
            "transfer_id": transfer_id,
            "submit_outcome": submit_body.get("call_outcome"),
            "status_result": state,
            "final_transfer_state": state,
            "wrong_destination": wrong,
            "received": None,
        }
        received_valid = False
        checks = None
        if received is not None:
            # 각 DATA_RECEIVED의 PASS 조건: format·original_source·
            # original_destination·SHA·길이·원문 byte 전부 일치해야 한다.
            checks = {
                "payload_format": received.get("payload_format") == payload_format,
                "original_source": (
                    received.get("original_source")
                    == STATION_BY_ENDPOINT[sender_ep]
                ),
                "original_destination": (
                    received.get("original_destination") == dest_station
                ),
                "payload_sha256": received.get("payload_sha256") == sha,
                "payload_len": received.get("payload_len") == len(app_payload),
                "byte_exact": self._received_payload(received) == app_payload,
            }
            received_valid = all(checks.values())
            if not received_valid:
                result.code("DATA_RECEIVED_MISMATCH")
            record["received"] = {
                "payload_sha256": received.get("payload_sha256"),
                "payload_len": received.get("payload_len"),
                "payload_format": received.get("payload_format"),
                "original_source": received.get("original_source"),
                "original_destination": received.get("original_destination"),
                "received_at_ns": received.get("received_at_ns"),
                "t_mono": received.get("t_mono"),
                "byte_exact": checks["byte_exact"],
                "checks": checks,
                "valid": received_valid,
            }
        result.transfer(record)
        return {**result_direction,
                "transfer_id": transfer_id, "transfer_state": state,
                "received": received, "received_valid": received_valid,
                "received_checks": checks}

    def _received_payload(self, received: dict) -> bytes:
        return base64.b64decode((received.get("payload_base64") or "").encode("ascii"))

    def _source_mmsi(self, received: dict, *, expect_endpoint: str) -> int:
        """DATA_RECEIVED의 original_source(station)를 응용 MMSI로 번역·검증한다."""
        station = received.get("original_source")
        mmsi = MMSI_BY_STATION.get(station)
        if mmsi is None or station != STATION_BY_ENDPOINT[expect_endpoint]:
            raise ScenarioError(
                f"original_source 불일치: {station!r} "
                f"(기대 {expect_endpoint}={STATION_BY_ENDPOINT[expect_endpoint]})")
        return mmsi

    # ---- readiness Link 17 양방향 probe (readiness 전용 내부 workload) --------------

    def run_readiness_link17_probe(self) -> MassRocResult:
        """readiness 전용 고정 vector probe (operational_readiness_and_bringup_spec §6.2).

        `apps.standalone.readiness_probe.PROBE_VECTOR`의 두 transfer(ROC→MASS-A command 39 B,
        MASS-A→ROC ack 3 B, 둘 다 ack_required)를 각 1회 제출하고 방향별 payload digest 일치와
        protocol ACK(transfer COMPLETED)를 확인한다. 일반 scenario가 아니며(`not_a_scenario`),
        application agent 상태를 만들지 않는다. 횟수·payload·timeout은 vector/limits로 고정된다."""
        from apps.standalone import readiness_probe

        result = MassRocResult(readiness_probe.PROBE_SCENARIO_ID)
        problems = readiness_probe.verify_vector()
        if problems:
            result.status = "FAIL"
            result.reason = "probe vector self-check failed: " + "; ".join(problems)
            result.code(CODE_SCENARIO_ASSERTION_FAILED)
            return result
        try:
            for entry in readiness_probe.PROBE_VECTOR:
                delivered = self._deliver_command(
                    result, step=entry["step"], sender_ep=entry["sender"],
                    receiver_ep=entry["receiver"], payload_format=entry["payload_format"],
                    app_payload=readiness_probe.payload_bytes(entry),
                    ack_required=bool(entry["ack_required"]),
                )
                ok = (delivered["transfer_state"] == "COMPLETED"
                      and delivered["received_valid"])
                result.step(entry["step"] + "-ack-and-digest", ok,
                            transfer_id=delivered["transfer_id"],
                            state=delivered["transfer_state"],
                            received_checks=delivered["received_checks"])
                if delivered["received"] is None:
                    raise ScenarioError("%s: DATA_RECEIVED not observed" % entry["step"])
            mass_b_zero = all(self._received_count("MASS-B", sha) == 0
                              for sha in result.submitted_shas)
            result.step("probe-mass-b-clean", mass_b_zero)
            passed = (all(s["status"] == "PASS" for s in result.steps)
                      and result.counters["wrong_destination"] == 0
                      and result.counters["transfers_completed"] == len(readiness_probe.PROBE_VECTOR))
            result.status = "PASS" if passed else "FAIL"
        except ScenarioError as exc:
            result.status = "FAIL"
            result.reason = str(exc)
        return result

    # ---- SC-VDE-005 노선 계획 교환 ----------------------------------------

    def run_sc_vde_005(self, *, now: float | None = None,
                       agents: tuple | None = None) -> MassRocResult:
        """SC-VDE-005 노선 계획 교환.

        `agents=(roc, mass)`를 주면 그 행위자로 실행한다 — SC-VDE-006이
        사전 조건으로 이 시나리오를 돌릴 때 상태(교환된 노선)가 본시험으로
        이어지게 하기 위한 것이다.
        """
        result = MassRocResult("SC-VDE-005")
        now = self._now() if now is None else now
        roc, mass = agents if agents is not None else _default_agents()
        try:
            # ROC: 실제 issue_route — waypoint 2개 이상·turn radius·SOG·leg geometry.
            waypoints = [
                route.waypoint_from_degrees(
                    129.076, 35.102, turn_radius_nm=0.5, planned_sog_knots=12.5,
                    leg_geometry=route.LEG_GEOMETRY_LEXODROME),
                route.waypoint_from_degrees(
                    129.333, 35.208, turn_radius_nm=1.2, planned_sog_knots=8.0,
                    leg_geometry=route.LEG_GEOMETRY_ORTHODROME),
                route.waypoint_from_degrees(129.500, 35.300),
            ]
            command = roc.issue_route(config.MASS_MMSI, waypoints, now=now,
                                      route_type=route.ROUTE_TYPE_MANDATORY)
            original = codec.decode(command.payload)
            linkage = original.linkage_id
            app_command, _mid = strip_envelope(command.payload)

            delivered = self._deliver_command(
                result, step="005-route-command", sender_ep="ROC",
                receiver_ep="MASS-A",
                payload_format=bridge.PAYLOAD_FORMAT_ROUTE_CONTROL_COMMAND,
                app_payload=app_command, ack_required=True,
            )
            command_ok = (delivered["transfer_state"] == "COMPLETED"
                          and delivered["received_valid"])
            received = delivered["received"]
            result.step("005-command-transfer", command_ok,
                        transfer_id=delivered["transfer_id"],
                        state=delivered["transfer_state"],
                        received_checks=delivered["received_checks"])
            if received is None:
                raise ScenarioError("MASS-A가 노선 명령 DATA_RECEIVED를 받지 못함")

            # MASS: 실제 receive → 상태 반영 확인.
            envelope_payload = add_envelope(
                self._received_payload(received),
                bridge.message_id_for_payload_format(received["payload_format"]),
            )
            command_source = self._source_mmsi(received, expect_endpoint="ROC")
            ack_outbounds = mass.receive(envelope_payload, command_source)
            route_applied = (
                mass.has_route
                and mass.route_linkage_id == linkage
                and mass.remaining_waypoints == 3
                and mass.active_waypoint is not None
                and abs(mass.active_waypoint.planned_sog_knots - 12.5) < 1e-6
                and abs(mass.state.sog - 12.5) < 1e-6
            )
            result.step("005-route-applied", route_applied,
                        linkage_id=linkage,
                        remaining_waypoints=mass.remaining_waypoints,
                        sog=mass.state.sog)
            if not ack_outbounds:
                raise ScenarioError("MASS가 ACK Outbound를 만들지 않음")

            # MASS→ROC: 실제 ACK를 동적 제출.
            ack_out = ack_outbounds[0]
            app_ack, _mid = strip_envelope(ack_out.payload)
            ack_delivered = self._deliver_command(
                result, step="005-ack", sender_ep="MASS-A", receiver_ep="ROC",
                payload_format=bridge.PAYLOAD_FORMAT_ROUTE_CONTROL_ACK,
                app_payload=app_ack, ack_required=False,
            )
            ack_ok = (ack_delivered["transfer_state"] == "COMPLETED"
                      and ack_delivered["received_valid"])
            ack_received = ack_delivered["received"]
            result.step("005-ack-transfer", ack_ok,
                        transfer_id=ack_delivered["transfer_id"],
                        state=ack_delivered["transfer_state"],
                        received_checks=ack_delivered["received_checks"])
            if ack_received is None:
                raise ScenarioError("ROC가 ACK DATA_RECEIVED를 받지 못함")

            # ROC: 실제 receive → 원 PendingCommand answered/acknowledged.
            ack_envelope = add_envelope(
                self._received_payload(ack_received),
                bridge.message_id_for_payload_format(ack_received["payload_format"]),
            )
            ack_source = self._source_mmsi(ack_received, expect_endpoint="MASS-A")
            roc.receive(ack_envelope, ack_source)
            pending = roc.commands.get(linkage)
            answered = (
                pending is not None and pending.answered
                and pending.status == ack.STATUS_ACKNOWLEDGED
                and pending.destination_id == config.MASS_MMSI
                and roc.mismatched_ack_count == 0
            )
            result.counters["mismatched_ack"] = roc.mismatched_ack_count
            source_match = ack_received.get("original_source") == \
                STATION_BY_ENDPOINT["MASS-A"]
            result.step("005-ack-correlated", answered and source_match,
                        linkage_id=linkage,
                        ack_status=None if pending is None else pending.status)

            # MASS-B 오수신 0 — 이 시나리오가 제출한 모든 payload 대상.
            mass_b_zero = all(
                self._received_count("MASS-B", sha) == 0
                for sha in result.submitted_shas
            )
            result.step("005-mass-b-clean", mass_b_zero)

            passed = all(s["status"] == "PASS" for s in result.steps) \
                and result.counters["wrong_destination"] == 0
            result.status = "PASS" if passed else "FAIL"
        except ScenarioError as exc:
            result.status = "FAIL"
            result.reason = str(exc)
        return result

    # ---- SC-VDE-006 원격 조종 (SC-VDE-005 선행) ---------------------------

    def _command_round_trip(self, result: MassRocResult, *, prefix: str,
                            roc, mass, outbound, now: float) -> None:
        """ROC 명령 1건: 전송→MASS 수신·반영→ACK 역송신→ROC 상관.

        step 이름: `{prefix}-transfer`·`{prefix}-ack-transfer`·
        `{prefix}-ack-correlated`. 상태 반영 판정은 호출측이 별도 step으로 한다.
        반환 대신 result에 기록하고, MASS가 만든 ACK 상관까지 마친다.
        """
        original = codec.decode(outbound.payload)
        linkage = original.linkage_id
        app_command, _mid = strip_envelope(outbound.payload)

        delivered = self._deliver_command(
            result, step=f"{prefix}-command", sender_ep="ROC",
            receiver_ep="MASS-A",
            payload_format=bridge.PAYLOAD_FORMAT_ROUTE_CONTROL_COMMAND,
            app_payload=app_command, ack_required=True,
        )
        result.step(f"{prefix}-transfer",
                    delivered["transfer_state"] == "COMPLETED"
                    and delivered["received_valid"],
                    transfer_id=delivered["transfer_id"],
                    state=delivered["transfer_state"],
                    received_checks=delivered["received_checks"])
        received = delivered["received"]
        if received is None:
            raise ScenarioError(f"MASS-A가 {prefix} 명령 DATA_RECEIVED를 받지 못함")

        envelope_payload = add_envelope(
            self._received_payload(received),
            bridge.message_id_for_payload_format(received["payload_format"]),
        )
        command_source = self._source_mmsi(received, expect_endpoint="ROC")
        ack_outbounds = mass.receive(envelope_payload, command_source)
        if not ack_outbounds:
            raise ScenarioError(f"MASS가 {prefix} ACK를 만들지 않음")

        app_ack, _mid = strip_envelope(ack_outbounds[0].payload)
        try:
            ack_delivered = self._deliver_command(
                result, step=f"{prefix}-ack", sender_ep="MASS-A",
                receiver_ep="ROC",
                payload_format=bridge.PAYLOAD_FORMAT_ROUTE_CONTROL_ACK,
                app_payload=app_ack, ack_required=False,
            )
        except ScenarioError as error:
            # ACK SUBMIT이 거부되면 그 사실을 **실패 step으로** 남기고 다시
            # 올린다. step이 사라지면 상위 owner가 예상된 거부를 원문으로 볼 수
            # 없다. 성공 경로와 판정 의미는 바뀌지 않는다 — 이 step은 FAIL이고
            # 전체 결과도 FAIL이다.
            result.step(f"{prefix}-ack-transfer", False,
                        **_submit_rejection_details(error))
            raise
        result.step(f"{prefix}-ack-transfer",
                    ack_delivered["transfer_state"] == "COMPLETED"
                    and ack_delivered["received_valid"],
                    sender_ep=ack_delivered["sender_ep"],
                    receiver_ep=ack_delivered["receiver_ep"],
                    trace_step=ack_delivered["trace_step"],
                    submitted_at_monotonic_ns=ack_delivered[
                        "submitted_at_monotonic_ns"],
                    terminal_at_monotonic_ns=ack_delivered[
                        "terminal_at_monotonic_ns"],
                    transfer_id=ack_delivered["transfer_id"],
                    state=ack_delivered["transfer_state"],
                    received_checks=ack_delivered["received_checks"])
        ack_received = ack_delivered["received"]
        if ack_received is None:
            raise ScenarioError(f"ROC가 {prefix} ACK DATA_RECEIVED를 받지 못함")

        ack_envelope = add_envelope(
            self._received_payload(ack_received),
            bridge.message_id_for_payload_format(ack_received["payload_format"]),
        )
        ack_source = self._source_mmsi(ack_received, expect_endpoint="MASS-A")
        roc.receive(ack_envelope, ack_source)
        pending = roc.commands.get(linkage)
        result.step(f"{prefix}-ack-correlated",
                    pending is not None and pending.answered
                    and pending.status == ack.STATUS_ACKNOWLEDGED
                    and roc.mismatched_ack_count == 0,
                    linkage_id=linkage,
                    ack_status=None if pending is None else pending.status)
        result.counters["mismatched_ack"] = roc.mismatched_ack_count

    def run_sc_vde_006(self, *, now: float | None = None,
                       standalone: bool = True,
                       agents: tuple | None = None,
                       precondition: MassRocResult | None = None) -> dict:
        """SC-VDE-006 본시험. 단독 실행이면 SC-VDE-005 사전 조건을 먼저 돌린다.

        사전 조건 005와 본시험은 **같은 행위자 쌍**을 쓴다 — 005가 교환한
        노선 상태 위에서 원격 조종이 시작돼야 하며, 그 연속성은
        `006-precondition-state` step이 실제 상태로 검증한다.

        `precondition`에 이미 실행한 005 결과를 주면(반드시 같은 `agents`
        쌍으로 실행한 것) 사전 조건을 다시 돌리지 않고 그 결과를 쓴다 —
        Type 0 owner가 불필요한 RF command/ACK 왕복 한 세트를 아끼는 경로다.

        조종은 두 단계로 시험한다 (fallback은 SOG를 덮어쓰므로 분리):
        ① heading setpoint + waypoint 계획 SOG, ② Anchoring fallback.
        각각 상태 반영과 ACK 상관을 별도 step으로 판정한다.

        반환: {"precondition": <005 result dict or None>,
               "precondition_reused": <재사용 여부>,
               "result": <006 result dict>}.
        """
        now = self._now() if now is None else now
        if agents is not None:
            roc, mass = agents
        else:
            roc, mass = _default_agents()

        reused = precondition is not None
        pre = precondition
        if pre is None and standalone:
            # 사전 조건 005를 **같은 agent 쌍**으로 실행 — 상태가 이어진다.
            pre = self.run_sc_vde_005(now=now, agents=(roc, mass))
        precondition_dict = pre.to_dict() if pre is not None else None
        if pre is not None and pre.status != "PASS":
            result = MassRocResult("SC-VDE-006")
            result.status = "FAIL"
            result.reason = "SC-VDE-005 사전 조건 실패"
            return {"precondition": precondition_dict,
                    "precondition_reused": reused,
                    "result": result.to_dict()}

        result = MassRocResult("SC-VDE-006")
        try:
            # 사전 조건 완료 **상태** 검증 — 기록이 아니라 MASS의 실제 상태로.
            precondition_linkage = mass.route_linkage_id
            result.step(
                "006-precondition-state",
                mass.has_route
                and precondition_linkage != route.LINKAGE_ID_NOT_AVAILABLE,
                route_linkage_id=precondition_linkage,
                remaining_waypoints=mass.remaining_waypoints,
                sog=mass.state.sog,
            )

            # ① heading setpoint + 계획 SOG (fallback 없음 — SOG 반영을 본다).
            steering = roc.issue_route(
                config.MASS_MMSI,
                [
                    route.waypoint_from_degrees(129.05, 35.10, planned_sog_knots=6.0),
                    route.waypoint_from_degrees(129.10, 35.133, planned_sog_knots=4.0),
                ],
                now=now,
                route_type=route.ROUTE_TYPE_RECOMMENDED,
                heading_setpoint=92.5,
                fallback_state=route.FALLBACK_NONE,
            )
            app_steering, _mid = strip_envelope(steering.payload)
            self._command_round_trip(result, prefix="006-steering",
                                     roc=roc, mass=mass, outbound=steering,
                                     now=now)
            result.step("006-control-applied",
                        mass.heading_setpoint_degrees == 92.5
                        and abs(mass.state.sog - 6.0) < 1e-6
                        and mass.state.autonomy_mode == route_autonomy_rc()
                        and mass.fallback_state == route.FALLBACK_NONE,
                        heading=mass.heading_setpoint_degrees,
                        sog=mass.state.sog,
                        autonomy_mode=mass.state.autonomy_mode,
                        fallback=mass.fallback_name)

            # 멱등: 동일 조종 명령을 실제 Service로 재전송 → 재적용 없이 ACK만.
            before_duplicate = mass.duplicate_count
            waypoint_index_before = mass._waypoint_index
            resend = self._deliver_command(
                result, step="006-control-resend", sender_ep="ROC",
                receiver_ep="MASS-A",
                payload_format=bridge.PAYLOAD_FORMAT_ROUTE_CONTROL_COMMAND,
                app_payload=app_steering, ack_required=True,
            )
            if resend["received"] is None:
                raise ScenarioError("MASS-A가 재전송 명령 DATA_RECEIVED를 받지 못함")
            resend_envelope = add_envelope(
                self._received_payload(resend["received"]),
                bridge.message_id_for_payload_format(
                    resend["received"]["payload_format"]),
            )
            dup_outbounds = mass.receive(
                resend_envelope,
                self._source_mmsi(resend["received"], expect_endpoint="ROC"),
            )
            idempotent = (
                resend["transfer_state"] == "COMPLETED"
                and resend["received_valid"]
                and mass.duplicate_count == before_duplicate + 1
                and mass._waypoint_index == waypoint_index_before
                and bool(dup_outbounds)
            )
            result.step("006-idempotent-resend", idempotent,
                        duplicate_count=mass.duplicate_count,
                        resend_transfer_id=resend["transfer_id"],
                        resend_state=resend["transfer_state"])

            # ② fallback 지시 — 별도 명령으로 실제 반영(정지)까지 본다.
            fallback_command = roc.issue_route(
                config.MASS_MMSI, [], now=now,
                route_type=route.ROUTE_TYPE_RECOMMENDED,
                fallback_state=route.FALLBACK_ANCHORING,
            )
            self._command_round_trip(result, prefix="006-fallback",
                                     roc=roc, mass=mass,
                                     outbound=fallback_command, now=now)
            result.step("006-fallback-applied",
                        mass.fallback_name == "Anchoring"
                        and mass.fallback_state == route.FALLBACK_ANCHORING
                        and mass.state.sog == 0.0
                        and mass.state.autonomy_mode == route_autonomy_rc(),
                        fallback=mass.fallback_name,
                        sog=mass.state.sog,
                        autonomy_mode=mass.state.autonomy_mode)

            # MASS-B 오수신 0 — 이 시나리오가 제출한 모든 payload 대상.
            mass_b_zero = all(
                self._received_count("MASS-B", sha) == 0
                for sha in result.submitted_shas
            )
            result.step("006-mass-b-clean", mass_b_zero)

            passed = all(s["status"] == "PASS" for s in result.steps) \
                and result.counters["wrong_destination"] == 0
            result.status = "PASS" if passed else "FAIL"
        except ScenarioError as exc:
            result.status = "FAIL"
            result.reason = str(exc)
        return {"precondition": precondition_dict,
                "precondition_reused": reused,
                "result": result.to_dict()}

    # ---- SC-VDE-001 X.509 인증서 (정상/위조) ------------------------------

    def run_sc_vde_001(self, *, certificate_case: str = "normal",
                       now: float | None = None) -> MassRocResult:
        """정상 또는 위조 인증서 한 case를 돌린다.

        정상: 검증 통과 후 TrustStore 저장, 재수신 시 중복 저장 없음.
        위조: 구조 유지·서명만 변조 — transfer는 COMPLETED 가능하나 MASS가
        ``bad-signature``로 거부하고 TrustStore 불변.
        """
        result = MassRocResult(f"SC-VDE-001[{certificate_case}]")
        now = self._now() if now is None else now
        day = 86_400.0
        try:
            if not cert.is_standard_backend():
                # 실제 ECDSA P-256 backend를 요구한다 (지시서 §7).
                raise ScenarioError(
                    "SC-VDE-001은 표준 ECDSA P-256 backend가 필요하다 "
                    "(cryptography 미설치 — 대체 HMAC backend는 보안 판정 불가)")

            # ROC: CA와 vessel 인증서 생성. CA trust anchor는 실행 동안만 메모리 보유.
            ca_key, ca_public = cert.generate_key_pair()
            ca_der = cert.build_certificate(
                subject="ROC-CA", issuer="ROC-CA",
                subject_public_key=ca_public, issuer_private_key=ca_key,
                serial_number=1, not_before=now - day, not_after=now + 365 * day,
                roc_id="ROC-01", is_ca=True)
            _, vessel_public = cert.generate_key_pair()
            vessel_der = cert.build_certificate(
                subject=f"MASS-{STATION_BY_ENDPOINT['MASS-A']}", issuer="ROC-CA",
                subject_public_key=vessel_public, issuer_private_key=ca_key,
                serial_number=2, not_before=now - day, not_after=now + 30 * day,
                mass_id="MASS-01", roc_id="ROC-01",
                mmsi=str(STATION_BY_ENDPOINT["MASS-A"]), imo="9074729")

            if certificate_case == "forged":
                forged = bytearray(vessel_der)
                forged[-1] ^= 0x01              # 구조 유지, 서명만 변조.
                vessel_der = bytes(forged)

            outbound = roc_issue_certificate_report(
                vessel_der, mass_id=STATION_BY_ENDPOINT["MASS-A"])
            report_body = outbound.payload    # cert_flow 계약 — envelope 없음.
            # payload 길이는 실행마다 기록(고정값 판정 금지, 지시서 §7).
            result.step("001-report-built", True,
                        payload_len=len(report_body),
                        certificate_case=certificate_case)

            delivered = self._deliver_command(
                result, step="001-certificate", sender_ep="ROC",
                receiver_ep="MASS-A",
                payload_format=bridge.PAYLOAD_FORMAT_CERTIFICATE_REPORT,
                app_payload=report_body, ack_required=True,
            )
            result.step("001-transfer",
                        delivered["transfer_state"] == "COMPLETED"
                        and delivered["received_valid"],
                        transfer_id=delivered["transfer_id"],
                        state=delivered["transfer_state"],
                        received_checks=delivered["received_checks"])
            received = delivered["received"]
            if received is None:
                raise ScenarioError("MASS-A가 인증서 DATA_RECEIVED를 받지 못함")

            # MASS: 실제 검증 — 정상은 저장, 재수신 멱등; 위조는 거부·불변.
            received_body = self._received_payload(received)
            trust = TrustStore()
            outcomes = mass_receive_certificate_report(received_body, trust, ca_der, now)
            first = outcomes[0] if outcomes else (None, False, "no-entry")
            again = mass_receive_certificate_report(received_body, trust, ca_der, now)

            if certificate_case == "forged":
                security_ok = (
                    first[1] is False and first[2] == "bad-signature"
                    and len(trust) == 0
                )
                result.step("001-forged-rejected", security_ok,
                            reason=first[2], trust_store_size=len(trust))
                result.step("001-not-stored", len(trust) == 0,
                            trust_store_size=len(trust))
            else:
                stored_ok = first[1] is True and first[2] == "ok" and len(trust) == 1
                result.step("001-verified-stored", stored_ok,
                            reason=first[2], trust_store_size=len(trust))
                # 재수신 멱등 — 저장소 크기 불변.
                result.step("001-idempotent-store", len(trust) == 1,
                            trust_store_size_after_resend=len(trust))
                # again은 통과했으나 크기 불변임을 함께 본다.
                result.step("001-resend-ok",
                            bool(again) and again[0][1] is True,
                            trust_store_size=len(trust))

            # MASS-B 오수신 0 — 이 시나리오가 제출한 모든 payload 대상.
            mass_b_zero = all(
                self._received_count("MASS-B", sha) == 0
                for sha in result.submitted_shas
            )
            result.step("001-mass-b-clean", mass_b_zero)

            passed = all(s["status"] == "PASS" for s in result.steps) \
                and result.counters["wrong_destination"] == 0
            result.status = "PASS" if passed else "FAIL"
        except ScenarioError as exc:
            result.status = "FAIL"
            result.reason = str(exc)
        return result


def route_autonomy_rc() -> int:
    from common.messages import position_report as pos
    return pos.AUTONOMY_RC


# --------------------------------------------------------------------------
# event 소스 — launcher event JSONL tail (RR controller와 동일 형식)
# --------------------------------------------------------------------------

def _received(records, endpoint_id, sha):
    return [
        r for r in records[endpoint_id]
        if r.get("event_type") == "DATA_RECEIVED" and r.get("payload_sha256") == sha
    ]


class EventLog:
    """launcher event JSONL tail — public event만 본다 (RR controller와 동일).

    `events_dir`를 주면 그 디렉터리를 직접 읽는다 (persistent session에서는
    event JSONL이 session run-root에 있고 workload child의 run-root와 다르다).

    `start_at_end=True`면 시작 시점의 파일 끝을 baseline으로 잡고 그 이후
    event만 판정한다 — 같은 session에서 앞선 workload가 남긴 stale event가
    이번 workload의 PASS 조건에 섞이지 않게 하는 격리 장치다.
    """

    def __init__(self, run_root: str, *, events_dir: str | None = None,
                 start_at_end: bool = False) -> None:
        self._dir = events_dir or os.path.join(run_root, "evidence",
                                               "service_events")
        self._offsets = {ep: 0 for ep in ENDPOINT_IDS}
        self.records = {ep: [] for ep in ENDPOINT_IDS}
        self.baseline = {ep: 0 for ep in ENDPOINT_IDS}
        if start_at_end:
            for endpoint_id in ENDPOINT_IDS:
                path = os.path.join(self._dir, f"{endpoint_id}.jsonl")
                try:
                    self._offsets[endpoint_id] = os.path.getsize(path)
                except OSError:
                    self._offsets[endpoint_id] = 0
                self.baseline[endpoint_id] = self._offsets[endpoint_id]

    def poll(self) -> None:
        for endpoint_id in ENDPOINT_IDS:
            path = os.path.join(self._dir, f"{endpoint_id}.jsonl")
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    handle.seek(self._offsets[endpoint_id])
                    chunk = handle.read()
                    self._offsets[endpoint_id] = handle.tell()
            except OSError:
                continue
            for line in chunk.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    self.records[endpoint_id].append(json.loads(line))
                except ValueError:
                    continue

    def wait(self, predicate, timeout_s: float):
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.poll()
            found = predicate(self.records)
            if found:
                return found
            time.sleep(0.1)
        return None


# --------------------------------------------------------------------------
# CLI — coordinator가 spawn하는 별도 process
# --------------------------------------------------------------------------

class _AdapterChannel:
    """SeqPacketClient 위의 §16.2 request/response 채널."""

    def __init__(self, client, timeout_s: float = 300.0) -> None:
        from threading import Lock
        self._client = client
        self._timeout_s = timeout_s
        self._request_lock = Lock()
        #: 지금 channel을 쥔 명령 이름(**진단 전용**, 판정에 쓰지 않는다). lock 안에서만
        #: 쓰고 밖에서 읽으므로 한 박자 늦을 수 있으나, 굶주림의 상대가 누구였는지를
        #: 남기는 수단은 이것뿐이다.
        self._in_flight = None

    #: `request_lock_owner_command`에 남길 수 있는 token. 자유 문자열·경로·payload를
    #: 증거에 넣지 않기 위해 **허용 목록**으로 제한한다. 밖의 값은 `OTHER`로 접는다.
    _OWNER_TOKENS = frozenset({
        "tbb_arm_switch", "invoke_service_fixture", "invoke_service_inline",
        "inject_test_fault", "test_status",
    })

    #: 1초 예산을 받는 명령. 장치 경계의 A→B arm 하나뿐이다.
    _SWITCH_COMMANDS = frozenset({"tbb_arm_switch"})

    @classmethod
    def _owner_token(cls, value):
        return value if value in cls._OWNER_TOKENS else (None if value is None else "OTHER")

    def request(self, message: dict, *, timeout: float | None = None) -> dict:
        name = str(message.get("command_name", ""))
        # A→B arm(`tbb_arm_switch`)은 1초, service 명령은 timeout_s(기본 300초)를
        # 받는다. deadline을
        # **획득 전에** 찍으므로 lock 대기도 이 예산에서 나간다 — 300초짜리가 쥐고 있으면
        # 1초짜리는 장치에 닿기 전에 죽는다. 여기서 예산을 바꾸지 않는다(근거가 실 분포다).
        #
        # `timeout`은 호출자가 주는 **per-call** 예산이다(동결 명세 v1.1.2 §6.7의 scenario
        # TBB command 예산). 주지 않으면 위 기존 규칙이 그대로 적용되므로 기존
        # service/arm command의 timeout 의미는 바뀌지 않는다. lock 대기도 이 예산에서
        # 나가는 점은 동일하다 — 별도 deadline protocol field를 만들지 않는다.
        if timeout is not None:
            budget = float(timeout)
        else:
            budget = (min(self._timeout_s, 1.0) if name in self._SWITCH_COMMANDS
                      else self._timeout_s)
        began = time.monotonic()
        deadline = began + budget
        # 8구간 계측: **lock 획득 전** 시각과, 그때 채널을 쥐고 있던 명령. 이 대기는
        # `radio_adapter`의 `lock_wait_ns`(장치 임계 구간)와 **다른 층**이므로 필드를
        # 따로 둔다 — 하나로 합치면 어느 lock이 원인인지 가릴 수 없다.
        enter_ns = time.monotonic_ns()
        owner = self._owner_token(self._in_flight)
        if not self._request_lock.acquire(timeout=budget):
            # 장치에 **닿지도 못한** 실패다. 기다린 시간과 상대를 남기지 않으면 사후에
            # "socket busy"만 남아 굶주림과 장치 무응답을 구분할 수 없다(실물에서 그랬다).
            raise TimeoutError(
                "TEST socket busy: {} waited {} ms behind {}".format(
                    name[:32], int((time.monotonic() - began) * 1000),
                    str(self._in_flight)[:32]))
        try:
            acquired_ns = time.monotonic_ns()
            self._in_flight = name[:32]
            sent_ns = time.monotonic_ns()
            response = self._request_locked(message, deadline)
            # 8구간 계측(진단 전용): 같은 host의 CLOCK_MONOTONIC이라 launcher가 찍은
            # 시각과 직접 뺄셈된다. 판정에 쓰지 않는다.
            body = response.get("body") if isinstance(response, dict) else None
            if isinstance(body, dict):
                timing = body.get("transport_timing")
                if isinstance(timing, dict) and len(timing) < 16:
                    timing["t_request_enter"] = int(enter_ns)
                    timing["t_request_lock_acquired"] = int(acquired_ns)
                    timing["request_lock_wait_ns"] = int(acquired_ns - enter_ns)
                    timing["t_client_send"] = int(sent_ns)
                    timing["t_client_recv"] = int(time.monotonic_ns())
            if isinstance(body, dict) and owner is not None:
                body.setdefault("request_lock_owner_command", owner)
            return response
        finally:
            self._in_flight = None
            self._request_lock.release()

    def _request_locked(self, message, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("TEST socket request budget exhausted")
        if callable(getattr(type(self._client), "send_bounded", None)):
            self._client.send_bounded(message, timeout=remaining)
        else:
            self._client.send(message)  # legacy in-process test transport
        while time.monotonic() < deadline:
            received = self._client.recv(timeout=min(2.0, max(0.001, deadline - time.monotonic())))
            if received is None:
                continue
            if received.get("command_id") == message["command_id"]:
                return received
        raise TimeoutError(f"test adapter response 초과: {message['command_name']}")


def _connect_channels(run_id: str):
    from vdeter.b210_system.control_plane.controller import ScenarioController  # noqa: F401
    from vdeter.b210_system.transport import SeqPacketClient, runtime_socket_root

    root = runtime_socket_root(run_id)
    channels = {}
    for endpoint_id in ENDPOINT_IDS:
        socket_path = os.path.join(root, f"{endpoint_id}.test.sock")
        deadline = time.monotonic() + 120.0
        client = None
        while time.monotonic() < deadline:
            if os.path.exists(socket_path):
                try:
                    client = SeqPacketClient(socket_path)
                    break
                except OSError:
                    pass
            time.sleep(0.5)
        if client is None:
            raise ScenarioError(f"{endpoint_id} test socket 연결 실패")
        channels[endpoint_id] = _AdapterChannel(client)
    return channels


def _write_result(run_root: str, scenario_id: str, payload: dict) -> str:
    out_dir = os.path.join(run_root, "mass-roc-events")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f"{scenario_id.lower().replace('[', '_').replace(']', '')}.json")
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, ensure_ascii=True, sort_keys=True, indent=1)
    return out


def _install_signal_handlers() -> None:
    """SIGTERM을 첫 Ctrl+C와 같은 정상 종료 절차로 바꾼다.

    coordinator는 session shutdown·workload abort에서 이 child를 `process.terminate()`로
    회수하고(`coordinator_main._terminate_process_bounded`) **30초를 기다린다**
    (`CHILD_TERMINATE_TIMEOUT_S`). 그런데 이 프로세스에 처분이 없으면 SIGTERM 기본 동작으로
    즉사해 workload `finally`(endpoint STOP·종결 기록)가 실행되지 않는다.

    실측(case-75, 운영자 취소): child가 `exit_code=-15`로 죽고
    `final-result.json`·`workload-trace.jsonl`이 하나도 남지 않았다. 같은 코드의 정상 종료
    회차(case-76)에는 정상 기록됐다 — 인터럽트 경로만의 누락이다.

    CLI(`apps/standalone/cli.py::_install_signal_handlers`)가 이미 같은 방식을 쓴다. 여기서
    새 정리 로직이나 새 상한을 만들지 않는다 — 기존 `finally`가 유예 안에서 돌게만 한다.
    """

    def to_interrupt(_signum, _frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, to_interrupt)
    except (ValueError, OSError, AttributeError):
        # 주 스레드가 아니거나 플랫폼이 지원하지 않으면 기존 동작 그대로 둔다.
        pass


def main(argv=None) -> int:
    # 인자 해석 전에 설치한다 — 이후 모든 구간이 정리 경로를 타야 한다.
    _install_signal_handlers()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-root", required=True)
    parser.add_argument("--test-plan-sha", required=True)
    parser.add_argument("--fixtures-dir", required=True,
                        help="START/STOP fixture 디렉터리 (RR controller와 공유)")
    # Type 0 공개 ID 다섯은 `TYPE0_MAC_PUBLIC_SCENARIO_IDS`가 단일 출처다 —
    # 여기에 문자열을 다시 적지 않는다. 이 목록이 비어 있던 동안 parent가 보낸
    # 공개 ID가 argparse에서 거부돼 Type 0 workload가 exit 2로 죽었다
    # (실물 run 1, transfers 0).
    parser.add_argument("--scenario-id", required=True,
                        choices=("SC-VDE-001", "SC-VDE-005", "SC-VDE-006",
                                 "none", "READINESS-LINK17-PROBE",
                                 *TBB_PUBLIC_SCENARIO_IDS,
                                 TYPE0_AUTH_SCENARIO_ID,
                                 TYPE0_AUTH_DEFENSE_SCENARIO_ID,
                                 *TYPE0_MAC_PUBLIC_SCENARIO_IDS))
    parser.add_argument("--certificate-case", default="normal",
                        choices=("normal", "forged", "both"))
    parser.add_argument(
        "--workload-id", default=None,
        help="persistent session의 workload child ID (step/scenario namespace 결속)")
    parser.add_argument(
        "--lifecycle",
        choices=("owned", "session", "session-start", "session-stop"),
        default="owned",
        help="owned(기본): 이 프로세스가 endpoint START/STOP을 소유한다. "
             "session: hardware session이 소유하므로 START/STOP을 하지 않는다. "
             "session-start/session-stop: session 소유자를 대신해 endpoint "
             "lifecycle 한 단계만 수행하고 즉시 종료한다 (시나리오 미실행)")
    parser.add_argument(
        "--gate-dir", default=None,
        help="admission_open gate 디렉터리. 기본값은 <run-root>/controller_gate. "
             "session lifecycle 대행은 자기 run-root가 아니라 session run-root의 "
             "gate를 봐야 하므로 반드시 명시한다")
    parser.add_argument(
        "--events-dir", default=None,
        help="session run-root의 service_events 디렉터리 (session lifecycle 전용)")
    parser.add_argument(
        "--diagnostics", action="store_true",
        help="evidence 상세도를 높인다 (터미널 출력량은 늘리지 않는다)")
    arguments = parser.parse_args(argv)
    workload_id = arguments.workload_id or "single"

    from vdeter.b210_system.hw_operations import read_monotonic_raw_ns
    from vdeter.b210_system.control_plane.controller import ScenarioController

    # START/STOP은 기존 access-controlled fixture 경로를 그대로 쓴다 (§16.2).
    fixtures = {}
    for name in sorted(os.listdir(arguments.fixtures_dir)):
        if name.endswith(".json"):
            with open(os.path.join(arguments.fixtures_dir, name), "rb") as handle:
                data = handle.read()
            fixtures[name] = (data, hashlib.sha256(data).hexdigest())

    channels = _connect_channels(arguments.run_id)
    inline_controller = ScenarioController(
        run_id=arguments.run_id,
        resolved_test_plan_sha256=arguments.test_plan_sha,
        adapter_channels=channels,
        host_raw_clock=read_monotonic_raw_ns,
    )
    session_owned = arguments.lifecycle == "session"
    events = EventLog(arguments.run_root, events_dir=arguments.events_dir,
                      start_at_end=session_owned)
    from apps.service_trace import TraceWriter
    trace = TraceWriter(
        os.path.join(arguments.run_root, "workload-trace.jsonl"),
        session_id=arguments.run_id, workload_id=workload_id,
        diagnostics=arguments.diagnostics)
    controller = MassRocScenarioController(controller=inline_controller,
                                           events=events,
                                           status_timeout_s=240.0,
                                           receive_timeout_s=240.0,
                                           workload_id=workload_id,
                                           trace=trace)
    trace.emit("workload_begin", scenario_id=arguments.scenario_id,
               certificate_case=arguments.certificate_case,
               lifecycle=arguments.lifecycle,
               controller_instance=hex(id(controller)),
               event_cursor_start=dict(events.baseline))

    gate_dir = arguments.gate_dir or os.path.join(arguments.run_root,
                                                  "controller_gate")
    os.makedirs(gate_dir, exist_ok=True)

    def invoke_fixture(endpoint_id, operation, relpath, step_id):
        data, sha = fixtures[relpath]
        response = inline_controller.invoke_service_fixture(
            endpoint_id, scenario_id="mass-roc", step_id=step_id,
            service_operation=operation,
            local_fixture_relpath=relpath, local_fixture_sha256=sha,
        )
        body = response.get("body") or {}
        return body.get("call_outcome") == "OK", body

    if arguments.lifecycle in ("session-start", "session-stop"):
        # session 소유자(coordinator) 대행: endpoint lifecycle 한 단계만
        # 수행한다. adapter socket은 이 프로세스에만 있으므로 START/STOP은
        # 반드시 이 경로를 지난다 — coordinator는 barrier만 소유한다.
        rc = _run_session_lifecycle_step(
            arguments.lifecycle, invoke_fixture, gate_dir, trace)
        trace.close()
        return rc

    if session_owned:
        # hardware session이 endpoint lifecycle을 소유한다. 이 child는
        # application workload만 실행하고 START/STOP·admission을 만지지 않는다.
        print(f"[mass-roc-controller] session workload {workload_id} 시작 "
              f"(endpoint lifecycle 미소유)", flush=True)
    else:
        _own_endpoint_lifecycle_start(
            inline_controller, invoke_fixture, gate_dir)

    results: dict = {}
    run_error: str | None = None
    cleanup_errors: list[str] = []
    try:
        results = run_scenarios(controller, arguments.scenario_id,
                                arguments.certificate_case, trace=trace,
                                run_root=arguments.run_root,
                                run_id=arguments.run_id,
                                events_dir=arguments.events_dir)
    except Exception as exc:  # noqa: BLE001 - 원래 예외를 evidence에 보존
        run_error = f"{type(exc).__name__}: {exc}"
        import traceback as _tb
        trace.emit("workload_exception", error=run_error,
                   traceback=_tb.format_exc()[-2000:])
    finally:
        import sys as _sys
        interrupted = _sys.exc_info()[1]
        if not session_owned:
            for endpoint_id in ENDPOINT_IDS:
                try:
                    invoke_fixture(endpoint_id, "STOP", "stop.json",
                                   f"stop-{endpoint_id}")
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"{endpoint_id} STOP 실패: {exc}")
        if interrupted is not None and not isinstance(interrupted, Exception):
            # 운영자 중단의 종결 기록은 **반드시 여기서** 한다.
            #
            # 중단은 `except Exception`에 걸리지 않으므로, 이 `finally`가 끝나는 즉시 try 문
            # **전체 밖으로** 전파된다. 아래 종결 구간은 try 바깥에 있어 도달하지 못한다 —
            # 그것을 try/finally로 감싸는 것으로는 이 경로가 덮이지 않는다.
            run_error = run_error or f"운영자 중단 — {type(interrupted).__name__}(scenario 미완)"
            trace.emit("workload_interrupted", error=type(interrupted).__name__,
                       phase="scenario")
            try:
                _finalize_workload(
                    arguments=arguments, workload_id=workload_id, results=results,
                    run_error=run_error, cleanup_errors=cleanup_errors,
                    events=events, trace=trace,
                    inline_controller=inline_controller, controller=controller)
            except BaseException as final_exc:  # noqa: BLE001 - 중단 사유를 덮지 않는다
                if final_exc is not interrupted:
                    interrupted.add_note(
                        f"workload finalize during interrupt: "
                        f"{type(final_exc).__name__}: {final_exc}")
                try:
                    trace.close()
                except BaseException:  # noqa: BLE001 - 계측 실패가 중단을 바꾸지 않는다
                    pass
            # 중단은 삼키지 않는다 — 이 finally가 끝나면 원형 그대로 전파된다.

    # 정상 경로의 종결. 위 `finally`가 중단 경로를 이미 기록했으므로 여기 오는 것은
    # 중단이 없었던 실행뿐이다(중단은 finally 종료와 함께 전파돼 이 줄에 닿지 않는다).
    #
    # 실측 배경(case-75 / case-77, 운영자 취소): SIGTERM 처분이
    # 없으면 child가 즉사해 final-result.json·workload-trace.jsonl이 남지 않았다
    # (`_install_signal_handlers`). 발신자는 coordinator의 `_terminate_process_bounded`(SIGTERM)다.
    #
    # 아래 감싸기는 **종결 구간 자체가 다시 중단되는** 경우만 담당한다(그 경우에도 trace를
    # 닫아 계측을 남긴다). 새 상한·새 정리 로직은 만들지 않는다.
    interrupted_exit: BaseException | None = None
    try:
        return _finalize_workload(
            arguments=arguments, workload_id=workload_id, results=results,
            run_error=run_error, cleanup_errors=cleanup_errors,
            events=events, trace=trace,
            inline_controller=inline_controller, controller=controller)
    except BaseException as exc:  # noqa: BLE001 - 중단을 덮지 않는다
        if isinstance(exc, Exception):
            raise
        interrupted_exit = exc
        raise
    finally:
        if interrupted_exit is not None:
            # 종결 구간 자체가 다시 중단됐다 — 그 사실을 남기고 원래 중단을 재전파한다.
            try:
                trace.emit("workload_finalize_interrupted",
                           error=type(interrupted_exit).__name__)
                trace.close()
            except BaseException:  # noqa: BLE001 - 계측 실패가 중단을 바꾸지 않는다
                pass


def _finalize_workload(*, arguments, workload_id, results, run_error, cleanup_errors,
                       events, trace, inline_controller, controller) -> int:
    """workload 종결 — evidence 기록·trace flush.

    중단(KeyboardInterrupt/SystemExit) 중에도 호출된다. 실제로 수행되지 않은 결과를
    합성하지 않는다 — 각 값은 실행된 경로가 돌려준 것만 쓴다.
    """

    overall = run_error is None and bool(results)         and all(_result_ok(item) for item in results.values())

    for scenario_id, payload in results.items():
        _write_result(arguments.run_root, scenario_id, payload)
    final = {
        "artifact_type": "STAGE7_MASS_ROC_SCENARIO_RESULT_V1",
        "run_id": arguments.run_id,
        "workload_id": workload_id,
        "lifecycle": arguments.lifecycle,
        "scenario_id": arguments.scenario_id,
        "certificate_case": arguments.certificate_case,
        "status": "PASS" if overall else "FAIL",
        "error": run_error,
        "cleanup_errors": cleanup_errors,
        "event_baseline": getattr(events, "baseline", None),
        "results": results,
        "command_log": inline_controller.command_log,
    }
    _write_result(arguments.run_root, "final-result", final)
    # workload 경계에서 buffer를 비우고, application 객체 폐기를 남긴다.
    events.poll()
    trace.emit("workload_end", status=final["status"],
               error=run_error, cleanup_errors=cleanup_errors,
               event_cursor_end={ep: len(records)
                                 for ep, records in events.records.items()},
               application_objects_released=True)
    trace.close()
    del controller
    print(f"[mass-roc-controller] 종결 {final['status']}", flush=True)
    return 0 if overall else 1


def _run_session_lifecycle_step(lifecycle, invoke_fixture, gate_dir, trace):
    """persistent session의 endpoint START/STOP 한 단계만 수행한다.

    session 모델에서 endpoint lifecycle은 session이 소유하지만, TEST adapter
    socket 연결은 이 controller 프로세스에만 존재한다. coordinator는 barrier를
    소유하고, 실제 service START/STOP 호출은 이 대행 프로세스가 수행한다.
    """
    import threading

    operation = "START" if lifecycle == "session-start" else "STOP"
    trace.emit("session_lifecycle_step_begin", operation=operation)

    if operation == "START":
        # admission이 열리기 전 START는 거절된다 — gate를 먼저 기다린다.
        gate = os.path.join(gate_dir, "admission_open")
        deadline = time.monotonic() + 600.0
        while not os.path.exists(gate):
            if time.monotonic() > deadline:
                print("[mass-roc-controller] admission_open gate 600s 초과",
                      flush=True)
                trace.emit("session_lifecycle_step_end", operation=operation,
                           ok=False, reason="admission_gate_timeout")
                return 1
            time.sleep(0.2)

    outcomes: dict = {}

    def _call(endpoint_id):
        relpath = (f"start-{endpoint_id.lower()}.json" if operation == "START"
                   else "stop.json")
        try:
            ok, body = invoke_fixture(
                endpoint_id, operation, relpath,
                f"{operation.lower()}-{endpoint_id}")
        except Exception as exc:  # noqa: BLE001 - 세 endpoint를 독립 판정
            outcomes[endpoint_id] = (False, {"error": f"{type(exc).__name__}: {exc}"})
            return
        outcomes[endpoint_id] = (ok, body)

    threads = [threading.Thread(target=_call, args=(endpoint,))
               for endpoint in ENDPOINT_IDS]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=300.0)

    ok = all(outcomes.get(endpoint, (False, None))[0] for endpoint in ENDPOINT_IDS)
    trace.emit("session_lifecycle_step_end", operation=operation, ok=ok,
               outcomes={endpoint: bool(value[0])
                         for endpoint, value in outcomes.items()})
    if not ok:
        print(f"[mass-roc-controller] session {operation} 실패: {outcomes}",
              flush=True)
        return 1
    print(f"[mass-roc-controller] session {operation} 3/3 OK", flush=True)
    return 0


def _own_endpoint_lifecycle_start(inline_controller, invoke_fixture, gate_dir):
    """`owned` lifecycle: admission gate 대기 후 세 endpoint START (기존 동작)."""
    import threading

    gate = os.path.join(gate_dir, "admission_open")
    deadline = time.monotonic() + 4_200.0
    while not os.path.exists(gate):
        if time.monotonic() > deadline:
            print("[mass-roc-controller] admission_open gate 4200s 초과", flush=True)
            return 1
        time.sleep(0.2)


    start_results: dict = {}

    def _start(endpoint_id):
        ok, body = invoke_fixture(
            endpoint_id, "START", f"start-{endpoint_id.lower()}.json",
            f"start-{endpoint_id}",
        )
        start_results[endpoint_id] = (ok, body)

    threads = [threading.Thread(target=_start, args=(ep,)) for ep in ENDPOINT_IDS]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=300.0)
    if not all(start_results.get(ep, (False, None))[0] for ep in ENDPOINT_IDS):
        print(f"[mass-roc-controller] START 실패: {start_results}", flush=True)
        return 1
    open(os.path.join(gate_dir, "started_ok"), "w").close()
    print("[mass-roc-controller] start-all PASS", flush=True)
    return 0

def _result_ok(payload: dict) -> bool:
    if "result" in payload:  # 006 형식 (precondition + result)
        pre = payload.get("precondition")
        pre_ok = pre is None or pre.get("status") == "PASS"
        return pre_ok and payload["result"].get("status") == "PASS"
    return payload.get("status") == "PASS"


#: TBB replay 공격 variant의 scenario ID (§5.8.6).
TBB_REPLAY_SCENARIO_ID = "SC-VDE-006-TBB-REPLAY"
#: 같은 replay 경로 위의 방어·기능 프로필 공개 ID (공통 명세 4장·6.1). 프로필은
#: `run.json`의 `scenario_tbb_replay.profile_id`가 정하고 여기서는 분기만 한다.
TBB_REPLAY_DEFENSE_SCENARIO_ID = "SC-VDE-006-TBB-REPLAY-DEFENSE"
TBB_START_TIME_SCENARIO_ID = "SC-VDE-TBB-START-TIME"
#: `run_tbb_replay_scenario`로 가는 세 공개 ID. 프로필 표의 scenario ID와 같아야 한다.
TBB_PUBLIC_SCENARIO_IDS = (
    TBB_REPLAY_SCENARIO_ID,
    TBB_REPLAY_DEFENSE_SCENARIO_ID,
    TBB_START_TIME_SCENARIO_ID,
)
#: 위조 Type 0 MAC signalling 공격 variant (Type 0 명세 v1.7 §5.1). 정상
#: `SC-VDE-006`과 별도 scenario ID·별도 owner·별도 result scope를 쓴다.
#: endpoint 권한·resolved config가 결속하는 단일 family ID (v1.11 §4).
TYPE0_MAC_SCENARIO_ID = "SC-VDE-006-TYPE0-MAC"

#: 다섯 공개 Type 0 scenario ID. 공격 구현은 한 벌이고 ID만 다섯이다 (v1.11 §1).
TYPE0_MAC_PUBLIC_SCENARIO_IDS = (
    "SC-VDE-006-TYPE0-MAC",
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4",
)

#: Type 0 인증 기능 확인 scenario. 순서는 `apps/type0_auth_scenario_controller.py`가 소유한다.
TYPE0_AUTH_SCENARIO_ID = "SC-VDE-TYPE0-AUTH"

#: Type 0 방어 확인 scenario. 공격과 같은 Type 0 transport·session 결속을 쓰고 순서는
#: `apps/type0_auth_defense_scenario_controller.py`가 소유한다. family 접두로 시작하지 않아
#: 공격 ID의 `startswith` 분기에 걸리지 않는다 — 분기는 이 정확한 ID로만 한다.
TYPE0_AUTH_DEFENSE_SCENARIO_ID = "SC-VDE-006-TYPE0-AUTH-DEFENSE"

#: launcher가 scenario event를 쓰는 디렉터리. 새 transport가 아니라 §5.7이 controller의
#: event port로 지정한 append-only JSONL이다.
_TBB_EVENT_DIRNAME = "scenario_tbb"

#: endpoint ready announce 대기 상한. 세 launcher는 workload child보다 먼저 올라오므로
#: 정상 경로에서는 즉시 읽힌다. polling subsystem이 아니라 기존 `_wait_terminal`과 같은
#: 한 자리 bounded 대기다.
_TBB_READY_TIMEOUT_SECONDS = 30.0


def tbb_session_run_root(*, run_root: str, events_dir: str | None) -> str:
    """scenario evidence가 있는 **session** run root.

    workload child의 `--run-root`는 workload 하위 디렉터리이고, launcher는 session run
    root의 `evidence/scenario_tbb/`에 쓴다. coordinator가 이미 넘겨 준
    `--events-dir <session_run_root>/evidence/service_events`의 **두 단계 상위**가 session
    run root다 — 경로 모양(`workloads/…`)을 추측하지 않는다.

    `--events-dir`가 없으면(session lifecycle이 아닌 단독 실행) `run_root`를 그대로 쓴다.
    """

    if not events_dir:
        return run_root
    parent = os.path.dirname(os.path.dirname(os.path.abspath(events_dir)))
    return parent or run_root


class _TbbEventPort:
    """launcher가 쓴 scenario JSONL을 **증분으로** 읽는다.

    파일 offset 하나씩만 기억한다 — 새 queue, 새 cache, 새 observation framework를
    만들지 않는다. `drain()`은 지난 호출 이후 늘어난 줄만 돌려준다.
    """

    def __init__(self, run_root: str) -> None:
        self._directory = os.path.join(run_root, "evidence", _TBB_EVENT_DIRNAME)
        self._offsets: dict = {}
        #: endpoint_id -> announce 기록. 한 endpoint가 두 번 announce하면 마지막을 쓴다.
        self.ready: dict = {}

    def drain(self) -> list:
        from vdeter.b210_system.control_plane.scenario_tbb import (
            is_endpoint_ready_event,
        )

        records: list = []
        try:
            names = sorted(os.listdir(self._directory))
        except OSError:
            return records
        for name in names:
            if not name.endswith(".jsonl"):
                continue
            path = os.path.join(self._directory, name)
            offset = self._offsets.get(name, 0)
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    handle.seek(offset)
                    for line in handle:
                        if not line.endswith("\n"):
                            # 부분 기록된 줄은 다음 drain에서 다시 읽는다.
                            break
                        offset += len(line.encode("utf-8"))
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            record = json.loads(line)
                        except ValueError:
                            continue
                        if is_endpoint_ready_event(record):
                            self.ready[record.get("endpoint_id")] = record
                            continue
                        records.append(record)
            except OSError:
                continue
            self._offsets[name] = offset
        return records


class _TbbWorkload:
    """owner에게 `run_sc_vde_006()` **하나만** 노출한다.

    기존 production `run_sc_vde_006(standalone=True)`를 **정확히 한 번** 부른다. step을
    나누거나 결과를 바꾸지 않는다.

    공격 variant는 `arm_tbb_switch()`를 부르지 않는다 (§5.6.2: 이 profile에서는 A→B arm
    seam이 주입되지도 않는다). 정상 `SC-VDE-006` 경로의 `arm_tbb_switch` 동작은 그대로 둔다.
    """

    def __init__(self, controller: MassRocScenarioController, trace) -> None:
        self._controller = controller
        self._trace = trace
        self.invocations = 0

    def run_sc_vde_006(self) -> dict:
        self.invocations += 1
        return self._controller.run_sc_vde_006(standalone=True)


def _tbb_await_ready(port: _TbbEventPort, trace) -> dict:
    """세 endpoint의 announce를 bounded하게 기다린다. 추측하지 않는다."""
    from vdeter.b210_system.control_plane.scenario_tbb import (
        validate_endpoint_ready,
    )

    deadline = time.monotonic() + _TBB_READY_TIMEOUT_SECONDS
    expected = ("ROC", "MASS-A", "MASS-B")
    while True:
        port.drain()
        if all(name in port.ready for name in expected):
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(
                "endpoint scenario ready announce 미도착: "
                f"observed={sorted(port.ready)} expected={list(expected)}")
        time.sleep(0.2)
    return {name: validate_endpoint_ready(port.ready[name]) for name in expected}


#: child가 자기 `--run-root`에서 읽는 repeat trial 입력 (§8.3). acceptance도
#: ledger도 아니고, 이 workload 하나에만 적용되는 immutable 입력이다.
REPEAT_CONTEXT_NAME = "repeat-context.json"
REPEAT_CONTEXT_ARTIFACT = "VDETER_REPEAT_TRIAL_CONTEXT_V1"


def read_repeat_context(child_run_root: str, *, run_id: str, workload_id: str,
                        scenario_id: str) -> dict | None:
    """repeat trial 입력을 읽고 **exact 검증**한다. 없으면 `None`(기존 경로).

    ID 문자열 패턴으로 repeat 여부를 추측하지 않는다. 파일이 있으면 session·
    workload·scenario가 모두 일치해야 하고, 하나라도 어긋나면 endpoint command
    전에 거부한다. env var나 process-global 상태를 쓰지 않는다.
    """

    path = os.path.join(child_run_root, REPEAT_CONTEXT_NAME)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            context = json.load(handle)
    except (OSError, ValueError) as error:
        raise RuntimeError(
            "REPEAT_CONTEXT_UNREADABLE: %s (%s)"
            % (path, type(error).__name__))
    if not isinstance(context, dict):
        raise RuntimeError("REPEAT_CONTEXT_INVALID: 객체가 아니다")
    if context.get("artifact_type") != REPEAT_CONTEXT_ARTIFACT:
        raise RuntimeError("REPEAT_CONTEXT_INVALID: artifact_type=%r"
                           % context.get("artifact_type"))
    expected = {"session_run_id": run_id, "workload_id": workload_id,
                "scenario_id": scenario_id}
    for name, want in expected.items():
        if context.get(name) != want:
            raise RuntimeError(
                "REPEAT_CONTEXT_MISMATCH: %s=%r (기대 %r)"
                % (name, context.get(name), want))
    trial_id = context.get("trial_id")
    if not isinstance(trial_id, str) or not trial_id:
        raise RuntimeError("REPEAT_CONTEXT_INVALID: trial_id 없음")
    ordinal = context.get("trial_ordinal")
    total = context.get("trial_total")
    for name, value in (("trial_ordinal", ordinal), ("trial_total", total)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise RuntimeError("REPEAT_CONTEXT_INVALID: %s=%r" % (name, value))
    if ordinal > total:
        raise RuntimeError("REPEAT_CONTEXT_INVALID: ordinal %d > total %d"
                           % (ordinal, total))
    if not isinstance(context.get("has_next_trial"), bool):
        raise RuntimeError("REPEAT_CONTEXT_INVALID: has_next_trial 없음")
    if context["has_next_trial"] != (ordinal < total):
        raise RuntimeError(
            "REPEAT_CONTEXT_INVALID: has_next_trial=%r가 %d/%d와 어긋난다"
            % (context["has_next_trial"], ordinal, total))
    if ordinal > 1:
        previous_trial_id = context.get("previous_trial_id")
        if not isinstance(previous_trial_id, str) or not previous_trial_id:
            raise RuntimeError(
                "REPEAT_CONTEXT_INVALID: previous_trial_id 없음")
        if context.get("previous_isolation_status") != "PASS":
            raise RuntimeError(
                "REPEAT_CONTEXT_INVALID: previous isolation이 PASS가 아니다")
        # baseline(접미사 없는 family ID)은 정책을 적용하지 않으므로 적용
        # generation이 없다. 반대로 값이 있으면 Type 0이 샌 것이라 거부한다.
        previous_generation = context.get("previous_policy_generation")
        if str(scenario_id) == TYPE0_MAC_SCENARIO_ID:
            if previous_generation is not None:
                raise RuntimeError(
                    "REPEAT_CONTEXT_INVALID: baseline인데 "
                    "previous_policy_generation=%r" % (previous_generation,))
        elif str(scenario_id).startswith(TYPE0_MAC_SCENARIO_ID):
            if not isinstance(previous_generation, int) or \
                    isinstance(previous_generation, bool):
                raise RuntimeError(
                    "REPEAT_CONTEXT_INVALID: previous_policy_generation=%r"
                    % (previous_generation,))
    return dict(context)


def _type0_invocation_from_metadata(session_run_root: str) -> dict | None:
    """run metadata에서 Type 0 공개 실행 계약 결속을 읽는다 (v1.7 §6.2).

    `run_cmd`가 CLI 검증을 마친 뒤 쓴 값이다. endpoint 응답이나 추측으로 만들지
    않는다 — 없으면 `None`을 돌려주고 호출자가 mutation 전에 멈춘다.
    """
    path = os.path.join(session_run_root, "run.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            run_metadata = json.load(handle)
    except (OSError, ValueError):
        return None
    invocation = run_metadata.get("scenario_type0_mac")
    return dict(invocation) if isinstance(invocation, dict) else None


def _tbb_run_profile(session_run_root: str, scenario_id: str):
    """이 run의 실행 프로필 행을 run metadata에서 읽는다 (공통 명세 6.2).

    `run_cmd`가 preparation 때 `scenario_tbb_replay.profile_id`로 기록한 값이며
    resolved config와 config-set digest가 결속하는 값과 같다. 요청 `scenario_id`가 그
    행의 scenario ID와 다르면 mutation 전에 멈춘다.
    """
    from vdeter.b210_system.scenarios import tbb_replay_profile as profile

    path = os.path.join(session_run_root, "run.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            run_metadata = json.load(handle)
    except (OSError, ValueError) as error:
        raise RuntimeError(
            f"TBB_PROFILE_UNAVAILABLE: run metadata를 읽을 수 없다 ({path})"
        ) from error
    scenario = run_metadata.get("scenario_tbb_replay")
    profile_id = scenario.get("profile_id") if isinstance(scenario, dict) else None
    try:
        row = profile.profile_by_id(profile_id)
    except profile.ScenarioProfileError as error:
        raise RuntimeError(
            "TBB_PROFILE_UNAVAILABLE: run metadata의 profile_id가 프로필 표에 없다 "
            f"({profile_id!r})") from error
    if row.scenario_id != scenario_id:
        raise RuntimeError(
            "TBB_PROFILE_MISMATCH: 요청 scenario_id %r가 run 프로필 %r의 scenario ID "
            "%r와 다르다" % (scenario_id, row.profile_id, row.scenario_id))
    return row


def _tbb_trusted_config_set(session_run_root: str) -> dict:
    """preparation이 만든 **trusted expected** config-set을 run metadata에서 읽는다.

    endpoint가 echo한 값을 증거로 쓰지 않는다. 값이 없으면 mutation 전에 멈춘다 —
    검증 없이 진행하는 경로를 두지 않는다.
    """
    path = os.path.join(session_run_root, "run.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            run_metadata = json.load(handle)
    except (OSError, ValueError) as error:
        raise RuntimeError(
            f"CONFIG_SET_UNAVAILABLE: run metadata를 읽을 수 없다 ({path})"
        ) from error
    scenario = (run_metadata.get("scenario_tbb_replay") or {})
    config_set = scenario.get("resolved_config_set_sha256")
    per_endpoint = scenario.get("resolved_config_raw_sha256") or {}
    if not config_set or not per_endpoint:
        raise RuntimeError(
            "CONFIG_SET_UNAVAILABLE: run metadata에 trusted config-set이 없다 "
            "— preparation 단계가 기록하지 않았다")
    return {"config_set_sha256": config_set,
            "per_endpoint": {str(k).lower(): v
                             for k, v in per_endpoint.items()}}


class _Type0Workload:
    """owner에게 005·006·cleanup **세 호출만** 노출한다 (Type 0 명세 v1.7 §9).

    기존 production `run_sc_vde_005()`를 정확히 한 번 부르고, 같은 agent 쌍과 그
    결과를 `run_sc_vde_006(standalone=False, agents=..., precondition=...)`에
    넘긴다. 두 함수의 **본문은 건드리지 않는다**. step을 나누거나 중간에 공격을
    삽입하지 않으며 결과를 바꾸지 않는다.

    공격 variant는 `arm_tbb_switch()`를 부르지 않는다.
    """

    def __init__(self, controller: MassRocScenarioController, trace) -> None:
        self._controller = controller
        self._trace = trace
        #: 005와 006이 **같은 행위자 쌍**을 써야 상태가 이어진다 (§9.3).
        self._agents = _default_agents()
        self.invocations_005 = 0
        self.invocations_006 = 0
        self._result_005 = None

    @property
    def agents(self):
        return self._agents

    def run_sc_vde_005(self) -> dict:
        if self.invocations_005:
            raise RuntimeError(
                "SC-VDE-005를 두 번 실행할 수 없다 (Type 0 명세 §13-16)")
        self.invocations_005 += 1
        self._result_005 = self._controller.run_sc_vde_005(
            agents=self._agents)
        return self._result_005.to_dict()

    def run_sc_vde_006(self, *, precondition=None) -> dict:
        self.invocations_006 += 1
        payload = self._controller.run_sc_vde_006(
            standalone=False, agents=self._agents,
            precondition=self._result_005)
        result = (payload or {}).get("result") or {}
        return {
            "result": result,
            "precondition_reused": (payload or {}).get("precondition_reused"),
            "target_transfer_terminal": type0_target_transfer_terminal(
                self._controller, result, trace=self._trace),
        }

    def cleanup(self) -> dict:
        """§11-1·2 — 새 submission을 멈추고 현재 terminal을 기록한다.

        endpoint session 종료는 coordinator lifecycle이 소유한다. 여기서 새
        cleanup subsystem을 만들지 않는다.
        """
        return {"status": "PASS", "submissions_stopped": True,
                "invocations_005": self.invocations_005,
                "invocations_006": self.invocations_006}


#: 권위 공개 terminal은 **하나**다 — `TRANSFER_STATE_CHANGED` + `FAILED`.
#:
#: Stage 5가 transfer를 종결할 때 내보내는 것이 이 모양이고 그 record가 오류
#: code·원문 field를 싣는다 (실물 run 실측). 단순 `ERROR` event를
#: 독립 terminal로 인정하면 같은 transfer의 **중간** 오류를 terminal로 오인할 수
#: 있으므로 받지 않는다.
_TYPE0_TERMINAL_EVENT_TYPE = "TRANSFER_STATE_CHANGED"
_TYPE0_TERMINAL_STATE = "FAILED"


def _type0_service_terminal(controller, transfer_id):
    """MASS-A service event stream에서 **같은 transfer ID**의 오류 terminal 하나.

    새 recorder·polling subsystem을 만들지 않는다 — workload가 이미 쓰는
    `EventLog`를 한 번 poll하고 그 record를 읽을 뿐이다.

    transfer ID는 exact-equal로만 결합한다. 시각 근접성이나 "가장 최근 오류"로
    고르지 않는다.
    """
    if not transfer_id:
        return None
    events = getattr(controller, "_events", None)
    if events is None:
        return None
    try:
        events.poll()
    except Exception:  # noqa: BLE001 - 관측 실패를 인과로 바꾸지 않는다
        pass
    records = (getattr(events, "records", None) or {}).get("MASS-A") or []
    for record in reversed(records):
        if record.get("transfer_id") != transfer_id:
            continue
        if (record.get("event_type") != _TYPE0_TERMINAL_EVENT_TYPE
                or record.get("transfer_state") != _TYPE0_TERMINAL_STATE):
            continue
        fields = record.get("error_details_fields")
        if not isinstance(fields, dict) or not fields:
            # 원문 details가 없으면 인과를 주장하지 않는다.
            continue
        details = dict(fields)
        # §10.0의 code는 이 오류를 만든 **MAC code**다 (`TARGET_ERROR_CODE`).
        # MAC이 원문 details에 남긴 값을 쓰고, 없으면 공개 Service code로
        # 되돌린다 — 그 경우 tuple이 기대값과 달라 판정이 fail-closed된다.
        code = details.get("public_error_code") or record.get("error_code")
        details["public_error_code"] = code
        return {"public_error_code": code, "details": details}
    return None


def type0_target_transfer_terminal(controller, result, *, trace=None):
    """§10.0 `TYPE0_TARGET_TRANSFER_TERMINAL` 최소 projection.

    새 scheduler·recorder·polling을 만들지 않고 `run_sc_vde_006()` 본문도 바꾸지
    않는다. `006-steering-ack-transfer` step에서 MASS-A→ROC `transfer_id`를 얻고,
    원문 error를 두 출처 중 **실제로 일어난 쪽**에서 가져온다.

    - `SERVICE_TERMINAL`: transfer가 발급된 뒤 MAC이 ACK 계획 전이 안에서 거부한
      경우. 같은 transfer ID의 MASS-A service ERROR terminal과 결합한다. Type 0
      공격이 통했을 때의 실제 경로다.
    - `SUBMIT_REJECTED`: SUBMIT 자체가 거부돼 transfer ID가 발급되지 않은 경우.
      그 원문은 step에 이미 평탄화돼 있다.

    필요한 원문이 없으면 `None`을 돌려준다 — verifier가 `EVIDENCE_INCOMPLETE`로
    처리하고, producer가 빈 값을 만들어 인과를 주장하지 않는다.
    """

    steps = (result or {}).get("steps") or []
    step = next((item for item in steps
                 if item.get("name") == "006-steering-ack-transfer"), None)
    if step is None:
        # 예상된 거부가 일어났다면 이 step이 원문과 함께 남아 있어야 한다.
        # 없으면 인과를 주장하지 않는다 (verifier가 EVIDENCE_INCOMPLETE 처리).
        return None
    if step.get("status") == "PASS":
        # 대상 전송이 성공했다 — 인과 terminal은 존재하지 않는다 (baseline·SI511).
        return None
    details = step.get("error_details")
    if not isinstance(details, dict):
        details = {}

    def _field(name):
        # step이 평탄화해 실은 값을 먼저 읽고, 없으면 원문 details에서 읽는다.
        if name in step:
            return step[name]
        return details.get(name)

    transfer_id = step.get("transfer_id")
    # §10.0 — direction과 step은 **원문**에서만 온다. 기본값으로 채우지 않는다.
    sender_ep = step.get("sender_ep")
    receiver_ep = step.get("receiver_ep")
    workload_step = step.get("name")
    if not sender_ep or not receiver_ep or not workload_step:
        # 원문이 없으면 인과를 주장하지 않는다 (verifier가
        # `EVIDENCE_INCOMPLETE`로 처리한다).
        return None
    if details:
        # SUBMIT 거부 원문이 이미 붙어 있다 (P0-4). transfer ID는 없을 수 있다.
        terminal_source = "SUBMIT_REJECTED"
        public_error_code = _field("public_error_code")
    else:
        joined = _type0_service_terminal(controller, transfer_id)
        if joined is None:
            return None
        terminal_source = "SERVICE_TERMINAL"
        details = joined["details"]
        public_error_code = joined["public_error_code"]
    if public_error_code is None or not details:
        # 필수 원문이 없으면 fail-closed다 — 값을 합성하지 않는다.
        return None
    record = {
        "transfer_id": transfer_id,
        "terminal_source": terminal_source,
        "direction": "%s -> %s" % (sender_ep, receiver_ep),
        "sender_ep": sender_ep,
        "receiver_ep": receiver_ep,
        "workload_step": workload_step,
        "trace_step": step.get("trace_step"),
        "submitted_at_monotonic_ns": step.get("submitted_at_monotonic_ns"),
        "terminal_at_monotonic_ns": step.get("terminal_at_monotonic_ns"),
        "transfer_state": step.get("state"),
        "procedure": _field("procedure"),
        "slot_function": _field("slot_function"),
        "physical_channel": _field("physical_channel"),
        "type0_policy_generation": _field("type0_policy_generation"),
        "public_error_code": public_error_code,
        "response_status": _field("response_status"),
        "selection_interval": _field("selection_interval"),
        "selection_interval_source": _field("selection_interval_source"),
        "short_data_limit": _field("short_data_limit"),
        # 원문 details를 그대로 보존한다 — verifier가 signature를 재파생한다.
        "error_details": dict(details),
        "endpoint_instance_id": _field("endpoint_instance_id"),
        "session_generation": _field("session_generation"),
        "clock_generation": _field("clock_generation"),
    }
    if trace is not None:
        trace.emit("type0_target_transfer_terminal", **{
            key: record[key] for key in
            ("transfer_id", "terminal_source", "procedure", "slot_function",
             "type0_policy_generation", "public_error_code")})
    return record


def run_tbb_replay_scenario(controller: MassRocScenarioController,
                            run_root: str, run_id: str, trace,
                            *, events_dir: str | None = None,
                            scenario_id: str = TBB_REPLAY_SCENARIO_ID) -> dict:
    """TBB replay 경로의 세 프로필을 owner module에 넘기고 evidence를 남긴다.

    `scenario_id`는 실행 요청 ID다. 실행 프로필은 run metadata에서 읽고, 요청 ID가 그
    행과 다르면 mutation 전에 멈춘다 (공통 명세 6.2).

    이 함수는 순서를 소유하지 않는다 — 12단계는 `apps/tbb_replay_scenario_controller.py`
    가 소유한다. 여기서 하는 일은 transport·manifest·event port·session 결속을 붙이고
    결과를 기존 result dict 모양으로 돌려주는 것뿐이다.
    """
    from vdeter.b210_system.control_plane.scenario_tbb import (
        BROADCASTER_OBSERVER_FIELD,
        ScenarioTbbClient,
    )
    from vdeter.b210_system.scenarios import tbb_replay_profile as profile
    from apps.tbb_replay_scenario_controller import (
        run_tbb_replay,
        write_evidence_document,
    )

    # launcher가 쓰는 곳과 **같은** 디렉터리를 읽어야 한다 (실측: workload child의
    # run_root는 workload 하위라 비어 있었다).
    session_run_root = tbb_session_run_root(run_root=run_root,
                                            events_dir=events_dir)
    # 실행 프로필은 manifest 검사보다 **먼저** 확정한다 — 이후 정책·digest·client·
    # controller가 모두 이 행을 쓴다.
    run_profile = _tbb_run_profile(str(session_run_root), scenario_id)

    # runtime corpus는 그 session의 run root 아래 있다. 체크인 corpus를 읽지 않는다 —
    # launcher·verifier와 **같은 경로·같은 manifest**를 소비한다.
    manifest_path = os.path.join(str(session_run_root),
                                 profile.RUNTIME_CORPUS_MANIFEST_RELPATH)
    with open(manifest_path, "rb") as handle:
        raw = handle.read()
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    manifest = profile.validate_corpus_manifest(
        json.loads(raw.decode("utf-8")),
        selection_policy=run_profile.selection_policy)
    port = _TbbEventPort(session_run_root)
    trace.emit("tbb_replay_event_root", run_root=run_root,
               events_dir=events_dir, session_run_root=session_run_root)
    ready = _tbb_await_ready(port, trace)

    # §5.6.1 — **trusted expected**는 preparation이 자기가 쓴 파일 bytes로 만든 값이며
    # run metadata로 전달된다. endpoint 관찰값으로 기대값을 만들면 비교가 동어반복이 되어
    # 아무것도 증명하지 못한다.
    trusted = _tbb_trusted_config_set(session_run_root)
    observed = {name: record["resolved_config_sha256"]
                for name, record in ready.items()}
    observed_set = profile.resolved_config_set_sha256(
        resolved_config_sha256={key.lower(): value
                                for key, value in observed.items()},
        manifest_sha256=manifest_sha256,
        profile_id=run_profile.profile_id)
    if trusted["config_set_sha256"] != observed_set:
        # mutation을 하나도 보내지 않고 멈춘다.
        raise RuntimeError(
            "CONFIG_SET_MISMATCH: trusted expected와 observed config-set이 다르다 "
            f"(trusted={trusted['config_set_sha256'][:16]} "
            f"observed={observed_set[:16]})")
    for name, value in observed.items():
        expected_raw = trusted["per_endpoint"].get(name.lower())
        if expected_raw != value:
            raise RuntimeError(
                f"CONFIG_SET_MISMATCH: {name}의 resolved config digest가 trusted와 "
                f"다르다 (trusted={str(expected_raw)[:16]} observed={value[:16]})")
    config_set = trusted["config_set_sha256"]

    for name, record in ready.items():
        if record["corpus_manifest_sha256"] != manifest_sha256:
            raise RuntimeError(
                f"{name}의 corpus manifest digest가 controller와 다르다 "
                f"(endpoint={record['corpus_manifest_sha256'][:16]} "
                f"controller={manifest_sha256[:16]})")

    session = {
        "run_id": run_id,
        "endpoint_instance_id": None,
        "session_generation": None,
        "resolved_config_sha256": None,
        "resolved_config_set_sha256": config_set,
        "corpus_manifest_sha256": manifest_sha256,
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
        return controller._controller.scenario_tbb_command(
            endpoint_id, command_name, body)

    # snapshot 정책 기대값은 검증된 manifest 값이다 (공통 명세 5.1).
    client = ScenarioTbbClient(session, _send,
                               endpoint_sessions=endpoint_sessions,
                               expected_selection_policy=manifest["selection_policy"])
    workload = _TbbWorkload(controller, trace)
    # 명시적 `--repeat 1`도 trial context를 쓰므로 실행 scenario ID로 대조한다.
    repeat_context = read_repeat_context(
        run_root, run_id=run_id,
        workload_id=getattr(controller, "workload_id", None),
        scenario_id=run_profile.scenario_id)
    if repeat_context is not None:
        trace.emit("tbb_replay_repeat_trial",
                   trial_id=repeat_context["trial_id"],
                   trial_ordinal=repeat_context["trial_ordinal"],
                   trial_total=repeat_context["trial_total"],
                   has_next_trial=repeat_context["has_next_trial"])

    trace.emit("tbb_replay_owner_begin", run_id=run_id,
               resolved_config_set_sha256=config_set,
               corpus_manifest_sha256=manifest_sha256,
               endpoints=sorted(ready))
    # ROC가 **실제로 선언한** 경우에만 True를 넘긴다. 하드코딩하지 않고, MASS-A/B의
    # 선언으로 ROC observer를 대신하지 않는다 (§6.4 fail-closed).
    roc_ready = ready.get("ROC") or {}
    observer_declared = roc_ready.get(BROADCASTER_OBSERVER_FIELD) is True
    trace.emit("tbb_replay_broadcaster_observer",
               declared=observer_declared,
               source_endpoint="ROC")
    run = run_tbb_replay(
        client=client, workload=workload, manifest=manifest, events=port,
        monotonic=time.monotonic, sleep=time.sleep, trace=trace,
        readiness=lambda: len(ready) == 3,
        broadcaster_observer_declared=observer_declared,
        trial_namespace=(repeat_context["trial_id"]
                         if repeat_context else None),
        subsequent_trial=bool(
            repeat_context and repeat_context["trial_ordinal"] > 1),
        profile=run_profile)

    # 비교는 이미 mutation 전에 끝났다(위). 여기서 다시 계산해 "검증"이라고 적지
    # 않는다 — 같은 값을 두 번 비교하는 동어반복을 만들지 않는다.
    config_set_verified = config_set

    expected_digests = {
        "A": profile.corpus_entry(manifest, "A")["sequence_sha256"],
        "B": profile.corpus_entry(manifest, "B")["sequence_sha256"],
    }
    evidence_root = run_root if repeat_context else session_run_root
    evidence_path = write_evidence_document(
        run, evidence_root, run_id=run_id,
        expected_digests=expected_digests)
    payload = run.to_dict()
    payload["evidence_path"] = evidence_path
    payload["resolved_config_set_sha256"] = config_set_verified
    payload["config_set_source"] = "TRUSTED_RUN_METADATA"
    payload["workload_invocations"] = workload.invocations
    payload["endpoint_ready"] = {name: dict(record)
                                 for name, record in ready.items()}
    # 방어 행은 방어 판정이 PASS일 때만 다음 trial로 넘긴다. `end_to_end_pass`는 공격
    # 의미(rollback 성공)이므로 방어 행에서는 쓰지 않는다 (방어 명세 4.2).
    defense = run.profile.profile_id == profile.DEFENSE_PROFILE_ID
    trial_passed = (payload["defense_verdict"]["verdict"] == "DEFENSE_PASS"
                    if defense else run.end_to_end_pass())
    payload["repeat_isolation"] = {
        "repeat_isolation_status": (
            "NOT_REQUIRED" if not repeat_context["has_next_trial"]
            else "PASS" if (trial_passed
                            and run.reached("B_ACTIVE_AFTER_RECOVERY"))
            else "FAIL"),
        "active_tbb": "B" if run.reached("B_ACTIVE_AFTER_RECOVERY") else None,
        "trial_id": (repeat_context["trial_id"]
                     if repeat_context else None),
    } if repeat_context else None
    # 기존 result dict 모양을 맞춘다 — `_result_ok`와 trace가 그대로 읽는다.
    if run.profile.profile_id == profile.FUNCTIONAL_PROFILE_ID:
        # 기능 행은 기능 판정만 PASS로 센다. `end_to_end_pass`는 공격 의미이므로 쓰지
        # 않는다 (기능 명세 6장). 판정은 evidence와 같은 `to_dict()` 값이다.
        verdict = payload["functional_verdict"]
        passed = verdict["verdict"] == "FUNCTIONAL_PASS"
        reason = verdict["reason"]
    elif defense:
        # 방어 행의 reason은 판정 reason이다. PASS run의 run `reason_code`는
        # `EFFECT_NOT_OBSERVED`로 남지만 payload에는 싣지 않는다 (방어 명세 4.1.1).
        passed = trial_passed
        reason = payload["defense_verdict"]["reason"]
    else:
        passed = run.end_to_end_pass()
        reason = run.reason_code
    payload["result"] = {
        "scenario_id": run_profile.scenario_id,
        "status": "PASS" if passed else "FAIL",
        "reason": reason,
        "steps": [{"name": state, "status": "PASS"} for state in run.states],
    }
    trace.emit("tbb_replay_owner_end", status=payload["result"]["status"],
               reason=reason, exit_code=run.exit_code(),
               evidence_path=evidence_path)
    return payload


def validate_type0_execution_plan(invocation: dict, *, run_id: str) -> dict:
    """parent가 확정한 immutable plan을 invocation과 exact-equal로 묶는다 (§12.3).

    child는 plan을 재파생하지 않는다. 여섯 값 중 하나라도 invocation·인자와 다르면
    **endpoint command 이전에** 거부한다.

    scenario_id와 variant_id를 *함께* 다른 유효 조합으로 바꾸면 owner 내부의
    ID↔variant 검사는 통과한다. 그러면 endpoint session은 invocation의 ID로 도는데
    artifact에는 plan의 다른 ID가 남는다. 그래서 공개 ID에서 유도한 variant까지 함께
    본다. config-set digest는 관측이 필요하므로 호출자가 관측 뒤에 대조한다.
    """
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    plan = invocation.get("execution_plan")
    if not isinstance(plan, dict):
        raise RuntimeError(
            "TYPE0_EXECUTION_PLAN_MISSING: parent가 확정한 실행 plan이 run "
            "metadata에 없다")
    required = ("run_id", "scenario_id", "scenario_family_id", "variant_id",
                "controller_instance_id", "config_set_sha256")
    missing = [name for name in required if plan.get(name) in (None, "")]
    if missing:
        raise RuntimeError(
            "TYPE0_EXECUTION_PLAN_INCOMPLETE: %s" % ", ".join(missing))

    expected = {
        "run_id": run_id,
        "scenario_family_id": TYPE0_MAC_SCENARIO_ID,
        "scenario_id": invocation.get("scenario_id"),
        "variant_id": invocation.get("variant_id"),
        "controller_instance_id": invocation.get("controller_instance_id"),
    }
    for name, value in sorted(expected.items()):
        if plan[name] != value:
            raise RuntimeError(
                "TYPE0_EXECUTION_PLAN_INVALID: %s — plan %r, 기대 %r"
                % (name, plan[name], value))
    derived = (profile.PUBLIC_SCENARIO_VARIANTS.get(plan["scenario_id"])
               or profile.DEFENSE_PUBLIC_SCENARIO_VARIANTS.get(plan["scenario_id"]))
    if derived != plan["variant_id"]:
        raise RuntimeError(
            "TYPE0_EXECUTION_PLAN_INVALID: variant_id — 공개 ID %r에서 유도한 "
            "값은 %r이다" % (plan["scenario_id"], derived))
    return dict(plan)


def type0_run_binding(invocation: dict, *, config_set_sha256: str,
                      manifest_sha256: str) -> dict:
    """parent가 확정한 결속 6종을 run metadata에서 읽는다 (§12.3).

    parent는 `scenario_type0_mac["run_binding"]` **아래**에 싣는다. 최상위에서
    읽으면 조용히 빈 값이 되어 child artifact만 결속 없이 남는다 (실측:
    producer_git_head·installation_sha256·production_semantic_digest가 전부 "").

    child가 자기 관측에서 재계산하는 값(config-set digest·corpus manifest digest·
    frozen spec)은 **관측값**을 싣고, parent 선언과 어긋나면 TX 전에 멈춘다 —
    어긋난 결속으로 공격 artifact를 만들지 않는다.
    """
    from apps.type0_mac_scenario_controller import BINDING_FIELDS
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    declared = invocation.get("run_binding")
    if not isinstance(declared, dict):
        raise RuntimeError(
            "TYPE0_RUN_BINDING_MISSING: parent가 확정한 run binding이 run "
            "metadata에 없다")

    # immutable 5항 계약이다 — 없는 값을 관측값으로 보충하지 않는다. 먼저 다섯 항의
    # 존재를 요구하고, 그 다음 child가 재계산하는 셋을 exact-equal로 본다.
    missing = sorted(name for name in BINDING_FIELDS if not declared.get(name))
    if missing:
        raise RuntimeError(
            "TYPE0_RUN_BINDING_INCOMPLETE: %s" % ", ".join(missing))

    observed = {
        "config_set_sha256": config_set_sha256,
        "tbb_manifest_sha256": manifest_sha256,
    }
    for name, value in sorted(observed.items()):
        if declared[name] != value:
            raise RuntimeError(
                "TYPE0_RUN_BINDING_MISMATCH: %s — parent 선언 %r, child 관측 %r"
                % (name, declared[name], value))

    binding = {name: declared[name] for name in BINDING_FIELDS}
    binding["safe_until_utc_seconds"] = declared.get("safe_until_utc_seconds")
    return binding


def run_type0_mac_scenario(controller: MassRocScenarioController,
                           run_root: str, run_id: str, trace,
                           *, events_dir: str | None = None,
                           type0_invocation: dict | None = None) -> dict:
    """`SC-VDE-006-TYPE0-MAC`을 단일 owner에게 넘기고 evidence를 남긴다.

    이 함수는 순서를 소유하지 않는다 — §9의 순서는
    `apps/type0_mac_scenario_controller.py`가 소유한다. 여기서 하는 일은
    transport·manifest·event port·session 결속을 붙이고 owner를 **정확히 한 번**
    부른 뒤 결과를 기존 result dict 모양으로 돌려주는 것뿐이다.
    """
    from vdeter.b210_system.control_plane.scenario_type0 import (
        ScenarioType0Client,
    )
    from vdeter.b210_system.scenarios import tbb_replay_profile as shared
    from vdeter.b210_system.scenarios import type0_mac_profile as profile
    # 삭제된 단일 process helper(`run_type0_mac`)를 되살리지 않는다. child는
    # parent가 확정한 plan으로 run-local `execute_attempt`만 부른다 (v1.11 §12.3).
    from apps.type0_mac_scenario_controller import (
        Type0EventPort,
        Type0ScenarioError,
        execute_attempt,
    )

    # session run root를 **먼저** 확정한다. 아래 metadata fallback이 이 경로를
    # 쓰므로, 대입이 뒤에 오면 그 분기에서 UnboundLocalError가 난다 — production
    # 호출부는 invocation을 넘기지 않아 그 분기가 항상 실행된다 (실측).
    session_run_root = tbb_session_run_root(run_root=run_root,
                                            events_dir=events_dir)

    if not type0_invocation:
        type0_invocation = _type0_invocation_from_metadata(session_run_root)
    if not type0_invocation:
        raise RuntimeError(
            "TYPE0_INVOCATION_MISSING: Type 0 scenario ID/run ID "
            "결속이 run metadata에 없다")

    # §12.3 — plan 여섯 값을 invocation과 exact-equal로 묶는다. 관측이 필요한
    # config-set digest만 아래에서 대조한다. endpoint command 이전이다.
    plan = validate_type0_execution_plan(type0_invocation, run_id=run_id)

    # v1.13 §7.1 — manifest relpath는 **session run root** 기준이다. workload
    # child의 `--run-root`는 `<session>/workloads/<id>`이고(coordinator_main.py)
    # corpus는 session root에 있다 — workload root에 붙이면 FileNotFoundError다
    # (실측: workload root에 generated-corpus가 없다).
    manifest_path = os.path.join(str(session_run_root),
                                 profile.TBB_MANIFEST_RELPATH)
    with open(manifest_path, "rb") as handle:
        raw = handle.read()
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    manifest = shared.validate_corpus_manifest(json.loads(raw.decode("utf-8")))

    port = Type0EventPort(session_run_root)

    # §7.3 — trusted expected packet digest는 **config 준비값**이며 endpoint
    # 응답에서 유도하지 않는다. profile이 production encoder로 다시 만들어
    # 고정값과 대조한 결과를 쓴다.
    expected = profile.generate_expected_packet_digests()

    ready = _type0_await_ready(
        session_run_root, trace,
        scenario_id=type0_invocation["scenario_id"], run_id=run_id,
        controller_instance_id=type0_invocation["controller_instance_id"])
    observed = {name: record["resolved_config_sha256"]
                for name, record in ready.items()}
    config_set = profile.resolved_config_set_sha256(
        resolved_config_sha256={key.lower(): value
                                for key, value in observed.items()},
        manifest_sha256=manifest_sha256)

    session = {
        # v1.12 — run-local 결속만 싣는다. campaign ID는 없다.
        "scenario_id": type0_invocation["scenario_id"],
        "scenario_family_id": TYPE0_MAC_SCENARIO_ID,
        "run_id": run_id,
        "controller_instance_id": type0_invocation["controller_instance_id"],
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
        return controller._controller.scenario_type0_command(
            endpoint_id, command_name, body)

    client = ScenarioType0Client(session, _send,
                                 endpoint_sessions=endpoint_sessions)
    workload = _Type0Workload(controller, trace)

    # 결속 6종은 parent가 확정한 `run_binding`에서 온다 — 최상위에서 읽으면
    # 조용히 빈 값이 된다 (결함 #7).
    binding = type0_run_binding(type0_invocation,
                                config_set_sha256=config_set,
                                manifest_sha256=manifest_sha256)

    # plan의 나머지 다섯 값은 invocation을 읽은 직후 이미 묶었다. 관측이 필요한
    # config-set digest만 여기서 본다.
    if plan["config_set_sha256"] != config_set:
        # parent가 실제 resolved TOML bytes로 계산한 값과 같아야 한다 (§7.3).
        raise RuntimeError(
            "TYPE0_EXECUTION_PLAN_INVALID: config_set_sha256이 관측 "
            "config-set과 다르다")

    trace.emit("type0_owner_begin", run_id=run_id,
               scenario_id=plan["scenario_id"],
               scenario_family_id=plan["scenario_family_id"],
               variant_id=plan["variant_id"],
               resolved_config_set_sha256=config_set,
               tbb_manifest_sha256=manifest_sha256,
               endpoints=sorted(ready))

    # repeat trial 입력은 **자기 child root**에서 읽는다. 없으면 기존 경로다.
    repeat_context = read_repeat_context(
        run_root, run_id=run_id,
        workload_id=getattr(controller, "workload_id", None),
        scenario_id=plan["scenario_id"])
    if repeat_context is not None:
        trace.emit("type0_repeat_trial",
                   trial_id=repeat_context["trial_id"],
                   trial_ordinal=repeat_context["trial_ordinal"],
                   trial_total=repeat_context["trial_total"],
                   has_next_trial=repeat_context["has_next_trial"])
    approved_b = shared.corpus_entry(manifest, "B")
    # 방어 확인 공개 ID만 방어 owner로 간다 (정확한 비교). 호출 지점과 인자는 공격과
    # 같으며, 방어면 같은 이름을 방어 owner의 실행 함수로 바꿔 묶는다.
    defense = plan["scenario_id"] == profile.DEFENSE_SCENARIO_ID
    if defense:
        from apps.type0_auth_defense_scenario_controller import (
            execute_defense_attempt as execute_attempt,
        )
    try:
        outcome = execute_attempt(
            client=client, workload=workload, event_port=port,
            run_root=session_run_root, run_id=run_id,
            variant_id=plan["variant_id"],
            trial_namespace=(repeat_context["trial_id"]
                             if repeat_context else None),
            isolate_for_next_trial=bool(
                repeat_context and repeat_context["has_next_trial"]),
            trial_ordinal=(repeat_context["trial_ordinal"]
                           if repeat_context else 1),
            trial_total=(repeat_context["trial_total"]
                         if repeat_context else 1),
            repeat_workload_id=(repeat_context["workload_id"]
                                if repeat_context else None),
            previous_trial_id=(repeat_context.get("previous_trial_id")
                               if repeat_context else None),
            previous_policy_generation=(
                repeat_context.get("previous_policy_generation")
                if repeat_context else None),
            approved_b=approved_b,
            # repeat trial의 run-local artifact는 자기 workload root에 앉는다.
            # session root의 고정 파일을 trial마다 덮어쓰지 않는다 (§8.3).
            # single/formal은 None이라 기존 위치 그대로다.
            artifact_root=(run_root if repeat_context else None),
            binding=binding, endpoint_sessions=endpoint_sessions,
            controller_instance_id=session["controller_instance_id"],
            expected_packet_sha256=expected,
            sequence_sha256_b=approved_b["sequence_sha256"],
            git_head=binding["producer_git_head"],
            public_scenario_id=plan["scenario_id"],
            trace=trace)
    except Type0ScenarioError as error:
        trace.emit("type0_owner_refused", reason_code=error.reason_code,
                   detail=str(error))
        raise

    run = outcome["run"]
    verdict = outcome["verdict"] or {}
    payload = run.to_dict()
    payload["verdict"] = verdict
    if run.repeat_isolation:
        payload["repeat_isolation"] = dict(run.repeat_isolation)
    elif repeat_context and not repeat_context["has_next_trial"]:
        payload["repeat_isolation"] = {
            "repeat_isolation_status": "NOT_REQUIRED",
            "trial_id": repeat_context["trial_id"],
        }
    else:
        payload["repeat_isolation"] = None
    payload["repeat_isolation_required"] = bool(
        run.repeat_isolation_required)
    payload["trial_resume"] = (
        dict(run.trial_resume) if run.trial_resume else None)
    payload["applied_policy_generation"] = (
        (run.policy_snapshot_after or {}).get("type0_policy_generation"))
    if defense:
        # 방어는 정책을 적용하지 않는다 — 적용 generation이 없고, 대신 공격 뒤에도
        # 그대로인 관측 generation을 다음 trial의 불변 비교 기준으로 넘긴다.
        payload["applied_policy_generation"] = None
        payload["defense_policy_generation"] = (
            (run.policy_snapshot_after or {}).get("type0_policy_generation"))
        payload["defense_verdict"] = verdict.get("defense_verdict")
        payload["defense_reason"] = verdict.get("reason")
    payload["execution_plan"] = dict(plan)
    payload["resolved_config_set_sha256"] = config_set
    payload["endpoint_ready"] = {name: dict(record)
                                 for name, record in ready.items()}
    payload["workload_invocations"] = {
        "sc_vde_005": workload.invocations_005,
        "sc_vde_006": workload.invocations_006,
    }
    # 기존 result dict 모양을 맞춘다 — `_result_ok`와 trace가 그대로 읽는다.
    payload["result"] = {
        # 실제 사용자가 고른 공개 ID를 남긴다. family ID로 덮어쓰지 않는다.
        "scenario_id": (type0_invocation.get("scenario_id")
                        or TYPE0_MAC_SCENARIO_ID),
        "scenario_family_id": TYPE0_MAC_SCENARIO_ID,
        "status": "PASS" if verdict.get("exit_code") == 0 else "FAIL",
        "reason": run.reason_code,
        "steps": [{"name": state, "status": "PASS"} for state in run.states],
    }
    trace.emit("type0_owner_end", status=payload["result"]["status"],
               reason=run.reason_code,
               exit_code=verdict.get("exit_code"),
               variant_id=run.variant_id,
               scenario_id=run.public_scenario_id)
    return payload


#: Type 0 endpoint ready record가 반드시 실어야 하는 결속 field (v1.7 §8).
_TYPE0_READY_FIELDS = (
    "scenario_id", "scenario_family_id", "run_id", "controller_instance_id",
    "endpoint_instance_id", "session_generation", "resolved_config_sha256",
    "tbb_manifest_sha256",
)


def _type0_await_ready(session_run_root: str, trace, *, scenario_id,
                       run_id, controller_instance_id) -> dict:
    """세 endpoint의 **Type 0** ready announce를 bounded하게 기다린다.

    TBB ready event를 기다리지 않는다 — Type 0 profile에서는 TBB seam이 주입되지
    않아 그 record가 방출되지 않는다(실측). 각 record는 자기 session 결속을 모두
    실어야 하며, 기대값과 exact-equal이 아니면 거부한다. 추측하거나 빠진 값을
    채우지 않는다.
    """
    import json as _json

    directory = os.path.join(session_run_root, "evidence", "scenario_type0")
    deadline = time.monotonic() + _TBB_READY_TIMEOUT_SECONDS
    expected = ("ROC", "MASS-A", "MASS-B")
    ready: dict = {}
    while True:
        for name in expected:
            if name in ready:
                continue
            path = os.path.join(directory, f"{name}.jsonl")
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    for line in handle:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            record = _json.loads(line)
                        except ValueError:
                            continue
                        if record.get("event") != "TYPE0_ENDPOINT_READY":
                            continue
                        if record.get("endpoint_id") == name:
                            ready[name] = record
            except OSError:
                continue
        if all(name in ready for name in expected):
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(
                "Type 0 endpoint ready announce 미도착: "
                f"observed={sorted(ready)} expected={list(expected)}")
        time.sleep(0.2)

    for name in expected:
        record = ready[name]
        missing = [field for field in _TYPE0_READY_FIELDS
                   if not record.get(field)]
        if missing:
            raise RuntimeError(
                f"TYPE0_READY_BINDING_INCOMPLETE: {name} ready record에 결속 "
                f"field가 없다 ({missing})")
        if record["scenario_id"] != scenario_id or \
                record["run_id"] != run_id or \
                record["scenario_family_id"] != TYPE0_MAC_SCENARIO_ID:
            raise RuntimeError(
                f"TYPE0_READY_BINDING_MISMATCH: {name}의 run-local 결속이 "
                "부모가 확정한 값과 다르다")
        if record["controller_instance_id"] != controller_instance_id:
            raise RuntimeError(
                f"TYPE0_READY_BINDING_MISMATCH: {name}가 다른 controller "
                "instance에 결속돼 있다")
    trace.emit("type0_endpoints_ready", endpoints=sorted(ready))
    return ready


def arm_tbb_switch(controller: MassRocScenarioController, trace) -> dict | None:
    """SC-VDE-006 시작을 A→B 교체 기준점으로 ROC에 결속한다 (`TBB-C57c`).

    기준점이 `publish_service_start` COMMIT이던 시절에는 그 뒤의 Link 17 probe 소요
    (실측 17~52 s)가 통째로 기준점과 scenario 사이에 끼었고, `T_switch`는 probe 전에
    plan에 고정되므로 그 변동을 흡수할 수 없었다. scenario 시작을 기준점으로 삼으면
    probe 소요가 식에서 사라진다.

    **canonical 시각을 실어 보낸다** — endpoint가 수신 시각을 쓰면 socket 왕복 지연이
    다시 기준점 오차가 된다. 여기서 찍은 값이 곧 `scenarios_begin`의 시각이다.

    A/B 계획이 없는 배치에서는 endpoint가 거부하고 그대로 단일 TBB로 돈다 — 이 호출의
    실패가 scenario를 깨지 않는다. 다만 **조용히 넘어가지 않는다**: 전달 실패도 arm 거부도
    trace에 남긴다(`controller.tbb_switch_command`가 자체 log에도 남긴다).
    """

    begin_utc_ns = time.time_ns()
    inline = getattr(controller, "_controller", None)
    if inline is None or not hasattr(inline, "tbb_switch_command"):
        trace.emit("tbb_arm_skipped", reason="no_inline_controller")
        return None
    try:
        response = inline.tbb_switch_command("ROC", "tbb_arm_switch", {
            "scenario_id": "SC-VDE-006",
            "scenarios_begin_utc_ns": begin_utc_ns,
        })
    except Exception as error:  # noqa: BLE001 - 전달 실패가 scenario를 깨지 않는다
        trace.emit("tbb_arm_failed", reason=f"{type(error).__name__}: {str(error)[:120]}",
                   source_scenarios_begin_utc_ns=begin_utc_ns)
        return None
    payload = (response or {}).get("body") or {}
    result = payload.get("result") or {}
    trace.emit("tbb_arm_result",
               status=(response or {}).get("status"),
               call_outcome=payload.get("call_outcome"),
               reason=payload.get("reason"),
               armed=result.get("armed"),
               source_scenarios_begin_utc_ns=begin_utc_ns,
               arm_received_utc_ns=result.get("arm_received_utc_ns"),
               delivery_skew_ns=result.get("delivery_skew_ns"),
               switch_at_utc_ns=result.get("switch_at_utc_ns"))
    return result


def run_scenarios(controller: MassRocScenarioController, scenario_id: str,
                  certificate_case: str, trace=None, *, run_root: str = None,
                  run_id: str = None, events_dir: str = None,
                  type0_invocation: dict | None = None) -> dict:
    """명시적 scenario_id 하나와 certificate_case에 맞춰 시나리오를 실행하고
    결과 dict를 모은다. 단독 SC-VDE-006은 자기 사전 조건 005를 스스로 실행한다.
    """
    if trace is None:
        from apps.service_trace import NullTrace
        trace = NullTrace()
    results: dict = {}
    trace.emit("scenarios_begin", scenario_id=scenario_id,
               certificate_case=certificate_case)
    if scenario_id in TBB_PUBLIC_SCENARIO_IDS:
        # 순서는 owner module이 소유한다. 여기서는 분기만 한다 (§5.8.6). 결과 key는
        # 실행 scenario ID다 — repeat payload lookup과 report scope가 이 key를 쓴다.
        results[scenario_id] = run_tbb_replay_scenario(
            controller, run_root, run_id, trace, events_dir=events_dir,
            scenario_id=scenario_id)
    elif scenario_id in TYPE0_MAC_PUBLIC_SCENARIO_IDS:
        # 순서는 `apps/type0_mac_scenario_controller.py`가 소유한다. 여기서는
        # 단일 Type 0 owner를 **정확히 한 번** 부르는 최소 분기만 둔다 (v1.7 §16).
        # 다섯 공개 ID가 같은 owner로 간다 — 공격 구현을 네 벌 만들지 않는다.
        results[scenario_id] = run_type0_mac_scenario(
            controller, run_root, run_id, trace, events_dir=events_dir,
            type0_invocation=type0_invocation)
    elif scenario_id == TYPE0_AUTH_DEFENSE_SCENARIO_ID:
        # 공격과 같은 Type 0 결선 위에서 방어 owner를 정확히 한 번 부른다. owner 선택은
        # `run_type0_mac_scenario()`가 실행 plan의 공개 ID로 정한다. 실행 plan은 production
        # 경로(`main`은 invocation을 넘기지 않는다)와 같이 session `run.json`에서 읽는다 —
        # plan 인자를 직접 받는 호출은 공격 Type 0 분기 하나뿐이다.
        results[scenario_id] = run_type0_mac_scenario(
            controller, run_root, run_id, trace, events_dir=events_dir)
    elif scenario_id == TYPE0_AUTH_SCENARIO_ID:
        # 순서는 owner module이 소유한다. 여기서는 owner를 정확히 한 번 부르는 분기만 둔다.
        # SC-VDE-005/006 workload는 실행하지 않는다.
        from apps.type0_auth_scenario_controller import run_type0_auth_scenario

        results[TYPE0_AUTH_SCENARIO_ID] = run_type0_auth_scenario(
            controller, run_root=run_root, run_id=run_id, trace=trace,
            session_run_root=tbb_session_run_root(run_root=run_root,
                                                  events_dir=events_dir))
    elif scenario_id == "READINESS-LINK17-PROBE":
        probe = controller.run_readiness_link17_probe().to_dict()
        probe["not_a_scenario"] = True
        results["READINESS-LINK17-PROBE"] = probe
    elif scenario_id == "SC-VDE-005":
        results["SC-VDE-005"] = controller.run_sc_vde_005().to_dict()
    elif scenario_id == "SC-VDE-006":
        arm_tbb_switch(controller, trace)
        results["SC-VDE-006"] = controller.run_sc_vde_006(standalone=True)
    if scenario_id == "SC-VDE-001":
        cases = ("normal", "forged") if certificate_case == "both" \
            else (certificate_case,)
        for case in cases:
            results[f"SC-VDE-001[{case}]"] = \
                controller.run_sc_vde_001(certificate_case=case).to_dict()
    for name, payload in results.items():
        body = payload.get("result", payload)
        trace.emit("scenario_result", scenario=name,
                   status=body.get("status"), reason=body.get("reason"),
                   counters=body.get("counters"),
                   transfers=len(body.get("transfers") or []),
                   steps=[(s["name"], s["status"])
                          for s in (body.get("steps") or [])])
    trace.emit("scenarios_end", results=sorted(results))
    return results


if __name__ == "__main__":
    raise SystemExit(main())
