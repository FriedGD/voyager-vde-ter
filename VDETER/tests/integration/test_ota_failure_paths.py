"""OTA(lane 0 단일 TX/RX) 구성의 오류 전달·실패 종료 경로 (RF-off, 명세서 §11 보완 뒤 마지막 검증).

세 class가 서로 다른 계층을 증명하며 하나로 합쳐 읽어서는 안 된다.

1. `OtaAcceptedTxFailureTest` — **수락 후 TX 실패 전달**. 운영 OTA 배치(`build_plain_group`,
   비전환 단일 TBB)에서 MASS-A→ROC 전송의 ROC 재-ACK burst가 실제 경로로 수락·추적된 **뒤**,
   모의 worker 경계에서 그 burst를 싣지 않고 async `TIME_ERROR`를 돌려준다(B210에서 늦은 명령이
   송출되지 않는 모형, `test_stage7_tx_accepted_failure.py`의 OTA 대응). 이후는 실제
   `LaneB210RadioAdapter` 귀속 → `LAYER_ERROR` → `Stage4Support.on_burst_failed` →
   `PhyTxFailedEvent` → MAC이다. 실패 처리 함수나 terminal을 직접 부르지 않는다.
   현재 정책에서 개별 TX 실패는 **개별 terminal**로 끝나고 세션 억제로 번지지 않는다 — 그 사실을
   관찰로 적는다(강제로 바꾸지 않는다).
2. `OtaInhibitStopOnEndpointsTest` — **endpoint 쪽 억제·stop·정리 효과**. OTA Stage-7 group의 실제
   `RuntimeCoordinator`·`EndpointRuntimeClient`·B210 endpoint 위에서 `emergency_inhibit`와
   `stop_after_failure`를 세션 예외 경로와 같은 순서·같은 인자로 부른다. 이 class는 그 두 호출이
   endpoint·runtime client·worker 경계에 미치는 효과(억제 기록, 억제 뒤 송신 거부, 무응답 장치,
   barrier 차단, 장치별 stop 결과, 중복 호출, lease 정리)를 본다. **세션 전체 연결의 증명이
   아니다** — 그것은 3이 맡는다.
3. `SessionFailureShutdownTest` — **세션 실패 → 억제 → stop → 결과 기록**. 실제
   `coordinator_main.run_mass_roc_session`을 그 예외 경로로 돌린다(`test_ota_cfo_failure_path.py`의
   하니스 재사용: fake gate endpoint·fake operations, OTA profile meta). 한 endpoint가 억제와 stop
   모두에 응답하지 않는 경우를 포함한다.

증명하지 않는 것: 실제 socket·launcher 프로세스 경계(모두 in-process 채널), 실제 installation
결속(모의 digest), 실제 RF 출력 정지 시점(모의 radio 시각·억제 응답은 소프트웨어 응답이다). 모의
worker의 `inhibit_tx`는 시험 모형이며, 실제 worker의 억제 의미는 `test_tx_emergency_inhibit.py`가
GNU Radio fake로 따로 증명한다. 실제 OS 프로세스·socket 종료는 여기서 관찰하지 않는다.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import uuid
from collections import defaultdict
from types import SimpleNamespace
from unittest import mock

from tests.integration import test_ota_builtin_scenarios as ota
from tests.support import stage7
from vdeter.common.addressing import Addressed
from vdeter.common.contracts.service import (
    ServiceStartRequest,
    ServiceStopRequest,
    SubmitTransferRequest,
)
from vdeter.common.errors import ErrorCode
from vdeter.common.events import InternalEventType, ServiceEventType
from vdeter.common.identifiers import PayloadFormat, StationId
from vdeter.runtime.mac_commands import MacIngressQueue

OPAQUE = PayloadFormat("test.stage0.opaque")
#: 상위 대기의 상한 — 모의 시계 step(0.16 s) 수. 성공할 때까지 늘리지 않는다.
TERMINAL_STEP_LIMIT = 1200
POST_INHIBIT_STEPS = 150  # 24 s — MASS-A의 RAC 기회가 여러 번 지나가는 길이


def _transfer_states(member, transfer_id):
    return [event.transfer_state.value
            for event in stage7.service_events(member, ServiceEventType.TRANSFER_STATE_CHANGED)
            if event.transfer_id == transfer_id and event.transfer_state is not None]


def _submit(group, sender, destination, payload):
    submitted = group.endpoint(sender).submit(SubmitTransferRequest(
        destination=Addressed(StationId(ota.STATION[destination])),
        payload_format=OPAQUE, payload=payload, ack_required=True))
    if not submitted.is_ok:
        raise AssertionError(getattr(submitted, "error", None))
    return submitted.value.transfer_id


class _TimeoutChannel:
    """특정 명령에 응답하지 않는 장치 — 요청이 전달되지 않고 대기 초과로 끝난다."""

    def __init__(self, inner, fail_on):
        self.inner = inner
        self.fail_on = frozenset(fail_on)
        self.swallowed = []

    def request(self, message):
        if message["command_name"] in self.fail_on:
            self.swallowed.append((message["command_name"], message.get("barrier_phase")))
            raise TimeoutError(f"{message['command_name']} 안전명령 30s 응답 초과")
        return self.inner.request(message)

    def send_event(self, event):
        return self.inner.send_event(event)

    def poll_events(self):
        return ()

    def attach_guard(self, guard):
        pass

    def detach_guard(self):
        pass


# ---------------------------------------------------------------------------
# 1. 수락 후 TX 실패 전달 (OTA lane 0)
# ---------------------------------------------------------------------------

def run_accepted_tx_failure(work):
    """MASS-A→ROC 전송 하나. ROC의 재-ACK burst를 worker 경계에서 실패시키고 관찰을 모은다."""

    ingress = defaultdict(list)
    original_enqueue = MacIngressQueue.enqueue

    def enqueue(queue, payload, *args, **kwargs):
        error = getattr(payload, "error", None)
        ingress[id(queue)].append((type(payload).__name__, getattr(payload, "command_id", None),
                                   getattr(error, "code", None)))
        return original_enqueue(queue, payload, *args, **kwargs)

    patcher = mock.patch.object(MacIngressQueue, "enqueue", enqueue)
    patcher.start()
    try:
        group = ota._Group(ota.build_plain_group(work, ota.OTA_WIRING)).start()
        roc = group.endpoint("ROC")
        radio = roc.dependencies.radio
        worker = radio._lease.worker
        support = roc.stage4
        record = {"group": group, "ingress": ingress, "intercepted": [], "injected": [],
                  "late_events": [], "transfer_id": None, "ack": None, "steps_to_terminal": None}
        armed = {"value": False}
        original_submit = worker.submit_tx_group

        def submit_tx_group(bursts):
            # 재-ACK 판별: ledger의 replay 명령이 pending인데 아직 burst로 등록되기 전인 순간은
            # `_execute_tx`가 그 명령의 burst를 제출하는 순간뿐이다(실측 OTA plain
            # group: 방송 제출 때는 그런 명령이 없다). 사후에 parent 결속으로 다시 확인한다.
            if armed["value"]:
                replay_ids = {item.replay_command_id for item in support.mac.state.delivery_ledger
                              if item.replay_command_id is not None}
                known = {command.command_id for command, _pid in support._burst_commands.values()}
                waiting = [c.command_id for c in support.mac.state.pending_commands
                           if c.command_id in replay_ids and c.command_id not in known]
                if waiting:
                    armed["value"] = False
                    record["intercepted"].append({"hardware_time_ns": bursts[0][2],
                                                  "lanes": [b[0] for b in bursts],
                                                  "waiting_commands": waiting,
                                                  "sim": group.sim_seconds()})
                    return None  # 매질에 싣지 않고 BURST_ACK도 만들지 않는다
            return original_submit(bursts)

        worker.submit_tx_group = submit_tx_group
        payload = b"\x5a" * 24
        transfer_id = _submit(group, "MASS-A", "ROC", payload)
        record["transfer_id"], record["payload"] = transfer_id, payload
        armed["value"] = True
        delivery_start = len(group.medium.delivery_log)
        released = False
        failed_seen = False
        steps = 0
        for steps in range(1, TERMINAL_STEP_LIMIT + 1):
            group.drive(1)
            if record["intercepted"] and record["ack"] is None:
                hw = record["intercepted"][0]["hardware_time_ns"]
                for burst_value, (command, packet_id) in support._burst_commands.items():
                    parent = radio._tx_parents.get(burst_value)
                    if parent is not None and any(child.hardware_start_ns == hw
                                                  for child in parent.children.values()):
                        record["ack"] = {"burst_value": burst_value, "command_id": command.command_id,
                                         "packet_id": packet_id, "parent": parent}
            if record["ack"] is not None and not released:
                parent = record["ack"]["parent"]
                live = next((p for p in radio._tx_parents.values() if not p.terminal
                             and any(c.state == "SUBMITTED" for c in p.children.values())), None)
                if live is parent:
                    end_ns = max(c.hardware_end_ns for c in parent.children.values())
                    event = {"outcome": "TIME_ERROR", "hardware_time_ns": end_ns, "channel": 0,
                             "due_ns": worker.hardware_time_ns()}
                    worker.async_events.append(dict(event))
                    record["injected"].append(dict(event, kind="primary", sim=group.sim_seconds()))
                    released = True
            if released and not failed_seen:
                kinds = [k for k, cid, _c in ingress[id(support.ingress)]
                         if cid == record["ack"]["command_id"]]
                if "PhyTxFailedEvent" in kinds:
                    failed_seen = True
                    # 같은 burst의 늦은 중복 event와, 살아 있는 burst보다 앞선 시각의 무관한
                    # event를 한 번씩 더 넣는다 — 둘 다 재결속되거나 다른 명령에 붙으면 안 된다.
                    primary = record["injected"][0]
                    for kind, time_ns in (("duplicate", primary["hardware_time_ns"]),
                                          ("stale", primary["hardware_time_ns"] - 20_000_000_000)):
                        event = {"outcome": "TIME_ERROR", "hardware_time_ns": time_ns, "channel": 0,
                                 "due_ns": worker.hardware_time_ns()}
                        worker.async_events.append(dict(event))
                        record["late_events"].append(dict(event, kind=kind, sim=group.sim_seconds()))
            states = _transfer_states(group.members["MASS-A"], transfer_id)
            if failed_seen and ("COMPLETED" in states or "FAILED" in states):
                break
        record["steps_to_terminal"] = steps
        group.drive(30)
        record["released"], record["failed_seen"] = released, failed_seen
        record["states"] = _transfer_states(group.members["MASS-A"], transfer_id)
        record["deliveries"] = group.deliveries(delivery_start)
        record["received_at_roc"] = [event.received_data.payload for event in
                                     stage7.service_events(group.members["ROC"],
                                                           ServiceEventType.DATA_RECEIVED)]
        record["radio"], record["support"], record["worker"] = radio, support, worker
        record["client_states"] = {ep: m.client.state for ep, m in group.members.items()}
        return record
    finally:
        patcher.stop()


class OtaAcceptedTxFailureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-tx-failure-")
        cls.record = run_accepted_tx_failure(cls._work.name)

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def _roc_ingress(self):
        return self.record["ingress"][id(self.record["support"].ingress)]

    def test_intercepted_burst_is_the_roc_reack_command(self):
        record = self.record
        self.assertEqual(1, len(record["intercepted"]), record["intercepted"])
        self.assertEqual([0], record["intercepted"][0]["lanes"])
        ack = record["ack"]
        self.assertIsNotNone(ack, "가로챈 burst가 ROC의 등록된 TX 명령과 결속되지 않았다")
        self.assertEqual([ack["command_id"]], record["intercepted"][0]["waiting_commands"])
        replay_ids = {item.replay_command_id for item in record["support"].mac.state.delivery_ledger
                      if item.replay_command_id is not None}
        # 사후 확인: 그 명령은 ledger가 재-ACK로 발급한 명령이었다 (실패 뒤 ledger에서 풀리므로
        # 가로챌 때 기록한 waiting 목록이 그 사실의 근거다).
        self.assertTrue(record["intercepted"][0]["waiting_commands"])
        self.assertNotIn(ack["command_id"], replay_ids)
        self.assertEqual(ack["burst_value"], ack["parent"].request.burst_id.value)

    def test_failure_terminal_binds_once_and_no_completion_follows(self):
        record, ack = self.record, self.record["ack"]
        self.assertTrue(record["released"], "adapter 귀속 규칙이 ACK parent를 가리키는 시점이 없었다")
        kinds = [(k, code) for k, cid, code in self._roc_ingress() if cid == ack["command_id"]]
        self.assertEqual([("PhyTxAcceptedEvent", None), ("PhyTxFailedEvent", ErrorCode.RADIO_LATE_COMMAND)],
                         kinds)
        errors = [e for e in record["group"].endpoint("ROC").dependencies.internal_event_sink
                  .events_of(InternalEventType.LAYER_ERROR)
                  if e.correlation.burst_id is not None
                  and e.correlation.burst_id.value == ack["burst_value"]]
        self.assertEqual(1, len(errors))
        self.assertEqual(ErrorCode.RADIO_LATE_COMMAND, errors[0].error.code)
        completed = [e for e in record["group"].endpoint("ROC").dependencies.internal_event_sink
                     .events_of(InternalEventType.BURST_COMPLETED)
                     if e.correlation.burst_id is not None
                     and e.correlation.burst_id.value == ack["burst_value"]]
        self.assertEqual([], completed)
        self.assertNotIn(ack["burst_value"], record["support"]._burst_commands)
        self.assertNotIn(ack["command_id"],
                         [p.command_id for p in record["support"].mac.state.pending_commands])

    def test_duplicate_and_stale_errors_do_not_rebind_or_misattribute(self):
        record = self.record
        self.assertEqual(["duplicate", "stale"], [e["kind"] for e in record["late_events"]])
        failed = [(cid, code) for k, cid, code in self._roc_ingress() if k == "PhyTxFailedEvent"]
        # ROC 전체에서 실패 terminal은 가로챈 ACK 명령 하나뿐이다 — 늦은 중복·무관한 시각의 오류가
        # 같은 명령을 두 번 종결하거나 다른 명령(방송 fragment 등)에 붙지 않았다.
        self.assertEqual([(record["ack"]["command_id"], ErrorCode.RADIO_LATE_COMMAND)], failed)
        self.assertEqual(3, record["radio"]._late_command_count)

    def test_sender_wait_ends_bounded_and_data_is_delivered_once(self):
        record = self.record
        self.assertLess(record["steps_to_terminal"], TERMINAL_STEP_LIMIT)
        self.assertTrue("COMPLETED" in record["states"] or "FAILED" in record["states"],
                        record["states"])
        self.assertEqual(1, record["received_at_roc"].count(record["payload"]))

    def test_single_lane_and_the_session_is_not_inhibited(self):
        record, group = self.record, self.record["group"]
        for endpoint_id in group.members:
            worker = group.worker(endpoint_id)
            self.assertEqual({0}, set(worker.tx_lanes) | {0}, endpoint_id)
            self.assertEqual({0}, set(worker.rx_window_lanes) | {0}, endpoint_id)
        for entry in record["deliveries"]:
            self.assertEqual(0, entry["rx_lane"])
        # 현재 정책: 개별 TX 실패는 개별 terminal로 끝난다. 세션 억제·stop으로 번지지 않는다.
        self.assertFalse(group.coordinator.inhibited)
        self.assertEqual((), group.coordinator.inhibit_attempts())
        self.assertEqual({"MASS-A": "RUNNING", "MASS-B": "RUNNING", "ROC": "RUNNING"},
                         record["client_states"])


# ---------------------------------------------------------------------------
# 2. endpoint 쪽 억제·stop·정리 효과 (OTA Stage-7 group)
# ---------------------------------------------------------------------------

def _model_worker_inhibit(worker):
    """모의 worker에 실제 `DualLaneFlowgraphBackend.inhibit_tx`의 외부 계약만 입힌다.

    억제 뒤 `submit_tx_group`은 거부하고(실제 worker와 같은 계약), 결과 dict의 field 이름을
    맞춘다. 송신 버퍼 모형이 없으므로 dropped·zeroed는 0이다 — 그 의미는 실제 worker 시험이 맡는다."""

    worker.inhibited = False
    worker.inhibit_calls = 0
    worker.rejected_after_inhibit = []
    original = worker.submit_tx_group

    def inhibit_tx():
        already = worker.inhibited
        worker.inhibited = True
        worker.inhibit_calls += 1
        return {"inhibited_lanes": list(worker.active_lanes), "already_inhibited": already,
                "dropped_bursts": 0, "zeroed_bursts": 0, "graph_open": not worker.closed}

    def submit_tx_group(bursts):
        if worker.inhibited:
            worker.rejected_after_inhibit.append([b[2] for b in bursts])
            raise RuntimeError("lane 0 TX gate is inhibited")
        return original(bursts)

    worker.inhibit_tx = inhibit_tx
    worker.submit_tx_group = submit_tx_group


def _pi_like_do_inhibit(operations, worker):
    """harness operations의 `do_inhibit`을 `PiOperations.do_inhibit`과 같은 모양으로 — worker를
    실제로 부르고 결과·실패를 evidence에 남기며 실패는 그대로 올린다."""

    def do_inhibit(body):
        record = {"kind": "inhibit", "private_code": body.get("private_code")}
        try:
            record["worker"] = worker.inhibit_tx()
        except Exception as error:
            record["outcome"] = "FAILED"
            record["error"] = f"{type(error).__name__}: {error}"[:200]
            operations.evidence.append(record)
            raise
        record["outcome"] = "INHIBITED"
        operations.evidence.append(record)
        operations.calls.append("inhibit")

    operations.evidence = getattr(operations, "evidence", [])
    operations.do_inhibit = do_inhibit


def run_inhibit_stop_on_endpoints(work):
    group = ota._Group(ota.build_plain_group(work, ota.OTA_WIRING)).start()
    coordinator = group.coordinator
    for endpoint_id, member in group.members.items():
        worker = group.worker(endpoint_id)
        _model_worker_inhibit(worker)
        _pi_like_do_inhibit(member.operations, worker)
    # MASS-B는 억제와 stop 모두에 응답하지 않는 장치다 (요청이 전달되지 않는다).
    silent = _TimeoutChannel(coordinator._channels["MASS-B"], {"emergency_inhibit", "stop"})
    coordinator._channels["MASS-B"] = silent
    payload = b"\x3c" * 24
    transfer_id = _submit(group, "MASS-A", "ROC", payload)
    group.drive(3)
    record = {"group": group, "transfer_id": transfer_id, "silent": silent,
              "pre_states": {ep: m.client.state for ep, m in group.members.items()}}
    tx_log_before = len(group.medium.tx_log)

    def _layer_errors(endpoint_id):
        return [str(e.error.code) for e in group.endpoint(endpoint_id).dependencies
                .internal_event_sink.events_of(InternalEventType.LAYER_ERROR)]

    errors_before = {ep: len(_layer_errors(ep)) for ep in group.members}
    root = str(uuid.uuid4())
    coordinator.emergency_inhibit("SERVICE_SESSION_FAIL", root)
    record["root"] = root
    record["inhibit_attempts"] = [dict(a) for a in coordinator.inhibit_attempts()]
    record["client_states_after_inhibit"] = {ep: m.client.state for ep, m in group.members.items()}
    # 억제된 group에는 일반 stop barrier가 열리지 않는다 — 그 거부 자체를 기록한다.
    from vdeter.b210_system.coordinator import BarrierFailure

    bodies = {m: {"stop_at_frame_ordinal": 0,
                  "stop_deadline_host_raw_ns": coordinator._now() + 30_000_000_000}
              for m in group.members}
    try:
        coordinator.run_barrier("stop", {m: dict(b) for m, b in bodies.items()})
        record["barrier_after_inhibit"] = "OPENED"
    except BarrierFailure as error:
        record["barrier_after_inhibit"] = f"REFUSED: {error}"
    # 억제 뒤 새 송신 — 서비스 API는 받아들이는가, 매질에는 실리는가.
    late_submit = group.endpoint("MASS-A").submit(SubmitTransferRequest(
        destination=Addressed(StationId(ota.STATION["ROC"])), payload_format=OPAQUE,
        payload=b"\x11" * 24, ack_required=True))
    record["late_submit_ok"] = late_submit.is_ok
    record["late_transfer_id"] = late_submit.value.transfer_id if late_submit.is_ok else None
    group.drive(POST_INHIBIT_STEPS)
    record["tx_after_inhibit"] = [e["tx_endpoint"] for e in group.medium.tx_log[tx_log_before:]]
    record["rejected_after_inhibit"] = {ep: list(group.worker(ep).rejected_after_inhibit)
                                        for ep in group.members}
    record["late_states"] = (_transfer_states(group.members["MASS-A"], record["late_transfer_id"])
                             if record["late_transfer_id"] else None)
    record["first_states"] = _transfer_states(group.members["MASS-A"], transfer_id)
    record["layer_errors_after_inhibit"] = {
        ep: _layer_errors(ep)[errors_before[ep]:] for ep in group.members}
    record["mass_a_pending_after_inhibit"] = {
        "pending_commands": len(group.endpoint("MASS-A").stage4.mac.state.pending_commands),
        "burst_commands": len(group.endpoint("MASS-A").stage4._burst_commands),
        "rx_pending": len(getattr(group.radio("MASS-A"), "_rx_pending", None) or ())}
    # 억제된 endpoint는 다시 start할 수 없다.
    mass_a = group.endpoint("MASS-A")
    configuration = mass_a.dependencies.configuration.endpoint
    record["start_after_inhibit"] = mass_a.start(ServiceStartRequest(
        local_station_id=configuration.station_id, role=configuration.role))
    # 세션 예외 경로와 같은 stop — 무응답 장치는 TIMEOUT으로 남아야 한다.
    record["stop_outcomes"] = coordinator.stop_after_failure(bodies)
    record["client_states_after_stop"] = {ep: m.client.state for ep, m in group.members.items()}
    record["ops_calls_after_stop"] = {ep: list(m.operations.calls) for ep, m in group.members.items()}
    # 중복 호출 — 교착도, 가짜 성공도 없어야 한다.
    coordinator.emergency_inhibit("SERVICE_SESSION_FAIL", str(uuid.uuid4()))
    record["inhibit_attempts_after_duplicate"] = [dict(a) for a in coordinator.inhibit_attempts()]
    record["stop_outcomes_duplicate"] = coordinator.stop_after_failure(bodies)
    record["inhibit_calls"] = {ep: group.worker(ep).inhibit_calls for ep in group.members}
    # launcher 종료 경로의 lease 정리 — STOPPED에 도달한 endpoint에만 (launcher가 stop COMMIT 뒤 끝난다).
    record["lease_after"] = {}
    for endpoint_id in ("MASS-A", "ROC"):
        radio = group.radio(endpoint_id)
        radio.close_qualification_lease()
        record["lease_after"][endpoint_id] = {"lease_state": radio._lease.state,
                                              "worker_detached": radio._lease.worker is None,
                                              "worker_closed": group.worker(endpoint_id).closed}
    record["lease_after"]["MASS-B"] = {"lease_state": group.radio("MASS-B")._lease.state,
                                       "worker_detached": group.radio("MASS-B")._lease.worker is None,
                                       "worker_closed": group.worker("MASS-B").closed}
    return record


class OtaInhibitStopOnEndpointsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-inhibit-stop-")
        cls.record = run_inhibit_stop_on_endpoints(cls._work.name)

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_inhibit_reaches_each_responsive_endpoint_and_records_the_silent_one(self):
        attempts = {a["endpoint_id"]: a for a in self.record["inhibit_attempts"]}
        self.assertEqual({"MASS-A", "MASS-B", "ROC"}, set(attempts))
        for endpoint_id in ("MASS-A", "ROC"):
            self.assertEqual("COMPLETED", attempts[endpoint_id]["outcome"], attempts[endpoint_id])
            self.assertEqual("TX_INHIBITED", attempts[endpoint_id]["endpoint_state"])
            self.assertEqual(1, self.record["inhibit_calls"][endpoint_id] - 1, endpoint_id)
        self.assertEqual("TIMEOUT", attempts["MASS-B"]["outcome"], attempts["MASS-B"])
        self.assertEqual(0, self.record["inhibit_calls"]["MASS-B"])
        self.assertEqual("RUNNING", self.record["client_states_after_inhibit"]["MASS-B"])
        for attempt in attempts.values():
            self.assertEqual(self.record["root"], attempt["root_cause_id"])
            self.assertEqual("SERVICE_SESSION_FAIL", attempt["private_code"])
            self.assertGreaterEqual(attempt["finished_host_raw_ns"], attempt["requested_host_raw_ns"])
        # MASS-B(가운데 순서)의 무응답이 뒤따르는 ROC의 억제를 막지 않았다.
        self.assertEqual(["MASS-A", "MASS-B", "ROC"], [a["endpoint_id"] for a in self.record["inhibit_attempts"]])

    def test_inhibited_endpoints_emit_nothing_more_and_reject_submits_at_the_worker(self):
        record = self.record
        self.assertNotIn("MASS-A", record["tx_after_inhibit"])
        self.assertNotIn("ROC", record["tx_after_inhibit"])
        # ROC 방송·재-ACK는 계속 시도되지만 worker 경계에서 거부된다 — 억제 뒤 새 burst가 매질에 없다.
        self.assertTrue(record["rejected_after_inhibit"]["ROC"], record["rejected_after_inhibit"])
        self.assertEqual([], record["rejected_after_inhibit"]["MASS-B"])
        # 현재 정책(관찰): 서비스 API `submit`은 억제를 보지 않고 받아들인다. 송신은 radio 경계에서
        # 거부되고(`schedule_tx` → RADIO_STREAM_FAILED → `DependencyFailedEvent`), 억제 전부터
        # 대기하던 전송과 억제 뒤 새 전송 모두 유한 시간 안에 **FAILED**로 끝난다 — 완료로 덮이지도,
        # 영원히 QUEUED로 남지도 않는다.
        self.assertTrue(record["late_submit_ok"])
        self.assertTrue(record["rejected_after_inhibit"]["MASS-A"], record["rejected_after_inhibit"])
        self.assertEqual("FAILED", record["first_states"][-1], record["first_states"])
        self.assertEqual("FAILED", record["late_states"][-1], record["late_states"])
        self.assertNotIn("COMPLETED", record["first_states"] + record["late_states"])
        pending = record["mass_a_pending_after_inhibit"]
        self.assertEqual((0, 0), (pending["burst_commands"], pending["rx_pending"]), pending)

    def test_start_is_refused_on_an_inhibited_endpoint(self):
        # 이미 RUNNING인 endpoint는 `start()`를 SERVICE_ALREADY_STARTED로 먼저 거부한다 — 억제 전과
        # 같은 계약이다. 억제가 남긴 것은 endpoint gate의 TX-inhibited 표지이며, start 중이던
        # endpoint의 거부(`fail_pending_start`)는 세션 시험(3)이 본다.
        result = self.record["start_after_inhibit"]
        self.assertTrue(result.is_err)
        self.assertIn("SERVICE_ALREADY_STARTED", str(result.error))
        group = self.record["group"]
        self.assertEqual({"MASS-A": True, "MASS-B": False, "ROC": True},
                         {ep: group.endpoint(ep)._tx_inhibited for ep in group.members})

    def test_normal_stop_barrier_is_refused_but_per_endpoint_stop_proceeds(self):
        record = self.record
        self.assertTrue(record["barrier_after_inhibit"].startswith("REFUSED"), record["barrier_after_inhibit"])
        self.assertIn("TX-inhibited", record["barrier_after_inhibit"])
        outcomes = record["stop_outcomes"]
        for endpoint_id in ("MASS-A", "ROC"):
            self.assertEqual(("STOPPED", "PREPARED", "COMPLETED"),
                             (outcomes[endpoint_id]["outcome"], outcomes[endpoint_id]["prepare"],
                              outcomes[endpoint_id]["commit"]), outcomes[endpoint_id])
            self.assertEqual("STOPPED", record["client_states_after_stop"][endpoint_id])
            self.assertIn("stop", record["ops_calls_after_stop"][endpoint_id])
        self.assertEqual("TIMEOUT", outcomes["MASS-B"]["outcome"], outcomes["MASS-B"])
        self.assertNotEqual("STOPPED", record["client_states_after_stop"]["MASS-B"])
        self.assertNotIn("stop", record["ops_calls_after_stop"]["MASS-B"])
        self.assertEqual([("emergency_inhibit", None), ("stop", "PREPARE")],
                         record["silent"].swallowed[:2])

    def test_duplicate_inhibit_and_stop_neither_hang_nor_invent_success(self):
        record = self.record
        self.assertEqual(6, len(record["inhibit_attempts_after_duplicate"]))
        second = {a["endpoint_id"]: a for a in record["inhibit_attempts_after_duplicate"][3:]}
        for endpoint_id in ("MASS-A", "ROC"):
            self.assertEqual("COMPLETED", second[endpoint_id]["outcome"])
            self.assertEqual(2, record["inhibit_calls"][endpoint_id])
        self.assertEqual("TIMEOUT", second["MASS-B"]["outcome"])
        duplicate = record["stop_outcomes_duplicate"]
        self.assertEqual("TIMEOUT", duplicate["MASS-B"]["outcome"])
        for endpoint_id in ("MASS-A", "ROC"):
            self.assertIn(duplicate[endpoint_id]["outcome"], ("STOPPED", "NOT_STOPPED"))

    def test_lease_cleanup_follows_stop_only_where_stop_landed(self):
        lease = self.record["lease_after"]
        for endpoint_id in ("MASS-A", "ROC"):
            self.assertEqual({"lease_state": "CLOSED", "worker_detached": True, "worker_closed": True},
                             lease[endpoint_id], endpoint_id)
        # 무응답 장치의 정리를 PASS로 만들지 않는다 — lease는 열린 채 남고 그 사실이 기록이다.
        self.assertFalse(lease["MASS-B"]["worker_closed"])
        self.assertFalse(lease["MASS-B"]["worker_detached"])


# ---------------------------------------------------------------------------
# 3. 세션 실패 → 억제 → stop (실제 run_mass_roc_session 예외 경로, fake endpoint 하니스)
# ---------------------------------------------------------------------------

class SessionFailureShutdownTest(unittest.TestCase):
    """`test_ota_cfo_failure_path.py::test_session_failure_inhibits_every_endpoint_then_stops_each`와
    같은 하니스에, 한 endpoint가 억제·stop 모두 무응답인 경우와 결과 기록의 세부를 더한다."""

    def setUp(self):
        from tests.unit import test_ota_cfo_failure_path as base

        self.base = base
        self.cm = base.cm
        self.trace = SimpleNamespace(events=[])
        trace = self.trace

        class _Trace:
            def emit(self, event, **fields):
                trace.events.append((event, fields))

            def close(self):
                pass

        for name, value in (
                ("run_p0_prepare_configure_arm", lambda *a, **k: None),
                ("_open_session_trace", lambda run_root, run_id: _Trace()),
                ("_worker_process_count", lambda: 0),
                ("_rediscover_b210", lambda serials: {}),
                ("_live_b210_speed_map", lambda: {})):
            patcher = mock.patch.object(self.cm, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(self.cm.subprocess, "run",
                                    lambda *a, **k: SimpleNamespace(stdout="throttled=0x0"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self._tmp = tempfile.TemporaryDirectory(prefix="ota-session-fail-")
        self.addCleanup(self._tmp.cleanup)

    def _run(self, *, silent_endpoint=None):
        base = self.base
        coordinator, clients, endpoints = base._build_group(base._Clock())
        for member in list(coordinator._channels):
            coordinator._channels[member] = base._GuardedChannel(coordinator._channels[member])
        silent = None
        if silent_endpoint is not None:
            silent = _TimeoutChannel(coordinator._channels[silent_endpoint],
                                     {"emergency_inhibit", "stop"})
            coordinator._channels[silent_endpoint] = silent
        # 세션 예외: MASS-A host fit FAIL (barrier 자체는 COMPLETED).
        clients["MASS-A"]._operations.acquire_host_time = lambda body: {
            "summary_type": "HOST_AFFINE_FIT_V1", "outcome": "FAIL"}
        with self.assertRaises(RuntimeError) as raised:
            self.cm.run_mass_roc_session(
                coordinator, base._session_resolved(), None, self._tmp.name, run_id="run-ota-fail",
                metadata={}, configs_dir=self._tmp.name, gain_artifact_path=None,
                test_plan_sha=None, processes=None)
        with open(os.path.join(self._tmp.name, "evidence", "operational_service",
                               "session_result.json"), encoding="utf-8") as handle:
            result = json.load(handle)
        return SimpleNamespace(coordinator=coordinator, clients=clients, endpoints=endpoints,
                               silent=silent, raised=raised.exception, result=result)

    def test_original_cause_is_kept_and_nothing_is_promoted(self):
        run = self._run()
        self.assertIn("session FAIL", str(run.raised))
        self.assertEqual("FAIL", run.result["status"])
        self.assertIn("MASS-A host affine fit FAIL", run.result["error"])
        self.assertTrue(run.result["inhibited"])
        self.assertEqual(0, run.result["hardware_lifecycle"]["endpoint_stop"])
        self.assertEqual([], run.result["workloads"])
        events = [name for name, _fields in self.trace.events]
        self.assertLess(events.index("session_exception"), events.index("failure_shutdown"))
        self.assertLess(events.index("failure_shutdown"), events.index("session_closed"))
        closed = dict(next(fields for name, fields in self.trace.events if name == "session_closed"))
        self.assertEqual("FAIL", closed["status"])
        self.assertIn("host affine fit FAIL", closed["error"])
        self.assertFalse(os.path.exists(os.path.join(self._tmp.name, "evidence", "readiness")))

    def test_silent_endpoint_is_recorded_as_timeout_and_the_others_still_stop(self):
        run = self._run(silent_endpoint="MASS-B")
        shutdown = run.result["failure_shutdown"]
        attempts = {a["endpoint_id"]: a for a in shutdown["emergency_inhibit"]}
        self.assertEqual({"MASS-A": "COMPLETED", "MASS-B": "TIMEOUT", "ROC": "COMPLETED"},
                         {m: a["outcome"] for m, a in attempts.items()})
        self.assertTrue(all(str(uuid.UUID(a["root_cause_id"])) == a["root_cause_id"]
                            for a in attempts.values()))
        self.assertEqual({"MASS-A": "STOPPED", "MASS-B": "TIMEOUT", "ROC": "STOPPED"},
                         {m: s["outcome"] for m, s in shutdown["stop"].items()})
        for member in ("MASS-A", "ROC"):
            self.assertIn("do_inhibit", run.clients[member]._operations.calls)
            self.assertIn("do_stop", run.clients[member]._operations.calls)
            self.assertEqual("STOPPED", run.clients[member].state)
            self.assertEqual("group emergency inhibit", run.endpoints[member].failed.message)
        # 무응답 장치는 억제도 stop도 받지 못했고, 그 사실이 가짜 STOPPED로 덮이지 않았다.
        self.assertNotIn("do_inhibit", run.clients["MASS-B"]._operations.calls)
        self.assertNotIn("do_stop", run.clients["MASS-B"]._operations.calls)
        self.assertNotEqual("STOPPED", run.clients["MASS-B"].state)
        self.assertIsNone(run.endpoints["MASS-B"].failed)
        self.assertEqual([("emergency_inhibit", None), ("stop", "PREPARE")], run.silent.swallowed)
        self.assertEqual("FAIL", run.result["status"])

    def test_repeated_shutdown_calls_after_the_session_do_not_hang(self):
        run = self._run(silent_endpoint="MASS-B")
        coordinator = run.coordinator
        before = len(coordinator.inhibit_attempts())
        coordinator.emergency_inhibit("SERVICE_SESSION_FAIL", str(uuid.uuid4()))
        self.assertEqual(before + 3, len(coordinator.inhibit_attempts()))
        bodies = {m: {"stop_at_frame_ordinal": 0, "stop_deadline_host_raw_ns": 2 * 10 ** 12}
                  for m in run.clients}
        outcomes = coordinator.stop_after_failure(bodies)
        self.assertEqual("TIMEOUT", outcomes["MASS-B"]["outcome"])
        for member in ("MASS-A", "ROC"):
            self.assertEqual("STOPPED", outcomes[member]["outcome"])


if __name__ == "__main__":
    unittest.main()
