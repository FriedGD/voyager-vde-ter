"""B210 lane 경로: 장치가 수락한 TX의 늦은 명령 실패가 MAC 명령 terminal로 전달되는가 (RF-off).

production `LaneB210RadioAdapter`·`LaneStage5Support`·frozen MAC으로 된 Stage 7 software group에서
fake dual-lane worker만 바꾼다. ROC가 MASS-A에 보내는 첫 MAC ACK burst를 worker가 매질에 싣지
않고, `BURST_ACK` 대신 async `TIME_ERROR`를 돌려준다(B210에서 늦은 명령이 송출되지 않는 모형).
오류의 burst 귀속은 adapter의 기존 규칙(첫 non-terminal parent의 SUBMITTED child)을 그대로 쓰므로,
그 규칙이 ACK parent를 가리키는 시점에만 오류를 흘린다.

이 software group에서는 송신측 short data 재전송이 구조적 RAC 용량으로 거부돼(기존 성질) 재전송→재-ACK
왕복은 여기서 볼 수 없다. 재-ACK 왕복은 Stage 5 software 시험이 확인하고, 이 시험은 lane 경로에서
실패 terminal 결속과 재-ACK 허용 조건(`may_schedule_replay`)의 해제까지를 확인한다.

실제 B210을 열지 않는다. 실물 B210의 TIME_ERROR 뒤 MAC 종결·재-ACK 회복은 RF 미검증이다.
"""

import unittest
from collections import defaultdict
from unittest import mock

from vdeter.common.addressing import Addressed
from vdeter.common.contracts.service import SubmitTransferRequest
from vdeter.common.errors import ErrorCode
from vdeter.common.events import InternalEventType, ServiceEventType
from vdeter.common.identifiers import PayloadFormat, StationId
from vdeter.mac.ack import may_schedule_replay
from vdeter.mac.tdma import frame_ordinal_at_nanoseconds
from vdeter.runtime.mac_commands import MacIngressQueue

from tests.support.stage4 import HAS_CRYPTO
from tests.support.stage7 import (
    STATION_BY_ENDPOINT,
    build_stage7_software_group,
    drive_stage7_group,
    service_events,
    start_stage7_group,
)

OPAQUE = PayloadFormat("test.stage0.opaque")


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class Stage7AcceptedTxLateCommandTest(unittest.TestCase):
    def setUp(self):
        self.ingress = defaultdict(list)
        original = MacIngressQueue.enqueue
        ingress = self.ingress

        def enqueue(queue, payload, *args, **kwargs):
            error = getattr(payload, "error", None)
            ingress[id(queue)].append(
                (type(payload).__name__, getattr(payload, "command_id", None),
                 getattr(error, "code", None)))
            return original(queue, payload, *args, **kwargs)

        patcher = mock.patch.object(MacIngressQueue, "enqueue", enqueue)
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.clock, self.medium, _plan, self.coordinator, self.members,
         self.resolved) = build_stage7_software_group()
        start_stage7_group(self.clock, self.medium, self.coordinator, self.members, self.resolved)

    def _transfer_states(self, sender, transfer_id):
        return [
            event.transfer_state.value
            for event in service_events(self.members[sender], ServiceEventType.TRANSFER_STATE_CHANGED)
            if event.transfer_id == transfer_id and event.transfer_state is not None
        ]

    def test_late_command_on_accepted_ack_reaches_mac_and_releases_the_reack_gate(self):
        roc = self.members["ROC"].endpoint
        radio = roc.dependencies.radio
        worker = radio._lease.worker
        support = roc.stage4
        intercepted = []
        armed = {"value": False}
        original_submit = worker.submit_tx_group

        def submit_tx_group(bursts):
            lanes = {lane for lane, _data, _t in bursts}
            if armed["value"] and lanes == {0}:
                # 첫 unicast(ROC→MASS-A) burst: 매질에 싣지 않고 완료 ACK도 만들지 않는다.
                armed["value"] = False
                intercepted.append(bursts[0][2])
                return None
            return original_submit(bursts)

        worker.submit_tx_group = submit_tx_group
        self.addCleanup(setattr, worker, "submit_tx_group", original_submit)

        payload = b"\x5a" * 24
        submitted = self.members["MASS-A"].endpoint.submit(SubmitTransferRequest(
            destination=Addressed(StationId(STATION_BY_ENDPOINT["ROC"])),
            payload_format=OPAQUE, payload=payload, ack_required=True))
        self.assertTrue(submitted.is_ok, getattr(submitted, "error", None))
        transfer_id = submitted.value.transfer_id
        armed["value"] = True

        ack = None
        released = False
        for _ in range(4000):
            drive_stage7_group(self.clock, self.members, 1)
            if intercepted and ack is None:
                replay_ids = {item.replay_command_id for item in support.mac.state.delivery_ledger
                              if item.replay_command_id is not None}
                for burst_value, (command, _pid) in support._burst_commands.items():
                    parent = radio._tx_parents.get(burst_value)
                    if (command.command_id in replay_ids and parent is not None
                            and any(child.hardware_start_ns == intercepted[0]
                                    for child in parent.children.values())):
                        ack = (burst_value, command.command_id, parent)
                self.assertIsNotNone(ack, "가로챈 unicast burst가 ROC의 재-ACK 명령이 아니다")
            if ack is not None and not released:
                first = next((p for p in radio._tx_parents.values() if not p.terminal
                              and any(c.state == "SUBMITTED" for c in p.children.values())), None)
                if first is ack[2]:
                    end_ns = max(c.hardware_end_ns for c in ack[2].children.values())
                    worker.async_events.append({
                        "outcome": "TIME_ERROR", "hardware_time_ns": end_ns,
                        "channel": 0, "due_ns": worker.hardware_time_ns()})
                    released = True
            states = self._transfer_states("MASS-A", transfer_id)
            if "COMPLETED" in states or "FAILED" in states:
                break
        drive_stage7_group(self.clock, self.members, 30)

        self.assertIsNotNone(ack, "ROC ACK burst를 가로채지 못했다")
        self.assertTrue(released, "adapter 귀속 규칙이 ACK parent를 가리키는 시점이 없었다")
        burst_value, command_id, _parent = ack
        errors = [e for e in roc.dependencies.internal_event_sink.events_of(InternalEventType.LAYER_ERROR)
                  if e.correlation.burst_id is not None and e.correlation.burst_id.value == burst_value]
        self.assertEqual(1, len(errors))
        self.assertEqual(ErrorCode.RADIO_LATE_COMMAND, errors[0].error.code)
        roc_ingress = self.ingress[id(support.ingress)]
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxFailedEvent"],
                         [kind for kind, cid, _code in roc_ingress if cid == command_id])
        self.assertEqual([ErrorCode.RADIO_LATE_COMMAND],
                         [code for kind, cid, code in roc_ingress
                          if cid == command_id and kind == "PhyTxFailedEvent"])
        self.assertNotIn(command_id, [p.command_id for p in support.mac.state.pending_commands])
        self.assertNotIn(burst_value, support._burst_commands)
        self.assertEqual([], [item.key for item in support.mac.state.delivery_ledger
                              if item.replay_command_id == command_id])
        # 재-ACK 허용 조건이 풀렸다: 같은 record에 다음 frame의 재-ACK를 예약할 수 있다.
        records = [item for item in support.mac.state.delivery_ledger
                   if item.replay_context is not None]
        self.assertTrue(records, "재-ACK 문맥을 가진 수신 record가 없다")
        next_frame = frame_ordinal_at_nanoseconds(self.clock.now_utc().total_nanoseconds()) + 1
        self.assertTrue(all(may_schedule_replay(item, next_frame) for item in records))
        # 송신측 흐름은 대기에 고정되지 않고 terminal에 도달한다.
        states = self._transfer_states("MASS-A", transfer_id)
        self.assertTrue("COMPLETED" in states or "FAILED" in states, states)
        received = [event.received_data.payload
                    for event in service_events(self.members["ROC"], ServiceEventType.DATA_RECEIVED)]
        self.assertEqual(1, received.count(payload))


if __name__ == "__main__":
    unittest.main()
