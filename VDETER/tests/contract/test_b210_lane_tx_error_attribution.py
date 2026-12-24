"""B210 lane adapter: 늦은 명령 오류(`TIME_ERROR`)를 어느 burst에 붙이는가.

실측(DIAG RF 3 run, async 166건)으로 확인한 사실만 쓴다.

- 모든 async event에 장치 시각이 있고, `BURST_ACK` 시각은 burst 끝 +179~211 ns다.
- group마다 두 channel이 모두 event를 낸다(한 lane만 실은 group도 zero companion 때문에 둘).
  그래서 channel로는 burst를 가릴 수 없다.
- `TIME_ERROR` 시각은 늦은 group이 stream 맨 앞에 온 **검출 시각**이다(앞 burst 끝 +363 ns부터
  125 µs 동안 9개 시각 × 2 channel = 18건). 늦은 burst의 예정 시작보다 항상 뒤다.

장치는 제출 순서대로 내보내고 adapter는 제출 시각 순서를 강제하므로, 검출 시각 `t`의 오류는 `t`까지
시작이 지난 burst 가운데 가장 늦게 시작한 burst의 것이거나 그 burst도 함께 늦게 만든다. 그 burst가
이미 종결됐으면 중복이므로 다른 burst로 옮기지 않는다.

확정할 수 없는 것은 그대로 둔다: 오류 시각이 다음 burst 시작을 넘긴 경우 **앞** burst가 실패했는지는
시각으로 알 수 없다(시험 2). 시각 없는 오류와 `UNDERFLOW`·`SEQUENCE_ERROR`는 실측 사례가 없어 기존
규칙(가장 오래된 제출 burst)을 유지한다 — 잔여 위험이다(시험 6). 실제 B210을 열지 않는다.
"""

import os
import sys
import threading
import unittest
import uuid
from types import SimpleNamespace

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.abspath(os.path.join(_HERE, "..", "..", "src"))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vdeter.b210_system import radio_adapter as RA  # noqa: E402
from vdeter.b210_system.configuration import UPPER_CHANNEL_NAME  # noqa: E402
from vdeter.common.contracts.radio import (  # noqa: E402
    RadioDeviceState,
    RadioTxRequest,
    SAMPLE_FORMAT_CF32LE,
    SampleBlock,
    SampleContinuity,
)
from vdeter.common.errors import ErrorCode  # noqa: E402
from vdeter.common.events import InternalEventType  # noqa: E402
from vdeter.common.identifiers import BurstId, PhysicalChannel  # noqa: E402
from vdeter.common.results import Ok  # noqa: E402
from vdeter.common.time import ClockDomain, TimePoint  # noqa: E402

_UTC_BASE_NS = 1_790_000_000_000_000_000
_SLOT_NS = 26_666_667
_TUNE_HZ = 161_837_500
_CHANNEL = PhysicalChannel(UPPER_CHANNEL_NAME)
#: 실측 간격: 늦은 group의 packet 9개가 약 125 µs에 걸쳐 버려진다.
_PACKET_STEP_NS = 15_645


class _Worker:
    def __init__(self):
        self.now_ns = 0

    def submit_tx_group(self, bursts):
        return None

    def hardware_time_ns(self):
        return self.now_ns


class _Sidecar:
    def __init__(self):
        self.plans = {}

    def reserve_burst(self, burst_id_value, endpoint_id, channel_name, *, pairwise_edge=None):
        return Ok(self.plans[burst_id_value])

    def terminal_burst(self, burst_id_value, outcome):
        return None


class _TimeSource:
    def now_monotonic(self):
        return TimePoint.from_nanoseconds(1, ClockDomain.MONOTONIC, "test-monotonic")


class _Probe(RA.LaneB210RadioAdapter):
    """production `schedule_tx`·async 소비·완결 판정을 그대로 쓰고 publish만 기록한다."""

    __slots__ = ("now_ns", "published")

    def qualification_hardware_time_ns(self):  # noqa: D102
        return Ok(self.now_ns)

    def _publish_locked(self, event_type, payload, correlation, *, error=None):  # noqa: D102
        burst = correlation.burst_id.value if correlation.burst_id is not None else None
        self.published.append((event_type, burst, error.code if error is not None else None))

    def _finish_retune_locked(self, parent):  # noqa: D102
        pass

    def _emit_status_changed_locked(self):  # noqa: D102
        pass


def _probe() -> _Probe:
    probe = object.__new__(_Probe)
    probe._lock = threading.RLock()
    probe._condition = threading.Condition(threading.RLock())
    probe._resolved = SimpleNamespace(
        run_mode="OPERATIONAL", rf_tune_for_channel=lambda _name: _TUNE_HZ)
    probe._terminal_keys = set()
    probe._generation = 0
    probe._tx_parents = {}
    probe._tx_terminal_outcomes = {}
    probe._rx_children = {}
    probe._sidecar = _Sidecar()
    probe._endpoint_id = "ROC"
    probe._pairwise_edge = None
    probe._bridge = SimpleNamespace(utc_label_to_hardware_ns=lambda ns: ns - _UTC_BASE_NS)
    probe._last_tx_tune_hz = _TUNE_HZ
    probe._lease = SimpleNamespace(worker=_Worker())
    probe._lane_dispatcher = None
    probe._stopping = False
    probe._state = RadioDeviceState.RUNNING
    probe._tx_rejected = {_CHANNEL.name: 0}
    probe._late_command_count = 0
    probe._underflow_count = 0
    probe._time_source = _TimeSource()
    probe._private_faults = []
    probe.now_ns = 0
    probe.published = []
    return probe


def _submit(test, probe, hardware_start_ns, lanes=(0,)):
    burst = str(uuid.uuid4())
    probe._sidecar.plans[burst] = SimpleNamespace(
        children=tuple((lane, f"C{lane + 1}") for lane in lanes), fanout_scope="ADDRESSED")
    at = TimePoint.from_nanoseconds(_UTC_BASE_NS + hardware_start_ns, ClockDomain.UTC, "test-utc")
    samples = SampleBlock(SAMPLE_FORMAT_CF32LE, 307_200, 8_192, b"\x00" * (8_192 * 8), at,
                          SampleContinuity.CONTIGUOUS)
    accepted = probe.schedule_tx(RadioTxRequest(BurstId(burst), _CHANNEL, at, samples))
    test.assertTrue(accepted.is_ok, accepted)
    return burst


def _event(probe, outcome, hardware_time_ns, channel=0):
    with probe._condition:
        probe._consume_async_locked(
            {"outcome": outcome, "hardware_time_ns": hardware_time_ns, "channel": channel})


def _late_group_events(probe, first_time_ns, packets=9):
    """실측 모양: 검출 시각마다 두 channel이 한 건씩, packet 수만큼 이어진다."""

    for index in range(packets):
        for channel in (0, 1):
            _event(probe, "TIME_ERROR", first_time_ns + index * _PACKET_STEP_NS, channel)


def _complete_by_time(probe, now_ns):
    """production 시간 기반 완결(+500 ms) 판정을 돌린다."""

    worker = probe._lease.worker
    worker.now_ns = now_ns
    probe._poll_rx_unlocked(worker, ())


def _errors(probe):
    return [(burst, code) for kind, burst, code in probe.published
            if kind is InternalEventType.LAYER_ERROR]


def _completed(probe):
    return [burst for kind, burst, _code in probe.published
            if kind is InternalEventType.BURST_COMPLETED]


class LateCommandAttributionTest(unittest.TestCase):
    def test_1_late_later_burst_does_not_fail_the_earlier_pending_burst(self):
        probe = _probe()
        earlier = _submit(self, probe, 440_000_000)
        later = _submit(self, probe, 600_000_000)
        # 앞 burst는 송출을 마치고 완료 확인을 기다린다. 뒤 burst가 늦어 시작 5 ms 뒤에 검출됐다.
        _late_group_events(probe, 605_000_000)
        self.assertEqual([(later, ErrorCode.RADIO_LATE_COMMAND)], _errors(probe))
        self.assertEqual([earlier], list(probe._tx_parents))
        _complete_by_time(probe, 600_000_000 + _SLOT_NS + 500_000_001)
        self.assertEqual([earlier], _completed(probe))
        self.assertEqual(18, probe._late_command_count)

    def test_2_error_before_the_next_start_belongs_to_the_earlier_burst(self):
        probe = _probe()
        earlier = _submit(self, probe, 440_000_000)
        later = _submit(self, probe, 600_000_000)
        # 뒤 burst는 아직 시작 전이므로 원인일 수 없다 — 확정 가능한 경우다.
        _late_group_events(probe, 450_000_000)
        self.assertEqual([(earlier, ErrorCode.RADIO_LATE_COMMAND)], _errors(probe))
        self.assertEqual([later], list(probe._tx_parents))

    def test_2_error_past_the_next_start_leaves_the_earlier_burst_undecided(self):
        """한계: 앞 burst가 다음 burst 시작 뒤에야 늦게 검출됐다면 시각으로는 구분할 수 없다.

        이때 뒤 burst는 어느 쪽이든 늦는다(앞 burst 뒤에 서 있으므로) — 뒤 burst만 실패로 확정하고
        앞 burst는 임의로 실패 처리하지 않는다. 앞 burst의 실제 결과는 이 경로로 알 수 없다.
        """

        probe = _probe()
        earlier = _submit(self, probe, 440_000_000)
        later = _submit(self, probe, 600_000_000)
        # 앞 burst의 packet 9개 × 2 channel, 이어서 뒤 burst의 것 — adapter에는 구분 정보가 없다.
        _late_group_events(probe, 601_000_000)
        _late_group_events(probe, 601_000_000 + 9 * _PACKET_STEP_NS)
        self.assertEqual([(later, ErrorCode.RADIO_LATE_COMMAND)], _errors(probe))
        self.assertEqual([earlier], list(probe._tx_parents))
        self.assertEqual("SUBMITTED", probe._tx_parents[earlier].children[0].state)

    def test_3_duplicate_errors_of_a_terminal_burst_do_not_move_to_other_bursts(self):
        probe = _probe()
        earlier = _submit(self, probe, 440_000_000)
        failed = _submit(self, probe, 600_000_000)
        following = _submit(self, probe, 760_000_000)
        _late_group_events(probe, 605_000_000)
        # 첫 event로 종결된 뒤의 17건은 앞 burst에도, 아직 시작 전인 뒤 burst에도 붙지 않는다.
        self.assertEqual([(failed, ErrorCode.RADIO_LATE_COMMAND)], _errors(probe))
        self.assertEqual([earlier, following], list(probe._tx_parents))
        for burst in (earlier, following):
            self.assertEqual("SUBMITTED", probe._tx_parents[burst].children[0].state)

    def test_3_error_after_a_burst_completed_is_not_moved_to_an_earlier_pending_burst(self):
        probe = _probe()
        earlier = _submit(self, probe, 440_000_000)
        # 앞 burst는 ACK 대응 창(끝 +1 s) 밖에서 완료 확인을 기다리는 상태다.
        acknowledged = _submit(self, probe, 2_000_000_000)
        with probe._condition:
            # 실측 모양: burst 끝 +약 200 ns의 BURST_ACK.
            probe._consume_async_locked(
                {"outcome": "BURST_ACK", "hardware_time_ns": 2_000_000_000 + _SLOT_NS + 200})
        self.assertEqual([acknowledged], _completed(probe))
        _late_group_events(probe, 2_000_000_000 + _SLOT_NS + 400)
        self.assertEqual([], _errors(probe))
        self.assertEqual([earlier], list(probe._tx_parents))
        self.assertEqual("SUBMITTED", probe._tx_parents[earlier].children[0].state)

    def test_4_error_before_any_burst_has_started_is_not_attributed(self):
        probe = _probe()
        future = _submit(self, probe, 600_000_000)
        _late_group_events(probe, 300_000_000)
        self.assertEqual([], _errors(probe))
        self.assertEqual("SUBMITTED", probe._tx_parents[future].children[0].state)

    def test_5_dual_lane_group_fails_once_from_its_event_pair(self):
        probe = _probe()
        earlier = _submit(self, probe, 440_000_000)
        group = _submit(self, probe, 600_000_000, lanes=(0, 1))
        _late_group_events(probe, 605_000_000)
        self.assertEqual([(group, ErrorCode.RADIO_LATE_COMMAND)], _errors(probe))
        self.assertEqual([earlier], list(probe._tx_parents))
        self.assertEqual({0: "FAILED", 1: "FAILED"},
                         probe._tx_terminal_outcomes[group]["children"])

    def test_5_single_event_on_a_dual_lane_group_fails_one_lane_only(self):
        probe = _probe()
        group = _submit(self, probe, 600_000_000, lanes=(0, 1))
        _event(probe, "TIME_ERROR", 605_000_000, channel=0)
        # 한 건만 왔다 — 기존 규약대로 한 lane만 실패로 두고 group은 아직 종결하지 않는다.
        self.assertEqual([], _errors(probe))
        self.assertEqual(["FAILED", "SUBMITTED"],
                         [child.state for child in probe._tx_parents[group].children.values()])

    def test_6_residual_errors_without_time_or_of_other_kinds_keep_the_oldest_rule(self):
        """잔여 위험: 시각 없는 오류와 `UNDERFLOW`·`SEQUENCE_ERROR`는 실측 사례가 없어 귀속 근거를
        확인하지 못했다. 기존대로 가장 오래된 제출 burst에 붙는다 — 뒤 burst의 오류였다면 틀린다."""

        for outcome, event_time, code in (
            ("TIME_ERROR", None, ErrorCode.RADIO_LATE_COMMAND),
            ("UNDERFLOW", 610_000_000, ErrorCode.RADIO_TX_UNDERFLOW),
            ("SEQUENCE_ERROR", 610_000_000, ErrorCode.RADIO_STREAM_FAILED),
        ):
            with self.subTest(outcome=outcome, event_time=event_time):
                probe = _probe()
                oldest = _submit(self, probe, 440_000_000)
                later = _submit(self, probe, 600_000_000)
                _event(probe, outcome, event_time)
                self.assertEqual([(oldest, code)], _errors(probe))
                self.assertEqual([later], list(probe._tx_parents))


if __name__ == "__main__":
    unittest.main()
