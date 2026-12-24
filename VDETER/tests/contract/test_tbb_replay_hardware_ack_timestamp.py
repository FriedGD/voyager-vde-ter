# -*- coding: utf-8 -*-
"""실제 device hardware TX timestamp 보존 계약 반례시험 (동결 명세 v1.1.3 §6.6).

증명 대상은 둘이다.

1. **관찰값이 실제로 보존된다** — async `BURST_ACK`의 `hardware_time_ns`가 live 경로와
   늦은 도착 경로 모두에서 유계 terminal 원장에 남고 `tx_burst_state()`로 읽힌다.
2. **그 밖의 모든 것이 불변이다** — window 판정, 시간 기반 완결 임계, 오류 분류,
   terminal state, `completed_at`, publish event, `sidecar.terminal_burst` 호출,
   `PARTIAL_RF_EMISSION` 판정이 바뀌지 않는다.

시험은 production `LaneB210RadioAdapter`의 **실제 method**를 부른다. 판정 술어를 시험용
으로 다시 쓰지 않는다 — 장치 조립만 생략하고 두 method가 읽는 slot만 채운다.
"""

from __future__ import annotations

import ast
import io
import os
import sys
import threading
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.abspath(os.path.join(_HERE, "..", "..", "src"))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vdeter.b210_system import radio_adapter as RA  # noqa: E402
from vdeter.common.identifiers import BurstId, PhysicalChannel  # noqa: E402
from vdeter.common.time import ClockDomain, TimePoint  # noqa: E402

#: production 계약이 요구하는 실제 값 객체를 쓴다 — 시험용 가짜 type을 만들지 않는다.
_CLOCK_ID = "test-monotonic"


def _Point(ns: int) -> TimePoint:
    return TimePoint.from_nanoseconds(int(ns), ClockDomain.MONOTONIC, _CLOCK_ID)


#: `_Request`가 쓰는 유효한 uuid4 문자열 — `BurstId`가 형식을 검증한다.
_BURST_UUIDS = {}


def _burst_id(label: str) -> BurstId:
    import uuid as _uuid

    if label not in _BURST_UUIDS:
        _BURST_UUIDS[label] = str(_uuid.uuid4())
    return BurstId(_BURST_UUIDS[label])


class _TimeSource:
    def __init__(self) -> None:
        self.calls = 0

    def now_monotonic(self) -> _Point:
        self.calls += 1
        return _Point(1_000_000 * self.calls)


class _Sidecar:
    def __init__(self) -> None:
        self.terminals: list = []

    def terminal_burst(self, burst_id_value: str, outcome: str) -> None:
        self.terminals.append((burst_id_value, outcome))


class _Request:
    __slots__ = ("burst_id", "channel")

    def __init__(self, label: str) -> None:
        self.burst_id = _burst_id(label)
        self.channel = PhysicalChannel("WIDEBAND_UPPER")


class _Probe(RA.LaneB210RadioAdapter):
    """production method를 그대로 쓰고 publish/retune/fault만 관찰한다."""

    __slots__ = ("published", "retuned", "faults", "terminal_errors")

    def _publish_locked(self, *args, **kwargs):  # noqa: D102
        self.published.append(args[0] if args else None)

    def _finish_retune_locked(self, parent):  # noqa: D102
        self.retuned.append(parent.request.burst_id.value)

    def _private_fault(self, code, message, **fields):  # noqa: D102
        self.faults.append(code)

    def _terminal_tx_error_locked(self, parent, code, message, **kwargs):  # noqa: D102
        self.terminal_errors.append((parent.request.burst_id.value, code))

    def _emit_status_changed_locked(self):  # noqa: D102
        pass


def _probe() -> _Probe:
    probe = object.__new__(_Probe)
    probe._tx_parents = {}
    probe._rx_children = {}
    probe._terminal_keys = set()
    probe._tx_terminal_outcomes = {}
    probe._time_source = _TimeSource()
    probe._sidecar = _Sidecar()
    probe._underflow_count = 0
    probe._late_command_count = 0
    probe._condition = threading.RLock()
    probe.published = []
    probe.retuned = []
    probe.faults = []
    probe.terminal_errors = []
    return probe


def _key(label: str) -> str:
    """label에 대응하는 실제 burst_id 문자열. 원장 조회 key다."""
    return _burst_id(label).value


def _parent(probe: _Probe, burst: str, *, lanes=((0, 1_000_000_000, 1_002_000_000),)):
    children = {}
    for lane, start, end in lanes:
        children[lane] = RA._TxChild(
            lane_index=lane, path_id=f"path-{lane}",
            hardware_start_ns=start, hardware_end_ns=end)
    parent = RA._TxParent(key=("burst", burst), request=_Request(burst),
                          children=children, fanout_scope="ADDRESSED")
    probe._tx_parents[_key(burst)] = parent
    return parent


def _ack(hardware_time_ns):
    return {"outcome": "BURST_ACK", "hardware_time_ns": hardware_time_ns}


class LiveAckObservationTest(unittest.TestCase):
    """live child 경로: 관찰값을 보존하고 판정은 그대로다."""

    def test_live_ack_stores_the_observed_hardware_time(self):
        probe = _probe()
        parent = _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        child = parent.children[0]
        self.assertEqual(child.state, "COMPLETED")
        self.assertEqual(child.ack_hardware_ns, 1_001_000_000)
        # monotonic terminal 시각은 그대로 별도 field다 — 대체하지 않는다.
        self.assertIsNotNone(child.completed_at)
        self.assertNotEqual(child.completed_at.total_nanoseconds(),
                            child.ack_hardware_ns)

    def test_window_predicate_is_unchanged_at_both_boundaries(self):
        for offset, expected in ((-1_000_000, True), (-1_000_001, False),
                                 (1_000_000_000, True), (1_000_000_001, False)):
            with self.subTest(offset=offset):
                probe = _probe()
                parent = _parent(probe, "b1")
                base = 1_000_000_000 if offset < 0 else 1_002_000_000
                with probe._condition:
                    probe._consume_async_locked(_ack(base + offset))
                state = parent.children[0].state
                self.assertEqual(state == "COMPLETED", expected)

    def test_none_hardware_time_still_matches_and_stays_unobserved(self):
        """기존 동작: `hardware_time_ns`가 없어도 live child를 완결한다."""
        probe = _probe()
        parent = _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(None))
        self.assertEqual(parent.children[0].state, "COMPLETED")
        # 관찰하지 못했으므로 `None`으로 남는다. 대체값을 넣지 않는다.
        self.assertIsNone(parent.children[0].ack_hardware_ns)


class TerminalLedgerWindowTest(unittest.TestCase):
    """terminal 원장이 hardware window를 함께 보존한다 (귀속의 전제)."""

    def test_terminal_history_preserves_hardware_start_and_end(self):
        probe = _probe()
        parent = _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        recorded = probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0]
        self.assertEqual(recorded["hardware_start_ns"], 1_000_000_000)
        self.assertEqual(recorded["hardware_end_ns"], 1_002_000_000)
        self.assertEqual(recorded["lane_index"], 0)
        self.assertEqual(recorded["state"], "COMPLETED")
        self.assertEqual(recorded["ack_hardware_ns"], 1_001_000_000)
        # 기존 `children` 모양은 그대로다 — Stage 8 terminal 판정이 이것을 읽는다.
        self.assertEqual(probe._tx_terminal_outcomes[_key("b1")]["children"],
                         {0: "COMPLETED"})
        del parent


class LateAckAttributionTest(unittest.TestCase):
    """늦은 ACK 귀속 규칙. 모호하면 아무 것도 주장하지 않는다."""

    def _timed_out_burst(self, probe, burst, start, end):
        """시간 기반 완결과 **같은 결과**를 만든다: ACK 없이 terminal."""
        parent = _parent(probe, burst, lanes=((0, start, end),))
        parent.children[0].state = "COMPLETED"
        parent.children[0].completed_at = _Point(7)
        with probe._condition:
            probe._maybe_complete_parent_locked(parent)
        return parent

    def test_single_candidate_records_the_late_timestamp(self):
        probe = _probe()
        self._timed_out_burst(probe, "b1", 1_000_000_000, 1_002_000_000)
        self.assertIsNone(
            probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0]["ack_hardware_ns"])
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_500_000))
        self.assertEqual(
            probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0]["ack_hardware_ns"],
            1_001_500_000)

    def test_zero_candidates_changes_nothing(self):
        probe = _probe()
        self._timed_out_burst(probe, "b1", 1_000_000_000, 1_002_000_000)
        before = dict(probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0])
        with probe._condition:
            # window 밖 (end + 1s 초과)
            probe._consume_async_locked(_ack(1_002_000_000 + 1_000_000_001))
        self.assertEqual(probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0],
                         before)

    def test_two_or_more_candidates_attribute_to_nothing(self):
        probe = _probe()
        # window가 겹치는 두 burst. 어느 쪽인지 알 수 없다.
        self._timed_out_burst(probe, "b1", 1_000_000_000, 1_002_000_000)
        self._timed_out_burst(probe, "b2", 1_001_000_000, 1_003_000_000)
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_500_000))
        for burst in ("b1", "b2"):
            self.assertIsNone(
                probe._tx_terminal_outcomes[_key(burst)]["child_hardware"][0][
                    "ack_hardware_ns"],
                f"{burst}에 임의 귀속했다")

    def test_missing_hardware_time_changes_nothing(self):
        probe = _probe()
        self._timed_out_burst(probe, "b1", 1_000_000_000, 1_002_000_000)
        before = dict(probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0])
        with probe._condition:
            probe._consume_async_locked(_ack(None))
        self.assertEqual(probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0],
                         before)

    def test_existing_timestamp_is_not_overwritten(self):
        probe = _probe()
        parent = _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_900_000))
        self.assertEqual(
            probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0]["ack_hardware_ns"],
            1_001_000_000)
        del parent

    def test_evicted_burst_is_not_recreated(self):
        probe = _probe()
        # 상한을 넘겨 축출시킨다.
        for index in range(RA._TX_TERMINAL_HISTORY + 1):
            start = 10_000_000_000 + index * 10_000_000_000
            self._timed_out_burst(probe, f"e{index}", start, start + 2_000_000)
        self.assertEqual(len(probe._tx_terminal_outcomes),
                         RA._TX_TERMINAL_HISTORY)
        self.assertNotIn(_key("e0"), probe._tx_terminal_outcomes)
        with probe._condition:
            probe._consume_async_locked(_ack(10_000_001_000))
        self.assertNotIn(_key("e0"), probe._tx_terminal_outcomes)
        self.assertEqual(len(probe._tx_terminal_outcomes),
                         RA._TX_TERMINAL_HISTORY)

    def test_late_ack_leaves_terminal_state_and_side_effects_untouched(self):
        probe = _probe()
        parent = _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        snapshot = {
            "terminal": parent.terminal,
            "state": parent.children[0].state,
            "completed_at": parent.children[0].completed_at.total_nanoseconds(),
            "children": dict(probe._tx_terminal_outcomes[_key("b1")]["children"]),
            "published": len(probe.published),
            "sidecar": list(probe._sidecar.terminals),
            "retuned": list(probe.retuned),
            "time_calls": probe._time_source.calls,
            "terminal_keys": set(probe._terminal_keys),
        }
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_400_000))
        self.assertEqual(parent.terminal, snapshot["terminal"])
        self.assertEqual(parent.children[0].state, snapshot["state"])
        self.assertEqual(parent.children[0].completed_at.total_nanoseconds(),
                         snapshot["completed_at"])
        self.assertEqual(probe._tx_terminal_outcomes[_key("b1")]["children"],
                         snapshot["children"])
        self.assertEqual(len(probe.published), snapshot["published"])
        self.assertEqual(probe._sidecar.terminals, snapshot["sidecar"])
        self.assertEqual(probe.retuned, snapshot["retuned"])
        # 늦은 ACK는 새 시각을 읽지 않는다 — monotonic 조회 횟수가 그대로다.
        self.assertEqual(probe._time_source.calls, snapshot["time_calls"])
        self.assertEqual(probe._terminal_keys, snapshot["terminal_keys"])


class TxBurstStateExposureTest(unittest.TestCase):
    """`tx_burst_state()`가 nullable timestamp를 정확히 노출한다."""

    def test_live_parent_exposes_nullable_timestamp(self):
        probe = _probe()
        _parent(probe, "b1")
        snapshot = probe.tx_burst_state(_key("b1"))
        self.assertFalse(snapshot["terminal"])
        self.assertEqual(snapshot["children"], {0: "SUBMITTED"})
        self.assertIsNone(snapshot["child_hardware"][0]["ack_hardware_ns"])
        self.assertEqual(snapshot["child_hardware"][0]["hardware_start_ns"],
                         1_000_000_000)

    def test_terminal_ledger_exposes_observed_timestamp(self):
        probe = _probe()
        _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        snapshot = probe.tx_burst_state(_key("b1"))
        self.assertTrue(snapshot["terminal"])
        self.assertEqual(snapshot["child_hardware"][0]["ack_hardware_ns"],
                         1_001_000_000)

    def test_query_returns_a_copy_and_cannot_mutate_the_ledger(self):
        probe = _probe()
        _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        snapshot = probe.tx_burst_state(_key("b1"))
        snapshot["child_hardware"][0]["ack_hardware_ns"] = 999
        self.assertEqual(
            probe._tx_terminal_outcomes[_key("b1")]["child_hardware"][0]["ack_hardware_ns"],
            1_001_000_000)

    def test_unknown_burst_is_none(self):
        self.assertIsNone(_probe().tx_burst_state("nope"))

    def test_generation_reset_makes_past_timestamps_unqueryable(self):
        """generation 재설정 뒤 과거 timestamp를 조회할 수 없다.

        production의 재설정 경로가 `_tx_terminal_outcomes.clear()`를 실제로 부른다는 것을
        AST로 확인하고, 그 clear 뒤 조회가 `None`임을 동작으로 확인한다.
        """
        source = io.open(RA.__file__, encoding="utf-8").read()
        tree = ast.parse(source)
        cleared_in = set()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for inner in ast.walk(node):
                if (isinstance(inner, ast.Call)
                        and isinstance(inner.func, ast.Attribute)
                        and inner.func.attr == "clear"
                        and isinstance(inner.func.value, ast.Attribute)
                        and inner.func.value.attr == "_tx_terminal_outcomes"):
                    cleared_in.add(node.name)
        self.assertTrue(cleared_in,
                        "production이 terminal 원장을 비우는 경로가 없다")

        probe = _probe()
        _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        self.assertIsNotNone(probe.tx_burst_state(_key("b1")))
        probe._tx_terminal_outcomes.clear()
        self.assertIsNone(probe.tx_burst_state(_key("b1")))


class ExistingOutcomeInvarianceTest(unittest.TestCase):
    """timeout·오류·PARTIAL_RF_EMISSION 결과가 변하지 않는다."""

    def test_error_async_classification_is_unchanged(self):
        cases = {
            "UNDERFLOW": RA.ErrorCode.RADIO_TX_UNDERFLOW,
            "TIME_ERROR": RA.ErrorCode.RADIO_LATE_COMMAND,
            "SEQUENCE_ERROR": RA.ErrorCode.RADIO_STREAM_FAILED,
            "WHATEVER": RA.ErrorCode.RADIO_STREAM_FAILED,
        }
        for outcome, code in cases.items():
            with self.subTest(outcome=outcome):
                probe = _probe()
                parent = _parent(probe, "b1")
                with probe._condition:
                    probe._consume_async_locked(
                        {"outcome": outcome, "hardware_time_ns": 1_001_000_000})
                self.assertEqual(parent.children[0].state, "FAILED")
                self.assertEqual(parent.children[0].error_code, code)
                # 오류 경로는 ACK 시각을 기록하지 않는다 — ACK가 아니다.
                self.assertIsNone(parent.children[0].ack_hardware_ns)

    def test_error_counters_are_unchanged(self):
        probe = _probe()
        _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(
                {"outcome": "UNDERFLOW", "hardware_time_ns": 1_001_000_000})
        self.assertEqual(probe._underflow_count, 1)
        self.assertEqual(probe._late_command_count, 0)
        probe2 = _probe()
        _parent(probe2, "b2")
        with probe2._condition:
            probe2._consume_async_locked(
                {"outcome": "TIME_ERROR", "hardware_time_ns": None})
        self.assertEqual(probe2._late_command_count, 1)
        self.assertEqual(probe2._underflow_count, 0)

    def test_partial_rf_emission_decision_is_unchanged(self):
        probe = _probe()
        parent = _parent(probe, "b1",
                         lanes=((0, 1_000_000_000, 1_002_000_000),
                                (1, 1_000_000_000, 1_002_000_000)))
        parent.children[0].state = "COMPLETED"
        parent.children[0].completed_at = _Point(5)
        parent.children[1].state = "FAILED"
        parent.children[1].error_code = RA.ErrorCode.RADIO_TX_UNDERFLOW
        with probe._condition:
            probe._maybe_complete_parent_locked(parent)
        self.assertIn(RA.PrivateErrorCode.PARTIAL_RF_EMISSION, probe.faults)
        self.assertEqual(probe.terminal_errors,
                         [(_key("b1"), RA.ErrorCode.RADIO_TX_OUTCOME_UNKNOWN)])
        self.assertEqual(probe.published, [])

    def test_time_based_completion_threshold_is_unchanged(self):
        """`hardware_end_ns + 500ms` 임계가 그대로다 (AST 확인)."""
        source = io.open(RA.__file__, encoding="utf-8").read()
        self.assertEqual(
            source.count("now_ns > child.hardware_end_ns + 500_000_000"), 2,
            "시간 기반 완결 임계 표현이 바뀌었다")

    def test_full_success_still_publishes_once_with_monotonic_completed_at(self):
        probe = _probe()
        parent = _parent(probe, "b1")
        with probe._condition:
            probe._consume_async_locked(_ack(1_001_000_000))
        self.assertEqual(len(probe.published), 1)
        self.assertEqual(probe._sidecar.terminals, [(_key("b1"), "COMPLETED")])
        self.assertTrue(parent.terminal)


if __name__ == "__main__":
    unittest.main()
