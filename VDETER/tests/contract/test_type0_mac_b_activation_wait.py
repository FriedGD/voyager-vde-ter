"""bring-up의 B 대기는 fingerprint만이 아니라 실제 활성화 시각까지 확인해야 한다.

MAC은 B를 선택하는 즉시 active fingerprint를 B로 보고하지만, B slot map은 다음 TDMA
frame 경계(`activated_at_utc_ns`)부터 쓴다. 그 전에는 bootstrap map이다(TBB 기능 명세
TBB-ST-009: fingerprint만으로 적용 완료를 판정하지 않는다).

Pi 실물 단일 run 세 개에서 snapshot의 `observed_at_utc_ns`가
`activated_at_utc_ns`보다 0.96~1.46 s 앞선 시점에 bring-up이 끝났다. 그 뒤 바로
시작한 SC-VDE-005가 두 번 `TRANSFER_TIMEOUT`으로 실패했고, 한 번은 공격 전 정책
snapshot이 bootstrap 값(`OFFICIAL_DEFAULT`)으로 찍혀 방어 판정이
`POLICY_FIELD_CHANGED`로 오판됐다(`case-59`, `case-60`,
`case-61`).
"""
from __future__ import annotations

import os
import sys
import unittest
from types import SimpleNamespace

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from apps import type0_mac_scenario_controller as owner  # noqa: E402

A_FP = "a" * 64
B_FP = "b" * 64
ACTIVATED_NS = 1_791_197_520_000_000_000


def _snapshot(version, fingerprint, *, observed=None, activated=None):
    body = {"bulletin_board_version": version, "active_fingerprint": fingerprint}
    if observed is not None:
        body["observed_at_utc_ns"] = observed
    if activated is not None:
        body["activated_at_utc_ns"] = activated
    return body


class _Client:
    def __init__(self, snapshots):
        self._snapshots = list(snapshots)
        self.calls = 0

    def active_snapshot(self, *, query_id):
        self.calls += 1
        return self._snapshots[min(self.calls, len(self._snapshots)) - 1]


class _Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _controller(client, clock):
    return owner.Type0MacScenarioController(
        client=client, workload=None, run=SimpleNamespace(run_id="unit"),
        endpoint_sessions={}, controller_instance_id="unit",
        monotonic=clock.monotonic, sleep=clock.sleep, trial_namespace="unit")


class BActivationWaitTest(unittest.TestCase):

    def test_b_selected_but_not_yet_active_is_not_accepted(self):
        before = _snapshot(2, B_FP, observed=ACTIVATED_NS - 1_460_000_000,
                           activated=ACTIVATED_NS)
        after = _snapshot(2, B_FP, observed=ACTIVATED_NS + 1_000_000,
                          activated=ACTIVATED_NS)
        client = _Client([_snapshot(1, A_FP), before, after])
        result = _controller(client, _Clock())._await_b_active(
            {"active_fingerprint": A_FP})
        self.assertIs(result, after)
        self.assertEqual(3, client.calls)

    def test_observation_exactly_at_activation_is_accepted(self):
        at = _snapshot(2, B_FP, observed=ACTIVATED_NS, activated=ACTIVATED_NS)
        client = _Client([at])
        result = _controller(client, _Clock())._await_b_active(
            {"active_fingerprint": A_FP})
        self.assertIs(result, at)

    def test_b_never_activated_before_the_deadline_fails_closed(self):
        early = _snapshot(2, B_FP, observed=ACTIVATED_NS - 1,
                          activated=ACTIVATED_NS)
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            _controller(_Client([early]), _Clock())._await_b_active(
                {"active_fingerprint": A_FP})
        self.assertEqual("B_NOT_ACTIVE", caught.exception.reason_code)

    def test_repeat_poll_budget_still_waits_for_activation(self):
        before = _snapshot(2, B_FP, observed=ACTIVATED_NS - 900_000_000,
                           activated=ACTIVATED_NS)
        after = _snapshot(2, B_FP, observed=ACTIVATED_NS + 6_000_000_000,
                          activated=ACTIVATED_NS)
        client = _Client([before, after])
        result = _controller(client, _Clock())._await_b_active(
            {"active_fingerprint": A_FP},
            max_polls=owner.REPEAT_B_ACTIVE_MAX_POLLS)
        self.assertIs(result, after)

    def test_snapshot_without_activation_fields_keeps_the_fingerprint_rule(self):
        # 활성화·관측 시각을 싣지 않는 기존 시험 double과의 호환. production
        # snapshot은 두 field를 항상 싣는다.
        plain = _snapshot(2, B_FP)
        client = _Client([plain])
        result = _controller(client, _Clock())._await_b_active(
            {"active_fingerprint": A_FP})
        self.assertIs(result, plain)


if __name__ == "__main__":
    unittest.main()
