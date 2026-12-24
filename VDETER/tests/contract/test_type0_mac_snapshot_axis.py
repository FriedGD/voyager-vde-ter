"""§8.3 snapshot freshness 공통 시간축 반례시험.

## 왜 이 파일이 있는가 (call graph 실측)

`scenario_type0_snapshot()`은 `observed_at_monotonic_ns`를
`coordinator._now_monotonic_nanoseconds()` = endpoint `time_source.now_monotonic()`
에서 얻는다. production launcher가 주입하는 시계는 `_AnchoredSystemTimeSource`이며
`now_monotonic()`을 **20 ms 격자로 내림**한다(`utc_quantum_ns = 20_000_000`,
"이 값을 읽는 쪽이 정적 상한으로 쓴다"고 소스가 명시). 따라서 endpoint가 보고하는
관측 시각은 호출자의 raw `time.monotonic_ns()`보다 **최대 한 양자만큼 이르다**.

실측(production 시계 객체, 표본 2000): `request_sent <= observed_at`가
**2000/2000 위반**, 최대 19.992 ms 뒤처짐. 즉 이 하한은 harness 문제가 아니라
production에서도 모든 snapshot을 거부한다.

정정 원칙은 계약 완화가 아니다. TX slot 창이 **선언된** mapping 불확실성을
더하듯, snapshot 하한도 endpoint 시계가 **선언한** 관측 양자를 쓴다. 상한, 1초
age 상한, 역행 금지, clock generation 고정은 그대로다.
"""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vdeter.b210_system.control_plane import scenario_type0 as seam  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_ACCEPTANCE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
_RUN = "type0-run-001"
_INSTANCE = "endpoint-mass-a-1"
_GENERATION = 7

#: production `_AnchoredSystemTimeSource`가 선언하는 관측 양자.
_PRODUCTION_QUANTUM_NS = 20_000_000


def _payload(**overrides) -> dict:
    payload = {
        "endpoint_lifecycle": "READY",
        "snapshot_generation": 12,
        "type0_policy_generation": 0,
        "observed_at_monotonic_ns": 500,
        "observation_quantum_ns": 0,
        "clock_id": "clock-1",
        "clock_generation": 3,
        "type0_lease_present": False,
        "active_selection_interval_source": "TBB",
        "active_selection_interval_value": 235,
        "active_short_data_limit": 4,
        "active_system_status": 0,
        "active_tbb_fingerprint": "ff" * 32,
        "active_tbb_version": 2,
        "candidate_set_digest": "dd" * 32,
        "candidate_generation": 2,
        "lease_source_station_id": None,
        "lease_media_access_priority_level": None,
        "lease_selection_interval": None,
        "lease_short_data_limit": None,
        "lease_system_status": None,
        "lease_started_monotonic_ns": None,
        "lease_deadline_monotonic_ns": None,
        "lease_seconds": None,
    }
    payload.update(overrides)
    return payload


def _response(**overrides) -> dict:
    response = {
        "schema": seam.RESPONSE_SCHEMA,
        "scenario_id": profile.SCENARIO_ID,
        "scenario_family_id": profile.SCENARIO_ID,
        "profile_id": profile.PROFILE_ID,
        "acceptance_id": _ACCEPTANCE,
        "run_id": _RUN,
        "endpoint_instance_id": _INSTANCE,
        "session_generation": _GENERATION,
        "endpoint_id": "MASS-A",
        "command": seam.SNAPSHOT,
        "call_outcome": "OK",
        "reason_code": None,
        "query_id": "q1",
        "observation_seq": 1,
    }
    response.update(_payload(**overrides))
    return response


def _validate(response, **kwargs):
    arguments = {
        "endpoint_id": "MASS-A", "query_id": "q1",
        "request_sent_monotonic_ns": 0,
        "response_received_monotonic_ns": 1_000_000,
    }
    arguments.update(kwargs)
    return seam.validate_snapshot(response, **arguments)


class ProductionClockAxisTest(unittest.TestCase):
    """production 시계 객체를 그대로 써서 하한이 성립하는지 본다."""

    @staticmethod
    def _anchored_clock():
        """launcher `main()` 안의 `_AnchoredSystemTimeSource` 정의를 그대로 얻는다.

        정의를 복제해 적지 않는다 — 실제 production source에서 꺼내 쓴다.
        """
        import ast

        from vdeter.common.time import (
            ClockDomain,
            SystemTimeSource,
            TimePoint,
        )

        source = (_VDETER_ROOT / "apps" / "endpoint_launcher.py").read_text(
            encoding="utf-8")
        tree = ast.parse(source)
        main_fn = next(node for node in tree.body
                       if isinstance(node, ast.FunctionDef)
                       and node.name == "main")
        cls = next(node for node in ast.walk(main_fn)
                   if isinstance(node, ast.ClassDef)
                   and node.name == "_AnchoredSystemTimeSource")
        namespace = {"ClockDomain": ClockDomain,
                     "SystemTimeSource": SystemTimeSource,
                     "TimePoint": TimePoint, "time": time}
        exec(compile(ast.Module(body=[cls], type_ignores=[]),  # noqa: S102
                     "<anchored>", "exec"), namespace)
        return namespace["_AnchoredSystemTimeSource"]

    def test_production_clock_declares_a_quantised_observation(self):
        anchored = self._anchored_clock()
        self.assertEqual(_PRODUCTION_QUANTUM_NS, anchored.utc_quantum_ns)

    def test_production_round_trip_is_accepted_with_the_declared_quantum(self):
        """production 시계로 만든 표본이 실제로 통과해야 한다.

        수정 전에는 하한 때문에 2000/2000이 거부됐다.
        """
        clock = self._anchored_clock()()
        for _ in range(50):
            sent = time.monotonic_ns()
            observed = clock.now_monotonic().total_nanoseconds()
            received = time.monotonic_ns()
            _validate(_response(observed_at_monotonic_ns=observed,
                                observation_quantum_ns=clock.utc_quantum_ns),
                      request_sent_monotonic_ns=sent,
                      response_received_monotonic_ns=received)

    def test_a_sample_older_than_the_declared_quantum_is_still_stale(self):
        """양자는 하한을 **정확히 선언값만큼만** 넓힌다. 그 밖은 여전히 거부다."""

        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(
                observed_at_monotonic_ns=-(_PRODUCTION_QUANTUM_NS + 1),
                observation_quantum_ns=_PRODUCTION_QUANTUM_NS))
        self.assertEqual("STALE_SNAPSHOT", caught.exception.reason_code)

    def test_exactly_one_quantum_early_is_accepted(self):
        _validate(_response(observed_at_monotonic_ns=-_PRODUCTION_QUANTUM_NS,
                            observation_quantum_ns=_PRODUCTION_QUANTUM_NS))


class FreshnessContractTest(unittest.TestCase):
    """사용자 지정 반례 목록."""

    def test_snapshot_within_one_second_is_accepted(self):
        body = _validate(_response(observed_at_monotonic_ns=500),
                         response_received_monotonic_ns=999_000_000)
        self.assertEqual(1, body["observation_seq"])

    def test_snapshot_older_than_one_second_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(observed_at_monotonic_ns=0),
                      response_received_monotonic_ns=1_000_000_001)
        self.assertEqual("STALE_SNAPSHOT", caught.exception.reason_code)

    def test_observed_after_the_response_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(observed_at_monotonic_ns=2_000_000))
        self.assertEqual("STALE_SNAPSHOT", caught.exception.reason_code)

    def test_observed_time_going_backwards_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(observed_at_monotonic_ns=400),
                      previous_observed_monotonic_ns=500)
        self.assertEqual("OBSERVED_TIME_WENT_BACKWARDS",
                         caught.exception.reason_code)

    def test_equal_observed_time_is_allowed(self):
        # 같은 양자 안의 두 관측은 같은 값일 수 있다 — 역행이 아니다.
        _validate(_response(observed_at_monotonic_ns=500),
                  previous_observed_monotonic_ns=500)

    def test_clock_generation_change_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(clock_generation=4),
                      expected_clock_generation=3)
        self.assertEqual("CLOCK_GENERATION_CHANGED",
                         caught.exception.reason_code)

    def test_clock_id_change_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(clock_id="clock-2"),
                      expected_clock_id="clock-1")
        self.assertEqual("CLOCK_ID_CHANGED", caught.exception.reason_code)

    def test_a_sample_from_a_different_clock_origin_is_refused(self):
        """서로 다른 fake-clock 원점의 표본은 통과하지 못한다.

        실측한 harness 값 그대로: 부모 6291.9초 대 자식 21.2초.
        """
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(observed_at_monotonic_ns=21_160_000_000,
                                observation_quantum_ns=_PRODUCTION_QUANTUM_NS),
                      request_sent_monotonic_ns=6_291_867_391_201,
                      response_received_monotonic_ns=6_291_904_297_082)
        self.assertEqual("STALE_SNAPSHOT", caught.exception.reason_code)

    def test_missing_quantum_field_is_fail_closed(self):
        response = _response()
        response.pop("observation_quantum_ns")
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(response)
        self.assertEqual("RESPONSE_FIELD_MISSING",
                         caught.exception.reason_code)

    def test_negative_quantum_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(observation_quantum_ns=-1))
        self.assertEqual("OBSERVATION_QUANTUM_INVALID",
                         caught.exception.reason_code)

    def test_absurd_quantum_cannot_defeat_the_age_bound(self):
        """양자를 크게 주장해도 1초 상한을 넘길 수 없다."""

        with self.assertRaises(seam.ScenarioType0Error) as caught:
            _validate(_response(
                observation_quantum_ns=seam.SNAPSHOT_MAX_AGE_NANOSECONDS + 1))
        self.assertEqual("OBSERVATION_QUANTUM_INVALID",
                         caught.exception.reason_code)


class ClientAxisTrackingTest(unittest.TestCase):
    """client가 endpoint별 축을 기억해 stale 재사용을 막는다."""

    def _client(self, responses):
        sent = iter(responses)

        def send(endpoint_id, command_name, body):
            return next(sent)

        return seam.ScenarioType0Client(
            {"scenario_id": profile.SCENARIO_ID,
             "scenario_family_id": profile.SCENARIO_ID,
             "profile_id": profile.PROFILE_ID,
             "acceptance_id": _ACCEPTANCE, "attempt_id": _RUN, "run_id": _RUN,
             "controller_instance_id": "c-1",
             "resolved_config_set_sha256": "ab" * 32,
             "tbb_manifest_sha256": "cd" * 32},
            send=send,
            endpoint_sessions={"MASS-A": {
                "endpoint_instance_id": _INSTANCE,
                "session_generation": _GENERATION,
                "resolved_config_sha256": "ef" * 32}},
            # 두 번째 호출의 창을 넓게 잡아 **역행 자체**를 분리한다. 창 밖
            # 표본은 이미 STALE_SNAPSHOT이 잡으므로 그것과 겹치지 않게 한다.
            monotonic_ns=iter([0, 1_000_000, 300, 3_000_000]).__next__)

    def test_replaying_an_older_snapshot_is_refused(self):
        first = _response(observed_at_monotonic_ns=500, query_id="q1")
        replay = _response(observed_at_monotonic_ns=400, query_id="q2")
        client = self._client([first, replay])
        client.snapshot("MASS-A", query_id="q1")
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            client.snapshot("MASS-A", query_id="q2")
        self.assertEqual("OBSERVED_TIME_WENT_BACKWARDS",
                         caught.exception.reason_code)

    def test_clock_generation_change_between_snapshots_is_refused(self):
        first = _response(observed_at_monotonic_ns=500, query_id="q1",
                          clock_generation=3)
        second = _response(observed_at_monotonic_ns=1_500_000, query_id="q2",
                           clock_generation=4)
        client = self._client([first, second])
        client.snapshot("MASS-A", query_id="q1")
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            client.snapshot("MASS-A", query_id="q2")
        self.assertEqual("CLOCK_GENERATION_CHANGED",
                         caught.exception.reason_code)

    def test_monotonic_progress_across_snapshots_is_accepted(self):
        first = _response(observed_at_monotonic_ns=500, query_id="q1")
        second = _response(observed_at_monotonic_ns=1_500_000, query_id="q2")
        client = self._client([first, second])
        client.snapshot("MASS-A", query_id="q1")
        client.snapshot("MASS-A", query_id="q2")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
