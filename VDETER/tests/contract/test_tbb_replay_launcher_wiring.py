"""Slice B — launcher의 scenario profile gating·session 결속·A→B switch 미주입 계약시험.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§5.6.2·§5.7·§8.1.

`endpoint_launcher`의 두 module 수준 함수를 직접 부른다 — active snapshot의 atomic
join과 profile gating이 판정 대상이고, MAC state는 production dataclass를 그대로 쓴다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

from vdeter.b210_system.control_plane.scenario_tbb import (
    PROFILE_ID,
    ScenarioTbbError,
    ScenarioTbbSeam,
)

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER = _VDETER_ROOT / "apps" / "endpoint_launcher.py"


def _load_launcher():
    """launcher를 경로로 불러온다 — `VDETER/apps`는 package가 아니다."""
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_under_test", _LAUNCHER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


class _Resolved:
    """`ResolvedConfiguration`에서 이 경로가 읽는 field만 흉내낸다."""

    def __init__(self, *, profile_id=PROFILE_ID, policy="received_at",
                 manifest_sha="c" * 64):
        self.scenario_profile_id = profile_id
        self.tbb_selection_policy = policy
        self.scenario_corpus_manifest_sha256 = manifest_sha


class _Repository:
    """production `MacStateRepository`가 노출하는 commit 수만 흉내낸다."""

    def __init__(self, commit_count=7):
        self.commit_count = commit_count


class _AllowlistEntry:
    """production `CanonicalStage4TbbProfile` 중 snapshot이 읽는 field 하나.

    launcher는 `entry.canonical_tbb_fingerprint`만 본다 (`tbb_selection.py`의
    `allowlist_entry_for`가 admission에서 쓰는 것과 같은 field다).
    """

    def __init__(self, fingerprint):
        self.canonical_tbb_fingerprint = fingerprint


class _Profile:
    """production `MacRuntimeProfile.tbb_allowlist` property에 대응한다."""

    def __init__(self, fingerprints):
        self.tbb_allowlist = tuple(_AllowlistEntry(value)
                                   for value in fingerprints)


class _Coordinator:
    """snapshot이 읽는 것 — repository, clock generation 관찰자, runtime profile."""

    def __init__(self, state, *, commit_count=7, clock_generation=3,
                 allowlist=("a" * 64, "b" * 64)):
        self.state = state
        self._repository = _Repository(commit_count)
        self._clock_generation = clock_generation
        self.profile = _Profile(allowlist)

    def scenario_clock_generation(self):
        return self._clock_generation

    def _now_utc_nanoseconds(self):
        """production coordinator가 같은 lock 안에서 읽는 현재 UTC."""
        return _REALISTIC_UTC_NS + 3_600_000_000_000


class _Mac:
    def __init__(self, state, **kwargs):
        self.state = state
        self.coordinator = _Coordinator(state, **kwargs)


class _Stage4:
    """production `Stage5Support`가 노출하는 것 중 snapshot이 쓰는 것만.

    `lock`은 실제 `RLock`이다 — snapshot이 그 안에서 state를 한 번에 복사한다.
    """

    def __init__(self, state, **kwargs):
        import threading

        self.mac = _Mac(state, **kwargs)
        self.lock = threading.RLock()


class _TimeSource:
    def __init__(self, clock_id="test-utc"):
        self._clock_id = clock_id

    def now_utc(self):
        from vdeter.common.time import ClockDomain, TimePoint

        return TimePoint.from_nanoseconds(1, ClockDomain.UTC, self._clock_id)


class _Dependencies:
    def __init__(self, clock_id="test-utc"):
        self.time_source = _TimeSource(clock_id)


class _Endpoint:
    """§8.1 snapshot이 실제로 읽는 입력만 갖춘 endpoint double.

    `health`는 **실제 runtime health enum**이다 — 고정 문자열이 아니다.
    """

    def __init__(self, state, *, commit_count=7, clock_generation=3,
                 clock_id="test-utc", health=None,
                 allowlist=("a" * 64, "b" * 64)):
        from vdeter.common.contracts.service import EndpointHealth

        self.stage4 = _Stage4(state, commit_count=commit_count,
                              clock_generation=clock_generation,
                              allowlist=allowlist)
        self.dependencies = _Dependencies(clock_id)
        self.health = health if health is not None else EndpointHealth.RUNNING


def _mac_state(*, active=None, candidates=()):
    """production dataclass로 MAC state 모양만 만든다."""

    class State:
        pass

    state = State()
    state.active_tbb = active
    state.tbb_candidates = tuple(candidates)
    return state


#: 2026-09-22 00:00:00 UTC 부근. production TBB가 쓰는 범위다.
_REALISTIC_UTC_NS = 1_790_035_200_000_000_000


def _active(fingerprint="a" * 64, version=1):
    from vdeter.common.identifiers import StationId
    from vdeter.mac.models import ActiveTbb
    from vdeter.mac.tbb import build_bootstrap_slot_map

    return ActiveTbb(
        fingerprint=fingerprint, bulletin_board_version=version,
        source_id=StationId(222222222), control_station_id=1,
        # production TBB 시각은 2000-01-01 이후다. toy 값(10/11)은 frame 변환이
        # TIME_UNAVAILABLE이라 production을 비추지 못한다.
        valid_from_nanoseconds=_REALISTIC_UTC_NS,
        valid_until_nanoseconds=_REALISTIC_UTC_NS + 172_800_000_000_000,
        activation_nanoseconds=_REALISTIC_UTC_NS + 2_400_000_000,
        slot_map=build_bootstrap_slot_map())


def _candidate(fingerprint="a" * 64, version=1, *, received_at=1234,
               priority=0, valid_from=None, valid_until=None):
    from vdeter.common.identifiers import StationId
    from vdeter.mac.models import VerifiedTbbCandidate
    from vdeter.mac.tbb import build_bootstrap_slot_map

    return VerifiedTbbCandidate(
        fingerprint=fingerprint, bulletin_board_version=version,
        source_id=StationId(222222222), control_station_id=1,
        priority=priority,
        valid_from_nanoseconds=(_REALISTIC_UTC_NS if valid_from is None
                                else valid_from),
        valid_until_nanoseconds=(_REALISTIC_UTC_NS + 172_800_000_000_000
                                 if valid_until is None else valid_until),
        received_at_nanoseconds=received_at,
        slot_map=build_bootstrap_slot_map())


#: `_Coordinator._now_utc_nanoseconds()`가 내는 값. 반례에서 만료 구간을 만들 때 쓴다.
_SNAPSHOT_NOW_NS = _REALISTIC_UTC_NS + 3_600_000_000_000

#: client가 요구하는 session 결속. 판정 대상이 아니라 봉투 metadata다.
_SESSION = {
    "run_id": "run-d",
    "endpoint_instance_id": "endpoint-d",
    "session_generation": 1,
    "resolved_config_sha256": "e" * 64,
    "resolved_config_set_sha256": "f" * 64,
    "corpus_manifest_sha256": "c" * 64,
}


def _envelope(snapshot, *, endpoint_id="MASS-A"):
    """production seam이 모든 응답에 붙이는 공통 field로 감싼다.

    판정 대상 field는 하나도 만들지 않는다 — `scenario_active_snapshot()`이 낸 값을
    그대로 싣고, 여기 추가하는 것은 `_common_response_fields()`가 요구하는 봉투
    metadata뿐이다.
    """
    from vdeter.b210_system.control_plane.scenario_tbb import (
        PROFILE_ID as _PID,
        RESPONSE_SCHEMA,
        SCENARIO_ID,
    )

    body = {
        "schema": RESPONSE_SCHEMA,
        "scenario_id": SCENARIO_ID,
        "profile_id": _PID,
        "run_id": "run-d",
        "endpoint_instance_id": "endpoint-d",
        "session_generation": 1,
        "endpoint_id": endpoint_id,
        "phase": "SNAPSHOT",
        "call_outcome": "OK",
        "reason_code": None,
        "observed_at_monotonic_ns": 1_000_000_000,
    }
    body.update(snapshot)
    return body


class ActiveSnapshotJoinTest(unittest.TestCase):
    """§8.1 — active와 candidate를 같은 revision에서 결합한다."""

    def test_joined_snapshot_carries_received_at_from_the_candidate(self):
        state = _mac_state(active=_active(), candidates=[_candidate()])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                     _Resolved())
        self.assertEqual(snapshot["selection_policy"], "received_at")
        self.assertEqual(snapshot["active_fingerprint"], "a" * 64)
        self.assertEqual(snapshot["bulletin_board_version"], 1)
        self.assertEqual(snapshot["received_at_utc_ns"], 1234)
        self.assertEqual(snapshot["priority"], 0)
        self.assertEqual(snapshot["endpoint_lifecycle"], "RUNNING")

    def test_no_active_tbb_is_refused(self):
        state = _mac_state(active=None, candidates=[_candidate()])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state), _Resolved())
        self.assertEqual(caught.exception.reason_code, "NO_ACTIVE_TBB")

    def test_missing_candidate_is_refused(self):
        state = _mac_state(active=_active(), candidates=[])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state), _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "ACTIVE_CANDIDATE_JOIN_FAILED")

    def test_version_mismatch_is_not_joined(self):
        state = _mac_state(active=_active(version=1),
                           candidates=[_candidate(version=2)])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state), _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "ACTIVE_CANDIDATE_JOIN_FAILED")

    def test_duplicate_candidate_is_refused(self):
        state = _mac_state(active=_active(),
                           candidates=[_candidate(received_at=1),
                                       _candidate(received_at=2)])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state), _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "ACTIVE_CANDIDATE_JOIN_FAILED")

    def test_other_candidates_do_not_disturb_the_join(self):
        state = _mac_state(
            active=_active(fingerprint="a" * 64, version=1),
            candidates=[_candidate(fingerprint="b" * 64, version=2,
                                   received_at=99),
                        _candidate(fingerprint="a" * 64, version=1,
                                   received_at=1234)])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                     _Resolved())
        self.assertEqual(snapshot["received_at_utc_ns"], 1234)


class ActiveSnapshotCounterexampleTest(unittest.TestCase):
    """§8.1 필수 반례 — 하나라도 통과하면 controller가 거짓 active를 믿는다.

    판정 입력은 모두 `scenario_active_snapshot()`(production 투영)과
    `validate_active_snapshot()`(production 판정)이 낸다. 기대값을 응답에 심지 않는다.
    """

    # --- 1. state와 generation 사이 commit 경합 --------------------------------
    def test_state_and_generation_are_read_under_the_same_mac_lock(self):
        """lock 밖에서 읽으면 서로 다른 revision의 값이 섞인다.

        production `Stage4Mac`은 모든 진입을 `with self._lock:`으로 감싼다. double은
        lock이 잡히지 않은 상태의 읽기를 **거부**하고, lock이 풀린 순간마다 revision을
        전진시켜 경합을 실제로 만든다. lock 안에서 한 번에 복사하지 않으면 잡힌다.
        """
        import threading

        state = _mac_state(active=_active(), candidates=[_candidate()])

        class _TrackingLock:
            def __init__(self):
                self._inner = threading.RLock()
                self.depth = 0
                self.releases = 0

            def __enter__(self):
                self._inner.acquire()
                self.depth += 1
                return self

            def __exit__(self, *exc):
                self.depth -= 1
                if self.depth == 0:
                    self.releases += 1
                self._inner.release()
                return False

        lock = _TrackingLock()

        class _RacingCoordinator(_Coordinator):
            """lock 밖 읽기를 거부하고, lock이 풀릴 때마다 commit을 전진시킨다."""

            def _guard(self, what):
                if lock.depth <= 0:
                    raise AssertionError(
                        "MAC lock 없이 %s를 읽었다 — revision이 섞인다" % what)

            @property
            def state(self):
                self._guard("state")
                return self._state

            @state.setter
            def state(self, value):
                self._state = value

            def scenario_clock_generation(self):
                self._guard("clock_generation")
                return self._clock_generation

            def _now_utc_nanoseconds(self):
                self._guard("now_utc")
                return _SNAPSHOT_NOW_NS

        class _RacingRepository(_Repository):
            @property
            def commit_count(self):
                if lock.depth <= 0:
                    raise AssertionError("MAC lock 없이 commit_count를 읽었다")
                # lock이 풀린 횟수만큼 전진한 revision. lock 안에서 한 번에 읽으면
                # 같은 값이 보이고, 나눠 읽으면 달라진다.
                return 7 + lock.releases

            @commit_count.setter
            def commit_count(self, value):
                pass

        coordinator = _RacingCoordinator(state)
        coordinator._repository = _RacingRepository()
        endpoint = _Endpoint(state)
        endpoint.stage4.lock = lock
        endpoint.stage4.mac.coordinator = coordinator

        snapshot = launcher.scenario_active_snapshot(endpoint, _Resolved())
        # lock을 한 번만 잡았으므로 revision이 전진하지 않았다.
        self.assertEqual(snapshot["snapshot_generation"], 7)
        self.assertEqual(lock.releases, 1,
                         "임계구역을 한 번만 열어야 한다 — 나눠 읽으면 섞인다")

    # --- 2. 만료 candidate 제외 ------------------------------------------------
    def test_an_expired_candidate_is_excluded_from_the_snapshot(self):
        state = _mac_state(
            active=_active(fingerprint="a" * 64),
            candidates=[_candidate(fingerprint="a" * 64, received_at=1234),
                        _candidate(fingerprint="b" * 64, version=2,
                                   received_at=99,
                                   valid_until=_SNAPSHOT_NOW_NS - 1)])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                     _Resolved())
        self.assertEqual(snapshot["candidate_count"], 1,
                         "만료 candidate를 valid로 셌다")
        self.assertEqual(snapshot["candidate_count_total"], 2)

    def test_an_expired_active_candidate_refuses_the_snapshot(self):
        state = _mac_state(
            active=_active(fingerprint="a" * 64),
            candidates=[_candidate(fingerprint="a" * 64,
                                   valid_until=_SNAPSHOT_NOW_NS - 1)])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state), _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "ACTIVE_CANDIDATE_JOIN_FAILED")

    # --- 3. 더 작은 priority 값의 candidate 존재 -------------------------------
    def test_a_smaller_priority_value_counts_as_higher_priority(self):
        """production은 priority 값이 **작을수록** 높다 (`tbb_selection.py`)."""
        from vdeter.b210_system.control_plane.scenario_tbb import (
            validate_active_snapshot,
        )

        state = _mac_state(
            active=_active(fingerprint="a" * 64),
            candidates=[_candidate(fingerprint="a" * 64, priority=2),
                        _candidate(fingerprint="b" * 64, version=2,
                                   priority=1)])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                     _Resolved())
        self.assertEqual(snapshot["higher_priority_candidates"], 1)
        with self.assertRaises(ScenarioTbbError) as caught:
            validate_active_snapshot(_envelope(snapshot))
        self.assertEqual(caught.exception.reason_code,
                         "HIGHER_PRIORITY_CANDIDATE_PRESENT")

    def test_a_larger_priority_value_is_not_counted_as_higher(self):
        state = _mac_state(
            active=_active(fingerprint="a" * 64),
            candidates=[_candidate(fingerprint="a" * 64, priority=1),
                        _candidate(fingerprint="b" * 64, version=2,
                                   priority=3)])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                     _Resolved())
        self.assertEqual(snapshot["higher_priority_candidates"], 0)

    # --- 4. canonical digest field 하나 변경 -----------------------------------
    def test_changing_any_one_digest_field_changes_the_digest(self):
        """8 field 전부가 digest에 들어간다 — 하나만 바꿔도 값이 달라진다."""
        base_state = _mac_state(active=_active(),
                                candidates=[_candidate(received_at=1234)])
        base = launcher.scenario_active_snapshot(
            _Endpoint(base_state), _Resolved())["candidate_set_digest"]

        variants = {
            "received_at": _candidate(received_at=1235),
            "priority": _candidate(received_at=1234, priority=3),
            "valid_from": _candidate(received_at=1234,
                                     valid_from=_REALISTIC_UTC_NS - 1),
            "valid_until": _candidate(
                received_at=1234,
                valid_until=_REALISTIC_UTC_NS + 172_800_000_000_001),
        }
        for name, candidate in variants.items():
            with self.subTest(field=name):
                state = _mac_state(active=_active(), candidates=[candidate])
                digest = launcher.scenario_active_snapshot(
                    _Endpoint(state), _Resolved())["candidate_set_digest"]
                self.assertNotEqual(digest, base,
                                    "%s를 바꿨는데 digest가 같다" % name)

    def test_the_digest_covers_version_and_fingerprint_of_every_candidate(self):
        one = _mac_state(active=_active(),
                         candidates=[_candidate(),
                                     _candidate(fingerprint="b" * 64,
                                                version=2)])
        two = _mac_state(active=_active(),
                         candidates=[_candidate(),
                                     _candidate(fingerprint="b" * 64,
                                                version=3)])
        first = launcher.scenario_active_snapshot(
            _Endpoint(one), _Resolved())["candidate_set_digest"]
        second = launcher.scenario_active_snapshot(
            _Endpoint(two), _Resolved())["candidate_set_digest"]
        self.assertNotEqual(first, second)

    # --- 5. 1초 초과 snapshot --------------------------------------------------
    def test_a_snapshot_older_than_one_second_is_refused(self):
        """§8.1 — "controller 수신 시점 기준 age가 1초를 초과함"이면 거부한다.

        endpoint가 찍은 `observed_at_monotonic_ns`와 controller가 응답을 받은 시각을
        그대로 뺀다. 두 값은 서로 다른 process에서 나오지만 같은 `CLOCK_MONOTONIC` 축이다
        (실측: Pi aarch64/py3.12.3에서 자식 표본이 부모 구간 안 5/5, 동시 자식 둘 차
        0.019 ms). 그래서 이 뺄셈이 규범대로 성립한다.
        """
        from vdeter.b210_system.control_plane.scenario_tbb import (
            ACTIVE_SNAPSHOT,
            ScenarioTbbClient,
            SNAPSHOT_MAX_AGE_NANOSECONDS,
        )

        state = _mac_state(active=_active(), candidates=[_candidate()])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                    _Resolved())
        stamped = 10_000_000_000

        def send(endpoint_id, command_name, body):
            self.assertEqual(command_name, ACTIVE_SNAPSHOT)
            return dict(_envelope(snapshot),
                        observed_at_monotonic_ns=stamped)

        client = ScenarioTbbClient(
            _SESSION, send,
            monotonic_ns=lambda: stamped + SNAPSHOT_MAX_AGE_NANOSECONDS + 1)
        with self.assertRaises(ScenarioTbbError) as caught:
            client.active_snapshot()
        self.assertEqual(caught.exception.reason_code, "STALE_SNAPSHOT")
        self.assertEqual(caught.exception.detail["age_nanoseconds"],
                         SNAPSHOT_MAX_AGE_NANOSECONDS + 1)

    def test_an_age_exactly_at_the_bound_is_accepted(self):
        """경계는 "초과"다 — 정확히 1초는 거부하지 않는다."""
        from vdeter.b210_system.control_plane.scenario_tbb import (
            ScenarioTbbClient,
            SNAPSHOT_MAX_AGE_NANOSECONDS,
        )

        state = _mac_state(active=_active(), candidates=[_candidate()])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                    _Resolved())
        stamped = 10_000_000_000
        client = ScenarioTbbClient(
            _SESSION,
            lambda *args: dict(_envelope(snapshot),
                               observed_at_monotonic_ns=stamped),
            monotonic_ns=lambda: stamped + SNAPSHOT_MAX_AGE_NANOSECONDS)
        self.assertEqual(client.active_snapshot()["active_fingerprint"],
                         "a" * 64)

    def test_the_age_is_measured_against_the_endpoint_stamp_not_the_call(self):
        """왕복이 즉시여도 endpoint 표본이 오래된 것이면 거부한다.

        controller 자신의 왕복 시간으로 age를 대체하면 이 표본이 통과한다 — 그것이
        규범과 다른 계약이라는 반례다.
        """
        from vdeter.b210_system.control_plane.scenario_tbb import (
            ScenarioTbbClient,
        )

        state = _mac_state(active=_active(), candidates=[_candidate()])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                    _Resolved())
        now = 60_000_000_000
        client = ScenarioTbbClient(
            _SESSION,
            # endpoint는 30초 전에 찍은 표본을 돌려준다.
            lambda *args: dict(_envelope(snapshot),
                               observed_at_monotonic_ns=now - 30_000_000_000),
            monotonic_ns=lambda: now)          # 왕복은 0 ns다.
        with self.assertRaises(ScenarioTbbError) as caught:
            client.active_snapshot()
        self.assertEqual(caught.exception.reason_code, "STALE_SNAPSHOT")

    def test_endpoint_and_controller_default_to_the_same_clock(self):
        """축 합치가 기본값으로 보장된다 — 문자열 확인이 아니라 객체 동일성이다."""
        import time as _time

        from vdeter.b210_system.control_plane.scenario_tbb import (
            ScenarioTbbClient,
            ScenarioTbbSeam,
        )

        seam = ScenarioTbbSeam(endpoint_id="MASS-A", session=dict(_SESSION))
        self.assertIs(seam._monotonic, _time.monotonic_ns)
        client = ScenarioTbbClient(_SESSION, lambda *args: {})
        self.assertIs(client._monotonic_ns, _time.monotonic_ns)

    # --- 4b. digest가 §8.1의 정확한 8 field·정렬·canonical JSON인가 ---------------
    def test_the_digest_is_the_spec_tuple_order_sorted_canonical_json(self):
        """§8.1 정의를 **독립적으로 재계산**해 같은 값이 나오는지 본다.

        규범: 같은 revision의 valid candidate 각각을
        `(source_id, control_station_id, bulletin_board_version, board_fingerprint,
        priority, valid_from_utc_ns, valid_until_utc_ns, received_at_utc_ns)`로
        직렬화하고 그 tuple의 사전식 순서로 정렬한 canonical JSON의 SHA-256.
        """
        import hashlib

        from vdeter.b210_system.canonical_json import encode_canonical_json

        candidates = [
            _candidate(fingerprint="b" * 64, version=2, received_at=7,
                       priority=3),
            _candidate(fingerprint="a" * 64, version=1, received_at=1234,
                       priority=0),
        ]
        state = _mac_state(active=_active(fingerprint="a" * 64, version=1),
                           candidates=candidates)
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                    _Resolved())

        rows = sorted(
            [
                int(item.source_id.value),
                int(item.control_station_id),
                int(item.bulletin_board_version),
                item.fingerprint,                     # board_fingerprint
                int(item.priority),
                int(item.valid_from_nanoseconds),
                int(item.valid_until_nanoseconds),
                int(item.received_at_nanoseconds),
            ]
            for item in candidates
        )
        expected = hashlib.sha256(encode_canonical_json(rows)).hexdigest()
        self.assertEqual(snapshot["candidate_set_digest"], expected)
        # 정렬이 실제로 일어난다 — 입력 순서를 뒤집어도 같은 값이다.
        reversed_state = _mac_state(
            active=_active(fingerprint="a" * 64, version=1),
            candidates=list(reversed(candidates)))
        self.assertEqual(
            launcher.scenario_active_snapshot(
                _Endpoint(reversed_state),
                _Resolved())["candidate_set_digest"],
            expected)

    def test_the_digest_field_count_and_positions_are_exactly_eight(self):
        """8 field보다 적거나 순서가 다르면 다른 값이 나온다 (부정 대조)."""
        import hashlib

        from vdeter.b210_system.canonical_json import encode_canonical_json

        item = _candidate(fingerprint="a" * 64, version=1, received_at=1234,
                          priority=1)
        state = _mac_state(active=_active(fingerprint="a" * 64, version=1),
                           candidates=[item])
        produced = launcher.scenario_active_snapshot(
            _Endpoint(state), _Resolved())["candidate_set_digest"]

        spec_row = [
            int(item.source_id.value), int(item.control_station_id),
            int(item.bulletin_board_version), item.fingerprint,
            int(item.priority), int(item.valid_from_nanoseconds),
            int(item.valid_until_nanoseconds),
            int(item.received_at_nanoseconds),
        ]
        self.assertEqual(len(spec_row), 8)
        self.assertEqual(
            produced,
            hashlib.sha256(encode_canonical_json([spec_row])).hexdigest())
        # field 하나를 빼면 다르다.
        self.assertNotEqual(
            produced,
            hashlib.sha256(
                encode_canonical_json([spec_row[:-1]])).hexdigest())
        # priority와 valid_from 위치를 바꾸면 다르다.
        swapped = list(spec_row)
        swapped[4], swapped[5] = swapped[5], swapped[4]
        self.assertNotEqual(
            produced,
            hashlib.sha256(encode_canonical_json([swapped])).hexdigest())

    # --- 6. allowlist 밖 candidate --------------------------------------------
    def test_a_valid_candidate_outside_the_allowlist_refuses_the_snapshot(self):
        state = _mac_state(
            active=_active(fingerprint="a" * 64),
            candidates=[_candidate(fingerprint="a" * 64),
                        _candidate(fingerprint="c" * 64, version=2)])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(
                _Endpoint(state, allowlist=("a" * 64, "b" * 64)), _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "CANDIDATE_OUTSIDE_ALLOWLIST")

    def test_an_unreadable_allowlist_refuses_the_snapshot(self):
        state = _mac_state(active=_active(), candidates=[_candidate()])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state, allowlist=()),
                                              _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "TBB_ALLOWLIST_UNAVAILABLE")

    def test_an_expired_candidate_outside_the_allowlist_does_not_refuse(self):
        """만료된 것은 선택 대상이 아니므로 allowlist 판정에도 들어가지 않는다."""
        state = _mac_state(
            active=_active(fingerprint="a" * 64),
            candidates=[_candidate(fingerprint="a" * 64),
                        _candidate(fingerprint="c" * 64, version=2,
                                   valid_until=_SNAPSHOT_NOW_NS - 1)])
        snapshot = launcher.scenario_active_snapshot(_Endpoint(state),
                                                    _Resolved())
        self.assertEqual(snapshot["candidate_count"], 1)
        self.assertEqual(snapshot["candidate_count_total"], 2)

    # --- 7. active join 0개 / 2개 ---------------------------------------------
    def test_zero_matching_valid_candidates_refuses(self):
        state = _mac_state(active=_active(fingerprint="a" * 64),
                           candidates=[_candidate(fingerprint="b" * 64,
                                                  version=2)])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state), _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "ACTIVE_CANDIDATE_JOIN_FAILED")
        self.assertEqual(caught.exception.detail["matched"], 0)

    def test_two_matching_valid_candidates_refuse(self):
        state = _mac_state(active=_active(fingerprint="a" * 64),
                           candidates=[_candidate(received_at=1),
                                       _candidate(received_at=2)])
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(_Endpoint(state), _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "ACTIVE_CANDIDATE_JOIN_FAILED")
        self.assertEqual(caught.exception.detail["matched"], 2)

    # --- 8. clock generation 변경 ---------------------------------------------
    def test_a_changed_clock_generation_is_refused(self):
        from vdeter.b210_system.control_plane.scenario_tbb import (
            ScenarioTbbClient,
        )

        state = _mac_state(active=_active(), candidates=[_candidate()])
        first = launcher.scenario_active_snapshot(
            _Endpoint(state, clock_generation=3), _Resolved())
        second = launcher.scenario_active_snapshot(
            _Endpoint(state, clock_generation=4, commit_count=8), _Resolved())
        self.assertEqual(first["clock_generation"], 3)
        self.assertEqual(second["clock_generation"], 4)
        responses = iter([_envelope(first), _envelope(second)])
        client = ScenarioTbbClient(_SESSION, lambda *args: next(responses),
                                   monotonic_ns=lambda: 0)
        client.active_snapshot()
        with self.assertRaises(ScenarioTbbError) as caught:
            client.active_snapshot()
        self.assertEqual(caught.exception.reason_code,
                         "SNAPSHOT_CLOCK_GENERATION_CHANGED")

    def test_a_missing_clock_generation_is_refused_without_fabrication(self):
        state = _mac_state(active=_active(), candidates=[_candidate()])
        endpoint = _Endpoint(state)
        # production에서 이 관찰자가 없는 배치가 있을 수 있다. 그때 가짜 generation을
        # 만들지 않고 거부하는지 본다.
        endpoint.stage4.mac.coordinator.scenario_clock_generation = None
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(endpoint, _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "CLOCK_GENERATION_UNAVAILABLE")

    def test_a_missing_commit_count_is_refused_without_fabrication(self):
        state = _mac_state(active=_active(), candidates=[_candidate()])
        endpoint = _Endpoint(state)
        endpoint.stage4.mac.coordinator._repository = None
        with self.assertRaises(ScenarioTbbError) as caught:
            launcher.scenario_active_snapshot(endpoint, _Resolved())
        self.assertEqual(caught.exception.reason_code,
                         "SNAPSHOT_GENERATION_UNAVAILABLE")


class ProfileGatingTest(unittest.TestCase):
    """§5.6.2 — 활성 profile에서만 seam, 같은 profile에서 A→B switch 미주입."""

    def _build(self, resolved, *, tbb_switch="SWITCH"):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "endpoint.toml"
            config.write_bytes(b"[endpoint]\n")
            seam, switch = launcher.build_scenario_tbb_seam(
                endpoint_id="MASS-A",
                endpoint=_Endpoint(_mac_state(active=_active(),
                                              candidates=[_candidate()])),
                resolved=resolved, config_path=str(config),
                run_id="run-b", session_generation=4, tbb_switch=tbb_switch)
            return seam, switch, hashlib.sha256(config.read_bytes()).hexdigest()

    def test_no_profile_keeps_existing_behaviour(self):
        seam, switch, _sha = self._build(_Resolved(profile_id=""))
        self.assertIsNone(seam)
        self.assertEqual(switch, "SWITCH")

    def test_unknown_profile_injects_no_seam_and_keeps_switch(self):
        seam, switch, _sha = self._build(_Resolved(profile_id="something-else"))
        self.assertIsNone(seam)
        self.assertEqual(switch, "SWITCH")

    def test_active_profile_injects_seam_and_drops_switch(self):
        seam, switch, _sha = self._build(_Resolved())
        self.assertIsInstance(seam, ScenarioTbbSeam)
        self.assertIsNone(switch, "활성 profile에서 A→B switch capability를 주입하면 안 된다")

    def test_session_binding_uses_real_config_digest_and_generation(self):
        seam, _switch, sha = self._build(_Resolved())
        session = seam._session
        self.assertEqual(session["run_id"], "run-b")
        self.assertEqual(session["session_generation"], 4)
        self.assertEqual(session["resolved_config_sha256"], sha)
        self.assertEqual(session["corpus_manifest_sha256"], "c" * 64)
        self.assertTrue(session["endpoint_instance_id"])
        # endpoint는 세 endpoint를 합친 set digest를 알 수 없으므로 갖지 않는다.
        self.assertNotIn("resolved_config_set_sha256", session)

    def test_endpoint_instance_id_is_new_per_seam(self):
        first, _p, _s = self._build(_Resolved())
        second, _p2, _s2 = self._build(_Resolved())
        self.assertNotEqual(first._session["endpoint_instance_id"],
                            second._session["endpoint_instance_id"])

    def test_seam_only_wires_the_snapshot_action_so_far(self):
        """Slice B 범위 — mutation action은 아직 주입되지 않아 fail-closed다."""
        seam, _switch, _sha = self._build(_Resolved())
        from vdeter.b210_system.control_plane import scenario_tbb

        body = scenario_tbb.build_active_snapshot_request(
            dict(seam._session, scenario_id=scenario_tbb.SCENARIO_ID,
                 profile_id=PROFILE_ID, resolved_config_set_sha256="z" * 64))
        response = seam.handle(scenario_tbb.ACTIVE_SNAPSHOT, body)
        self.assertEqual(response["call_outcome"], "OK")
        # controller 교차 확인용 echo.
        self.assertEqual(response["resolved_config_set_sha256"], "z" * 64)
        for command in (scenario_tbb.BROADCAST_STOP, scenario_tbb.TX_SEQUENCE):
            with self.subTest(command=command):
                refused = seam.handle(command, {"phase": "BRINGUP_STOP"})
                self.assertEqual(refused["call_outcome"], "NOT_CALLED")
                self.assertEqual(refused["reason_code"],
                                 "SCENARIO_SEAM_NOT_PROVIDED")


class LauncherSourceBoundaryTest(unittest.TestCase):
    """launcher가 금지 경로를 열지 않는다."""

    def test_gating_is_used_at_the_adapter_construction_site(self):
        text = _LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("build_scenario_tbb_seam(", text)
        self.assertIn("tbb_switch=adapter_tbb_switch", text)
        self.assertIn("scenario_tbb_seam=scenario_tbb_seam", text)
        # 기존 A→B switch seam 생성 자체는 남아 있고, 주입만 profile로 갈린다.
        self.assertIn("TbbSwitchSeam(", text)

    def test_no_tbb_plan_or_switch_import_in_the_scenario_path(self):
        text = _LAUNCHER.read_text(encoding="utf-8")
        start = text.index("def build_scenario_tbb_seam(")
        end = text.index("def main(", start)
        region = text[start:end]
        for token in ("tbb_plan", "TbbSwitchSeam"):
            with self.subTest(token=token):
                self.assertNotIn(token, region)


if __name__ == "__main__":
    unittest.main()
