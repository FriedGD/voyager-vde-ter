"""**폐기 기록** — 절대 offset(`publish_service_start` 기준)에는 해가 없다 (v1.5).

이 파일은 더는 운용 값을 정당화하지 않는다. 폐기된 접근이 **왜** 성립하지 않는지를
남겨, 누군가 절대 offset으로 되돌리려 할 때 그 근거가 이미 반증됐음을 보이기 위해 있다.

## 무엇이 폐기됐나

v1.4까지 A→B 교체 시각은 `publish_service_start` COMMIT + 고정 offset이었다. 그 사이에는
운용 readiness 경로의 Link 17 probe가 끼고, 소요가 실측 **17~52 s**로 변동한다. offset은
probe가 돌기 **전에** plan에 고정되므로 그 변동을 흡수할 수 없다.

같은 후보의 연속 두 run에서 실제로 정반대로 실패했다:

| run | probe | r | 창 | 교체 위치 | 결과 |
|---|---|---|---|---|---|
| `sample-b4` | 23 s | 26 s | 54.6 s | 창+40.8 s | 활성화 증명 4.8 s 부족 |
| `sample-b5` | 45 s | 48 s | 85.9 s | 창 **이전** | A를 한 번도 못 봄 |

두 조건의 허용 offset band는 **[36,54]**와 **[58,107]** — 겹치지 않는다.

## 대체

기준점을 SC-VDE-006 `scenarios_begin`으로 옮겼다(`TBB-C57c`). probe 소요가 식에서
사라진다. 새 계약과 값의 유도는 `test_tbb_scenario_relative_switch.py`가 고정한다.

## 여기 남는 것

1. 절대 offset 모델이 실측 조건 전체를 만족하지 못함(해 없음)
2. 옛 기본값 63·48이 각각 어느 조건에서 깨지는지
3. 모델 자체는 공허하지 않음(부정 대조)
"""

from __future__ import annotations

import itertools
import os
import sys
import unittest

VDETER_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TOOLS = os.path.join(VDETER_ROOT, "tools")
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

#: 폐기된 절대 offset 기본값들. 이제 도구의 기본값은 scenario-relative 12 s다.
SUPERSEDED_ABSOLUTE_OFFSETS = (26, 48, 63)

# --- 명세 §10.5 `TBB-C44` 시간표 모델 -----------------------------------------------
# 값은 전부 동결 명세에서 온다. 여기서 새로 정하지 않는다.
FRAME = 2.4                     # TDMA frame (s)
FRAGMENTS = 4                   # TBB wire 조각 수
CYCLE = FRAGMENTS * FRAME       # 9.6 — TBB 1주기
SPAN = (FRAGMENTS - 1) * FRAME  # 7.2 — 첫 조각 → 마지막 조각
P = 43.2                        # `_PHASE3_AFTER_MS` (`TBB-C59`·`TBB-C60`)

#: 실측 잔차 r = 기준점 → **PoC가 관측하는 scenario workload**의 시작 (초).
# 두 표본 그룹의 관측값을 비교한다.
#: 같은 run들의 **첫** workload(readiness probe) 잔차는 **여섯 run 모두 +2 s**로 §16.10과 일치한다.
#: 폭 18 s는 모델의 유효 band 폭(19.2 s)과 거의 같다 — §16.11a·아래 DegenerateBandTest 참조.
MEASURED_R = (36.0, 39.0, 45.0, 47.0, 48.0, 54.0)
R_MIN, R_MAX = min(MEASURED_R), max(MEASURED_R)

#: 명세 §16.11이 훑은 격자. 같은 조밀도를 쓴다.
PHI_STEPS, R_STEPS = 193, 31


def violations(t_switch_ref: float, r_min: float, r_max: float) -> int:
    """(φ, r) 두 축 전수 훑기에서 `TBB-C44` 제약 위반 지점 수.

    φ는 A 방송 위상, r은 기준점 → t0 잔차다. 교체는 `t_switch` 이후 **첫 Type 22
    sequence 경계**에서 일어난다 (`TBB-C27`: 한 sequence에 A와 B가 섞이면 안 된다).
    """

    count = 0
    for i, j in itertools.product(range(PHI_STEPS), range(R_STEPS)):
        phi = CYCLE * i / (PHI_STEPS - 1)
        r = r_min + (r_max - r_min) * j / (R_STEPS - 1) if R_STEPS > 1 else r_min
        t_switch = t_switch_ref - r
        a_type20, a_done = phi, phi + SPAN
        k = 0
        while phi + k * CYCLE < t_switch:
            k += 1
        switch = phi + k * CYCLE
        b_assembled = switch + SPAN
        b_active = b_assembled + FRAME
        replay_first = a_type20 + P
        if not (a_done <= switch):              # C1 A 포착이 교체 전 완료
            count += 1
        elif not (replay_first >= b_active):    # C5 replay가 B 활성 이후
            count += 1
        elif not (replay_first > b_assembled):  # C6 replay가 B 조립 이후(인과성)
            count += 1
    return count


def _tool_source() -> str:
    path = os.path.join(_TOOLS, "tbb_allowlist_plan.py")
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class FrozenSweepReproductionTest(unittest.TestCase):
    """판정 모델이 동결 명세의 결과를 재현하는가 (모델이 임의가 아님을 고정)."""

    def test_the_model_reproduces_the_frozen_sweep(self):
        """§16.11: r ∈ [1,4]에서 24/26/28은 위반 0, 30은 위반이 있다."""

        for offset in (24.0, 26.0, 28.0):
            with self.subTest(t_switch=offset):
                self.assertEqual(0, violations(offset, 1.0, 4.0))
        self.assertGreater(
            violations(30.0, 1.0, 4.0), 0,
            "§16.11은 30.0 s에서 위반을 보고했다 — 모델이 그것을 재현하지 못한다",
        )


#: RF에서 A·B를 **완전히** 포착한 run의 잔차 (`24-arm1-poc-result.md`, arm 2 run-224629).
#: 모델이 아니라 실물이 근거인 값이다.
RF_VALIDATED_R = (45.0, 54.0)


#: v1.4·v1.5 실물에서 잰 (run, r, 관측 창). r = `ready_at_utc` → SC-VDE-006 시작.
MEASURED_CONDITIONS = (
    ("sample-b4", 26.0, 54.6),
    ("sample-b5", 48.0, 85.9),
)

#: 활성화 증명(두 번째 완전한 B sequence)이 교체 이후 요구하는 시간.
ACTIVATION_PROOF_COST = CYCLE + SPAN   # 16.8 s


def satisfies(t_switch: float, r: float, window: float) -> bool:
    """v1.4 요구(C1 + 활성화 증명이 창 안)를 모든 위상에서 만족하는가."""

    for index in range(PHI_STEPS):
        phi = CYCLE * index / (PHI_STEPS - 1)
        target = t_switch - r
        k = 0
        while phi + k * CYCLE < target:
            k += 1
        switch = phi + k * CYCLE
        if phi + SPAN > switch:
            return False
        if switch + ACTIVATION_PROOF_COST > window:
            return False
    return True


class AbsoluteOffsetHasNoSolutionTest(unittest.TestCase):
    """**폐기 근거**: 실측 두 조건을 동시에 만족하는 절대 offset이 없다."""

    def test_the_two_measured_conditions_are_mutually_exclusive(self):
        bands = []
        for name, r, window in MEASURED_CONDITIONS:
            band = {t for t in range(10, 200) if satisfies(float(t), r, window)}
            self.assertTrue(band, f"{name}에 성립하는 offset이 하나도 없다")
            bands.append(band)
        self.assertFalse(bands[0] & bands[1],
                         "두 조건이 겹친다 — 절대 offset 폐기 근거가 사라졌다")

    def test_no_absolute_offset_satisfies_both(self):
        universal = [t for t in range(10, 300)
                     if all(satisfies(float(t), r, w) for _n, r, w in MEASURED_CONDITIONS)]
        self.assertEqual([], universal,
                         f"절대 offset {universal}가 두 조건을 모두 만족한다 — "
                         "전제가 바뀌었다면 §10.5a와 두 시험을 함께 갱신하라")

    def test_each_superseded_default_fails_a_measured_condition(self):
        """옛 기본값들이 각각 어느 조건에서 깨졌는지 남긴다."""

        broken = {}
        for offset in SUPERSEDED_ABSOLUTE_OFFSETS:
            failing = [name for name, r, w in MEASURED_CONDITIONS
                       if not satisfies(float(offset), r, w)]
            broken[offset] = failing
            with self.subTest(offset=offset):
                self.assertTrue(failing, f"{offset} s가 모든 조건을 통과한다")
        self.assertIn("sample-b4", broken[63], "63 s는 sample-b4에서 깨졌다")
        self.assertIn("sample-b5", broken[48], "48 s는 sample-b5에서 깨졌다")

    def test_the_replacement_is_scenario_relative(self):
        """도구의 기본값이 scenario-relative 값으로 바뀌었는지 확인한다."""

        import importlib

        module = importlib.import_module("tbb_allowlist_plan")
        self.assertEqual(12, module.DEFAULT_SWITCH_OFFSET_SECONDS,
                         "도구 기본값이 scenario-relative 12 s가 아니다")
        for superseded in SUPERSEDED_ABSOLUTE_OFFSETS:
            with self.subTest(superseded=superseded):
                self.assertNotEqual(superseded, module.DEFAULT_SWITCH_OFFSET_SECONDS,
                                    "폐기된 절대 offset이 기본값으로 되돌아왔다")


class NegativeControlTest(unittest.TestCase):
    """되돌리거나 경계 밖으로 나가면 반드시 실패하는가."""

    def test_the_pre_revision_value_no_longer_holds(self):
        """개정 전 26 s는 실측 r에서 위반이다 — 값을 되돌리면 이 시험이 잡는다."""

        self.assertGreater(
            violations(26.0, R_MIN, R_MAX), 0,
            "26 s가 실측 잔차에서 성립하면 이 개정의 근거가 사라진다",
        )
        for r in MEASURED_R:
            with self.subTest(r=r):
                self.assertGreater(violations(26.0, r, r), 0)

    def test_the_constraint_model_is_not_vacuous(self):
        """어떤 offset에서도 위반이 안 나오면 시험 전체가 무의미하다."""

        self.assertGreater(violations(5.0, R_MIN, R_MAX), 0)
        self.assertGreater(violations(120.0, R_MIN, R_MAX), 0)


class RecordedRationaleTest(unittest.TestCase):
    """도구 주석이 **현재 근거**를 담고 폐기된 근거를 담지 않는가."""

    def test_the_scenario_relative_rationale_is_recorded(self):
        """v1.5 근거: 기준점 이동과 값의 유도가 도구에 남아 있어야 한다."""

        source = _tool_source()
        missing = [needle for needle in
                   ("scenarios_begin", "TBB-C57c", "probe", "12.0")
                   if needle not in source]
        self.assertEqual([], missing,
                         f"scenario-relative 근거가 기록돼 있지 않다: {missing}")

    def test_the_absolute_offset_rationale_is_gone(self):
        """**부정 대조**: 폐기된 절대 offset 근거가 남아 있으면 안 된다."""

        source = _tool_source()
        for stale in ("service publish barrier commit)에서 A→B 교체까지의 offset",
                      "단일 값으로 퇴화"):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, source,
                                 "폐기된 절대 offset 근거가 도구에 남아 있다")

    def test_no_pre_correction_leftovers(self):
        """`64.4 s`는 명세 §16.11이 v1.1에서 **틀렸다고 정정**한 수치다."""

        self.assertFalse(
            "64.4" in _tool_source(),
            "정정된 최악 종료 수치(64.4 s)가 도구 주석에 남아 있다 — 명세는 61.00 s다",
        )

    def test_the_stale_residual_claim_is_gone(self):
        """'잔차는 1~4 s다'를 교체 offset의 근거로 쓰면 안 된다."""

        self.assertFalse(
            "잔차는 1~4 s다" in _tool_source(),
            "첫 workload 잔차를 scenario workload 잔차로 쓰는 문장이 남아 있다",
        )


if __name__ == "__main__":
    unittest.main()
