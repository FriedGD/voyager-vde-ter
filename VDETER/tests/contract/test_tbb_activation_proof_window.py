"""활성화 증명이 **관측 창 안에 들어오는가** (`TBB-C59b` v1.4).

이 시험이 막는 것: 교체가 관측 창의 너무 늦은 지점에서 일어나 **두 번째 완전한 B
sequence**를 못 보고 끝나는 상태. 실물에서 실제로 그랬다 —
`sample-b4`는 `overall=PASS`였고 A 포착도 B 첫 sequence도 성공했지만,
두 번째 B sequence가 2/4 조각에서 창이 닫혀 `B_ACTIVATION_NOT_PROVEN`으로 끝났다
(송신 0건).

**기존 모델이 이것을 예측하지 못한 이유**가 이 파일의 존재 이유다.
`test_tbb_switch_offset_band.py`의 제약은 v1.3 공식(`replay ≥ B 활성`)으로 쓰였고,
v1.4가 요구하는 "두 번째 완전한 B sequence가 창 안에 있을 것"이 없다. 그 항이 빠진 채로는
63 s가 통과한다 — 실물은 통과하지 못했다.

여기서 고정하는 것:

1. 새 제약(C7)을 넣으면 실측 조건에서 **63 s가 거부된다** (실패의 재현).
2. 같은 조건에서 채택값이 **허용된다**.
3. r과 창을 실측 모집단으로 훑어 band를 구하고, band가 공허하지 않음을 고정한다.
4. **부정 대조** — C7을 빼면 63 s가 통과한다. 즉 이 시험이 실제로 새 항을 재고 있다.
5. r의 변동 출처(Link 17 probe 소요)를 기록으로 고정한다.

"""

from __future__ import annotations

import os
import sys
import unittest

VDETER_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TOOLS = os.path.join(VDETER_ROOT, "tools")
if _TOOLS not in sys.path:
    sys.path.insert(0, _TOOLS)

FRAME = 2.4
FRAGMENTS = 4
CYCLE = FRAGMENTS * FRAME       # 9.6 — TBB 1주기
SPAN = (FRAGMENTS - 1) * FRAME  # 7.2 — 첫 조각 → 마지막 조각

#: v1.4 활성화 증명의 창 비용: 첫 B 완료 **뒤** 한 주기를 더 보고 그 sequence를 끝까지 본다.
ACTIVATION_PROOF_COST = CYCLE + SPAN   # 16.8 s

#: 실측 (run, r, 관측 창). r = `ready_at_utc` → SC-VDE-006 `scenarios_begin`.
#: 창 = 같은 workload의 `scenarios_begin` → `scenarios_end`.
#: `run all`(workload 5개)은 r이 구조적으로 다르므로 제외한다 — 우리는 단일 시나리오로 돈다.
MEASURED = (
    ("sample-a1", 48.0, 58.0),
    ("sample-a2", 46.0, 73.0),
    ("sample-a3", 38.0, 107.3),
    ("sample-a4", 45.0, 73.5),
    ("sample-a5", 35.0, 271.2),
    ("sample-a6", 54.0, 47.7),
    ("sample-b1", 23.0, 95.0),
    ("sample-b2", 45.0, 114.8),
    ("sample-b3", 21.0, 95.5),
    ("sample-b4", 26.0, 54.6),   # v1.4 첫 실물 시도 — 여기서 실패했다
)

#: 실패한 run의 조건. 이 시험의 1차 재현 대상이다.
FAILED_RUN = ("sample-b4", 26.0, 54.6)

#: v1.3까지 쓰던 값. 실물에서 위 조건을 통과하지 못했다.
SUPERSEDED_OFFSET = 63

#: r을 지배하는 항. `ready → probe 시작`(1~2 s)과 `probe 끝 → 006`(1~3 s)은 안정적이고,
#: **Link 17 probe 소요만 17~52 s로 변동**한다. probe는 bring-up 관문이므로 그 값은
#: 플랜(= `T_switch`)이 정해진 **뒤에** 결정된다 — 고정 offset이 흡수할 수 없는 변동이다.
PROBE_DURATION_RANGE = (17.0, 52.0)

PHI_STEPS = 97


def satisfied(t_switch: float, r: float, window: float, *,
              proof_cost: float | None = ACTIVATION_PROOF_COST) -> bool:
    """모든 A 방송 위상 φ에서 제약이 성립하는가.

    교체는 `t_switch` 이후 **첫 Type 22 sequence 경계**에서 일어난다(`TBB-C27`).

    - C1: A 포착이 교체 전에 끝난다.
    - C7(v1.4 신설): 활성화 증명이 관측 창 안에서 끝난다. `proof_cost`는 그 증명이
      교체 시각 이후로 요구하는 시간이며, `None`이면 C7을 아예 재지 않는다(부정 대조).
    """

    for index in range(PHI_STEPS):
        phi = CYCLE * index / (PHI_STEPS - 1)
        target = t_switch - r
        k = 0
        while phi + k * CYCLE < target:
            k += 1
        switch = phi + k * CYCLE
        if phi + SPAN > switch:                      # C1
            return False
        if proof_cost is not None and switch + proof_cost > window:   # C7
            return False
    return True


def band(r: float, window: float, **kwargs) -> list:
    return [t for t in range(10, 140) if satisfied(float(t), r, window, **kwargs)]


class ObservedFailureReproductionTest(unittest.TestCase):
    """실물 실패를 모델이 재현하는가 — 재현하지 못하면 모델이 쓸모없다."""

    def test_the_superseded_offset_is_refused_under_the_failing_conditions(self):
        _name, r, window = FAILED_RUN
        self.assertFalse(
            satisfied(float(SUPERSEDED_OFFSET), r, window),
            f"{SUPERSEDED_OFFSET} s가 실패한 조건(r={r}, 창={window})에서 통과한다 — "
            "모델이 실물 실패를 재현하지 못한다",
        )

    def test_without_the_new_constraint_the_superseded_offset_passes(self):
        """**부정 대조**: C7을 빼면 63 s가 통과한다.

        이것이 기존 모델의 상태였다. 이 시험이 실패하면 C7이 아닌 다른 이유로 거부하고
        있다는 뜻이므로, 이 파일의 근거가 사라진다.
        """

        _name, r, window = FAILED_RUN
        self.assertTrue(
            satisfied(float(SUPERSEDED_OFFSET), r, window, proof_cost=None),
            "C7 없이도 63 s가 거부된다 — 실패 원인이 활성화 증명 창이 아니다",
        )

    def test_the_failure_margin_matches_the_observation(self):
        """실측: B 첫 조각 t+40.8, 창 52.8 s. 두 번째 완전 sequence는 t+57.6 — 4.8 s 초과."""

        b_first = 40.8
        observed_window = 52.8
        self.assertAlmostEqual(57.6, b_first + ACTIVATION_PROOF_COST, places=6)
        self.assertAlmostEqual(
            4.8, (b_first + ACTIVATION_PROOF_COST) - observed_window, places=6,
            msg="관측된 초과분이 4.8 s가 아니다 — 실측 기록과 모델이 어긋난다",
        )


class SupersededAbsoluteOffsetTest(unittest.TestCase):
    """**폐기 기록**: 48 s는 절대 좌표의 값이었고 더는 쓰지 않는다 (v1.5).

    이 절은 48을 운용 값으로 정당화하지 않는다. 절대 좌표에서 최선을 고르면 어떤 값이
    나왔는지, 그리고 그 접근이 왜 버려졌는지를 남긴다. 현재 값은 **scenario-relative
    12.0 s(5 frame)**이고 `test_tbb_scenario_relative_switch.py`가 고정한다.
    """

    #: 폐기된 절대 좌표에서의 최선값. 저-probe 모집단(09-18 3건)의 band [36,49] 상단.
    ADOPTED = 48

    def test_the_relative_binding_replaced_this_value(self):
        """현재 도구 기본값은 **상대** offset이며 이 절대값이 아니다."""

        import importlib

        module = importlib.import_module("tbb_allowlist_plan")
        self.assertEqual(12, module.DEFAULT_SWITCH_OFFSET_SECONDS,
                         "도구 기본값이 scenario-relative 12 s가 아니다")
        self.assertNotEqual(self.ADOPTED, module.DEFAULT_SWITCH_OFFSET_SECONDS,
                            "폐기된 절대 offset이 기본값으로 되돌아왔다")

    def test_the_absolute_offset_satisfied_the_failing_conditions(self):
        _name, r, window = FAILED_RUN
        self.assertTrue(
            satisfied(float(self.ADOPTED), r, window),
            f"채택값 {self.ADOPTED} s가 실패 조건을 여전히 만족하지 못한다",
        )

    def test_the_adopted_offset_covers_the_recent_low_probe_runs(self):
        recent = [row for row in MEASURED if row[0].startswith("sample-b")
                  and row[1] <= 30.0]
        self.assertEqual(3, len(recent), "저-probe 모집단이 3건이 아니다 — 실측 표를 갱신하라")
        for name, r, window in recent:
            with self.subTest(run=name):
                self.assertTrue(satisfied(float(self.ADOPTED), r, window))

    def test_the_adopted_offset_is_inside_the_low_probe_band(self):
        low = [row for row in MEASURED if row[1] <= 30.0]
        common = None
        for _name, r, window in low:
            current = set(band(r, window))
            common = current if common is None else (common & current)
        self.assertTrue(common, "저-probe band가 공허하다")
        self.assertIn(self.ADOPTED, common,
                      f"채택값이 저-probe 공통 band {min(common)}..{max(common)} 밖이다")


class StructuralLimitTest(unittest.TestCase):
    """**열린 항목**: 고정 offset으로는 관측된 전 범위를 만족할 수 없다.

    이 시험들은 그 상태를 의도적으로 고정한다. 관측 창이 넓어지거나 probe 변동이 줄어
    band가 생기면 여기가 실패한다 — 그때 `T_switch`를 다시 정하라는 뜻이다.
    """

    def test_no_fixed_offset_satisfies_every_measured_condition(self):
        universal = [t for t in range(10, 200)
                     if all(satisfied(float(t), r, w) for _n, r, w in MEASURED)]
        self.assertEqual(
            [], universal,
            f"전 범위를 만족하는 offset {universal}가 생겼다 — 구조적 제약이 해소됐다면 "
            "이 시험과 §10.5a를 갱신하라",
        )

    def test_the_binding_pair_is_the_short_window_with_a_low_residual(self):
        """어떤 두 run이 서로 배타적인지 고정한다 — 원인을 값이 아니라 조건으로 남긴다."""

        low = dict((n, band(r, w)) for n, r, w in MEASURED if n == "sample-b4")
        high = dict((n, band(r, w)) for n, r, w in MEASURED if n == "sample-b2")
        a = set(low["sample-b4"])
        b = set(high["sample-b2"])
        self.assertTrue(a and b, "두 run 모두 band가 있어야 배타성이 성립한다")
        self.assertFalse(a & b, "두 조건이 더는 배타적이지 않다 — 구조적 제약이 바뀌었다")

    def test_the_variance_source_is_recorded(self):
        """r의 변동 출처가 probe 소요임을 기록으로 고정한다."""

        low, high = PROBE_DURATION_RANGE
        self.assertGreater(high - low, ACTIVATION_PROOF_COST,
                           "probe 변동폭이 활성화 증명 비용보다 작아졌다면 고정 offset이 "
                           "성립할 수 있다 — band를 다시 계산하라")

    def test_weakening_the_proof_does_not_rescue_the_failing_condition(self):
        """증명을 약화해도 이번 조건은 살아나지 않는다 — 계약을 건드릴 이유가 없다는 근거."""

        _name, r, window = FAILED_RUN
        for cost, label in ((CYCLE, "두 번째 B의 Type 20 재출현"),
                            (SPAN, "첫 B 완료 + 1 frame")):
            with self.subTest(proof=label):
                weaker = [t for t in range(10, 140)
                          if all(satisfied(float(t), rr, ww, proof_cost=cost)
                                 for _n, rr, ww in MEASURED)]
                self.assertEqual(
                    [], weaker,
                    f"'{label}'로 약화하면 전 범위 해가 생긴다 — 계약 개정을 재검토하라")


class ModelSanityTest(unittest.TestCase):
    """모델이 공허하지 않은가."""

    def test_the_constraint_model_is_not_vacuous(self):
        _name, r, window = FAILED_RUN
        self.assertFalse(satisfied(5.0, r, window), "지나치게 이른 교체가 통과한다")
        self.assertFalse(satisfied(300.0, r, window), "지나치게 늦은 교체가 통과한다")

    def test_every_measured_condition_has_some_admissible_offset(self):
        for name, r, window in MEASURED:
            with self.subTest(run=name):
                self.assertTrue(band(r, window),
                                f"{name}(r={r}, 창={window})에는 성립하는 offset이 없다")


if __name__ == "__main__":
    unittest.main()
