"""run 준비 계획 시험 (`TBB-C41`·`TBB-C42`·`TBB-C64`~`TBB-C66`)."""

from __future__ import annotations

import unittest

from vdeter.mac.tbb import TBB_START_TIME_EPOCH_SECONDS
from tools.tbb_allowlist_plan import (
    SECONDS_PER_DAY,
    build_plan,
    render_toml,
    resolve_prep_seconds,
    utc_midnight_of,
)

_FP = bytes(6)
# 2026-07-10 12:00:00 UTC 근방 (2000-epoch)
_NOON = TBB_START_TIME_EPOCH_SECONDS + 836_956_800 + 43_200


class PrepInstantTest(unittest.TestCase):
    def test_midnight_is_shifted_by_one_second(self):
        """`TBB-C65`: T_prep이 정확히 자정이면 A와 B가 같아지므로 1초 민다."""

        midnight_epoch = TBB_START_TIME_EPOCH_SECONDS + 836_956_800
        prep = resolve_prep_seconds(midnight_epoch)
        self.assertEqual(836_956_801, prep)
        self.assertLess(utc_midnight_of(prep), prep)

    def test_non_midnight_is_unchanged(self):
        prep = resolve_prep_seconds(_NOON)
        self.assertEqual(836_956_800 + 43_200, prep)

    def test_midnight_of_is_a_day_multiple(self):
        prep = resolve_prep_seconds(_NOON)
        self.assertEqual(0, utc_midnight_of(prep) % SECONDS_PER_DAY)


class PlanTest(unittest.TestCase):
    def _plan(self, **kwargs):
        base = dict(now_epoch_seconds=_NOON, expected_fingerprint=_FP)
        base.update(kwargs)
        return build_plan(**base)

    def test_a_and_b_derive_from_one_prep_instant(self):
        """`TBB-C64`: 단일 T_prep에서 함께 파생한다."""

        plan = self._plan()
        prep = plan["t_prep_2000_seconds"]
        a, b = plan["allowlist"]
        self.assertEqual(utc_midnight_of(prep), a["start_time"])
        self.assertEqual(prep, b["start_time"])
        self.assertLess(a["start_time"], b["start_time"])

    def test_versions_are_one_and_two(self):
        a, b = self._plan()["allowlist"]
        self.assertEqual(1, a["bulletin_board_version"])
        self.assertEqual(2, b["bulletin_board_version"])

    def test_fingerprints_differ_and_slot_map_is_identical(self):
        """`TBB-C20`·`TBB-C55`: 두 성질이 계획 단계에서 강제된다."""

        plan = self._plan()
        a, b = plan["allowlist"]
        self.assertNotEqual(a["fingerprint"], b["fingerprint"])
        self.assertTrue(plan["slot_map_identical"])
        for entry in (a, b):
            self.assertEqual(64, len(entry["fingerprint"]))
            self.assertEqual(entry["fingerprint"].lower(), entry["fingerprint"])

    def test_both_are_already_valid_at_prep(self):
        """`TBB-C66`: workload 시작 전에 이미 유효해야 한다."""

        plan = self._plan()
        self.assertLess(plan["t_prep_utc_ns"], plan["a_valid_until_ns"])
        self.assertLess(plan["t_prep_utc_ns"], plan["b_valid_until_ns"])
        # A가 B보다 먼저 만료한다(같은 validity, 더 이른 start_time).
        self.assertLess(plan["a_valid_until_ns"], plan["b_valid_until_ns"])

    def test_plan_is_reproducible_for_a_fixed_instant(self):
        self.assertEqual(self._plan(), self._plan())

    def test_plan_changes_with_the_instant(self):
        """`TBB-C42`: 사전 고정 상수를 쓰지 않는다 — run마다 새로 생성된다."""

        later = self._plan(now_epoch_seconds=_NOON + 600)
        self.assertNotEqual(
            self._plan()["allowlist"][1]["fingerprint"],
            later["allowlist"][1]["fingerprint"],
        )

    def test_policy_is_carried_and_validated(self):
        for policy in ("start_time", "received_at"):
            with self.subTest(policy=policy):
                self.assertEqual(policy, self._plan(selection_policy=policy)["selection_policy"])
        with self.assertRaises(ValueError):
            self._plan(selection_policy="most_recent")

    def test_rendered_toml_round_trips_through_the_loader_schema(self):
        import tomllib

        plan = self._plan(switch_offset_seconds=24)
        parsed = tomllib.loads(render_toml(plan))
        self.assertEqual("start_time", parsed["tbb"]["selection_policy"])
        self.assertEqual(24, parsed["tbb"]["switch_offset_seconds"])
        entries = parsed["tbb"]["allowlist"]
        self.assertEqual(2, len(entries))
        self.assertEqual(
            [item["fingerprint"] for item in plan["allowlist"]],
            [item["fingerprint"] for item in entries],
        )
        # start_time 오름차순 — loader가 강제하는 성질을 계획이 이미 만족한다.
        self.assertLess(entries[0]["start_time"], entries[1]["start_time"])



class AllowlistBuilderEquivalenceTest(unittest.TestCase):
    """allowlist 항목 생성기가 기존 canonical 생성기와 **같은 결과**를 내는가.

    이것이 성립해야 "`[tbb]` 선언이 없는 기존 배치의 동작은 그대로"라는 주장이 참이 된다 —
    선언이 없으면 allowlist는 `(canonical_tbb,)` 하나이고, 그 하나가 기존 profile과
    byte 단위로 같아야 한다.
    """

    def _deployment(self):
        from vdeter.b210_system.deployment import (
            SERVICE_AREA,
            build_deployment_profile,
            build_tbb_fixture,
        )

        return build_deployment_profile(
            expected_fingerprint=bytes.fromhex("0badc0ffee11"),
            tbb_fixture=build_tbb_fixture(
                start_time=836_956_800, validity=2_880, service_area=SERVICE_AREA
            ),
        )

    def test_same_parameters_reproduce_the_canonical_profile(self):
        from vdeter.mac.tbb import (
            build_allowlist_tbb_profile,
            build_canonical_tbb_profile,
            build_wideband_canonical_tbb_profile,
        )

        deployment = self._deployment()
        cases = (
            ("wideband", build_wideband_canonical_tbb_profile(deployment), True),
            ("narrowband", build_canonical_tbb_profile(deployment), False),
        )
        for label, reference, wideband in cases:
            with self.subTest(profile=label):
                made = build_allowlist_tbb_profile(
                    deployment,
                    bulletin_board_version=reference.bulletin_board_version,
                    start_time=deployment.tbb_fixture.start_time,
                    wideband=wideband,
                )
                self.assertEqual(reference.canonical_bytes, made.canonical_bytes)
                self.assertEqual(
                    reference.canonical_tbb_fingerprint, made.canonical_tbb_fingerprint
                )
                self.assertEqual(reference, made)

    def test_a_different_version_or_start_time_gives_a_different_profile(self):
        """동치 확인이 실효적인가 — 파라미터를 바꾸면 달라져야 한다."""

        from vdeter.mac.tbb import (
            build_allowlist_tbb_profile,
            build_wideband_canonical_tbb_profile,
        )

        deployment = self._deployment()
        reference = build_wideband_canonical_tbb_profile(deployment)
        variants = (
            ("version", reference.bulletin_board_version + 1, deployment.tbb_fixture.start_time),
            ("start_time", reference.bulletin_board_version, deployment.tbb_fixture.start_time + 600),
        )
        for label, version, start_time in variants:
            with self.subTest(changed=label):
                made = build_allowlist_tbb_profile(
                    deployment,
                    bulletin_board_version=version,
                    start_time=start_time,
                    wideband=True,
                )
                self.assertNotEqual(
                    reference.canonical_tbb_fingerprint, made.canonical_tbb_fingerprint
                )


if __name__ == "__main__":
    unittest.main()
