"""run 준비 산출이 실제 loader와 endpoint 계산을 통과하는가 (`TBB-C41`·`TBB-C42`).

`tools/tbb_allowlist_plan.py`가 내놓은 `[tbb]` 블록을 **실제 `ConfigurationLoader`**로 읽고,
선언된 fingerprint를 **endpoint가 같은 파라미터로 다시 계산한 값**과 대조한다. 도구와
endpoint가 서로 다른 방식으로 board를 만들면(예: wideband 여부, service area, 인증서
fingerprint) 여기서 잡힌다 — 실물 run에서 시작 거부로 처음 발견되면 안 된다.

배치 canonical(A)은 launcher가 `build_utc_day_tbb_fixture(now)`로 스스로 계산한다. 그
규칙(그 날 UTC 자정)이 도구의 A와 같은지도 함께 확인한다.
"""

from __future__ import annotations

import unittest

from tests.unit.test_stage7_configuration import DATA_PROFILE_17, build_source
from tools.tbb_allowlist_plan import build_plan, render_toml
from vdeter.b210_system.configuration import ConfigurationLoader
from vdeter.b210_system.deployment import (
    UTC_DAY_TBB_VALIDITY_MINUTES,
    build_deployment_profile,
    build_utc_day_tbb_fixture,
)
from vdeter.mac.tbb import TBB_START_TIME_EPOCH_SECONDS, build_allowlist_tbb_profile

#: 2026-07-10 12:00:00 UTC 근방 (Unix epoch)
_NOON_UNIX = TBB_START_TIME_EPOCH_SECONDS + 836_956_800 + 43_200
_CERT_FINGERPRINT = bytes.fromhex("0badc0ffee11")


class RunPrepRoundTripTest(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(
            now_epoch_seconds=_NOON_UNIX,
            expected_fingerprint=_CERT_FINGERPRINT,
            switch_offset_seconds=26,
        )

    def _load(self):
        text = build_source() + "\n" + render_toml(self.plan)
        return ConfigurationLoader().load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="tbb-roundtrip-run"
        )

    def test_rendered_block_loads_through_the_real_loader(self):
        result = self._load()
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        resolved = result.value
        self.assertEqual("start_time", resolved.tbb_selection_policy)
        self.assertEqual(26, resolved.tbb_switch_offset_seconds)
        self.assertEqual(2, len(resolved.tbb_allowlist))
        self.assertEqual(
            [item["fingerprint"] for item in self.plan["allowlist"]],
            [item["fingerprint"] for item in resolved.tbb_allowlist],
        )

    def test_declared_fingerprints_match_what_the_endpoint_computes(self):
        """wiring의 대조 단계와 **같은 계산**을 여기서 미리 돌려 본다."""

        resolved = self._load().value
        deployment = build_deployment_profile(
            expected_fingerprint=_CERT_FINGERPRINT,
            tbb_fixture=build_utc_day_tbb_fixture(now_epoch_seconds=_NOON_UNIX),
        )
        for entry in resolved.tbb_allowlist:
            with self.subTest(version=entry["bulletin_board_version"]):
                computed = build_allowlist_tbb_profile(
                    deployment,
                    bulletin_board_version=entry["bulletin_board_version"],
                    start_time=entry["start_time"],
                    wideband=True,
                )
                self.assertEqual(
                    entry["fingerprint"], computed.canonical_tbb_fingerprint
                )

    def test_deployment_canonical_is_the_first_allowlist_entry(self):
        """A는 launcher가 스스로 계산하는 배치 canonical과 같아야 한다.

        다르면 wiring이 "allowlist에 배치 canonical TBB가 없습니다"로 시작을 거부한다.
        """

        fixture = build_utc_day_tbb_fixture(now_epoch_seconds=_NOON_UNIX)
        self.assertEqual(UTC_DAY_TBB_VALIDITY_MINUTES, fixture.validity)
        self.assertEqual(self.plan["allowlist"][0]["start_time"], fixture.start_time)
        self.assertLess(
            self.plan["allowlist"][0]["start_time"],
            self.plan["allowlist"][1]["start_time"],
        )

    def test_a_wrong_certificate_fingerprint_produces_different_values(self):
        """대조가 실효적인가 — 다른 인증서로 준비하면 값이 달라져야 한다."""

        other = build_plan(
            now_epoch_seconds=_NOON_UNIX,
            expected_fingerprint=bytes.fromhex("0badc0ffee12"),
            switch_offset_seconds=26,
        )
        self.assertNotEqual(
            [item["fingerprint"] for item in self.plan["allowlist"]],
            [item["fingerprint"] for item in other["allowlist"]],
        )

    def test_narrowband_and_wideband_boards_differ(self):
        """도구와 endpoint가 같은 `wideband` 축을 써야 한다 — 축이 어긋나면 잡힌다."""

        deployment = build_deployment_profile(
            expected_fingerprint=_CERT_FINGERPRINT,
            tbb_fixture=build_utc_day_tbb_fixture(now_epoch_seconds=_NOON_UNIX),
        )
        entry = self.plan["allowlist"][0]
        narrow = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=entry["bulletin_board_version"],
            start_time=entry["start_time"],
            wideband=False,
        )
        self.assertNotEqual(entry["fingerprint"], narrow.canonical_tbb_fingerprint)


class DefaultOffsetReachesTheEndpointTest(unittest.TestCase):
    """**offset을 명시하지 않은** 계획이 endpoint까지 12.0 s로 도달하는가.

    RF 재개 절차는 offset을 인자로 주지 않는다 — "도구 기본값을 쓴다". 그런데 기존
    roundtrip 시험은 `switch_offset_seconds=26`을 **명시**해 배관만 확인하고,
    `DEFAULT_SWITCH_OFFSET_SECONDS = 12`는 상수로만 고정돼 있다. 둘 다 통과하면서
    `build_plan`의 인자 기본값이 그 상수에서 떨어져 나가는 경우가 남는다. 그때 RF는
    **엉뚱한 offset으로 조용히 돌아간다** — 계획도 config도 형식은 멀쩡하다.

    그래서 실제 RF가 쓰는 호출 형태(인자 생략) 그대로 loader까지 통과시킨다.
    """

    def setUp(self):
        from tools.tbb_allowlist_plan import DEFAULT_SWITCH_OFFSET_SECONDS

        self.default = DEFAULT_SWITCH_OFFSET_SECONDS
        # RF 절차와 같은 호출 — switch_offset_seconds를 주지 않는다.
        self.plan = build_plan(
            now_epoch_seconds=_NOON_UNIX,
            expected_fingerprint=_CERT_FINGERPRINT,
        )

    def test_the_omitted_argument_lands_as_the_adopted_offset(self):
        self.assertEqual(12, self.default, "채택 offset이 12가 아니다(§10.5c `TBB-C57e`)")
        text = build_source() + chr(10) + render_toml(self.plan)
        result = ConfigurationLoader().load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="tbb-default-offset-run")
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        self.assertEqual(self.default, result.value.tbb_switch_offset_seconds,
                         "인자를 생략한 계획이 기본값으로 도달하지 않는다")

    def test_only_the_control_station_carries_the_switch(self):
        """생산 소비자(`vdeter.b210_system.tbb_plan`)가 ROC에만 전환을 싣는가."""

        from vdeter.b210_system.tbb_plan import render_section, validate_plan

        validated = validate_plan(self.plan)
        roc = render_section(validated, include_switch=True)
        mass = render_section(validated, include_switch=False)
        # `render_section`은 `[tbb]` 블록 **문자열**을 돌려준다(dict가 아니다).
        self.assertIsInstance(roc, str)
        self.assertIn("switch_offset_seconds = %d" % self.default, roc)
        self.assertNotIn("switch_offset_seconds", mass,
                         "MASS에 전환 계획이 실리면 A→B 교체 주체가 둘이 된다")


if __name__ == "__main__":
    unittest.main()
