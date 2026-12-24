"""`_validate_software_configuration()`의 승인 방향 조합 반례시험 (v1.8 §13.1).

v1.8은 wideband 허용 목록에 `((True, False), (True, True))` **하나만** 더한다.
실제 배포 `configs/b210_system/endpoints/mass-b.toml`이 이미 그렇게 배포하는
MASS-B의 `VDETER_UPPER_100_TEST` TX/RX 구성을 RF-off 검증 경로가 표현하게 하는
정합성 수정이며, 새 권한을 여는 기능이 아니다.

이 파일이 고정하는 것:

- 기존 wideband control/ship 조합 수락 (의미 불변)
- 신규 MASS-B direct 조합 수락
- 그 셋을 뺀 **나머지 모든** wideband 방향 조합은 거부 (전수)
- UPPER TX만 열고 RX가 없는 조합 거부
- LOWER/UPPER 방향 반전 거부
- narrow 25 kHz 판정 전부 불변 (전수)
- 주파수·채널 순서 검증 불변
"""

from __future__ import annotations

import itertools
import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vdeter.common.identifiers import PhysicalChannel  # noqa: E402
from vdeter.radio.software import adapter  # noqa: E402

_WIDEBAND = ("VDETER_LOWER_100_TEST", "VDETER_UPPER_100_TEST")
_NARROW = ("VDETER_LOWER_25_TEST", "VDETER_UPPER_25_TEST")
_FREQUENCIES = (157_237_500, 161_837_500)

#: v1.8 이후 wideband에서 허용되는 방향 조합.
_WIDEBAND_ALLOWED = (
    ((True, False), (False, True)),   # ship:    tx LOWER, rx UPPER
    ((False, True), (True, False)),   # control: rx LOWER, tx UPPER
    ((True, False), (True, True)),    # MASS-B:  tx LOWER, tx+rx UPPER (v1.8)
)

#: narrow 25 kHz 허용 조합 — v1.8이 건드리지 않는다.
_NARROW_ALLOWED = (
    ((True, False), (True, True)),
    ((False, True), (True, False)),
)

_ALL_DIRECTIONS = tuple(
    itertools.product(
        tuple(itertools.product((True, False), repeat=2)), repeat=2))


def _base_configuration(kind: str):
    """공용 fixture가 쓰는 **실제** config loader 산출물."""
    from tests.support.stage4 import MASS_A_STATION_ID
    from tests.support.wideband import wideband_configuration
    from vdeter.common.contracts.service import ServiceRole

    if kind == "wideband":
        return wideband_configuration(MASS_A_STATION_ID, ServiceRole.SHIP,
                                      "wideband-ship-a", 17)
    from vdeter.config.loader import load_configuration

    text = (_VDETER_ROOT / "configs" / "service_software_ship.toml")
    if not text.exists():  # pragma: no cover - 경로가 바뀌면 바로 드러난다
        raise unittest.SkipTest("narrow software ship config를 찾을 수 없다")
    loaded = load_configuration(text.read_text(encoding="utf-8"),
                                "<narrow-test>")
    if loaded.is_err:  # pragma: no cover
        raise AssertionError(loaded.error)
    return loaded.value


def _accepts(kind: str, directions, *, names=None, frequencies=None) -> bool:
    """방향 조합만 바꿔 production 검증 함수에 그대로 넣는다."""
    import dataclasses

    base = _base_configuration(kind)
    radio = base.radio
    if names is not None or frequencies is not None:
        picked_names = names or tuple(
            setting.channel.name for setting in radio.channels)
        picked_frequencies = frequencies or tuple(
            setting.center_frequency_hz for setting in radio.channels)
        radio = dataclasses.replace(radio, channels=tuple(
            dataclasses.replace(setting, channel=PhysicalChannel(name),
                                center_frequency_hz=frequency)
            for setting, name, frequency
            in zip(radio.channels, picked_names, picked_frequencies)))
        radio = dataclasses.replace(radio, channel_bindings=tuple(
            dataclasses.replace(binding, channel=PhysicalChannel(name))
            for binding, name in zip(radio.channel_bindings, picked_names)))
    from vdeter.common.exceptions import InvalidValueError

    try:
        radio = dataclasses.replace(radio, channel_bindings=tuple(
            dataclasses.replace(binding, tx_enabled=item[0],
                                rx_enabled=item[1])
            for binding, item in zip(radio.channel_bindings, directions)))
    except InvalidValueError:
        # `RadioChannelBinding`이 TX/RX 둘 다 꺼진 binding을 먼저 막는다. 설정을
        # 만들 수조차 없으므로 이것도 "거부"다.
        return False
    # 검증 함수는 `RadioConfiguration` 하나를 받는다.
    return adapter._validate_software_configuration(radio) is None


class WidebandAllowedCombinationsTest(unittest.TestCase):

    def test_existing_wideband_ship_combination_is_accepted(self):
        self.assertTrue(_accepts("wideband", ((True, False), (False, True))))

    def test_existing_wideband_control_combination_is_accepted(self):
        self.assertTrue(_accepts("wideband", ((False, True), (True, False))))

    def test_new_mass_b_direct_combination_is_accepted(self):
        """v1.8이 더한 조합 — 실제 배포 MASS-B 구성과 같다."""

        self.assertTrue(_accepts("wideband", ((True, False), (True, True))))

    def test_every_other_wideband_direction_is_refused(self):
        """전수 검사 — 허용 세 조합 밖은 전부 거부다."""

        for directions in _ALL_DIRECTIONS:
            if directions in _WIDEBAND_ALLOWED:
                continue
            with self.subTest(directions=directions):
                self.assertFalse(_accepts("wideband", directions), directions)

    def test_upper_transmit_without_the_needed_receive_is_refused(self):
        # UPPER를 TX 전용으로 열고 RX를 닫으면 거부다 — 신규 조합은 TX+RX다.
        self.assertFalse(_accepts("wideband", ((True, False), (True, False))))

    def test_reversed_lower_upper_direction_is_refused(self):
        # 신규 조합을 좌우로 뒤집은 것.
        self.assertFalse(_accepts("wideband", ((True, True), (True, False))))

    def test_frequency_and_channel_order_checks_are_unchanged(self):
        allowed = ((True, False), (True, True))
        self.assertFalse(_accepts("wideband", allowed,
                                  frequencies=(161_837_500, 157_237_500)))
        self.assertFalse(_accepts("wideband", allowed,
                                  names=("VDETER_UPPER_100_TEST",
                                         "VDETER_LOWER_100_TEST")))


class NarrowProfileUnchangedTest(unittest.TestCase):
    """25 kHz 판정은 v1.8이 건드리지 않는다."""

    def test_narrow_allowed_combinations_still_accepted(self):
        for directions in _NARROW_ALLOWED:
            with self.subTest(directions=directions):
                self.assertTrue(_accepts("narrow", directions))

    def test_every_other_narrow_direction_is_still_refused(self):
        for directions in _ALL_DIRECTIONS:
            if directions in _NARROW_ALLOWED:
                continue
            with self.subTest(directions=directions):
                self.assertFalse(_accepts("narrow", directions), directions)

    def test_the_new_pair_was_already_narrow_allowed(self):
        """신규 wideband 조합은 narrow에 **이미** 있던 것과 같다."""

        self.assertIn(((True, False), (True, True)), _NARROW_ALLOWED)


class SourceContractTest(unittest.TestCase):
    """허용 목록이 소스에서 정확히 셋·둘인지 고정한다."""

    def test_wideband_branch_lists_exactly_three_pairs(self):
        import inspect

        source = inspect.getsource(adapter._validate_software_configuration)
        wideband = source.split("if wideband:", 1)[1].split("elif", 1)[0]
        compact = wideband.replace(" ", "").replace("\n", "")
        for pair in _WIDEBAND_ALLOWED:
            self.assertIn(str(pair).replace(" ", ""), compact, pair)
        # 허용 목록에 그 셋이 정확히 한 번씩만 있다. 목록 밖 조합이 없다는
        # 사실 자체는 위 전수 행위시험이 증명한다.
        for pair in _WIDEBAND_ALLOWED:
            self.assertEqual(1, compact.count(str(pair).replace(" ", "")), pair)

    def test_no_wildcard_or_bypass_was_introduced(self):
        import inspect

        source = inspect.getsource(adapter._validate_software_configuration)
        # scenario/profile 이름으로 분기하거나 검증을 건너뛰지 않는다.
        for banned in ("type0", "TYPE0", "Type0Scenario", "scenario_id"):
            self.assertNotIn(banned, source, banned)
        # 허용 목록이 여전히 exact tuple 비교다 — 조건 완화나 wildcard가 없다.
        self.assertIn("directions not in (", source)
        # 방향 판정 지점은 wideband/narrow 두 곳뿐이다.
        self.assertEqual(2, source.count("not in ("), source.count("not in ("))


class WidebandFixtureDefaultsTest(unittest.TestCase):
    """test-support 기본값과 opt-in 경계가 그대로인지 확인한다."""

    def test_default_medium_keeps_four_links_and_no_peer_link(self):
        from tests.support.wideband import build_wideband_medium

        links = build_wideband_medium()._links
        self.assertEqual(4, len(links))
        pairs = {(link.source_endpoint_id, link.target_endpoint_id)
                 for link in links}
        self.assertNotIn(("wideband-ship-a", "wideband-ship-b"), pairs)
        self.assertNotIn(("wideband-ship-b", "wideband-ship-a"), pairs)

    def test_peer_links_only_appear_when_opted_in(self):
        from tests.support.wideband import build_wideband_medium

        links = build_wideband_medium(peer_links=True)._links
        self.assertEqual(6, len(links))
        pairs = {(link.source_endpoint_id, link.target_endpoint_id)
                 for link in links}
        self.assertIn(("wideband-ship-a", "wideband-ship-b"), pairs)
        self.assertIn(("wideband-ship-b", "wideband-ship-a"), pairs)

    def test_default_group_does_not_gain_the_direct_permission(self):
        """Type 0 외 consumer는 신규 direct 권한을 자동으로 얻지 않는다.

        공용 wideband ship config는 여전히 UPPER `tx_enabled = false`다.
        """
        text = (_VDETER_ROOT / "configs"
                / "wideband_software_ship.toml").read_text(encoding="utf-8")
        block = text.split('name = "VDETER_UPPER_100_TEST"', 1)[1]
        self.assertIn("tx_enabled = false", block)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
