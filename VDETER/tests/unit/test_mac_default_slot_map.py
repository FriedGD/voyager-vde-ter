"""TBB default slot map — M.2092-2 (02/2026) Figures 25~28 대조, repeat 전개, bootstrap 정합.

두 PC의 slot function·LC 번호·repeat 매핑이 표준 default map과 같은지, TBB wire를 거쳐도 같은
map이 복원되는지, bootstrap BBSC slot이 active map에서도 BBSC인지, repeat 전개의 fail-closed
조건이 지켜지는지를 고정한다. 표준 Figure의 물리 slot 번호는 `slot_in_frame * 6 + tdma_channel`이다.
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from tests.support.stage4 import tbb_fixture
from vdeter.common.contracts.message import (
    LogicalChannelDefinition,
    LogicalChannelFunction,
    LogicalChannelGroup,
)
from vdeter.common.exceptions import InvalidValueError
from vdeter.link.tbb.wire import decode_bulletin_board_payload, encode_bulletin_board_payload
from vdeter.mac.tbb import (
    LOWER_CHANNEL,
    STAGE4_BBSC_BOOTSTRAP_V1,
    UPPER_CHANNEL,
    WIDEBAND_PHYSICAL_CHANNEL_BY_INDEX,
    SlotFunction,
    build_fixture_bulletin_board,
    build_wideband_bulletin_board,
    slot_map_from_bulletin_board,
)
from vdeter.mac.tdma import HEXSLOTS_PER_FRAME, TDMA_CHANNEL_COUNT

BBSC = LogicalChannelFunction.BULLETIN_BOARD
RAC = LogicalChannelFunction.RANDOM_ACCESS
ASC = LogicalChannelFunction.ANNOUNCEMENT_SIGNALLING
DC = LogicalChannelFunction.DATA
DSCH = LogicalChannelFunction.DATA_SIGNALLING


def _layout(slot_map, channel):
    """`{(tdma, slot_in_frame): (function, lc)}`."""

    return {
        (slot.tdma_channel, slot.slot_in_frame): (slot.function, slot.logical_channel)
        for slot in slot_map.slots if slot.physical_channel.name == channel.name
    }


def _expected_lower():
    expected = {}
    for hexslot in range(HEXSLOTS_PER_FRAME):
        expected[(0, hexslot)] = (SlotFunction.BBSC, 0) if hexslot < 3 else (SlotFunction.RAC, 1)
    for tdma in range(1, TDMA_CHANNEL_COUNT):
        for hexslot in range(HEXSLOTS_PER_FRAME):
            expected[(tdma, hexslot)] = (
                (SlotFunction.DSCH, 2 * tdma + 1) if hexslot == 14 else (SlotFunction.DC, 2 * tdma))
    return expected


def _expected_upper():
    expected = {}
    for hexslot in range(HEXSLOTS_PER_FRAME):
        if hexslot < 3:
            expected[(0, hexslot)] = (SlotFunction.BBSC, 12)
        elif hexslot % 2:
            expected[(0, hexslot)] = (SlotFunction.RAC, 13)
        else:
            expected[(0, hexslot)] = (SlotFunction.ASC, 14)
    for tdma in range(1, TDMA_CHANNEL_COUNT):
        for hexslot in range(HEXSLOTS_PER_FRAME):
            expected[(tdma, hexslot)] = (
                (SlotFunction.DSCH, 14 + 2 * tdma) if hexslot == 14
                else (SlotFunction.DC, 13 + 2 * tdma))
    return expected


def _definitions(board, pc_index, tdma):
    group = board.physical_channels[pc_index].logical_channel_groups[tdma]
    return [(item.function, item.repeat, item.duration) for item in group.definitions]


class DefaultSlotMapTest(unittest.TestCase):
    def setUp(self):
        self.board = build_fixture_bulletin_board(tbb_fixture())
        self.slot_map = slot_map_from_bulletin_board(self.board, "default-map-test")

    def test_lower_leg_matches_figures_25_and_27(self):
        self.assertEqual(_expected_lower(), _layout(self.slot_map, LOWER_CHANNEL))
        # Figure 25의 물리 slot 번호: BBSC 0·6·12, RAC 18..84 (6 간격), DSCH 85..89.
        bbsc = sorted(slot.slot_in_frame * 6 + slot.tdma_channel
                      for slot in self.slot_map.slots_for(
                          physical_channel=LOWER_CHANNEL, function=SlotFunction.BBSC))
        self.assertEqual([0, 6, 12], bbsc)
        dsch = sorted(slot.slot_in_frame * 6 + slot.tdma_channel
                      for slot in self.slot_map.slots_for(
                          physical_channel=LOWER_CHANNEL, function=SlotFunction.DSCH))
        self.assertEqual([85, 86, 87, 88, 89], dsch)

    def test_upper_leg_matches_figures_26_and_28(self):
        self.assertEqual(_expected_upper(), _layout(self.slot_map, UPPER_CHANNEL))
        # Figure 26의 물리 slot 번호: ASC 24·36·48·60·72·84, RAC 18·30·42·54·66·78.
        asc = sorted(slot.slot_in_frame * 6 + slot.tdma_channel
                     for slot in self.slot_map.slots_for(
                         physical_channel=UPPER_CHANNEL, function=SlotFunction.ASC))
        self.assertEqual([24, 36, 48, 60, 72, 84], asc)
        rac = sorted(slot.slot_in_frame * 6 + slot.tdma_channel
                     for slot in self.slot_map.slots_for(
                         physical_channel=UPPER_CHANNEL, function=SlotFunction.RAC))
        self.assertEqual([18, 30, 42, 54, 66, 78], rac)
        self.assertEqual(2 * TDMA_CHANNEL_COUNT * HEXSLOTS_PER_FRAME, len(self.slot_map.slots))

    def test_wire_definitions_carry_the_repeat_mapping(self):
        # lower TDMA 0: BBSC 3 + RAC 12 (repeat 0); upper TDMA 0: BBSC 3 + (RAC 1, ASC 1) repeat.
        self.assertEqual([(BBSC, False, 3), (RAC, False, 12)], _definitions(self.board, 0, 0))
        self.assertEqual([(BBSC, False, 3), (RAC, True, 1), (ASC, True, 1)],
                         _definitions(self.board, 1, 0))
        for pc_index in (0, 1):
            for tdma in range(1, TDMA_CHANNEL_COUNT):
                self.assertEqual([(DC, False, 14), (DSCH, False, 1)],
                                 _definitions(self.board, pc_index, tdma))
        # LC 번호는 정의 하나당 하나다 — repeat 정의가 반복돼도 늘지 않는다 (Figs 27·28: 0..24).
        self.assertEqual(set(range(25)), {slot.logical_channel for slot in self.slot_map.slots})

    def test_tbb_wire_round_trip_restores_the_same_map(self):
        encoded = encode_bulletin_board_payload(self.board, bytes(6), bytes(64))
        self.assertTrue(encoded.is_ok, encoded)
        decoded = decode_bulletin_board_payload(encoded.value)
        self.assertTrue(decoded.is_ok, decoded)
        body, _fingerprint, _authentication = decoded.value
        self.assertEqual(self.board.physical_channels, body.physical_channels)
        restored = slot_map_from_bulletin_board(body, "default-map-test")
        self.assertEqual(self.slot_map.slots, restored.slots)

    def test_wideband_map_keeps_the_same_layout_on_100khz_channels(self):
        wide = slot_map_from_bulletin_board(
            build_wideband_bulletin_board(tbb_fixture()), "wide",
            physical_channels=WIDEBAND_PHYSICAL_CHANNEL_BY_INDEX)
        lower_wide, upper_wide = WIDEBAND_PHYSICAL_CHANNEL_BY_INDEX
        self.assertEqual(_expected_lower(), _layout(wide, lower_wide))
        self.assertEqual(_expected_upper(), _layout(wide, upper_wide))

    def test_bootstrap_bbsc_slot_is_a_bbsc_slot_of_the_active_default_map(self):
        (bootstrap,) = STAGE4_BBSC_BOOTSTRAP_V1.slots
        self.assertIs(SlotFunction.BBSC, bootstrap.function)
        active = self.slot_map.slot_at(
            bootstrap.physical_channel, bootstrap.tdma_channel, bootstrap.slot_in_frame)
        self.assertIsNotNone(active)
        self.assertIs(SlotFunction.BBSC, active.function)
        self.assertTrue(active.transmit_enabled)
        # bootstrap은 여전히 BBSC 한 slot만 열고 다른 function을 부여하지 않는다.
        self.assertEqual(1, len(STAGE4_BBSC_BOOTSTRAP_V1.slots))


class RepeatExpansionTest(unittest.TestCase):
    def _board_with_upper_tdma0(self, *definitions):
        board = build_fixture_bulletin_board(tbb_fixture())
        upper = board.physical_channels[1]
        groups = list(upper.logical_channel_groups)
        groups[0] = LogicalChannelGroup(
            tdma_channel_index=0,
            definitions=tuple(LogicalChannelDefinition(function=f, repeat=r, duration=d)
                              for f, r, d in definitions))
        channels = (board.physical_channels[0], replace(upper, logical_channel_groups=tuple(groups)))
        return replace(board, physical_channels=channels)

    def _upper_tdma0(self, board):
        slot_map = slot_map_from_bulletin_board(board, "repeat-test")
        return [(slot.function, slot.logical_channel) for slot in slot_map.slots
                if slot.physical_channel.name == UPPER_CHANNEL.name and slot.tdma_channel == 0]

    def test_single_repeat_definition_fills_the_rest_of_the_frame(self):
        board = self._board_with_upper_tdma0((BBSC, False, 3), (RAC, True, 1))
        self.assertEqual([(SlotFunction.BBSC, 12)] * 3 + [(SlotFunction.RAC, 13)] * 12,
                         self._upper_tdma0(board))

    def test_repeat_cycle_with_longer_durations(self):
        board = self._board_with_upper_tdma0((BBSC, False, 3), (RAC, True, 2), (ASC, True, 2))
        expected = [(SlotFunction.BBSC, 12)] * 3 + (
            [(SlotFunction.RAC, 13)] * 2 + [(SlotFunction.ASC, 14)] * 2) * 3
        self.assertEqual(expected, self._upper_tdma0(board))

    def test_non_repeat_definition_after_a_repeat_run_is_rejected(self):
        board = self._board_with_upper_tdma0((BBSC, False, 3), (RAC, True, 1), (ASC, False, 1))
        with self.assertRaises(InvalidValueError):
            slot_map_from_bulletin_board(board, "repeat-test")

    def test_repeat_cycle_misaligned_with_the_frame_end_is_rejected(self):
        board = self._board_with_upper_tdma0((BBSC, False, 3), (RAC, True, 2), (ASC, True, 3))
        with self.assertRaises(InvalidValueError):
            slot_map_from_bulletin_board(board, "repeat-test")

    def test_repeat_definition_with_no_remaining_slots_is_rejected(self):
        board = self._board_with_upper_tdma0((BBSC, False, 15), (RAC, True, 1))
        with self.assertRaises(InvalidValueError):
            slot_map_from_bulletin_board(board, "repeat-test")

    def test_non_repeat_durations_must_still_fill_exactly_15(self):
        for durations in (((BBSC, False, 3), (RAC, False, 11)), ((BBSC, False, 3), (RAC, False, 13))):
            with self.subTest(durations=durations):
                board = self._board_with_upper_tdma0(*durations)
                with self.assertRaises(InvalidValueError):
                    slot_map_from_bulletin_board(board, "repeat-test")


if __name__ == "__main__":
    unittest.main()
