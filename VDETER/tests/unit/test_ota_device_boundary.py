"""무선(OTA) 장치 경계 시험 — 실장비 시험 전 소프트웨어 검증.

`test_ota_worker`의 엄격한 fake(GNU Radio·UHD·PMT, 열린 channel 밖을 만지면 실패)와 adapter
하니스를 재사용해, 비어 있던 경계만 채운다.

- `lo_readback`: OTA는 channel 0만 조회한다. 동축 반환은 그대로다.
- 비활성 channel 접근: OTA backend의 lane 1 호출은 장치 명령 없이 즉시 실패한다.
- 잘못된 readback: 안테나·주파수·gain·대역폭·serial·clock이 요청과 다르면 lease를 거부하고
  worker를 닫으며, connect/start/송신 제출이 일어나지 않는다.
- 직접 송신 retune 뒤 제출·mute 원복이 실패해도 다음 직접 송신은 다시 retune한다 — 복귀된 LO로
  잘못 송신하지 않는다.

기대값은 명세 literal이다. 검증 대상의 출력을 기대값으로 쓰지 않는다.
"""

from __future__ import annotations

import unittest

from vdeter.b210_system.b210_worker import DualLaneFlowgraphBackend, IsolatedDualLaneWorker

from tests.unit.test_ota_worker import (
    SELECTOR,
    _AdapterCase,
    _CallableFactory,
    _FakeRadioModules,
    _PicklingThreadContext,
    _plan,
)

#: 명세 §1.1 — 기존 주파수 (OTA도 그대로).
LOWER_HZ = 2_447_237_500
UPPER_HZ = 2_451_837_500


class LoReadbackTests(_FakeRadioModules):
    def test_ota_reads_channel_zero_only(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.configure_dual(_plan(1))
        for usrp in self.gr_state.usrps:
            usrp.touched.clear()
        self.assertEqual({"tx_lo_hz": LOWER_HZ, "rx_lo_hz": UPPER_HZ}, backend.lo_readback())
        self.assertEqual({0}, self._usrp("sink").touched)
        self.assertEqual({0}, self._usrp("source").touched)

    def test_coax_keeps_the_four_key_contract(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        backend.configure_dual(_plan(2))
        self.assertEqual(
            {"tx_lo_hz": LOWER_HZ, "rx_lo_hz": UPPER_HZ,
             "tx_lo_lane1_hz": LOWER_HZ, "rx_lo_lane1_hz": UPPER_HZ},
            backend.lo_readback(),
        )

    def test_ota_readback_and_inhibit_cross_the_worker_rpc_boundary(self):
        # thread 대체 spawn 경계(`_PicklingThreadContext`) — 실제 프로세스 경계는 통합 시험.
        worker = IsolatedDualLaneWorker(
            SELECTOR, "fc32", "sc16", active_lanes=(0,),
            _multiprocessing_context=_PicklingThreadContext(),
        )
        try:
            worker.configure_dual(_plan(1))
            self.assertEqual({"tx_lo_hz", "rx_lo_hz"}, set(worker.lo_readback()))
            self.assertEqual([0], worker.inhibit_tx()["inhibited_lanes"])
        finally:
            self.assertTrue(worker.close(2_000_000_000))


class OtaInactiveChannelTests(_FakeRadioModules):
    def test_lane_one_calls_fail_before_any_device_command(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.configure_dual(_plan(1))
        for usrp in self.gr_state.usrps:
            usrp.touched.clear()
        calls = {
            "set_tx_mute": lambda: backend.set_tx_mute(1, True),
            "set_rx_gain": lambda: backend.set_rx_gain(1, 10),
            "set_tx_gain": lambda: backend.set_tx_gain(1, 10),
            "register_rx_window_lane": lambda: backend.register_rx_window_lane(1, 1_000, 8),
            "unregister_rx_lane": lambda: backend.unregister_rx_lane(1, 1_000),
            "read_rx_cf32_lane": lambda: backend.read_rx_cf32_lane(1, 8),
            "submit_rx_lane": lambda: backend.submit_rx_lane(1, 1_000, 8),
            "submit_tx_group": lambda: backend.submit_tx_group(((1, bytes(64), 1_000),)),
        }
        for name, call in calls.items():
            with self.subTest(call=name), self.assertRaises((IndexError, ValueError)):
                call()
        self.assertEqual(set(), self._usrp("sink").touched)
        self.assertEqual(set(), self._usrp("source").touched)
        self.assertEqual([], self._usrp("source").stream_commands)
        self.assertEqual([False], backend._tx_muted)
        self.assertEqual(0, len(backend._tx_sources[0]._queue))


class OtaWrongReadbackTests(_AdapterCase):
    #: 요청과 다른 readback 한 항목씩 — 모두 lease 거부 대상이다.
    FAULTS = {
        "rx_antenna_tx_rx": lambda rb: rb["lanes"]["0"].update(rx_antenna="TX/RX"),
        "tx_antenna_rx2": lambda rb: rb["lanes"]["0"].update(tx_antenna="RX2"),
        "tx_freq_plus_2hz": lambda rb: rb["lanes"]["0"].update(
            tx_center_frequency_hz=rb["lanes"]["0"]["tx_center_frequency_hz"] + 2),
        "rx_freq_minus_2hz": lambda rb: rb["lanes"]["0"].update(
            rx_center_frequency_hz=rb["lanes"]["0"]["rx_center_frequency_hz"] - 2),
        "rx_gain_off_by_one": lambda rb: rb["lanes"]["0"].update(
            rx_gain_db=rb["lanes"]["0"]["rx_gain_db"] + 1),
        "tx_gain_nonzero": lambda rb: rb["lanes"]["0"].update(tx_gain_db=1),
        "bandwidth_150k": lambda rb: rb["lanes"]["0"].update(rx_bandwidth_hz=150_000),
        "serial_mismatch": lambda rb: rb.update(serial="0000000"),
        "external_clock": lambda rb: rb.update(clock_source="external"),
        "missing_lane_zero": lambda rb: rb["lanes"].pop("0"),
    }

    def test_every_readback_mismatch_rejects_the_lease_before_start_or_tx(self):
        for name, mutate in self.FAULTS.items():
            with self.subTest(fault=name):
                case = self._adapter(ota=True)
                original = case.factory.__call__

                def faulty_factory(*args, _mutate=mutate, **kwargs):
                    worker = original(*args, **kwargs)
                    real = worker.configure_dual

                    def configure_dual(plan):
                        readback = real(plan)
                        _mutate(readback)
                        return readback

                    worker.configure_dual = configure_dual
                    return worker

                case.radio._worker_factory = _CallableFactory(faulty_factory, case.factory.discover)
                opened = case.radio.open_qualification_lease(lease_id="l", rx_gain_db=(9, 9))
                self.assertTrue(opened.is_err)
                (worker,) = case.factory.workers
                self.assertTrue(worker.closed)
                self.assertNotEqual("OPEN", case.radio.lease.state)
                self.assertIsNone(case.radio.lease.worker)
                names = worker.names()
                for forbidden in ("connect", "start", "submit_tx_group", "submit_rx_lane"):
                    self.assertNotIn(forbidden, names)


class DirectSendRetuneRecoveryTests(_AdapterCase):
    """MASS-A→MASS-B 직접 송신(상위 채널)은 TX LO retune이 필요하다 (명세 §4.1 C5)."""

    def _case(self, ota):
        children = ((0, "C5"),) if ota else ((1, "C5"),)
        case = self._adapter(ota=ota, children=children)
        worker = self._run(case)
        upper = self._other_channel(case.resolved)
        self.assertEqual(UPPER_HZ, case.resolved.rf_tune_for_channel(upper.name))
        return case, worker, upper

    @staticmethod
    def _retune_targets(worker):
        return [call[1] for call in worker.calls if call[0] == "retune_tx_lo"]

    def test_submit_failure_after_retune_forces_a_retune_on_the_next_direct_send(self):
        for ota in (True, False):
            with self.subTest(ota=ota):
                case, worker, upper = self._case(ota)
                real_submit = worker.submit_tx_group
                failures = [RuntimeError("injected submit failure")]

                def submit(bursts):
                    if failures:
                        raise failures.pop()
                    return real_submit(bursts)

                worker.submit_tx_group = submit
                _, _, first = self._tx(case, worker, upper, number=1)
                self.assertTrue(first.is_err)
                # 상위로 retune했다가 제출 실패 뒤 기본(하위)으로 복귀했다.
                self.assertEqual([UPPER_HZ, LOWER_HZ], self._retune_targets(worker))
                worker.calls.clear()
                _, _, second = self._tx(case, worker, upper, number=2)
                self.assertTrue(second.is_ok, getattr(second, "error", None))
                names = worker.names()
                self.assertEqual([UPPER_HZ], self._retune_targets(worker))
                self.assertLess(names.index("retune_tx_lo"), names.index("submit_tx_group"))

    def test_coax_unmute_failure_on_completion_still_records_the_returned_tune(self):
        case, worker, upper = self._case(ota=False)
        _, _, first = self._tx(case, worker, upper, number=1)
        self.assertTrue(first.is_ok, getattr(first, "error", None))
        real_mute = worker.set_tx_mute

        def set_tx_mute(lane, muted):
            if not muted:
                raise RuntimeError("injected unmute failure")
            return real_mute(lane, muted)

        worker.set_tx_mute = set_tx_mute
        case.radio.poll_once()          # ACK → 완료 → 기본 tune 복귀, lane0 원복 실패
        self.assertEqual([UPPER_HZ, LOWER_HZ], self._retune_targets(worker))
        # lane0 원복 실패는 fail-closed로 남지만, 복귀된 LO는 캐시에 반영돼야 한다.
        self.assertEqual(LOWER_HZ, case.radio._last_tx_tune_hz)
        self.assertEqual([True, False], worker.tx_muted)


if __name__ == "__main__":
    unittest.main()
