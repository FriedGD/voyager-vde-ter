"""Real proxy type must carry owner state, not rely on fake worker attributes."""
import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace as NS
from threading import RLock
from vdeter.b210_system.b210_worker import IsolatedDualLaneWorker, DualLaneFlowgraphBackend
from vdeter.b210_system.radio_adapter import LaneB210RadioAdapter


class IsolatedWorkerStateTests(unittest.TestCase):
    def test_actual_proxy_routes_owner_state_in_one_rpc(self):
        proxy = object.__new__(IsolatedDualLaneWorker)
        owned = dict(hardware_time_ns=123, tx_lo_hz=10, rx_lo_hz=20, tx_muted=[False, True],
            rx_continuous=True, rx_continuous_since_ns=100, state_basis='DEVICE_OWNER_CONTROL_STATE')
        with patch.object(IsolatedDualLaneWorker, '_rpc', return_value=owned) as rpc:
            muted = LaneB210RadioAdapter._read_tx_muted(proxy)
        rpc.assert_called_once_with('owner_runtime_state')
        self.assertEqual((False, True), muted)

    def test_owner_state_does_not_read_tuning_or_change_hardware(self):
        owner = NS(_control_lock=RLock(), hardware_time_ns=Mock(return_value=500),
            _tx_lo_frequency_hz=10, _rx_lo_frequency_hz=20, _tx_muted=[True, False],
            _rx_continuous_since_ns=100)
        state = DualLaneFlowgraphBackend.owner_runtime_state(owner)
        self.assertEqual(500, state['hardware_time_ns'])
        self.assertEqual('LAST_ACCEPTED_COMMAND_NOT_TIMED_COMPLETION', state['tx_lo_basis'])
        state['tx_muted'][0] = False
        self.assertEqual([True, False], owner._tx_muted)
        owner.hardware_time_ns.assert_called_once()

    def test_malformed_owner_reply_is_unknown_not_unmuted(self):
        proxy = object.__new__(IsolatedDualLaneWorker)
        for reply in ({}, dict(hardware_time_ns=1, tx_muted=[0, 0]),
                      dict(tx_muted=[False])):
            with self.subTest(reply=reply):
                with patch.object(IsolatedDualLaneWorker, '_rpc', return_value=reply):
                    self.assertIsNone(LaneB210RadioAdapter._read_tx_muted(proxy))
