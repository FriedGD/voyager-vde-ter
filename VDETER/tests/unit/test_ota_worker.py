"""무선(OTA) 단일 TX/RX worker·adapter 계약.

UHD·GNU Radio 없이 실제 `DualLaneFlowgraphBackend` 코드를 돌리기 위해 `gnuradio.gr`,
`gnuradio.uhd`, `pmt`만 fake 모듈로 둔다. fake usrp는 **열린 channel 목록 밖의 channel
번호를 만지면 실패**하므로, 생성 시점에 channel 수를 정하지 않은 구현은 여기서 드러난다.
RX 창 조립기는 fake가 아니라 실제 `_ServiceRxWindowAssembler`다.

adapter 쪽 fake worker도 `active_lanes`를 실제로 소비한다 — 활성 lane 밖 호출과 gain 배열
길이 불일치를 거부한다. 기대값은 명세 상수로 적고, 검증 대상의 출력을 기대값으로 쓰지 않는다.
"""

from __future__ import annotations

import functools
import hashlib
import multiprocessing
import pickle
import sys
import threading
import unittest
from multiprocessing.reduction import ForkingPickler
from types import ModuleType, SimpleNamespace

from vdeter.b210_system import b210_worker
from vdeter.b210_system.b210_worker import (
    DualLaneFlowgraphBackend,
    IsolatedDualLaneWorker,
)
from vdeter.b210_system.configuration import (
    ConfigurationLoader,
    OperationalGainInput,
)
from vdeter.b210_system.radio_adapter import LaneB210RadioAdapter
from vdeter.b210_system.time_bridge import AffineCoefficients, HostUtcAnchor
from vdeter.common.contracts.radio import (
    SAMPLE_FORMAT_CF32LE,
    RadioConfigureRequest,
    RadioRxRequest,
    RadioStartRequest,
    RadioTxRequest,
    SampleBlock,
    SampleContinuity,
)
from vdeter.common.events import RecordingInternalEventSink
from vdeter.common.identifiers import BurstId, DeterministicIdSource, PhysicalChannel
from vdeter.common.results import Ok
from vdeter.common import time as vdeter_time
from vdeter.common.time import ClockDomain, TimePoint

from tests.unit.test_stage7_configuration import DATA_PROFILE_17, build_source

COAX_LINE = 'lane_map_profile = "STAGE7_C1_C6_TRIANGLE_V1"'
OTA_LINE = 'lane_map_profile = "OTA_SINGLE_TX_RX_V1"'
SERIAL = "FA00001"
SELECTOR = f"serial={SERIAL}"
#: 명세 §3.3 — OTA private applied 기록의 고정 식별자.
OTA_SETTINGS_TYPE = "OTA_APPLIED_LANE_V1"
COAX_SETTINGS_TYPE = "STAGE7_APPLIED_LANE_V1"
OTA_PORT_IDS = ("OTA_RF_A_TX", "OTA_RF_A_RX")
COMMON_GAIN_DB = 9
DEVICE_RATE = 307_200
SLOT_SAMPLES = 8_192


# ---------------------------------------------------------------------------
# fake GNU Radio / UHD / PMT (실제 backend 코드를 그대로 실행하기 위한 최소 표면)
# ---------------------------------------------------------------------------


class _FakeRange:
    def __init__(self, start, stop):
        self._start, self._stop = start, stop

    def start(self):
        return self._start

    def stop(self):
        return self._stop


class _FakeTimeSpec:
    def __init__(self, full_secs, frac_secs):
        self.full_secs, self.frac_secs = int(full_secs), float(frac_secs)

    def get_full_secs(self):
        return self.full_secs

    def get_frac_secs(self):
        return self.frac_secs


class _FakeStreamArgs:
    def __init__(self, cpu_format, otw_format, channels):
        self.cpu_format, self.otw_format = cpu_format, otw_format
        self.channels = list(channels)


class _FakeStreamCmd:
    def __init__(self, mode):
        self.mode = mode
        self.num_samps = None
        self.stream_now = None
        self.time_spec = None


class _FakeUsrp:
    """생성 시 받은 stream channel 목록 밖의 channel을 만지면 실패하는 usrp double."""

    def __init__(self, kind, device_args, stream_args, registry):
        self.kind = kind
        self.device_args = device_args
        self.channels = list(stream_args.channels)
        self.serial = device_args.split(",", 1)[0].split("=", 1)[1]
        self.touched = set()
        self.gain, self.freq, self.bandwidth, self.antenna = {}, {}, {}, {}
        self.freq_calls = []
        self.stream_commands = []
        self.command_times = []
        self.cleared_command_times = 0
        self.issue_failure = None
        self.samp_rate = None
        self.mcr = None
        registry.append(self)

    def _chan(self, chan):
        if not 0 <= chan < len(self.channels):
            raise IndexError(f"{self.kind} channel {chan} is not open ({self.channels})")
        self.touched.add(chan)

    # mboard 단위
    def set_clock_rate(self, rate, _mboard):
        self.mcr = rate

    def get_clock_rate(self, _mboard):
        return self.mcr

    def set_clock_source(self, _source, _mboard):
        pass

    def get_clock_source(self, _mboard):
        return "internal"

    def set_time_source(self, _source, _mboard):
        pass

    def get_time_source(self, _mboard):
        return "internal"

    def set_time_now(self, _spec, _mboard):
        pass

    def get_time_now(self, _mboard):
        return _FakeTimeSpec(0, 0.0)

    def set_command_time(self, spec, _mboard):
        self.command_times.append(spec)

    def clear_command_time(self, _mboard):
        self.cleared_command_times += 1

    def get_usrp_info(self, chan):
        self._chan(chan)
        return {"mboard_serial": self.serial}

    def set_samp_rate(self, rate):
        self.samp_rate = rate

    def get_samp_rate(self):
        return self.samp_rate

    # channel 단위
    def get_gain_range(self, chan):
        self._chan(chan)
        return _FakeRange(0.0, 76.0)

    def set_gain(self, gain, chan):
        self._chan(chan)
        self.gain[chan] = gain

    def get_gain(self, chan):
        self._chan(chan)
        return self.gain[chan]

    def set_bandwidth(self, bandwidth, chan):
        self._chan(chan)
        self.bandwidth[chan] = bandwidth

    def get_bandwidth(self, chan):
        self._chan(chan)
        return self.bandwidth[chan]

    def set_antenna(self, antenna, chan):
        self._chan(chan)
        self.antenna[chan] = antenna

    def get_antenna(self, chan):
        self._chan(chan)
        return self.antenna[chan]

    def set_center_freq(self, frequency, chan):
        self._chan(chan)
        self.freq[chan] = frequency
        self.freq_calls.append((chan, frequency))

    def get_center_freq(self, chan):
        self._chan(chan)
        return self.freq[chan]

    def issue_stream_cmd(self, command):
        if self.issue_failure is not None:
            raise self.issue_failure
        self.stream_commands.append(command)


class _FakeBlock:
    def __init__(self, name=None, in_sig=None, out_sig=None):
        self.name = name
        self.handlers = {}
        self.wakes = 0

    def message_port_register_in(self, _port):
        pass

    def set_msg_handler(self, port, handler):
        self.handlers[port] = handler

    def to_basic_block(self):
        return self

    def _post(self, _port, _message):
        self.wakes += 1


class _FakeTopBlock:
    def __init__(self, name):
        self.name = name
        self.connections = []
        self.msg_connections = []
        self.started = False
        self.stopped = False

    def connect(self, source, destination):
        for block, port in (source, destination):
            if isinstance(block, _FakeUsrp) and not 0 <= port < len(block.channels):
                raise ValueError(f"{block.kind} port {port} is not open")
        self.connections.append((source, destination))

    def msg_connect(self, source, destination):
        self.msg_connections.append((source, destination))

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def wait(self):
        pass


def _fake_gnuradio():
    """fake 모듈 사전과 생성된 usrp·top block 기록을 돌려준다."""

    state = SimpleNamespace(usrps=[], tops=[])
    gr = ModuleType("gnuradio.gr")
    gr.sync_block = _FakeBlock
    gr.basic_block = _FakeBlock

    def top_block(name):
        top = _FakeTopBlock(name)
        state.tops.append(top)
        return top

    gr.top_block = top_block
    uhd = ModuleType("gnuradio.uhd")
    uhd.stream_args = _FakeStreamArgs
    uhd.stream_cmd = _FakeStreamCmd
    uhd.stream_mode_t = SimpleNamespace(
        STREAM_MODE_NUM_SAMPS_AND_DONE="NUM_SAMPS_AND_DONE",
        STREAM_MODE_START_CONTINUOUS="START_CONTINUOUS",
        STREAM_MODE_STOP_CONTINUOUS="STOP_CONTINUOUS",
    )
    uhd.time_spec = _FakeTimeSpec
    uhd.usrp_source = lambda args, stream_args, _issue: _FakeUsrp(
        "source", args, stream_args, state.usrps
    )
    uhd.usrp_sink = lambda args, stream_args, _tag: _FakeUsrp(
        "sink", args, stream_args, state.usrps
    )
    pmt = ModuleType("pmt")
    pmt.intern = lambda value: value
    pmt.PMT_T = True
    pmt.make_tuple = lambda *values: values
    pmt.from_uint64 = int
    pmt.from_double = float
    pmt.to_python = lambda value: value
    pmt.symbol_to_string = str
    package = ModuleType("gnuradio")
    package.gr, package.uhd = gr, uhd
    modules = {"gnuradio": package, "gnuradio.gr": gr, "gnuradio.uhd": uhd, "pmt": pmt}
    return modules, state


def _plan(active_count, *, rx_gain=30):
    return {
        "master_clock_rate_hz": 30_720_000,
        "cpu_format": "fc32",
        "otw_format": "sc16",
        "sample_rate_hz": DEVICE_RATE,
        "analog_bandwidth_hz": 200_000,
        "tx_lo_hz": 2_447_237_500,
        "rx_lo_hz": 2_451_837_500,
        "tx_gain_db": [0] * active_count,
        "rx_gain_db": [rx_gain] * active_count,
        "rx_queue_max_bytes": 8_388_608,
        "device_sample_rate_hz": DEVICE_RATE,
    }


_ABSENT = object()


class _FakeRadioModules(unittest.TestCase):
    def setUp(self):
        modules, self.gr_state = _fake_gnuradio()
        # `patch.dict(sys.modules)`는 복원 때 시험 중 처음 import된 모듈(numpy 등)까지
        # 지워 재import를 깨뜨린다. fake 4개 key만 넣고 그 key만 되돌린다.
        saved = {name: sys.modules.get(name, _ABSENT) for name in modules}

        def restore():
            for name, previous in saved.items():
                if previous is _ABSENT:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = previous

        self.addCleanup(restore)
        sys.modules.update(modules)

    def _usrp(self, kind):
        found = [usrp for usrp in self.gr_state.usrps if usrp.kind == kind]
        self.assertEqual(1, len(found), kind)
        return found[0]

    @staticmethod
    def _windows(backend, lane):
        return [
            window["expected_hardware_time_ns"]
            for window in backend._rx_collectors[lane]._assembler._windows
        ]


# ---------------------------------------------------------------------------
# P4 — DualLaneFlowgraphBackend
# ---------------------------------------------------------------------------


class OtaBackendConstructionTests(_FakeRadioModules):
    def test_ota_opens_uhd_with_channel_zero_only_from_construction(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        # configure_dual 이전, 생성 시점에 이미 channel 0 하나다.
        self.assertEqual([0], self._usrp("source").channels)
        self.assertEqual([0], self._usrp("sink").channels)
        self.assertEqual(1, len(backend._tx_sources))
        self.assertEqual(1, len(backend._rx_collectors))
        self.assertEqual([False], backend._tx_muted)
        self.assertEqual({0: []}, backend._companion_windows)
        self.assertEqual((0,), backend._active_lanes)

    def test_coax_default_still_opens_both_channels(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        self.assertEqual([0, 1], self._usrp("source").channels)
        self.assertEqual([0, 1], self._usrp("sink").channels)
        self.assertEqual(2, len(backend._tx_sources))
        self.assertEqual(2, len(backend._rx_collectors))
        self.assertEqual([False, False], backend._tx_muted)
        self.assertEqual({0: [], 1: []}, backend._companion_windows)
        self.assertEqual(2, b210_worker.LANE_COUNT)

    def test_only_the_two_profile_lane_sets_are_accepted(self):
        for bad in ((1,), (0, 1, 2), (1, 0), (), [0], (0, 0)):
            with self.subTest(active_lanes=bad):
                with self.assertRaises(ValueError):
                    DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=bad)
        # 잘못된 값은 장치 객체를 만들기 전에 거부한다.
        self.assertEqual([], self.gr_state.usrps)

    def test_active_lanes_is_keyword_only(self):
        with self.assertRaises(TypeError):
            DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", (0,))


class OtaBackendConfigureTests(_FakeRadioModules):
    def test_ota_configure_touches_and_reads_back_lane_zero_only(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        readback = backend.configure_dual(_plan(1, rx_gain=30))
        self.assertEqual({"0"}, set(readback["lanes"]))
        lane = readback["lanes"]["0"]
        self.assertEqual(30, lane["rx_gain_db"])
        self.assertEqual(0, lane["tx_gain_db"])
        self.assertEqual(("TX/RX", "RX2"), (lane["tx_antenna"], lane["rx_antenna"]))
        self.assertEqual(2_447_237_500, lane["tx_center_frequency_hz"])
        self.assertEqual(2_451_837_500, lane["rx_center_frequency_hz"])
        self.assertEqual({0}, self._usrp("source").touched)
        self.assertEqual({0}, self._usrp("sink").touched)
        self.assertEqual(SERIAL, readback["serial"])
        self.assertTrue(readback["same_timebase"])

    def test_gain_array_length_must_equal_active_lane_count(self):
        ota = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        with self.assertRaises(ValueError):
            ota.configure_dual(_plan(2))
        coax = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        with self.assertRaises(ValueError):
            coax.configure_dual(_plan(1))
        mixed = _plan(1)
        mixed["rx_gain_db"] = [3, 3]
        with self.assertRaises(ValueError):
            DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,)).configure_dual(mixed)

    def test_coax_configure_reads_back_both_lanes(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        readback = backend.configure_dual(_plan(2))
        self.assertEqual({"0", "1"}, set(readback["lanes"]))
        self.assertEqual({0, 1}, self._usrp("source").touched)

    def test_ota_connect_wires_one_source_and_one_collector(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.connect()
        top = self.gr_state.tops[-1]
        self.assertEqual(
            [
                ((backend._tx_sources[0], 0), (backend._sink, 0)),
                ((backend._source, 0), (backend._rx_collectors[0], 0)),
            ],
            top.connections,
        )
        self.assertEqual(1, len(top.msg_connections))

    def test_ota_retune_touches_the_single_tx_and_keeps_command_time(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.configure_dual(_plan(1))
        sink = self._usrp("sink")
        sink.freq_calls.clear()
        backend.retune_tx_lo(2_451_837_500, 5_000_000_000)
        self.assertEqual([(0, 2_451_837_500)], sink.freq_calls)
        self.assertEqual(1, len(sink.command_times))
        self.assertEqual(5, sink.command_times[0].get_full_secs())
        self.assertEqual(1, sink.cleared_command_times)
        self.assertEqual(2_451_837_500, backend._tx_lo_frequency_hz)
        # command time 없이 즉시 retune도 그대로 동작한다.
        backend.retune_tx_lo(2_447_237_500, None)
        self.assertEqual(1, sink.cleared_command_times)
        self.assertEqual(2_447_237_500, backend._tx_lo_frequency_hz)


class OtaBackendTxTests(_FakeRadioModules):
    DATA = bytes(8 * 16)

    def test_ota_accepts_exactly_one_burst_and_builds_no_zero_companion(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.submit_tx_group(((0, self.DATA, 7_000_000_000),))
        source = backend._tx_sources[0]
        self.assertEqual(1, len(source._queue))
        samples, hardware_time_ns, _ = source._queue[0]
        self.assertEqual(16, len(samples))
        self.assertEqual(7_000_000_000, hardware_time_ns)
        self.assertEqual(1, len(backend._tx_sources))
        self.assertEqual(1, source.wakes)

    def test_ota_rejects_lane_one_duplicates_and_two_bursts(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        for bursts in (
            ((1, self.DATA, 1_000),),
            ((0, self.DATA, 1_000), (0, self.DATA, 1_000)),
            ((0, self.DATA, 1_000), (1, self.DATA, 1_000)),
            (),
        ):
            with self.subTest(bursts=[b[0] for b in bursts]):
                with self.assertRaises(ValueError):
                    backend.submit_tx_group(bursts)
        self.assertEqual(0, len(backend._tx_sources[0]._queue))

    def test_coax_single_burst_still_gets_the_zero_companion(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        backend.submit_tx_group(((0, self.DATA, 1_000),))
        self.assertEqual(1, len(backend._tx_sources[0]._queue))
        self.assertEqual(1, len(backend._tx_sources[1]._queue))
        companion, companion_time, _ = backend._tx_sources[1]._queue[0]
        self.assertEqual(16, len(companion))
        self.assertFalse(companion.any())
        self.assertEqual(1_000, companion_time)

    def test_coax_rejects_lanes_outside_the_active_set_and_duplicates(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        for bursts in (((2, self.DATA, 1),), ((0, self.DATA, 1), (0, self.DATA, 1))):
            with self.subTest(bursts=bursts):
                with self.assertRaises(ValueError):
                    backend.submit_tx_group(bursts)


class OtaBackendRxTests(_FakeRadioModules):
    def test_ota_finite_rx_registers_lane_zero_and_issues_the_command_exactly_once(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.submit_rx_lane(0, 3_000_000_000, SLOT_SAMPLES)
        source = self._usrp("source")
        self.assertEqual(1, len(source.stream_commands))
        command = source.stream_commands[0]
        self.assertEqual("NUM_SAMPS_AND_DONE", command.mode)
        self.assertEqual(SLOT_SAMPLES, command.num_samps)
        self.assertFalse(command.stream_now)
        self.assertEqual(3, command.time_spec.get_full_secs())
        self.assertEqual([3_000_000_000], self._windows(backend, 0))
        self.assertEqual({0: []}, backend._companion_windows)

    def test_regression_ota_rx_command_is_not_skipped_by_the_companion_shortcut(self):
        # dual 경로의 `companion_added=False → return`을 OTA에 적용하면 명령이 0회가 된다.
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        for start in (1_000_000_000, 2_000_000_000, 3_000_000_000):
            backend.submit_rx_lane(0, start, SLOT_SAMPLES)
        self.assertEqual(3, len(self._usrp("source").stream_commands))
        self.assertEqual(
            [1_000_000_000, 2_000_000_000, 3_000_000_000], self._windows(backend, 0)
        )

    def test_ota_rx_rejects_lane_one_without_issuing_anything(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        with self.assertRaises(ValueError):
            backend.submit_rx_lane(1, 1_000, SLOT_SAMPLES)
        self.assertEqual([], self._usrp("source").stream_commands)
        self.assertEqual([], self._windows(backend, 0))

    def test_ota_rx_failure_reclaims_the_registered_window(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        self._usrp("source").issue_failure = RuntimeError("usb gone")
        with self.assertRaisesRegex(RuntimeError, "usb gone"):
            backend.submit_rx_lane(0, 4_000_000_000, SLOT_SAMPLES)
        self.assertEqual([], self._windows(backend, 0))
        # 회수됐으므로 같은 시각 창을 다시 제출할 수 있다.
        self._usrp("source").issue_failure = None
        backend.submit_rx_lane(0, 4_000_000_000, SLOT_SAMPLES)
        self.assertEqual([4_000_000_000], self._windows(backend, 0))

    def test_coax_rx_keeps_the_companion_window_and_single_command(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        backend.submit_rx_lane(0, 5_000, SLOT_SAMPLES)
        self.assertEqual(1, len(self._usrp("source").stream_commands))
        self.assertEqual([5_000], self._windows(backend, 1))
        self.assertEqual({0: [], 1: [5_000]}, backend._companion_windows)
        # 상대 lane의 같은 시각 실제 창이 이미 명령을 냈으면 재발행하지 않는다.
        backend.submit_rx_lane(1, 5_000, SLOT_SAMPLES)
        self.assertEqual(1, len(self._usrp("source").stream_commands))

    def test_ota_continuous_rx_window_reclaim_stop_and_restart(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.configure_dual(_plan(1))
        source = self._usrp("source")
        backend.start_rx_continuous()
        self.assertEqual(["START_CONTINUOUS"], [c.mode for c in source.stream_commands])
        self.assertTrue(backend._rx_collectors[0]._svc_continuous)
        self.assertEqual(200_000_000, backend.rx_continuous_since_ns())
        backend.register_rx_window_lane(0, 900_000_000, SLOT_SAMPLES)
        self.assertEqual([900_000_000], self._windows(backend, 0))
        backend.unregister_rx_lane(0, 900_000_000)
        self.assertEqual([], self._windows(backend, 0))
        self.assertIsNone(backend.read_rx_cf32_lane(0, SLOT_SAMPLES, True, 900_000_000))
        with self.assertRaises(IndexError):
            backend.register_rx_window_lane(1, 900_000_000, SLOT_SAMPLES)
        backend.stop_rx_continuous()
        self.assertFalse(backend._rx_collectors[0]._svc_continuous)
        self.assertIsNone(backend.rx_continuous_since_ns())
        backend.start_rx_continuous()
        self.assertEqual(
            ["START_CONTINUOUS", "STOP_CONTINUOUS", "START_CONTINUOUS"],
            [c.mode for c in source.stream_commands],
        )

    def test_ota_stop_and_close_release_the_graph(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.connect()
        backend.start()
        top = self.gr_state.tops[-1]
        self.assertTrue(backend.stop(2_000_000_000))
        self.assertTrue(top.stopped)
        self.assertIsNone(backend._rx_collectors)
        self.assertTrue(backend.close(2_000_000_000))


# ---------------------------------------------------------------------------
# P4 — spawn 경계 (IsolatedDualLaneWorker)
# ---------------------------------------------------------------------------


class _PicklingThreadContext:
    """spawn 경계 double: Process 인자를 pickle 왕복한 뒤 thread로 child를 실행한다.

    실제 spawn과 같이 lambda·중첩 함수는 pickle 단계에서 실패한다.
    """

    def __init__(self):
        self.backend_types = []

    def Pipe(self, duplex=True):
        return multiprocessing.Pipe(duplex)

    def Process(self, target, args, name, daemon):
        context = self
        connection, backend_type, constructor_args = args
        payload = pickle.dumps((target, backend_type, constructor_args))

        class _Process:
            exitcode = None

            def __init__(self):
                self._thread = None

            def start(self):
                child_target, child_type, child_args = pickle.loads(payload)
                context.backend_types.append(child_type)
                # 부모가 start 직후 원본을 닫아도 자식은 독립된 연결을 유지한다.
                # multiprocessing이 Windows 핸들과 POSIX fd를 각각 복제한다.
                child_connection = ForkingPickler.loads(ForkingPickler.dumps(connection))
                self._thread = threading.Thread(
                    target=child_target,
                    args=(child_connection, child_type, child_args),
                    daemon=True,
                )
                self._thread.start()

            def is_alive(self):
                return self._thread is not None and self._thread.is_alive()

            def join(self, timeout=None):
                if self._thread is not None:
                    self._thread.join(timeout)

            def terminate(self):
                pass

            def kill(self):
                pass

        return _Process()


class OtaSpawnBoundaryTests(_FakeRadioModules):
    def test_ota_active_lanes_crosses_the_spawn_boundary_to_the_child_backend(self):
        context = _PicklingThreadContext()
        worker = IsolatedDualLaneWorker(
            SELECTOR, "fc32", "sc16", active_lanes=(0,), _multiprocessing_context=context
        )
        try:
            (backend_type,) = context.backend_types
            self.assertIsInstance(backend_type, functools.partial)
            self.assertIs(DualLaneFlowgraphBackend, backend_type.func)
            self.assertEqual({"active_lanes": (0,)}, backend_type.keywords)
            readback = worker.configure_dual(_plan(1))
            self.assertEqual({"0"}, set(readback["lanes"]))
            self.assertEqual([0], self._usrp("source").channels)
            self.assertEqual([0], self._usrp("sink").channels)
        finally:
            self.assertTrue(worker.close(2_000_000_000))

    def test_coax_still_passes_the_backend_class_itself(self):
        context = _PicklingThreadContext()
        worker = IsolatedDualLaneWorker(SELECTOR, "fc32", "sc16", _multiprocessing_context=context)
        try:
            self.assertEqual([DualLaneFlowgraphBackend], context.backend_types)
            readback = worker.configure_dual(_plan(2))
            self.assertEqual({"0", "1"}, set(readback["lanes"]))
            self.assertEqual([0, 1], self._usrp("source").channels)
        finally:
            self.assertTrue(worker.close(2_000_000_000))

    def test_ota_backend_type_is_a_picklable_module_level_partial(self):
        partial = pickle.loads(pickle.dumps(
            functools.partial(DualLaneFlowgraphBackend, active_lanes=(0,))
        ))
        self.assertIs(DualLaneFlowgraphBackend, partial.func)

    def test_isolated_worker_rejects_unknown_lane_sets_before_spawning(self):
        context = _PicklingThreadContext()
        with self.assertRaises(ValueError):
            IsolatedDualLaneWorker(
                SELECTOR, "fc32", "sc16", active_lanes=(1,), _multiprocessing_context=context
            )
        self.assertEqual([], context.backend_types)


# ---------------------------------------------------------------------------
# P5 — LaneB210RadioAdapter
# ---------------------------------------------------------------------------


class _ProfileWorker:
    """`active_lanes`를 실제로 소비하는 adapter용 worker double."""

    def __init__(self, device_selector, cpu_format, otw_format, *, active_lanes=(0, 1)):
        self.serial = device_selector.split("=", 1)[1]
        self.active_lanes = tuple(active_lanes)
        self.calls = []
        self.tx_muted = [False] * len(self.active_lanes)
        self.now_ns = 0
        self.async_events = []
        self.closed = False
        #: 결함 주입 — readback에 비활성 lane을 추가로 싣는다.
        self.extra_readback_lanes = ()

    def _require(self, lane):
        if lane not in self.active_lanes:
            raise IndexError(f"lane {lane} is not open ({self.active_lanes})")

    def configure_dual(self, plan):
        self.calls.append(("configure_dual", plan))
        count = len(self.active_lanes)
        if len(plan["tx_gain_db"]) != count or len(plan["rx_gain_db"]) != count:
            raise ValueError("gain 배열 길이가 활성 lane 수와 다릅니다")

        def lane_readback(lane):
            index = lane if lane < count else 0
            return {
                "tx_center_frequency_hz": plan["tx_lo_hz"],
                "rx_center_frequency_hz": plan["rx_lo_hz"],
                "tx_sample_rate_hz": plan["sample_rate_hz"],
                "rx_sample_rate_hz": plan["sample_rate_hz"],
                "tx_gain_db": plan["tx_gain_db"][index],
                "rx_gain_db": plan["rx_gain_db"][index],
                "tx_bandwidth_hz": plan["analog_bandwidth_hz"],
                "rx_bandwidth_hz": plan["analog_bandwidth_hz"],
                "tx_antenna": "TX/RX",
                "rx_antenna": "RX2",
            }

        lanes = {str(lane): lane_readback(lane) for lane in self.active_lanes}
        for lane in self.extra_readback_lanes:
            lanes[str(lane)] = lane_readback(lane)
        return {
            "serial": self.serial,
            "sink_serial": self.serial,
            "same_timebase": True,
            "master_clock_rate_hz": plan["master_clock_rate_hz"],
            "sink_master_clock_rate_hz": plan["master_clock_rate_hz"],
            "clock_source": "internal",
            "time_source": "internal",
            "sink_clock_source": "internal",
            "sink_time_source": "internal",
            "hardware_time_reset": True,
            "cpu_format": plan["cpu_format"],
            "otw_format": plan["otw_format"],
            "tx_lo_hz": plan["tx_lo_hz"],
            "rx_lo_hz": plan["rx_lo_hz"],
            "lanes": lanes,
        }

    def connect(self):
        self.calls.append(("connect",))

    def start(self):
        self.calls.append(("start",))

    def start_rx_continuous(self):
        self.calls.append(("start_rx_continuous",))

    def hardware_time_ns(self):
        return self.now_ns

    def owner_runtime_state(self):
        self.calls.append(("owner_runtime_state",))
        return {"hardware_time_ns": self.now_ns, "tx_muted": list(self.tx_muted)}

    def set_tx_mute(self, lane, muted):
        self._require(lane)
        self.calls.append(("set_tx_mute", lane, muted))
        self.tx_muted[self.active_lanes.index(lane)] = bool(muted)

    def retune_tx_lo(self, target_hz, command_time_ns):
        self.calls.append(("retune_tx_lo", target_hz, command_time_ns))

    def submit_tx_group(self, bursts):
        bursts = tuple(bursts)
        for lane, _data, _time in bursts:
            self._require(lane)
        self.calls.append(("submit_tx_group", tuple(lane for lane, _, _ in bursts)))
        for lane, _data, hardware_time_ns in bursts:
            self.async_events.append(
                {"outcome": "BURST_ACK", "hardware_time_ns": hardware_time_ns, "channel": lane}
            )

    def submit_rx_lane(self, lane, hardware_time_ns, sample_count):
        self._require(lane)
        self.calls.append(("submit_rx_lane", lane, hardware_time_ns))

    def register_rx_window_lane(self, lane, hardware_time_ns, sample_count):
        self._require(lane)
        self.calls.append(("register_rx_window_lane", lane, hardware_time_ns))

    def unregister_rx_lane(self, lane, hardware_time_ns):
        self.calls.append(("unregister_rx_lane", lane, hardware_time_ns))

    def read_rx_cf32_lane(self, lane, sample_count, allow_partial=False,
                          expected_hardware_time_ns=None):
        self._require(lane)
        return None

    def poll_async(self):
        events, self.async_events = tuple(self.async_events), []
        return events

    def wait_for_activity(self, timeout_seconds):
        return None

    def close(self, timeout_ns):
        self.closed = True
        return True

    def names(self):
        return [call[0] for call in self.calls]


class _RecordingFactory:
    """factory 호출 형식(positional·keyword)을 그대로 기록한다."""

    def __init__(self, *, extra_readback_lanes=()):
        self.calls = []
        self.workers = []
        self._extra = tuple(extra_readback_lanes)

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        worker = _ProfileWorker(*args, **kwargs)
        worker.extra_readback_lanes = self._extra
        self.workers.append(worker)
        return worker

    @staticmethod
    def discover(selector):
        return (selector.split("=", 1)[1],)


class _StubSidecar:
    """route 선택은 3단계(P7) 범위다. 여기서는 child 배치를 명시적으로 준다."""

    lane_generation = 0

    def __init__(self, children):
        self.children = tuple(children)
        self.terminals = []

    def reserve_burst(self, burst_id_value, endpoint_id, channel_name, *, pairwise_edge=None):
        return Ok(SimpleNamespace(
            burst_id_value=burst_id_value, children=self.children,
            fanout_scope="SINGLE_CHILD", channel_name=channel_name,
        ))

    def terminal_burst(self, burst_id_value, outcome):
        self.terminals.append((burst_id_value, outcome))


def _resolved(ota: bool):
    mutate = (lambda text: text.replace(COAX_LINE, OTA_LINE)) if ota else None
    loaded = ConfigurationLoader().load_endpoint_configuration(
        build_source(run_mode="OPERATIONAL", mutate=mutate),
        DATA_PROFILE_17,
        run_id="ota-worker-unit",
        operational_gain=OperationalGainInput(
            endpoint_common_rx_gain_db=COMMON_GAIN_DB,
            source_gain_artifact_sha256=hashlib.sha256(b"ota-worker-gain").hexdigest(),
        ),
    )
    if loaded.is_err:
        raise AssertionError(loaded.error)
    return loaded.value


class _AdapterCase(unittest.TestCase):
    UTC0 = 1_900_000_000_000_000_000
    MONO0 = 50_000_000_000

    def _adapter(self, *, ota, children=((0, "C5"),), extra_readback_lanes=()):
        resolved = _resolved(ota)
        clock = vdeter_time.TestTimeSource(
            self.UTC0, self.MONO0, utc_clock_id="ota-utc", monotonic_clock_id="ota-mono"
        )
        factory = _RecordingFactory(extra_readback_lanes=extra_readback_lanes)
        sidecar = _StubSidecar(children)
        radio = LaneB210RadioAdapter(
            clock, DeterministicIdSource(4100), RecordingInternalEventSink(),
            resolved=resolved, sidecar=sidecar, worker_factory=factory,
            monitor_enabled=False,
        )
        return SimpleNamespace(
            resolved=resolved, clock=clock, factory=factory, sidecar=sidecar, radio=radio
        )

    def _run(self, case):
        radio = case.radio
        opened = radio.open_qualification_lease(
            lease_id="lease-ota", rx_gain_db=(COMMON_GAIN_DB, COMMON_GAIN_DB)
        )
        self.assertTrue(opened.is_ok, getattr(opened, "error", None))
        anchor = HostUtcAnchor(
            host_raw_anchor_ns=self.UTC0, host_utc_anchor_ns=self.UTC0, bracket_width_ns=100
        )
        coefficients = AffineCoefficients(
            h0_ns=0, m0_ns=self.UTC0 - 5_000_000_000, alpha_num=0, alpha_den=1,
            beta_num=1, beta_den=1,
        )
        radio.bridge.install(
            state="ACTIVE", anchor=anchor, coefficients=coefficients, correction=(0, 1),
            clock_id="stage7-pi-host-affine-v1:ota-worker-unit:0", generation=0,
        )
        configured = radio.configure(RadioConfigureRequest(configuration=case.resolved.radio))
        self.assertTrue(configured.is_ok, getattr(configured, "error", None))
        started = radio.start(RadioStartRequest(reason="unit"))
        self.assertTrue(started.is_ok, getattr(started, "error", None))
        return case.factory.workers[-1]

    @staticmethod
    def _other_channel(resolved):
        tx = resolved.endpoint.mac.tx_channel.name
        (other,) = [c.channel for c in resolved.radio.channels if c.channel.name != tx]
        return other

    def _tx(self, case, worker, channel, number=1):
        at = TimePoint.from_nanoseconds(self.UTC0 + 2_000_000_000, ClockDomain.UTC, "ota-utc")
        hardware = case.radio.bridge.utc_label_to_hardware_ns(at.total_nanoseconds())
        worker.now_ns = hardware - 1_000_000_000
        request = RadioTxRequest(
            BurstId(f"00000000-0000-4000-8000-{number:012d}"),
            channel,
            at,
            SampleBlock(
                SAMPLE_FORMAT_CF32LE, DEVICE_RATE, SLOT_SAMPLES, bytes(SLOT_SAMPLES * 8),
                at, SampleContinuity.CONTIGUOUS,
            ),
        )
        return request, hardware, case.radio.schedule_tx(request)


class OtaAdapterLeaseTests(_AdapterCase):
    def test_ota_lease_passes_active_lanes_and_plans_one_lane(self):
        case = self._adapter(ota=True)
        opened = case.radio.open_qualification_lease(
            lease_id="l", rx_gain_db=(COMMON_GAIN_DB, COMMON_GAIN_DB)
        )
        self.assertTrue(opened.is_ok, getattr(opened, "error", None))
        self.assertEqual([((SELECTOR, "fc32", "sc16"), {"active_lanes": (0,)})], case.factory.calls)
        (_, plan), = [c for c in case.factory.workers[0].calls if c[0] == "configure_dual"]
        # OTA 장치 TX gain은 RF 프로필 값 40 dB다(동축은 아래 시험대로 0).
        self.assertEqual([40], plan["tx_gain_db"])
        self.assertEqual([COMMON_GAIN_DB], plan["rx_gain_db"])
        self.assertEqual((COMMON_GAIN_DB,), case.radio.lease.gain_db)
        self.assertEqual({"0"}, set(opened.value["lanes"]))

    def test_ota_default_rx_gain_argument_uses_lane_zero_only(self):
        case = self._adapter(ota=True)
        self.assertTrue(case.radio.open_qualification_lease(lease_id="l").is_ok)
        (_, plan), = [c for c in case.factory.workers[0].calls if c[0] == "configure_dual"]
        self.assertEqual(([40], [0]), (plan["tx_gain_db"], plan["rx_gain_db"]))
        self.assertEqual((0,), case.radio.lease.gain_db)

    def test_coax_factory_call_and_plan_are_unchanged(self):
        case = self._adapter(ota=False)
        opened = case.radio.open_qualification_lease(
            lease_id="l", rx_gain_db=(COMMON_GAIN_DB, COMMON_GAIN_DB)
        )
        self.assertTrue(opened.is_ok, getattr(opened, "error", None))
        self.assertEqual([((SELECTOR, "fc32", "sc16"), {})], case.factory.calls)
        (_, plan), = [c for c in case.factory.workers[0].calls if c[0] == "configure_dual"]
        self.assertEqual([0, 0], plan["tx_gain_db"])
        self.assertEqual([COMMON_GAIN_DB, COMMON_GAIN_DB], plan["rx_gain_db"])
        self.assertEqual((COMMON_GAIN_DB, COMMON_GAIN_DB), case.radio.lease.gain_db)

    def test_ota_readback_with_a_lane_one_key_is_rejected_and_the_worker_closed(self):
        case = self._adapter(ota=True, extra_readback_lanes=(1,))
        opened = case.radio.open_qualification_lease(lease_id="l")
        self.assertTrue(opened.is_err)
        self.assertTrue(case.factory.workers[0].closed)
        self.assertEqual("NONE", case.radio.lease.state)

    def test_coax_readback_missing_lane_one_is_still_rejected(self):
        case = self._adapter(ota=False)
        # coax readback에서 lane "1"이 빠진 결함 worker — 기존 거부가 유지돼야 한다.
        original = case.factory.__call__

        def one_lane_factory(*args, **kwargs):
            worker = original(*args, **kwargs)
            real = worker.configure_dual

            def drop_lane_one(plan):
                readback = real(plan)
                readback["lanes"].pop("1")
                return readback

            worker.configure_dual = drop_lane_one
            return worker

        case.radio._worker_factory = _CallableFactory(one_lane_factory, case.factory.discover)
        opened = case.radio.open_qualification_lease(lease_id="l")
        self.assertTrue(opened.is_err)
        self.assertTrue(case.factory.workers[0].closed)


class _CallableFactory:
    def __init__(self, build, discover):
        self._build = build
        self.discover = discover

    def __call__(self, *args, **kwargs):
        return self._build(*args, **kwargs)


class OtaAdapterSettingsAndRxTests(_AdapterCase):
    def test_ota_private_lane_settings_record_only_the_real_lane(self):
        case = self._adapter(ota=True)
        self._run(case)
        (record,) = case.radio.applied_lane_settings()
        self.assertEqual(OTA_SETTINGS_TYPE, record.settings_type)
        self.assertEqual(OTA_PORT_IDS, record.path_ids)
        self.assertEqual((0, "RF_A"), (record.device_channel, record.lane_id))
        self.assertEqual(COMMON_GAIN_DB, record.requested_rx_gain_db)
        self.assertEqual(COMMON_GAIN_DB, record.applied_rx_gain_db)
        self.assertEqual("PASS", record.outcome)

    def test_coax_private_lane_settings_are_unchanged(self):
        case = self._adapter(ota=False)
        self._run(case)
        records = case.radio.applied_lane_settings()
        self.assertEqual([COAX_SETTINGS_TYPE] * 2, [r.settings_type for r in records])
        self.assertEqual([0, 1], [r.device_channel for r in records])

    def test_rx_lanes_follow_the_profile(self):
        ota = self._adapter(ota=True)
        coax = self._adapter(ota=False)
        for name in ("VDETER_LOWER_100_TEST", "VDETER_UPPER_100_TEST"):
            self.assertEqual((0,), ota.radio.rx_lanes_for(name))
            self.assertEqual((0, 1), coax.radio.rx_lanes_for(name))

    def test_ota_rx_request_registers_lane_zero_only_and_never_queues_jit_rx(self):
        case = self._adapter(ota=True)
        worker = self._run(case)
        channel = case.resolved.radio.channels[1].channel
        start_at = TimePoint.from_nanoseconds(self.UTC0 + 3_000_000_000, ClockDomain.UTC, "ota-utc")
        accepted = case.radio.request_rx(
            RadioRxRequest(channel=channel, start_at=start_at,
                           duration_nanoseconds=26_666_667, sample_rate_hz=DEVICE_RATE)
        )
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        registered = [c for c in worker.calls if c[0] == "register_rx_window_lane"]
        self.assertEqual([0], [c[1] for c in registered])
        # 보류 JIT 경로(_issue_due_rx_locked)는 적재가 없어 아무것도 발행하지 않는다.
        self.assertEqual([], case.radio._rx_pending)
        with case.radio._condition:
            case.radio._issue_due_rx_locked(worker)
        self.assertNotIn("submit_rx_lane", worker.names())


class OtaAdapterScheduleTxTests(_AdapterCase):
    def test_ota_retune_skips_the_mute_query_and_mutes_nothing(self):
        case = self._adapter(ota=True, children=((0, "C5"),))
        worker = self._run(case)
        channel = self._other_channel(case.resolved)
        request, hardware, accepted = self._tx(case, worker, channel)
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        names = worker.names()
        self.assertNotIn("owner_runtime_state", names)
        self.assertNotIn("set_tx_mute", names)
        self.assertEqual(
            [("retune_tx_lo", case.resolved.rf_tune_for_channel(channel.name),
              hardware - 200_000_000)],
            [c for c in worker.calls if c[0] == "retune_tx_lo"],
        )
        self.assertEqual([("submit_tx_group", (0,))],
                         [c for c in worker.calls if c[0] == "submit_tx_group"])
        # lane0 ACK 하나로 parent가 끝나고, 복귀 retune도 mute 없이 끝난다.
        case.radio.poll_once()
        state = case.radio.tx_burst_state(request.burst_id.value)
        self.assertEqual((True, {0: "COMPLETED"}), (state["terminal"], state["children"]))
        self.assertEqual([(request.burst_id.value, "COMPLETED")], case.sidecar.terminals)
        retunes = [c for c in worker.calls if c[0] == "retune_tx_lo"]
        self.assertEqual(case.resolved.rf_tune_for_channel(
            case.resolved.endpoint.mac.tx_channel.name), retunes[-1][1])
        self.assertNotIn("set_tx_mute", worker.names())
        self.assertNotIn("owner_runtime_state", worker.names())
        self.assertNotIn("submit_rx_lane", worker.names())
        self.assertEqual([], case.radio._rx_pending)

    def test_ota_default_channel_tx_completes_on_lane_zero(self):
        case = self._adapter(ota=True, children=((0, "C2"),))
        worker = self._run(case)
        channel = case.resolved.endpoint.mac.tx_channel
        request, _hardware, accepted = self._tx(case, worker, PhysicalChannel(channel.name))
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        self.assertNotIn("retune_tx_lo", worker.names())
        case.radio.poll_once()
        state = case.radio.tx_burst_state(request.burst_id.value)
        self.assertEqual((True, {0: "COMPLETED"}), (state["terminal"], state["children"]))

    def test_coax_retune_keeps_the_mute_ownership_query_and_restore(self):
        case = self._adapter(ota=False, children=((1, "C5"),))
        worker = self._run(case)
        channel = self._other_channel(case.resolved)
        request, _hardware, accepted = self._tx(case, worker, channel)
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        names = worker.names()
        self.assertEqual(1, names.count("owner_runtime_state"))
        self.assertLess(names.index("owner_runtime_state"), names.index("set_tx_mute"))
        self.assertEqual([("set_tx_mute", 0, True)],
                         [c for c in worker.calls if c[0] == "set_tx_mute"])
        case.radio.poll_once()
        self.assertEqual(
            [("set_tx_mute", 0, True), ("set_tx_mute", 0, False)],
            [c for c in worker.calls if c[0] == "set_tx_mute"],
        )
        state = case.radio.tx_burst_state(request.burst_id.value)
        self.assertEqual({1: "COMPLETED"}, state["children"])

    def test_coax_two_child_retune_still_queries_mute_state_once_and_mutes_nothing(self):
        # 동축은 mute 대상이 비어도 기존처럼 길이 2 tx_muted 조회를 한 번 한다.
        case = self._adapter(ota=False, children=((0, "C3"), (1, "C5")))
        worker = self._run(case)
        channel = self._other_channel(case.resolved)
        request, _hardware, accepted = self._tx(case, worker, channel)
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        self.assertEqual(1, worker.names().count("owner_runtime_state"))
        self.assertNotIn("set_tx_mute", worker.names())
        self.assertEqual([("submit_tx_group", (0, 1))],
                         [c for c in worker.calls if c[0] == "submit_tx_group"])
        case.radio.poll_once()
        self.assertEqual(1, worker.names().count("owner_runtime_state"))
        self.assertNotIn("set_tx_mute", worker.names())
        state = case.radio.tx_burst_state(request.burst_id.value)
        self.assertEqual({0: "COMPLETED", 1: "COMPLETED"}, state["children"])


if __name__ == "__main__":
    unittest.main()
