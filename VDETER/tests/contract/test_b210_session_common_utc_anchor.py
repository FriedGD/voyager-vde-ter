"""한 세션의 세 endpoint는 같은 host UTC anchor로 서비스 시각을 해석한다.

서비스의 TX·RX는 MAC이 준 UTC label을 anchor로 host raw 시각으로 바꾼 뒤 endpoint별 fit과
correction으로 자기 B210 hardware 시각으로 바꾼다. anchor를 endpoint마다 따로 잡으면, 그 사이에
host의 UTC가 raw clock에 대해 움직인 만큼 같은 label이 서로 다른 host raw 시각을 가리킨다.
RF 시각 검증은 host raw 시각으로 일정을 잡으므로 이 어긋남을 보지 못한다.

시험은 production 경로를 그대로 쓴다: `RuntimeCoordinator.run_barrier` → `EndpointRuntimeClient`
→ `PiOperations`(configure·active bridge) → `HostBridgeHandle` → `LaneB210RadioAdapter`의
`schedule_tx`·`request_rx`. 대신하는 것은 host의 두 시계, host 식별 파일, USB sysfs, B210 worker뿐이다.
세 endpoint의 시각은 서로 다른 오차를 가진 합성 데이터로 구성한다.
"""

import os
import sys
import threading
import unittest
import uuid
from fractions import Fraction
from types import SimpleNamespace
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.abspath(os.path.join(_HERE, "..", "..", "src"))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vdeter.b210_system import hw_operations as HW  # noqa: E402
from vdeter.b210_system import radio_adapter as RA  # noqa: E402
from vdeter.b210_system.configuration import UPPER_CHANNEL_NAME  # noqa: E402
from vdeter.b210_system.coordinator import BarrierFailure, RuntimeCoordinator  # noqa: E402
from vdeter.b210_system.ipc import (  # noqa: E402
    COMMAND_BODY_FIELDS,
    ENDPOINT_IDS,
    IpcError,
    body_set_sha256,
    validate_runtime_command,
)
from vdeter.b210_system.pi_runtime import PiOperations  # noqa: E402
from vdeter.b210_system.runtime_client import EndpointRuntimeClient  # noqa: E402
from vdeter.b210_system.time_bridge import AffineCoefficients, HostUtcAnchor  # noqa: E402
from vdeter.common.contracts.radio import (  # noqa: E402
    RadioDeviceState,
    RadioRxRequest,
    RadioTxRequest,
    SAMPLE_FORMAT_CF32LE,
    SampleBlock,
    SampleContinuity,
)
from vdeter.common.identifiers import BurstId, PhysicalChannel  # noqa: E402
from vdeter.common.results import Ok  # noqa: E402
from vdeter.common.time import ClockDomain, TimePoint  # noqa: E402

_RUN_ID = "anchor-contract-run"
_PLAN_SHA = "5" * 64
_CHANNEL = PhysicalChannel(UPPER_CHANNEL_NAME)
_TUNE_HZ = 161_837_500
_SLOT_NS = 26_666_667
_FRAME_NS = 2_400_000_000
_PAYLOAD = bytes(range(256)) * (8_192 * 8 // 256)


def _sample_clocks(index, middle_offset_ns, final_offset_ns):
    """세 시점의 가상 (raw_ns, utc_ns) 쌍을 만든다."""
    raw = (10_000 + index * 100) * 1_000_000_000
    utc = (1_600_000_000 + index * 100) * 1_000_000_000
    return {
        "MASS-A": (raw, utc),
        "MASS-B": (raw + 5_000_000_000, utc + 5_000_000_000 + middle_offset_ns),
        "ROC": (raw + 10_000_000_000, utc + 10_000_000_000 + final_offset_ns),
    }


_TEST_TIMESTAMPS = {
    "test-case-01": _sample_clocks(1, 425_000, 900_000),
    "test-case-02": _sample_clocks(2, -480_000, -960_000),
    "test-case-03": _sample_clocks(3, 375_000, 720_000),
    "test-case-04": _sample_clocks(4, -410_000, -840_000),
    "test-case-05": _sample_clocks(5, 20_000, 50_000),
}
_EXPECTED_A_MINUS_R_NS = {
    "test-case-01": -900_000,
    "test-case-02": 960_000,
    "test-case-03": -720_000,
    "test-case-04": 840_000,
}
_DRIFT_CASES = tuple(_EXPECTED_A_MINUS_R_NS)


#: endpoint별 B210 hardware clock (host raw 대비 원점·속도가 서로 다르다)과 RF correction.
_DEVICE = {
    "MASS-A": dict(m0_offset_ns=-41_000_000_000, alpha=(7, 3), beta=(1_000_001_300, 1_000_000_000),
                   correction=(-18_113, 1)),
    "MASS-B": dict(m0_offset_ns=-47_500_000_000, alpha=(-5, 2), beta=(999_998_900, 1_000_000_000),
                   correction=(50_339, 2)),
    "ROC": dict(m0_offset_ns=-52_250_000_000, alpha=(1, 4), beta=(1_000_000_450, 1_000_000_000),
                correction=(0, 1)),
}

_USB_PATH = {"MASS-A": "5-1.1", "MASS-B": "5-1.2", "ROC": "5-1.4"}

#: PHY가 training을 찾는 범위를 버스트 시작 위치로 환산한 값과 보정 뒤 경로 지연.
_PHY_EARLIEST_NS = -156_250
_PHY_LATEST_NS = 1_289_062
_PATH_DELAY_NS = 140_000


class _Host:
    """한 host의 두 시계. (utc−raw)는 측정점 사이를 직선으로 지난다."""

    def __init__(self, samples: dict) -> None:
        self.points = sorted(samples.values())
        self.raw_ns = self.points[0][0] - 2_000_000_000

    def raw(self) -> int:
        return self.raw_ns

    def utc(self) -> int:
        points = self.points
        index = 0
        while index < len(points) - 2 and self.raw_ns > points[index + 1][0]:
            index += 1
        (raw0, utc0), (raw1, utc1) = points[index], points[index + 1]
        drift = Fraction((utc1 - raw1) - (utc0 - raw0), raw1 - raw0)
        return utc0 + (self.raw_ns - raw0) + round(drift * (self.raw_ns - raw0))


class _Worker:
    def __init__(self) -> None:
        self.tx = []
        self.rx = []

    def submit_tx_group(self, bursts) -> None:
        self.tx.append(tuple(bursts))

    def register_rx_window_lane(self, lane_index, hardware_start, count) -> None:
        self.rx.append((lane_index, hardware_start, count))


class _Sidecar:
    def reserve_burst(self, burst_id_value, endpoint_id, channel_name, *, pairwise_edge=None):
        return Ok(SimpleNamespace(children=((0, "C1"),), fanout_scope="ADDRESSED"))

    def terminal_burst(self, burst_id_value, outcome):
        pass


class _TimeSource:
    def now_monotonic(self):
        return TimePoint.from_nanoseconds(1, ClockDomain.MONOTONIC, "test-monotonic")


class _Adapter(RA.LaneB210RadioAdapter):
    """production `schedule_tx`·`request_rx`를 그대로 쓰고 장치 시각 읽기·publish만 대신한다."""

    __slots__ = ("now_ns",)

    def qualification_hardware_time_ns(self):  # noqa: D102
        return Ok(self.now_ns)

    def _publish_locked(self, *args, **kwargs):  # noqa: D102
        pass

    def _emit_status_changed_locked(self):  # noqa: D102
        pass


def _adapter(endpoint_id: str) -> _Adapter:
    adapter = object.__new__(_Adapter)
    adapter._lock = threading.RLock()
    adapter._condition = threading.Condition(threading.RLock())
    adapter._resolved = SimpleNamespace(
        run_mode="OPERATIONAL", rf_tune_for_channel=lambda _name: _TUNE_HZ)
    adapter._terminal_keys = set()
    adapter._generation = 0
    adapter._tx_parents = {}
    adapter._tx_terminal_outcomes = {}
    adapter._rx_children = {}
    adapter._rx_lane_channels = {0: _CHANNEL.name, 1: "unused"}
    adapter._sidecar = _Sidecar()
    adapter._endpoint_id = endpoint_id
    adapter._pairwise_edge = None
    adapter._bridge = RA.HostBridgeHandle()
    adapter._last_tx_tune_hz = _TUNE_HZ
    adapter._lease = SimpleNamespace(worker=_Worker())
    adapter._stopping = False
    adapter._state = RadioDeviceState.RUNNING
    adapter._tx_rejected = {_CHANNEL.name: 0}
    adapter._rx_rejected = {_CHANNEL.name: 0}
    adapter._late_command_count = 0
    adapter._underflow_count = 0
    adapter._time_source = _TimeSource()
    adapter._private_faults = []
    adapter.now_ns = 0
    return adapter


class _Radio:
    """`PiOperations`가 쓰는 radio 표면. bridge는 adapter가 서비스에서 쓰는 바로 그 handle이다."""

    def __init__(self, adapter: _Adapter) -> None:
        self.bridge = adapter._bridge
        self.lease = adapter._lease
        self.opened = 0

    def open_qualification_lease(self, *, lease_id, rx_gain_db=(0, 0)):
        self.opened += 1
        return Ok({"lease_id": lease_id})

    def close_qualification_lease(self):
        pass


class _Channel:
    """한 endpoint의 IPC 채널. configure COMMIT은 그 endpoint가 가상의 lease 시작 시각에 처리된다."""

    def __init__(self, host: _Host, client, configured_at_raw_ns: int) -> None:
        self.host = host
        self.client = client
        self.configured_at_raw_ns = configured_at_raw_ns
        self.rewrite = None

    def request(self, message):
        if message["command_name"] == "configure" and message["barrier_phase"] == "COMMIT":
            self.host.raw_ns = self.configured_at_raw_ns
        if self.rewrite is not None:
            message = self.rewrite(message)
        return self.client.handle_command(message)

    def poll_events(self):
        return ()


class _Session:
    """coordinator 하나와 세 endpoint. `bring_up`은 configure와 active bridge 설치까지 진행한다."""

    def __init__(self, run_name: str, *, run_id: str = _RUN_ID, host: _Host = None) -> None:
        samples = _TEST_TIMESTAMPS[run_name]
        self.run_id = run_id
        self.host = host if host is not None else _Host(samples)
        self.adapters, self.radios, self.operations, self.clients, self.channels = {}, {}, {}, {}, {}
        self.coefficients, self.corrections = {}, {}
        for endpoint_id in ENDPOINT_IDS:
            device = _DEVICE[endpoint_id]
            raw_at_configure = samples[endpoint_id][0]
            self.coefficients[endpoint_id] = AffineCoefficients(
                h0_ns=600_000_000_000,
                m0_ns=raw_at_configure + device["m0_offset_ns"],
                alpha_num=device["alpha"][0], alpha_den=device["alpha"][1],
                beta_num=Fraction(*device["beta"]).numerator,
                beta_den=Fraction(*device["beta"]).denominator,
            )
            self.corrections[endpoint_id] = device["correction"]
            adapter = _adapter(endpoint_id)
            radio = _Radio(adapter)
            resolved = SimpleNamespace(
                run_id=run_id, run_mode="OPERATIONAL", endpoint_common_rx_gain_db=69,
                b210_serial=f"SER-{endpoint_id}", resolved_sha256="a" * 64,
                host_execution=SimpleNamespace(usb_physical_path=_USB_PATH[endpoint_id]),
            )
            operations = PiOperations(
                endpoint=SimpleNamespace(dependencies=SimpleNamespace(radio=radio)),
                resolved=resolved, run_root="", endpoint_id=endpoint_id,
            )
            # endpoint별 hardware clock fit (acquire_host_time의 산출물).
            operations.provisional_fit = SimpleNamespace(
                coefficients=self.coefficients[endpoint_id])
            client = EndpointRuntimeClient(
                endpoint_id=endpoint_id, run_id=run_id, plan_sha256=_PLAN_SHA,
                lifecycle_generation=1, endpoint=None, operations=operations,
                event_sender=lambda event: True, host_raw_clock=self.host.raw,
            )
            self.adapters[endpoint_id] = adapter
            self.radios[endpoint_id] = radio
            self.operations[endpoint_id] = operations
            self.clients[endpoint_id] = client
            self.channels[endpoint_id] = _Channel(self.host, client, raw_at_configure)
        self.coordinator = RuntimeCoordinator(
            SimpleNamespace(resolved_sha256=_PLAN_SHA), self.channels,
            host_raw_clock=self.host.raw, run_id=run_id,
        )
        self.label_ns = (
            (max(utc for _raw, utc in samples.values()) + 2_600_000_000_000) // _FRAME_NS + 1
        ) * _FRAME_NS

    def configure_bodies(self) -> dict:
        return {
            endpoint_id: {
                "endpoint_config_sha256": "a" * 64,
                "expected_serial": f"SER-{endpoint_id}",
                "usb_physical_path": _USB_PATH[endpoint_id],
                "radio_generation": 1,
            }
            for endpoint_id in ENDPOINT_IDS
        }

    def bridge_bodies(self) -> dict:
        candidate_set = [[endpoint_id, "c" * 64] for endpoint_id in ENDPOINT_IDS]
        bodies = {}
        for endpoint_id in ENDPOINT_IDS:
            coefficients = self.coefficients[endpoint_id]
            correction = self.corrections[endpoint_id]
            bodies[endpoint_id] = {
                "candidate_set": [list(item) for item in candidate_set],
                "candidate_set_sha256": body_set_sha256(candidate_set),
                "candidate_sha256": "c" * 64,
                "active_clock_id": f"stage7-pi-host-affine-v1:{self.run_id}:0",
                "bridge_generation": 0,
                "alpha_num": coefficients.alpha_num, "alpha_den": coefficients.alpha_den,
                "beta_num": coefficients.beta_num, "beta_den": coefficients.beta_den,
                "correction_num": correction[0], "correction_den": correction[1],
            }
        return bodies

    def configure(self):
        return self.coordinator.run_barrier("configure", self.configure_bodies())

    def install_bridge(self):
        return self.coordinator.run_barrier(
            "prepare_active_bridge", self.bridge_bodies(),
            commit_command_name="commit_active_bridge",
            abort_command_name="abort_active_bridge",
        )

    def bring_up(self) -> "_Session":
        self.configure()
        self.install_bridge()
        return self

    # --- 서비스 경로 (label → bridge → hardware) ---------------------------------

    def service_tx_hardware_ns(self, endpoint_id: str, label_ns: int) -> int:
        adapter = self.adapters[endpoint_id]
        at = TimePoint.from_nanoseconds(label_ns, ClockDomain.UTC, "service-utc")
        samples = SampleBlock(
            SAMPLE_FORMAT_CF32LE, 307_200, 8_192, _PAYLOAD, at, SampleContinuity.CONTIGUOUS)
        expected = adapter._bridge.utc_label_to_hardware_ns(label_ns)
        adapter.now_ns = (0 if expected is None else expected) - 1_000_000_000
        accepted = adapter.schedule_tx(RadioTxRequest(BurstId(str(uuid.uuid4())), _CHANNEL, at, samples))
        if accepted.is_err:
            raise AssertionError(accepted.error)
        (lane, data, hardware_start), = adapter._lease.worker.tx[-1]
        return hardware_start

    def service_rx_hardware_ns(self, endpoint_id: str, label_ns: int) -> int:
        adapter = self.adapters[endpoint_id]
        at = TimePoint.from_nanoseconds(label_ns, ClockDomain.UTC, "service-utc")
        accepted = adapter.request_rx(RadioRxRequest(_CHANNEL, at, _SLOT_NS, 307_200))
        if accepted.is_err:
            raise AssertionError(accepted.error)
        lane, hardware_start, count = adapter._lease.worker.rx[-1]
        return hardware_start

    def host_raw_of(self, endpoint_id: str, hardware_ns: int) -> int:
        """그 endpoint의 hardware 시각이 가리키는 host raw 시각 (자기 fit과 correction)."""

        return self.coefficients[endpoint_id].forward_corrected(
            hardware_ns, *self.corrections[endpoint_id])


class _SessionCase(unittest.TestCase):
    """host 시계·식별 파일·USB sysfs를 시험 host로 바꾼다."""

    host_text = {
        "/etc/machine-id": "11112222333344445555666677778888",
        "/proc/sys/kernel/random/boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    }

    def setUp(self) -> None:
        self._current_host = None

        def _open(path, *args, **kwargs):
            # `check_configure`의 live sysfs serial 읽기.
            for endpoint_id, usb_path in _USB_PATH.items():
                if f"/{usb_path}/serial" in str(path):
                    return mock.mock_open(read_data=f"SER-{endpoint_id}")(path, *args, **kwargs)
            raise OSError(path)

        patches = (
            mock.patch.object(HW, "read_monotonic_raw_ns", lambda: self._current_host.raw()),
            mock.patch.object(HW, "read_realtime_ns", lambda: self._current_host.utc()),
            mock.patch.object(
                HW, "_read_host_text", lambda path: self.host_text.get(path), create=True),
            mock.patch("vdeter.b210_system.pi_runtime.open", _open, create=True),
        )
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def session(self, run_name: str, **kwargs) -> _Session:
        session = _Session(run_name, **kwargs)
        self._current_host = session.host
        return session


class ServiceTimeAlignmentTest(_SessionCase):
    """같은 UTC label이 세 endpoint에서 같은 host raw 시각을 뜻해야 한다."""

    def test_clock_drift_tx_and_rx_meet_at_one_host_instant(self):
        pairs = (("ROC", "MASS-A"), ("MASS-A", "ROC"), ("ROC", "MASS-B"), ("MASS-B", "ROC"),
                 ("MASS-A", "MASS-B"), ("MASS-B", "MASS-A"))
        for run_name in _DRIFT_CASES:
            session = self.session(run_name).bring_up()
            for index, (sender, receiver) in enumerate(pairs):
                with self.subTest(run=run_name, sender=sender, receiver=receiver):
                    label = session.label_ns + index * _FRAME_NS
                    tx_raw = session.host_raw_of(
                        sender, session.service_tx_hardware_ns(sender, label))
                    rx_raw = session.host_raw_of(
                        receiver, session.service_rx_hardware_ns(receiver, label))
                    # 변환의 반올림(각 1 ns) 말고는 차이가 없어야 한다.
                    self.assertLessEqual(abs(tx_raw - rx_raw), 2)
                    # 버스트는 보정된 경로 지연 위치, 곧 PHY 탐색 범위 안에서 시작한다.
                    burst_start = _PATH_DELAY_NS + (tx_raw - rx_raw)
                    self.assertTrue(_PHY_EARLIEST_NS <= burst_start <= _PHY_LATEST_NS)

    def test_every_slot_label_maps_to_one_host_instant_on_all_endpoints(self):
        session = self.session("test-case-02").bring_up()
        for slot in (0, 1, 37, 89, 90 * 25 + 4):
            label = session.label_ns + slot * _SLOT_NS
            raws = {
                endpoint_id: session.host_raw_of(
                    endpoint_id, session.adapters[endpoint_id]._bridge.utc_label_to_hardware_ns(label))
                for endpoint_id in ENDPOINT_IDS
            }
            self.assertLessEqual(max(raws.values()) - min(raws.values()), 2, raws)

    def test_condition_really_had_different_utc_minus_raw_per_endpoint(self):
        # 시험 조건 확인: endpoint가 lease를 연 시각마다 host의 (utc−raw)는 설정한 값만큼 달랐다.
        # 그 값은 참고 기록으로만 남고, 설치된 anchor는 셋이 같다.
        for run_name in _DRIFT_CASES:
            with self.subTest(run=run_name):
                session = self.session(run_name).bring_up()
                reference = {}
                for endpoint_id in ENDPOINT_IDS:
                    record = [item for item in session.operations[endpoint_id].evidence
                              if item.get("kind") == "host_time_anchor"][-1]
                    reference[endpoint_id] = record["local_clock_reference"]["label_offset_delta_ns"]
                self.assertEqual(
                    _EXPECTED_A_MINUS_R_NS[run_name], reference["MASS-A"] - reference["ROC"])
                anchors = {session.adapters[endpoint_id]._bridge.anchor for endpoint_id in ENDPOINT_IDS}
                self.assertEqual(1, len(anchors))

    def test_installed_anchor_is_the_coordinators_single_collection(self):
        session = self.session("test-case-04")
        session.configure()
        record = session.coordinator.utc_anchor_record
        # coordinator는 세션에서 한 번만 수집한다 — host 시계가 더 움직인 뒤 다시 configure해도
        # 같은 anchor가 나가고 endpoint도 그대로 받아들인다.
        session.host.raw_ns += 45_000_000_000
        again = session.configure()
        self.assertEqual(set(ENDPOINT_IDS), set(again))
        self.assertEqual(record, session.coordinator.utc_anchor_record)
        session.install_bridge()
        expected = HostUtcAnchor(
            host_raw_anchor_ns=record["host_raw_anchor_ns"],
            host_utc_anchor_ns=record["host_utc_anchor_ns"],
            bracket_width_ns=record["bracket_width_ns"],
        )
        for endpoint_id in ENDPOINT_IDS:
            self.assertEqual(expected, session.adapters[endpoint_id]._bridge.anchor)
            self.assertEqual(record["anchor_id"], session.operations[endpoint_id].anchor_id)
            lease = [item for item in session.operations[endpoint_id].evidence
                     if item.get("kind") == "lease_open"][-1]
            self.assertEqual(record["anchor_id"], lease["utc_anchor"]["anchor_id"])
            self.assertEqual(record["host_raw_anchor_ns"], lease["utc_anchor"]["raw_ns"])


class EndpointBridgeIsKeptTest(_SessionCase):
    """공통인 것은 anchor뿐이다. hardware fit·correction·clock id·generation은 endpoint 것 그대로다."""

    def test_hardware_time_uses_each_endpoints_own_fit_and_correction(self):
        session = self.session("test-case-03").bring_up()
        label = session.label_ns
        hardware = {}
        for endpoint_id in ENDPOINT_IDS:
            bridge = session.adapters[endpoint_id]._bridge
            anchor = bridge.anchor
            expected = session.coefficients[endpoint_id].inverse_corrected(
                anchor.label_to_raw(label), *session.corrections[endpoint_id])
            hardware[endpoint_id] = session.service_tx_hardware_ns(endpoint_id, label)
            self.assertEqual(expected, hardware[endpoint_id])
            self.assertEqual(expected, session.service_rx_hardware_ns(endpoint_id, label))
            self.assertEqual("ACTIVE", bridge.state)
            self.assertEqual(f"stage7-pi-host-affine-v1:{_RUN_ID}:0", bridge.clock_id)
            self.assertEqual(0, bridge.generation)
            self.assertEqual(
                session.corrections[endpoint_id], session.operations[endpoint_id].active_correction)
        # 장치마다 hardware clock이 다르므로 숫자는 서로 다르다.
        self.assertEqual(3, len(set(hardware.values())))

    def test_label_and_samples_pass_through_unchanged(self):
        session = self.session("test-case-05").bring_up()
        adapter = session.adapters["ROC"]
        label = session.label_ns + 4 * _SLOT_NS
        session.service_tx_hardware_ns("ROC", label)
        (lane, data, hardware_start), = adapter._lease.worker.tx[-1]
        self.assertEqual(0, lane)
        self.assertEqual(_PAYLOAD, data)
        parent = next(iter(adapter._tx_parents.values()))
        self.assertEqual(label, parent.request.transmit_at.total_nanoseconds())

    def test_normal_run_stays_aligned(self):
        session = self.session("test-case-05").bring_up()
        label = session.label_ns
        tx_raw = session.host_raw_of("ROC", session.service_tx_hardware_ns("ROC", label))
        rx_raw = session.host_raw_of("MASS-A", session.service_rx_hardware_ns("MASS-A", label))
        self.assertLessEqual(abs(tx_raw - rx_raw), 2)


class AnchorFailClosedTest(_SessionCase):
    """anchor 누락·불일치·다른 세션 값은 설치되지 않고 기존 거부 경로로 끝난다."""

    def _delivered(self, session: _Session) -> dict:
        """coordinator가 실제로 보낸 configure body (ROC)."""

        captured = {}
        channel = session.channels["ROC"]

        def keep(message):
            if message["command_name"] == "configure":
                captured.update(message["body"])
            return message

        channel.rewrite = keep
        session.configure()
        channel.rewrite = None
        return captured

    def _fresh_operations(self, run_id: str = _RUN_ID) -> PiOperations:
        session = self.session("test-case-01", run_id=run_id)
        self._last_session = session
        return session.operations["ROC"]

    def test_configure_without_the_anchor_is_not_a_valid_command(self):
        names = {name for name, _tag in COMMAND_BODY_FIELDS["configure"]}
        for required in ("utc_anchor_id", "utc_anchor_raw_ns", "utc_anchor_utc_ns",
                         "utc_anchor_bracket_ns", "host_clock_identity_sha256"):
            self.assertIn(required, names)
        session = self.session("test-case-01")
        delivered = self._delivered(session)
        message = session.coordinator._make_command(
            "configure", "ROC", session.configure_bodies()["ROC"] | {
                key: delivered[key] for key in delivered if key.startswith(("utc_", "host_"))},
            barrier_id=str(uuid.uuid4()), barrier_phase="PREPARE",
            barrier_manifest_sha256="d" * 64)
        validate_runtime_command(message)
        broken = dict(message)
        broken["body"] = {key: value for key, value in message["body"].items()
                          if key != "utc_anchor_utc_ns"}
        with self.assertRaises(IpcError):
            validate_runtime_command(broken)
        self.assertEqual("REJECTED", session.clients["ROC"].handle_command(broken)["body"]["status"])

    def test_endpoint_refuses_an_anchor_it_cannot_accept(self):
        donor = self.session("test-case-01")
        good = self._delivered(donor)
        other_run = self._delivered(self.session("test-case-01", run_id="another-session"))
        cases = (
            ("identity", "host_clock_identity_mismatch",
             dict(good, host_clock_identity_sha256="e" * 64)),
            ("changed value", "anchor_id_mismatch",
             dict(good, utc_anchor_utc_ns=good["utc_anchor_utc_ns"] + 900_000)),
            ("bracket", "bracket_out_of_range", dict(good, utc_anchor_bracket_ns=2_000_001)),
            # 다른 세션이 만든 anchor: id가 그 세션의 run에 묶여 있다.
            ("another session", "anchor_id_mismatch", other_run),
        )
        for name, reason, body in cases:
            with self.subTest(case=name):
                operations = self._fresh_operations()
                self.assertFalse(operations.check_configure(body))
                self.assertFalse(operations.do_configure(body))
                self.assertIsNone(operations.anchor)
                self.assertEqual(0, operations.radio.opened)
                rejected = [item for item in operations.evidence
                            if item.get("kind") == "host_time_anchor_rejected"]
                self.assertEqual(reason, rejected[-1]["reason"])
                self.assertFalse(operations.install_active_bridge(
                    self._last_session.bridge_bodies()["ROC"]))
                self.assertEqual("INVALID", operations.radio.bridge.state)

    def test_unreadable_host_identity_refuses_the_anchor(self):
        donor = self.session("test-case-01")
        good = self._delivered(donor)
        operations = self._fresh_operations()
        with mock.patch.object(HW, "_read_host_text", lambda path: None, create=True):
            self.assertFalse(operations.check_configure(good))
            self.assertFalse(operations.do_configure(good))
        self.assertIsNone(operations.anchor)

    def test_installed_anchor_cannot_be_replaced_by_another(self):
        session = self.session("test-case-01")
        first = self._delivered(session)
        operations = session.operations["ROC"]
        installed = operations.anchor
        self.assertIsNotNone(installed)
        # 같은 host의 나중 수집(다른 값·다른 id)을 같은 endpoint에 다시 내려도 바뀌지 않는다.
        later = self.session("test-case-01")
        later.host.raw_ns += 30_000_000_000
        self._current_host = later.host
        second = self._delivered(later)
        self.assertNotEqual(first["utc_anchor_id"], second["utc_anchor_id"])
        self.assertFalse(operations.check_configure(second))
        self.assertFalse(operations.do_configure(second))
        self.assertEqual(installed, operations.anchor)
        self.assertEqual(first["utc_anchor_id"], operations.anchor_id)
        # 같은 anchor의 재전달은 그대로 받아들인다.
        self.assertTrue(operations.check_configure(first))

    def test_bridge_is_not_installed_without_the_delivered_anchor(self):
        operations = self._fresh_operations()
        self.assertIsNone(operations.anchor)
        self.assertFalse(operations.install_active_bridge(self._last_session.bridge_bodies()["ROC"]))
        self.assertEqual("INVALID", operations.radio.bridge.state)
        self.assertIsNone(operations.active_bridge_anchor_summary())
        self.assertIsNone(
            self._last_session.adapters["ROC"]._bridge.utc_label_to_hardware_ns(
                self._last_session.label_ns))

    def test_new_session_does_not_reuse_the_previous_anchor(self):
        first = self.session("test-case-01").bring_up()
        second = self.session("test-case-02", run_id="next-session").bring_up()
        old, new = first.coordinator.utc_anchor_record, second.coordinator.utc_anchor_record
        self.assertNotEqual(old["anchor_id"], new["anchor_id"])
        for endpoint_id in ENDPOINT_IDS:
            self.assertEqual(new["anchor_id"], second.operations[endpoint_id].anchor_id)
            self.assertEqual(new["host_raw_anchor_ns"],
                             second.adapters[endpoint_id]._bridge.anchor.host_raw_anchor_ns)

    def test_coordinator_stops_when_an_installed_anchor_differs(self):
        session = self.session("test-case-03")
        session.configure()
        # ROC의 anchor가 configure 뒤에 다른 값으로 바뀐 경우 (endpoint가 따로 잡은 anchor).
        roc = session.operations["ROC"]
        roc.anchor = HostUtcAnchor(
            host_raw_anchor_ns=roc.anchor.host_raw_anchor_ns,
            host_utc_anchor_ns=roc.anchor.host_utc_anchor_ns + 720_000,
            bracket_width_ns=roc.anchor.bracket_width_ns,
        )
        with self.assertRaises(BarrierFailure):
            session.install_bridge()
        self.assertTrue(session.coordinator.inhibited)
        with self.assertRaises(BarrierFailure):
            session.coordinator.open_service_admission()

    def test_coordinator_stops_when_an_endpoint_does_not_report_its_anchor(self):
        session = self.session("test-case-03")
        session.configure()
        session.operations["MASS-B"].active_bridge_anchor_summary = lambda: None
        with self.assertRaises(BarrierFailure):
            session.install_bridge()
        self.assertTrue(session.coordinator.inhibited)

    def test_admission_is_refused_before_the_anchor_is_confirmed(self):
        session = self.session("test-case-05")
        session.configure()
        with self.assertRaises(BarrierFailure):
            session.coordinator.open_service_admission()


if __name__ == "__main__":
    unittest.main()
