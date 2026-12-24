"""spawn 자식 프로세스에서도 import되는 fake GNU Radio·UHD·PMT 표면 (실제 프로세스 경계 시험용).

시험은 임시 디렉터리에 `gnuradio/gr.py`·`gnuradio/uhd.py`·`pmt.py` shim을 만들어 이 모듈의 이름을
다시 내보낸다. `multiprocessing` spawn 자식은 부모의 `sys.path`를 받으므로 실제
`IsolatedDualLaneWorker` 자식 프로세스 안의 `DualLaneFlowgraphBackend`가 이 fake로 동작한다.

- usrp·stream·time 객체는 `tests.unit.test_ota_worker`의 엄격한 fake 그대로다 — 생성 때 받은
  stream channel 밖을 만지면 즉시 실패한다.
- top block은 `stop()` 때 연결된 TX source의 `work`를 GNU Radio 스케줄러처럼 호출해
  **source에 남은 송신 출력**(샘플 수·비영 샘플 수·tx_time/tx_sob/tx_eob 위치)을 모으고, usrp
  상태와 함께 `VDETER_FAKE_UHD_STATE_DIR/state-<pid>.json`에 남긴다. 스케줄러는 실행 중 `work`를
  부르지 않는다 — 억제 이전의 출력 진행은 in-process 시험(`test_tx_emergency_inhibit`)이 다룬다.
- `VDETER_FAKE_UHD_RX_ANTENNA`가 있으면 RX 안테나 readback을 그 값으로 돌려준다(결함 주입).

실제 드라이버 동작(버퍼 크기·flow control·EOB 처리·장치 FIFO)은 흉내 내지 않는다.
"""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import numpy

from tests.unit.test_ota_worker import (
    _FakeBlock,
    _FakeStreamArgs,
    _FakeStreamCmd,
    _FakeTimeSpec,
    _FakeTopBlock,
    _FakeUsrp,
)

STATE_DIR_ENV = "VDETER_FAKE_UHD_STATE_DIR"
RX_ANTENNA_ENV = "VDETER_FAKE_UHD_RX_ANTENNA"

_USRPS: list = []


class _Block(_FakeBlock):
    """tag 기록을 가진 sync/basic block (GNU Radio block API의 필요한 부분만)."""

    def __init__(self, name=None, in_sig=None, out_sig=None):
        super().__init__(name=name, in_sig=in_sig, out_sig=out_sig)
        self.items_written = 0
        self.recorded_tags = []

    def nitems_written(self, _port):
        return self.items_written

    def add_item_tag(self, _port, offset, key, value):
        self.recorded_tags.append((int(offset), str(key), value))


class _Usrp(_FakeUsrp):
    def get_antenna(self, chan):
        value = super().get_antenna(chan)
        override = os.environ.get(RX_ANTENNA_ENV)
        if self.kind == "source" and override:
            return override
        return value


def _drain(block):
    """스케줄러가 하듯 `work(None, [output])`를 0이 나올 때까지 부른다."""

    samples = nonzero = 0
    for _ in range(100_000):
        output = numpy.zeros(4096, dtype=numpy.complex64)
        produced = block.work(None, [output])
        if not produced:
            break
        samples += produced
        nonzero += int(numpy.count_nonzero(output[:produced]))
        block.items_written += produced
    tags = []
    for offset, key, value in block.recorded_tags:
        entry = {"offset": offset, "key": key}
        if key == "tx_time":
            seconds, fraction = value
            entry["hardware_time_ns"] = int(seconds) * 1_000_000_000 + int(round(fraction * 1e9))
        tags.append(entry)
    return {"samples": samples, "nonzero": nonzero, "tags": tags}


class _TopBlock(_FakeTopBlock):
    def stop(self):
        super().stop()
        tx = {}
        for (source, _src_port), (sink, sink_port) in self.connections:
            if isinstance(sink, _FakeUsrp) and sink.kind == "sink" and hasattr(source, "work"):
                tx[str(sink_port)] = _drain(source)
        state_dir = os.environ.get(STATE_DIR_ENV)
        if not state_dir:
            return
        state = {
            "pid": os.getpid(),
            "started": self.started,
            "connections": len(self.connections),
            "usrps": [
                {
                    "kind": usrp.kind,
                    "channels": list(usrp.channels),
                    "touched": sorted(usrp.touched),
                    "antenna": {str(k): v for k, v in usrp.antenna.items()},
                    "freq": {str(k): v for k, v in usrp.freq.items()},
                    "gain": {str(k): v for k, v in usrp.gain.items()},
                    "stream_commands": [str(command.mode) for command in usrp.stream_commands],
                }
                for usrp in _USRPS
            ],
            "tx_source_output_at_stop": tx,
        }
        path = os.path.join(state_dir, f"state-{os.getpid()}.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(state, handle, sort_keys=True)


# --- gnuradio.gr ---------------------------------------------------------------
sync_block = _Block
basic_block = _Block


def top_block(name):
    return _TopBlock(name)


# --- gnuradio.uhd --------------------------------------------------------------
stream_args = _FakeStreamArgs
stream_cmd = _FakeStreamCmd
time_spec = _FakeTimeSpec
stream_mode_t = SimpleNamespace(
    STREAM_MODE_NUM_SAMPS_AND_DONE="NUM_SAMPS_AND_DONE",
    STREAM_MODE_START_CONTINUOUS="START_CONTINUOUS",
    STREAM_MODE_STOP_CONTINUOUS="STOP_CONTINUOUS",
)


def usrp_source(args, stream_arguments, _issue_stream_cmd_on_start):
    return _Usrp("source", args, stream_arguments, _USRPS)


def usrp_sink(args, stream_arguments, _length_tag):
    return _Usrp("sink", args, stream_arguments, _USRPS)


def find_devices(selector):
    """discovery는 selector의 serial 한 대를 찾은 것으로 답한다 (부모 프로세스에서 호출)."""

    serial = selector.split("=", 1)[1]
    return [{"serial": serial}]


# --- pmt -----------------------------------------------------------------------
PMT_T = True


def intern(value):
    return value


def make_tuple(*values):
    return values


from_uint64 = int
from_double = float


def to_python(value):
    return value


symbol_to_string = str

#: 임시 shim 파일 내용 (`gnuradio/gr.py`, `gnuradio/uhd.py`, `pmt.py`).
SHIM_FILES = {
    "gnuradio/__init__.py": "",
    "gnuradio/gr.py": (
        "from tests.support.fake_gr_uhd_process import sync_block, basic_block, top_block\n"
    ),
    "gnuradio/uhd.py": (
        "from tests.support.fake_gr_uhd_process import (\n"
        "    stream_args, stream_cmd, stream_mode_t, time_spec, usrp_source, usrp_sink,\n"
        "    find_devices,\n)\n"
    ),
    "pmt.py": (
        "from tests.support.fake_gr_uhd_process import (\n"
        "    PMT_T, intern, make_tuple, from_uint64, from_double, to_python, symbol_to_string,\n)\n"
    ),
}
