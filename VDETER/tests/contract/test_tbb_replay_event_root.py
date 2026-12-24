"""scenario event port가 **session** run root를 읽는지 (RF run 2 회귀).

실물 실패 재현 근거 (case-56):

```
RuntimeError: endpoint scenario ready announce 미도착:
    observed=[] expected=['ROC', 'MASS-A', 'MASS-B']
```

launcher는 `<session_run_root>/evidence/scenario_tbb/<endpoint>.jsonl`에 쓰는데 workload
child의 `--run-root`는 workload 하위 디렉터리(`<session>/workloads/<workload_id>`)였다.
그래서 event port가 빈 디렉터리를 보고 30초 뒤 포기했다 — 실제로는 session root에 세
endpoint의 ready 기록과 admission 9건이 이미 있었다.

G2의 in-process 통합시험은 writer와 reader에 **같은** 경로를 넘겼기 때문에 이 결함을 잡지
못했다. 이 파일은 그 경로 유도를 실제 argv 모양으로 고정한다.

session run root는 `coordinator_main.py`가 넘기는
`--events-dir <session_run_root>/evidence/service_events`의 두 단계 상위다. `workloads/`
경로 모양에 의존하지 않는다.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps.mass_roc_workload_controller import (  # noqa: E402
    _TbbEventPort,
    tbb_session_run_root,
)
from vdeter.b210_system.control_plane import scenario_tbb  # noqa: E402

_COORDINATOR = _VDETER_ROOT / "apps" / "coordinator_main.py"


class SessionRunRootDerivationTest(unittest.TestCase):
    """`--events-dir`에서 session run root를 유도한다."""

    def test_events_dir_two_levels_up_is_the_session_run_root(self):
        session = os.path.join("/srv", "runs", "run-1")
        events = os.path.join(session, "evidence", "service_events")
        workload = os.path.join(session, "workloads", "run-1-sc006-002")
        # production은 `os.path.abspath()`로 정규화한다. Windows에서는 드라이브가
        # 붙으므로 기대값도 같은 정규화를 지나야 한다 — 문자열을 손으로 맞추지 않는다.
        self.assertEqual(
            tbb_session_run_root(run_root=workload, events_dir=events),
            os.path.dirname(os.path.dirname(os.path.abspath(events))))
        self.assertEqual(
            os.path.basename(tbb_session_run_root(run_root=workload,
                                                  events_dir=events)),
            os.path.basename(session))

    def test_without_events_dir_the_run_root_is_used_unchanged(self):
        for value in (None, ""):
            with self.subTest(events_dir=value):
                self.assertEqual(
                    tbb_session_run_root(run_root="/srv/runs/run-1",
                                         events_dir=value),
                    "/srv/runs/run-1")

    def test_the_workload_run_root_alone_is_not_the_session_root(self):
        """부정 대조: 실물이 읽었던 그 경로로는 evidence를 찾지 못한다."""
        session = os.path.join("/srv", "runs", "run-1")
        workload = os.path.join(session, "workloads", "run-1-sc006-002")
        self.assertNotEqual(os.path.normpath(workload),
                            os.path.normpath(session))

    def test_coordinator_passes_events_dir_for_the_workload_child(self):
        """유도의 전제 — coordinator argv에 그 flag가 실제로 있다."""
        text = _COORDINATOR.read_text(encoding="utf-8")
        self.assertIn('"--events-dir"', text)
        self.assertIn('"service_events"', text)


class EventPortReadsTheSessionRootTest(unittest.TestCase):
    """실제 argv 모양으로 launcher가 쓴 기록을 읽어 낸다."""

    def _write_ready(self, session_root, endpoint):
        directory = Path(session_root) / "evidence" / "scenario_tbb"
        directory.mkdir(parents=True, exist_ok=True)
        record = {
            "event": scenario_tbb.ENDPOINT_READY_EVENT,
            "endpoint_id": endpoint,
            "endpoint_instance_id": f"{endpoint}-instance",
            "session_generation": 1,
            "run_id": "run-1",
            "resolved_config_sha256": "a" * 64,
            "corpus_manifest_sha256": "b" * 64,
        }
        with open(directory / f"{endpoint}.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True))
            handle.write("\n")

    def test_the_port_finds_all_three_ready_records(self):
        with tempfile.TemporaryDirectory() as root:
            session = os.path.join(root, "runs", "run-1")
            workload = os.path.join(session, "workloads", "run-1-sc006-002")
            os.makedirs(workload, exist_ok=True)
            events = os.path.join(session, "evidence", "service_events")
            os.makedirs(events, exist_ok=True)
            for endpoint in ("ROC", "MASS-A", "MASS-B"):
                self._write_ready(session, endpoint)

            derived = tbb_session_run_root(run_root=workload, events_dir=events)
            port = _TbbEventPort(derived)
            port.drain()
            self.assertEqual(sorted(port.ready), ["MASS-A", "MASS-B", "ROC"])
            for endpoint, record in port.ready.items():
                validated = scenario_tbb.validate_endpoint_ready(record)
                self.assertEqual(validated["endpoint_id"], endpoint)

    def test_the_workload_root_finds_nothing(self):
        """부정 대조: 실물 실패를 이 시험이 실제로 재고 있다."""
        with tempfile.TemporaryDirectory() as root:
            session = os.path.join(root, "runs", "run-1")
            workload = os.path.join(session, "workloads", "run-1-sc006-002")
            os.makedirs(workload, exist_ok=True)
            for endpoint in ("ROC", "MASS-A", "MASS-B"):
                self._write_ready(session, endpoint)
            port = _TbbEventPort(workload)
            port.drain()
            self.assertEqual(port.ready, {})

    def test_terminal_events_are_returned_as_records_not_ready(self):
        with tempfile.TemporaryDirectory() as root:
            session = os.path.join(root, "runs", "run-1")
            os.makedirs(session, exist_ok=True)
            self._write_ready(session, "ROC")
            directory = Path(session) / "evidence" / "scenario_tbb"
            with open(directory / "ROC.jsonl", "a", encoding="utf-8") as handle:
                handle.write(json.dumps(
                    {"event": scenario_tbb.SEQUENCE_TERMINAL_EVENT,
                     "phase": "BASELINE_B"}, sort_keys=True))
                handle.write("\n")
            port = _TbbEventPort(session)
            records = port.drain()
            self.assertEqual([item["event"] for item in records],
                             [scenario_tbb.SEQUENCE_TERMINAL_EVENT])
            self.assertEqual(sorted(port.ready), ["ROC"])


if __name__ == "__main__":
    unittest.main()
