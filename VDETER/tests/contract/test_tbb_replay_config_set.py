"""2.2 config-set을 trusted 독립 기대값과 비교하는지 (동어반복 제거).

닫는 결함 둘.

1. **동어반복** — owner가 endpoint 관찰값으로 expected를 만든 뒤 같은 관찰값과 비교했다.
   `verify_config_set`이 구조적으로 실패할 수 없었다.
2. **한 필드에 두 정의** — preparation은 `canonical_sha256(파싱된 값)`(semantic)으로
   config-set을 만들고 endpoint는 `sha256(파일 bytes)`(raw)를 보고했다.

이제 두 쪽이 **raw UTF-8/LF file bytes** 하나로 통일되고, trusted expected는 run
metadata에서 온다. tamper 시험이 비교가 실제로 작동함을 보인다.
"""

from __future__ import annotations

import hashlib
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
    _tbb_trusted_config_set,
)
from vdeter.b210_system.scenarios import tbb_replay_profile as profile  # noqa: E402

_LOCAL_CONFIG = _REPO_ROOT / "apps" / "standalone" / "local_config.py"
_RUN_CMD = _REPO_ROOT / "apps" / "standalone" / "run_cmd.py"
_WORKLOAD = _REPO_ROOT / "apps" / "mass_roc_workload_controller.py"

_MANIFEST_SHA = "1e" * 32
_RAW = {"roc": "a" * 64, "mass-a": "b" * 64, "mass-b": "c" * 64}


def _expected_set(raw=None, manifest_sha=_MANIFEST_SHA):
    return profile.resolved_config_set_sha256(
        resolved_config_sha256=dict(raw or _RAW), manifest_sha256=manifest_sha)


def _write_run_json(root, *, config_set, per_endpoint, scenario=True):
    payload = {"artifact_type": "STAGE7_STANDALONE_RUN_V1", "run_id": "r"}
    if scenario:
        payload["scenario_tbb_replay"] = {
            "profile_id": profile.PROFILE_ID,
            "corpus_manifest_sha256": _MANIFEST_SHA,
            "resolved_config_set_sha256": config_set,
            "resolved_config_raw_sha256": per_endpoint,
        }
    with open(os.path.join(root, "run.json"), "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return payload


class TrustedConfigSetSourceTest(unittest.TestCase):
    """trusted expected는 run metadata에서만 온다."""

    def test_the_trusted_value_is_read_from_run_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            expected = _expected_set()
            _write_run_json(root, config_set=expected, per_endpoint=_RAW)
            trusted = _tbb_trusted_config_set(root)
            self.assertEqual(trusted["config_set_sha256"], expected)
            self.assertEqual(trusted["per_endpoint"], _RAW)

    def test_missing_run_metadata_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(RuntimeError) as caught:
                _tbb_trusted_config_set(root)
            self.assertIn("CONFIG_SET_UNAVAILABLE", str(caught.exception))

    def test_a_run_without_the_scenario_block_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            _write_run_json(root, config_set=None, per_endpoint=None,
                            scenario=False)
            with self.assertRaises(RuntimeError) as caught:
                _tbb_trusted_config_set(root)
            self.assertIn("CONFIG_SET_UNAVAILABLE", str(caught.exception))

    def test_an_empty_per_endpoint_map_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            _write_run_json(root, config_set=_expected_set(), per_endpoint={})
            with self.assertRaises(RuntimeError):
                _tbb_trusted_config_set(root)

    def test_endpoint_ids_are_normalised_to_lowercase(self):
        with tempfile.TemporaryDirectory() as root:
            upper = {"ROC": _RAW["roc"], "MASS-A": _RAW["mass-a"],
                     "MASS-B": _RAW["mass-b"]}
            _write_run_json(root, config_set=_expected_set(),
                            per_endpoint=upper)
            trusted = _tbb_trusted_config_set(root)
            self.assertEqual(sorted(trusted["per_endpoint"]),
                             ["mass-a", "mass-b", "roc"])


class ConfigSetTamperTest(unittest.TestCase):
    """tamper가 실제로 잡힌다 — 비교가 동어반복이 아니다."""

    def test_a_changed_endpoint_digest_changes_the_set(self):
        baseline = _expected_set()
        tampered = dict(_RAW)
        tampered["mass-b"] = "de" * 32
        self.assertNotEqual(_expected_set(tampered), baseline)

    def test_a_changed_manifest_digest_changes_the_set(self):
        self.assertNotEqual(_expected_set(manifest_sha="2f" * 32),
                            _expected_set())

    def test_the_set_is_order_independent(self):
        reordered = {k: _RAW[k] for k in reversed(list(_RAW))}
        self.assertEqual(_expected_set(reordered), _expected_set())

    def test_a_missing_endpoint_is_refused_by_the_profile(self):
        partial = {"roc": _RAW["roc"], "mass-a": _RAW["mass-a"]}
        with self.assertRaises(profile.ScenarioProfileError):
            _expected_set(partial)


class RawDigestDefinitionTest(unittest.TestCase):
    """두 쪽이 **같은 정의**를 쓴다 — raw UTF-8/LF file bytes."""

    def test_preparation_hashes_the_written_file_bytes(self):
        text = _LOCAL_CONFIG.read_text(encoding="utf-8")
        self.assertIn("raw_sha[endpoint] = hashlib.sha256(", text)
        self.assertIn("out_path.read_bytes()", text)
        # semantic digest는 그대로 남아 있고 이름이 섞이지 않았다.
        self.assertIn("resolved_sha[endpoint] = loaded.value.resolved_sha256",
                      text)

    def test_the_config_set_input_is_the_raw_map(self):
        text = _LOCAL_CONFIG.read_text(encoding="utf-8")
        self.assertIn("resolved_config_sha256=raw_sha,", text)
        self.assertNotIn("resolved_config_sha256=resolved_sha,", text)

    def test_run_metadata_carries_both_maps_under_distinct_names(self):
        text = _RUN_CMD.read_text(encoding="utf-8")
        self.assertIn('"resolved_config_raw_sha256"', text)
        self.assertIn('"config_hashes": generated["resolved_sha256"]', text)

    def test_the_endpoint_reports_the_same_raw_definition(self):
        launcher = (_VDETER_ROOT / "apps" / "endpoint_launcher.py").read_text(
            encoding="utf-8")
        self.assertIn("config_sha = hashlib.sha256(handle.read()).hexdigest()",
                      launcher)

    def test_a_round_trip_over_real_bytes_agrees(self):
        """같은 bytes를 두 쪽 방식으로 해시하면 같은 값이다."""
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "endpoint.toml"
            path.write_text('id = "roc"\n', encoding="utf-8", newline="\n")
            preparation = hashlib.sha256(path.read_bytes()).hexdigest()
            with open(path, "rb") as handle:
                endpoint = hashlib.sha256(handle.read()).hexdigest()
            self.assertEqual(preparation, endpoint)


class NoTautologyTest(unittest.TestCase):
    """owner가 관찰값으로 기대값을 만들지 않는다."""

    def test_the_owner_no_longer_calls_verify_config_set(self):
        text = _WORKLOAD.read_text(encoding="utf-8")
        self.assertNotIn("verify_config_set(", text)

    def test_the_owner_reads_the_trusted_value_before_comparing(self):
        text = _WORKLOAD.read_text(encoding="utf-8")
        trusted_at = text.index("_tbb_trusted_config_set(")
        compare_at = text.index('trusted["config_set_sha256"] != observed_set')
        self.assertLess(trusted_at, compare_at)

    def test_a_mismatch_path_exists_and_raises(self):
        text = _WORKLOAD.read_text(encoding="utf-8")
        self.assertIn("CONFIG_SET_MISMATCH", text)
        # 기록만 하고 계속하는 경로를 두지 않는다.
        self.assertNotIn("config_set_error", text)

    def test_the_comparison_happens_before_any_mutation(self):
        """비교가 `tx_sequence`/`broadcast_stop`보다 앞선다."""
        text = _WORKLOAD.read_text(encoding="utf-8")
        compare_at = text.index('trusted["config_set_sha256"] != observed_set')
        run_at = text.index("run_tbb_replay(")
        self.assertLess(compare_at, run_at)


if __name__ == "__main__":
    unittest.main()
