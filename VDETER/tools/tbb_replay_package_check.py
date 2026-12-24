#!/usr/bin/env python3
"""배포 package 포함 자동 검사 (`SC-VDE-006-TBB-REPLAY`).

배포 전에 한 번 돌린다. 두 가지를 본다.

1. **runtime corpus 도구 사슬** — corpus는 실행 직전에 배포본에서 생성되므로 생성기와
   그 소비자가 배포본에 있고 import되는가. corpus **데이터**는 더 이상 배포물이 아니다
   (체크인 corpus는 과거 evidence 재검증용 archive이며 runtime 입력이 아니다).
   생성된 corpus의 fragment digest·sequence digest는 생성 시점에
   `apps.standalone.runtime_corpus.verify_runtime_corpus`가 독립 재계산으로 확인한다.
2. **package 포함** — scenario 실행에 필요한 파일이 `git archive HEAD` 산출물에 전부
   들어 있는가. 작업 tree에만 있고 commit되지 않은 파일은 배포되지 않는다.

기대값을 만들지 않는다 — manifest와 git이 각각 권위이고 이 도구는 대조만 한다.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _VDETER_ROOT.parent

# `src`는 profile을, repo root는 production runtime corpus module(`apps.standalone`)을 연다.
for _entry in (_VDETER_ROOT / "src", _REPO_ROOT):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from vdeter.b210_system.scenarios import tbb_replay_profile as profile  # noqa: E402

#: scenario 실행에 반드시 필요한 repo 파일. 배포 package에 없으면 Pi에서 돌지 않는다.
REQUIRED_PACKAGE_PATHS = (
    "VDETER/apps/endpoint_launcher.py",
    "VDETER/apps/coordinator_main.py",
    "VDETER/src/vdeter/b210_system/control_plane/scenario_tbb.py",
    "VDETER/src/vdeter/b210_system/scenarios/tbb_replay_profile.py",
    "VDETER/src/vdeter/b210_system/routing.py",
    "VDETER/src/vdeter/b210_system/radio_adapter.py",
    "VDETER/src/vdeter/mac/coordinator.py",
    "VDETER/src/vdeter/mac/tbb_selection.py",
    "VDETER/tools/tbb_replay_verify.py",
    "VDETER/tools/tbb_replay_package_check.py",
    # runtime corpus 생성기와 그 builder. corpus 데이터 대신 이 둘이 배포된다.
    "apps/standalone/runtime_corpus.py",
    "apps/standalone/corpus_builder.py",
    "apps/mass_roc_workload_controller.py",
    "apps/tbb_replay_scenario_controller.py",
    "apps/standalone/local_config.py",
    "apps/standalone/run_cmd.py",
)


def _check_runtime_corpus_toolchain(findings) -> None:
    """corpus는 실행 직전에 생성된다 — 생성기와 소비자가 실제로 import되는가.

    체크인 corpus 파일의 digest는 검사하지 않는다. 그것은 runtime 입력이 아니고,
    실행에 쓰이는 corpus는 생성 시점에 독립 재계산으로 검증된다.
    """

    try:
        from apps.standalone import runtime_corpus
    except Exception as error:                      # noqa: BLE001
        findings["failed"].append({"check": "RUNTIME_CORPUS_TOOL",
                                   "reason": f"{type(error).__name__}: {error}"})
        return
    missing = [name for name in ("generate_runtime_corpus",
                                 "verify_runtime_corpus", "budget_seconds")
               if not hasattr(runtime_corpus, name)]
    if missing:
        findings["failed"].append({"check": "RUNTIME_CORPUS_TOOL",
                                   "reason": "MISSING_ENTRY_POINTS",
                                   "missing": missing})
    else:
        findings["passed"].append({"check": "RUNTIME_CORPUS_TOOL",
                                   "module": runtime_corpus.__name__})
    relpath = profile.RUNTIME_CORPUS_MANIFEST_RELPATH
    if relpath != profile.RUNTIME_CORPUS_DIRNAME + "/manifest.json":
        findings["failed"].append({"check": "RUNTIME_CORPUS_RELPATH",
                                   "observed": relpath})
    else:
        findings["passed"].append({"check": "RUNTIME_CORPUS_RELPATH",
                                   "relpath": relpath})


def _archive_paths():
    result = subprocess.run(
        ["git", "archive", "--format=tar", "HEAD"],
        cwd=str(_REPO_ROOT), capture_output=True, check=True)
    import tarfile
    import io as _io

    with tarfile.open(fileobj=_io.BytesIO(result.stdout)) as archive:
        return set(archive.getnames())


def _check_package(findings) -> None:
    try:
        names = _archive_paths()
    except (OSError, subprocess.CalledProcessError) as error:
        findings["failed"].append({"check": "PACKAGE_INCLUSION",
                                   "reason": f"{type(error).__name__}: {error}"})
        return
    # corpus 데이터는 배포 대상이 아니다 — Pi에서 실행 직전에 생성한다.
    required = list(REQUIRED_PACKAGE_PATHS)
    for path in required:
        if path in names:
            findings["passed"].append({"check": "PACKAGE_INCLUSION",
                                       "path": path})
        else:
            findings["failed"].append({"check": "PACKAGE_INCLUSION",
                                       "path": path,
                                       "reason": "NOT_IN_ARCHIVE"})


def run_check() -> dict:
    findings = {"passed": [], "failed": [], "skipped": []}
    _check_runtime_corpus_toolchain(findings)
    _check_package(findings)
    findings["verdict"] = "PASS" if not findings["failed"] else "FAIL"
    findings["counts"] = {name: len(findings[name])
                          for name in ("passed", "failed", "skipped")}
    return findings


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args(argv)

    report = run_check()
    if arguments.json:
        print(json.dumps(report, ensure_ascii=True, sort_keys=True, indent=1))
    else:
        print("verdict :", report["verdict"])
        print("counts  :", report["counts"])
        for item in report["failed"]:
            print("  FAIL   ", item)
        for item in report["skipped"]:
            print("  skipped", item)
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
