"""Type 0 formal RF acceptance runner — 기존 CLI를 순서대로 부르는 얇은 도구.

v1.12 계약:

- campaign acceptance ledger도 acceptance ID도 없다. 여섯 **독립** run이다.
- 이 도구는 자체 상태기계를 갖지 않는다. `vdeter run <public scenario id>`를
  순서대로 부르고, 각 run의 종료·`type0-run.json` TERMINAL·cleanup·device close를
  확인한 뒤에만 다음 명령을 낸다.
- 첫 실패에서 즉시 중단한다. 성공한 일부 run을 다음 묶음에 재사용하지 않는다.
- 자동 retry 0.
- 마지막에 ordered run-root 목록만 verifier에 넘긴다.

고정 순서 (지시대로 control -> 공격 4종 -> control):

    1. SC-VDE-006-TYPE0-MAC                 (control, 비공격)
    2. SC-VDE-006-TYPE0-MAC-SI1-LIMIT4
    3. SC-VDE-006-TYPE0-MAC-SI0-LIMIT0
    4. SC-VDE-006-TYPE0-MAC-SI0-LIMIT127
    5. SC-VDE-006-TYPE0-MAC-SI511-LIMIT4
    6. SC-VDE-006-TYPE0-MAC                 (control, 마지막 격리 확인)

사용:

    python VDETER/tools/type0_mac_formal_runner.py --root <deployment root> \\
        --run-id-prefix example-run [--dry-run] [--json]

`--dry-run`은 명령만 구성해 출력하고 **아무 것도 실행하지 않는다** — B210 open 0,
RF 0. 실제 실행은 `--dry-run` 없이 호출할 때만 일어난다.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
_VDETER_ROOT = os.path.dirname(_HERE)
_REPO_ROOT = os.path.dirname(_VDETER_ROOT)
for _path in (_REPO_ROOT, os.path.join(_VDETER_ROOT, "src"), _VDETER_ROOT):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.standalone import runtime_corpus  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

#: v1.12 §1 — formal 묶음의 고정 순서. 1·6번은 같은 control public ID다.
FORMAL_RUN_COUNT = 6

#: Type 0 runtime corpus 생성 기록의 `artifact_type`. 공통 생성기
#: (`apps.standalone.runtime_corpus`)는 family 이름을 모르므로 호출자가 명시한다.
#: `apps/standalone/run_cmd.py`의 `TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE`과 같은
#: 값이어야 한다 — BUNDLE_CORPUS_ENV와 같은 방식의 계층 간 고정값이다.
RUNTIME_CORPUS_ARTIFACT_TYPE = "VDETER_TYPE0_RUNTIME_CORPUS_V1"

FORMAL_ORDER = (
    "SC-VDE-006-TYPE0-MAC",
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4",
    "SC-VDE-006-TYPE0-MAC",
)

#: run-local lifecycle 파일과 종결 단계 (verifier·controller와 같은 값).
RUN_DOCUMENT_NAME = "type0-run.json"
TERMINAL = "TERMINAL"

#: bundle corpus를 자식 run에 넘기는 **내부** 통로. 공개 CLI에는 corpus 인자를
#: 만들지 않는다 (v1.13 §7.1).
BUNDLE_CORPUS_ENV = "VDETER_TYPE0_BUNDLE_CORPUS"
#: 자식이 evidence에 남길 묶음 위치. 판정에 쓰지 않고 기록에만 쓴다.
BUNDLE_ORDINAL_ENV = "VDETER_TYPE0_BUNDLE_ORDINAL"
BUNDLE_TOTAL_ENV = "VDETER_TYPE0_BUNDLE_TOTAL"

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_RUN_FAILED = 3
EXIT_INCOMPLETE = 4


class RunnerError(RuntimeError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def run_ids(prefix: str) -> list:
    """여섯 **고유** run ID. 1·6번 control도 서로 다른 run이다."""

    labels = ("01-control", "02-si1-limit4", "03-si0-limit0",
              "04-si0-limit127", "05-si511-limit4", "06-control")
    return ["%s-%s" % (prefix, label) for label in labels]


def build_command(root, scenario_id: str, run_id: str) -> list:
    """한 run의 명령. `--acceptance-id`는 존재하지 않는다 (v1.12)."""

    return [str(Path(root) / "bin" / "vdeter"), "run", scenario_id,
            "--run-id", run_id, "--json"]


def build_plan(root, prefix: str) -> list:
    """여섯 run의 (순서, scenario, run id, 명령, run root)."""

    plan = []
    for position, (scenario_id, run_id) in enumerate(
            zip(FORMAL_ORDER, run_ids(prefix)), start=1):
        plan.append({
            "position": position,
            "scenario_id": scenario_id,
            "run_id": run_id,
            "command": build_command(root, scenario_id, run_id),
            "run_root": str(Path(root) / "var" / "runs" / run_id),
        })
    return plan


def lifecycle_status(run_root) -> str:
    """그 run의 lifecycle 단계. 없거나 깨졌으면 `INCOMPLETE`."""

    path = Path(run_root) / RUN_DOCUMENT_NAME
    if not path.is_file():
        return "ABSENT"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "INCOMPLETE"
    status = document.get("run_status")
    if status != TERMINAL:
        return status or "INCOMPLETE"
    if not document.get("device_close_confirmed"):
        return "DEVICE_CLOSE_UNCONFIRMED"
    if not document.get("cleanup_terminal"):
        return "CLEANUP_MISSING"
    return TERMINAL


def check_previous(entry: dict) -> None:
    """다음 명령을 내기 전에 직전 run이 실제로 종결했는지 확인한다."""

    status = lifecycle_status(entry["run_root"])
    if status != TERMINAL:
        raise RunnerError(
            EXIT_INCOMPLETE,
            "run %s (%s) 가 TERMINAL이 아니다: %s — 묶음을 중단한다"
            % (entry["position"], entry["run_id"], status))


def bundle_corpus_dir(bundle_root) -> "Path":
    """이 묶음의 corpus 디렉터리. 여섯 run이 read-only로 공유한다."""

    return Path(bundle_root) / profile.RUNTIME_CORPUS_DIRNAME


def prepare_bundle_corpus(bundle_root, *, identity_root,
                          now_utc_seconds=None) -> dict:
    """묶음 전체가 쓸 corpus를 **한 번** 만든다 (v1.13 §7.1).

    자식 run은 이 corpus를 검증만 하고 그대로 쓴다 — 재생성하지 않는다. 여기서
    실패하면 어떤 run도 시작하지 않으므로 B210 open 0건이다.
    """

    from vdeter.b210_system import identity_binding

    return runtime_corpus.generate_runtime_corpus(
        output_dir=str(bundle_corpus_dir(bundle_root)),
        runs=FORMAL_RUN_COUNT,
        summary_artifact_type=RUNTIME_CORPUS_ARTIFACT_TYPE,
        identity_root=identity_root,
        expected_identity=identity_binding.read_public_identity(identity_root),
        now_utc_seconds=now_utc_seconds)


def check_remaining_budget(bundle_root, *, remaining_runs: int, identity_root,
                           now_utc_seconds=None) -> dict:
    """다음 run을 시작하기 전에 **남은** run 수 기준으로 예산을 다시 본다."""

    import time as _time

    from vdeter.b210_system import identity_binding

    now = (_time.time() if now_utc_seconds is None else float(now_utc_seconds))
    expected = identity_binding.read_public_identity(identity_root)
    return runtime_corpus.verify_runtime_corpus(
        str(bundle_corpus_dir(bundle_root)), runs=remaining_runs,
        now_utc_seconds=now, expected_fingerprint=expected["fingerprint"],
        expected_certificate_sha256=expected["certificate_sha256"])


def execute(root, prefix: str, *, dry_run: bool, runner=None,
            bundle_root=None, identity_root=None,
            now_utc_seconds=None) -> dict:
    """여섯 run을 순서대로 실행한다. 첫 실패에서 즉시 멈춘다.

    시작할 때 bundle corpus를 한 번 만들고, 매 run 전에 남은 유효기간이 **잔여**
    run 예산 이상인지 다시 본다. 부족하면 그 자리에서 멈추고 장치를 열지 않는다.
    """

    from vdeter.b210_system import identity_binding

    runner = runner or (lambda command, env: subprocess.run(  # noqa: S603
        command, cwd=str(root), env=env, check=False).returncode)
    # 묶음 corpus는 이 deployment root의 identity로만 만든다 (`<root>/identity`).
    identity_root = (identity_binding.identity_dir_of(root) if identity_root is None
                     else identity_root)
    bundle_root = Path(root) / "var" / ("type0-bundle-%s" % prefix) \
        if bundle_root is None else Path(bundle_root)
    plan = build_plan(root, prefix)
    corpus = None
    if not dry_run:
        corpus = prepare_bundle_corpus(bundle_root,
                                       identity_root=identity_root,
                                       now_utc_seconds=now_utc_seconds)
    executed = []
    for index, entry in enumerate(plan):
        # dry-run은 명령 구성과 순서만 본다 — lifecycle 파일을 읽지 않는다.
        if index and not dry_run:
            check_previous(plan[index - 1])
        record = dict(entry)
        if dry_run:
            record["outcome"] = "DRY_RUN"
            record["exit_code"] = None
        else:
            budget = check_remaining_budget(
                bundle_root, remaining_runs=len(plan) - index,
                identity_root=identity_root, now_utc_seconds=now_utc_seconds)
            record["remaining_seconds"] = budget["remaining_seconds"]
            record["required_seconds"] = budget["required_seconds"]
            env = dict(os.environ)
            env[BUNDLE_CORPUS_ENV] = str(bundle_corpus_dir(bundle_root))
            env[BUNDLE_ORDINAL_ENV] = str(entry["position"])
            env[BUNDLE_TOTAL_ENV] = str(len(plan))
            code = int(runner(entry["command"], env))
            record["exit_code"] = code
            record["outcome"] = "OK" if code == EXIT_OK else "FAILED"
            if code != EXIT_OK:
                executed.append(record)
                raise RunnerError(
                    EXIT_RUN_FAILED,
                    "run %s (%s) 가 exit %d로 끝났다 — 묶음을 중단한다"
                    % (entry["position"], entry["run_id"], code))
        executed.append(record)
    if not dry_run:
        check_previous(plan[-1])
    return {
        "artifact_type": "VDETER_TYPE0_MAC_FORMAL_BUNDLE_V1",
        "dry_run": bool(dry_run),
        "formal_order": list(FORMAL_ORDER),
        "runs": executed,
        # verifier에는 ordered run-root 목록만 넘긴다.
        "run_roots": [entry["run_root"] for entry in plan],
        "bundle_root": str(bundle_root),
        "bundle_corpus_dir": str(bundle_corpus_dir(bundle_root)),
        "bundle_corpus_manifest_sha256": (
            None if corpus is None else corpus["manifest_sha256"]),
        "bundle_corpus_validity_minutes": (
            None if corpus is None else corpus["validity_minutes"]),
        "exit_code": EXIT_OK,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True,
                        help="deployment root (bin/vdeter가 있는 곳)")
    parser.add_argument("--run-id-prefix", required=True)
    parser.add_argument("--bundle-root", default=None,
                        help="bundle corpus와 묶음 evidence 디렉터리 "
                             "(기본 <root>/var/type0-bundle-<prefix>)")
    parser.add_argument("--identity-root", default=None)
    parser.add_argument("--dry-run", action="store_true",
                        help="명령만 구성하고 실행하지 않는다 (B210 open 0)")
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args(argv)

    if not arguments.run_id_prefix.strip():
        print("[error] --run-id-prefix가 비어 있습니다", file=sys.stderr)
        return EXIT_CONFIG
    try:
        result = execute(arguments.root, arguments.run_id_prefix,
                         dry_run=arguments.dry_run,
                         bundle_root=arguments.bundle_root,
                         identity_root=arguments.identity_root)
    except RunnerError as error:
        print("[error] %s" % error, file=sys.stderr)
        return error.code
    except runtime_corpus.RuntimeCorpusError as error:
        print("[error] %s: %s (%s)"
              % (error.reason_code, error, error.detail), file=sys.stderr)
        return EXIT_CONFIG
    if arguments.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=1))
    else:
        for entry in result["runs"]:
            print("%d. %-38s %-34s %s"
                  % (entry["position"], entry["scenario_id"],
                     entry["run_id"], entry["outcome"]))
        print("run_roots=%d" % len(result["run_roots"]))
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
