"""runtime corpus 명령행 entry point — 얇은 CLI.

생성·검증·예산 구현은 production module `apps/standalone/runtime_corpus.py`에 있다. 이
파일은 인자를 해석해 그 함수를 부르고 결과를 출력할 뿐이며, production 코드는 이 파일을
import하지 않는다.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _path in (_REPO_ROOT, os.path.join(_REPO_ROOT, "VDETER", "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.standalone import runtime_corpus  # noqa: E402

EXIT_OK = 0
EXIT_GENERATION_FAILED = 3


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=None,
                        help="runtime corpus 디렉터리 (없어야 한다)")
    parser.add_argument("--runs", type=int, default=1,
                        help="이 corpus로 수행할 run 수 (standalone 1, formal 묶음은 그 run 수)")
    parser.add_argument("--summary-artifact-type", default=None,
                        help="생성 기록의 artifact_type. 호출하는 scenario family가 "
                             "정한다 (--budget-only 제외 필수)")
    parser.add_argument("--identity-root", default=None,
                        help="현재 deployment root의 identity 디렉터리 (필수 — 생성 시)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--budget-only", action="store_true",
                        help="예산만 출력하고 생성하지 않는다")
    arguments = parser.parse_args(argv)

    if not arguments.budget_only and not arguments.output:
        parser.error("--output이 필요합니다 (--budget-only 제외)")
    if not arguments.budget_only and not arguments.summary_artifact_type:
        parser.error("--summary-artifact-type이 필요합니다 (--budget-only 제외)")
    if not arguments.budget_only and not arguments.identity_root:
        parser.error("--identity-root가 필요합니다 (--budget-only 제외)")
    if arguments.budget_only:
        payload = runtime_corpus.budget_seconds(arguments.runs)
        payload["required_validity_minutes"] = runtime_corpus.required_validity_minutes(
            arguments.runs)
        print(json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=1))
        return EXIT_OK
    from vdeter.b210_system import identity_binding

    try:
        expected = identity_binding.read_public_identity(arguments.identity_root)
        result = runtime_corpus.generate_runtime_corpus(
            output_dir=arguments.output, runs=arguments.runs,
            summary_artifact_type=arguments.summary_artifact_type,
            identity_root=arguments.identity_root,
            expected_identity=expected)
    except identity_binding.IdentityBindingError as error:
        payload = {"reason_code": error.reason_code, "message": str(error), "detail": {}}
        print(json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=1),
              file=sys.stderr)
        return EXIT_GENERATION_FAILED
    except runtime_corpus.RuntimeCorpusError as error:
        payload = {"reason_code": error.reason_code, "message": str(error),
                   "detail": error.detail}
        print(json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=1),
              file=sys.stderr)
        return EXIT_GENERATION_FAILED
    if arguments.json:
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=1))
    else:
        print("[corpus] %s manifest=%s validity=%d min remaining=%.0f s"
              % (result["corpus_dir"], result["manifest_sha256"][:12],
                 result["validity_minutes"], result["remaining_seconds"]))
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
