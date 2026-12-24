"""참고용 provenance (clone-bootstrap v2, informational only).

대상 기계의 setup·qualify·run·results는 **Git을 실행하지도, `.git` 파일을 읽지도
않는다**. Git 정보(commit·branch·dirty)는 실행 환경에서 관측 자체를 하지 않으며
provenance의 `git` 항목은 항상 ``None``으로 고정된다(검토 반영 —
"Git 정보 관측도 실행환경에서 제거"의 엄격 적용).

이 모듈이 제공하는 값은 전부 *참고 기록*이며 qualification 유효성 판정이나 실행
차단에 쓰이지 않는다.
"""

from __future__ import annotations

PROVENANCE_NOTE = ("informational only — not used for qualification validity "
                   "or execution gating; git is neither executed nor observed "
                   "on the target machine (git=null by design)")


def build_provenance(root=None) -> dict:
    """reference·git_state에 담는 참고 provenance 묶음.

    `root`는 호환용 인자이며 읽지 않는다 — 실행 환경에서 `.git`·binding 등
    Git 유래 정보를 관측하지 않는다."""
    return {
        "note": PROVENANCE_NOTE,
        "git": None,
        "legacy_binding": None,
    }
