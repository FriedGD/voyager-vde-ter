"""TBB replay 시험용 runtime corpus를 run root에 배치한다.

production은 TBB replay 실행 직전에 `<run-root>/generated-corpus/`에 corpus를 새로
만들고 launcher·controller·verifier가 거기서 읽는다. 시험도 **같은 자리, 같은 flat
배치**에서 읽어야 production이 실제로 여는 경로를 시험한다.

시험은 승인 signer 개인키를 읽을 수 없으므로 새로 서명하지 않는다. 대신 승인 identity로
서명돼 있고 software group이 신뢰하는 archive corpus(`CORPUS_DIR_RELPATH`)의 fragment
bytes를 그대로 옮기고, manifest의 fragment `relpath`만 flat 이름으로 바꾼다. 서명은
fragment bytes에 걸려 있으므로 relpath 변경은 서명·sequence digest를 건드리지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]


def stage_archived_corpus(run_root) -> tuple[str, dict]:
    """archive corpus를 `<run_root>/generated-corpus/`에 flat으로 배치한다.

    반환은 배치한 manifest bytes의 SHA-256과 검증된 manifest다. 호출자는 이 digest로
    resolved config를 결속한다 — archive manifest의 digest가 아니다.
    """

    from vdeter.b210_system.scenarios import tbb_replay_profile as profile

    source_dir = _VDETER_ROOT / profile.CORPUS_DIR_RELPATH
    manifest = json.loads(
        (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_text("utf-8"))
    target = Path(run_root) / profile.RUNTIME_CORPUS_DIRNAME
    target.mkdir(parents=True, exist_ok=False)
    for entry in manifest["corpora"]:
        for fragment in entry["fragments"]:
            name = Path(fragment["relpath"]).name
            shutil.copyfile(source_dir / name, target / name)
            fragment["relpath"] = name
    raw = (json.dumps(manifest, indent=1, ensure_ascii=False, sort_keys=True)
           + "\n").encode("utf-8")
    (target / "manifest.json").write_bytes(raw)
    return (hashlib.sha256(raw).hexdigest(),
            profile.validate_corpus_manifest(json.loads(raw.decode("utf-8"))))
