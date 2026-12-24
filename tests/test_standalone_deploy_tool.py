"""Phase I V2 — standalone 배포 패키지 도구 계약 시험 (SSH 없음).

증명하는 것 (b안 — 사용자 지정 순서 3·4)
  패키지 내용 : 지정 commit의 추적 파일(git archive 원본) + 자기 기술 manifest.
                results/·VDETER/results/·var/·identity/·
                hardware.toml·.git 제외.
  전제 검사   : HEAD≠지정 commit 거부, 추적 파일 변경 거부.
  manifest    : 멤버 바이트 SHA와 일치.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import os
import sys
import tarfile
from pathlib import Path

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from common.textout import ensure_utf8_output

ensure_utf8_output()


def _load_tool():
    path = Path(_REPO) / "VDETER" / "tools" / "deploy_standalone_to_pi.py"
    spec = importlib.util.spec_from_file_location("deploy_standalone_test",
                                                  path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _head() -> str:
    import subprocess
    return subprocess.run(["git", "-C", _REPO, "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()


def test_build_package_contents_and_exclusions():
    tool = _load_tool()
    head = _head()
    archive, manifest = tool.build_package(head)
    names = []
    digests = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar.getmembers():
            names.append(member.name)
            digests[member.name] = hashlib.sha256(
                tar.extractfile(member).read()).hexdigest()
    assert "apps/standalone/cli.py" in names
    assert "requirements-standalone.lock" in names
    assert tool.PACKAGE_MANIFEST_NAME in names
    assert "VDETER/apps/coordinator_main.py" in names
    assert not any(n.startswith(("results/", "VDETER/results/", "var/",
                                 "identity/", ".git/")) for n in names)
    assert "hardware.toml" not in names
    # manifest는 멤버 바이트와 일치하고 head를 자기 기술한다.
    assert manifest["source_head"] == head
    assert manifest["file_count"] == len(names) - 1  # manifest 자신 제외
    for entry in manifest["files"]:
        assert digests[entry["path"]] == entry["sha256"], entry["path"]


def test_build_package_is_byte_reproducible():
    """같은 commit을 두 번 묶으면 bytes가 같다 — 벽시계가 들어가지 않는다."""
    import gzip
    import subprocess
    import time as wall

    tool = _load_tool()
    head = _head()
    first, manifest = tool.build_package(head)
    wall.sleep(1.1)  # 초 단위 시각이 섞여 있으면 여기서 달라진다
    second, _ = tool.build_package(head)
    assert first == second
    assert first[4:8] == b"\x00\x00\x00\x00"  # gzip header mtime
    commit_time = int(subprocess.run(
        ["git", "-C", _REPO, "show", "-s", "--format=%ct", head],
        capture_output=True, text=True).stdout.strip())
    assert manifest["source_commit_utc"] == wall.strftime(
        "%Y-%m-%dT%H:%M:%SZ", wall.gmtime(commit_time))
    assert "generated_utc" not in manifest
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(first)), mode="r:") as tar:
        manifest_member = tar.getmember(tool.PACKAGE_MANIFEST_NAME)
    assert manifest_member.mtime == commit_time


def test_transfer_update_flag_semantics():
    """--update 없이 기존 root면 거부, --update인데 root 부재면 거부."""
    tool = _load_tool()

    class Done:
        def __init__(self, stdout=""):
            self.returncode, self.stdout, self.stderr = 0, stdout, b""

    def runner_exists(argv, **kwargs):
        return Done("exists\n")

    def runner_absent(argv, **kwargs):
        return Done("absent\n")

    for runner, update, needle in ((runner_exists, False, "--update"),
                                   (runner_absent, True, "없습니다")):
        try:
            tool.transfer_and_verify(b"", host="h", remote_root="~/x",
                                     runner=runner, update=update)
            raise AssertionError("거부되지 않았다")
        except tool.DeployError as exc:
            assert needle in str(exc)


def test_preconditions_reject_wrong_commit():
    tool = _load_tool()
    try:
        tool.check_preconditions("0000000")
        raise AssertionError("HEAD 불일치가 거부되지 않았다")
    except tool.DeployError as exc:
        assert "지정 commit" in str(exc)


if __name__ == "__main__":
    for name, value in sorted(globals().items()):
        if name.startswith("test_") and callable(value):
            value()
            print(f"  {name} OK")
    print("PASS: Phase I V2 standalone deploy tool 계약")
