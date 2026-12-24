"""Check Git exclusions for local documentation and results."""

from pathlib import Path
import subprocess
import tempfile


REPO_ROOT = Path(__file__).resolve().parents[1]


def test_gitignore_excludes_top_level_materials_without_matching_nested_paths():
    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        (root / ".gitignore").write_text(gitignore, encoding="utf-8")
        ignored = ["docs/note.md", "docs/archive/README.md", "wiki/README.md",
                   "wiki/guide/setup.md", "results/capture.png"]
        kept = ["VDETER/docs/note.md", "VDETER/results/capture.png",
                "apps/wiki/guide.md", "tests/test_example.py"]
        paths = ignored + kept
        result = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "--stdin", "-z"],
            input=("\0".join(paths) + "\0").encode("utf-8"),
            capture_output=True, check=True,
        )
        assert result.stdout.decode("utf-8").split("\0") == ignored + [""]
