"""Functional file names resolve without rewriting historical evidence."""

import ast
import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile
from unittest.mock import patch

import pytest


ROOT = Path(__file__).resolve().parents[1]
VDETER = ROOT / "VDETER"
CURRENT_RUNTIME = "src/vdeter/runtime/service_runtime.py"
HISTORICAL_RUNTIME = "src/vdeter/runtime/stage5.py"


def _load_tool(name):
    spec = importlib.util.spec_from_file_location(
        "naming_test_" + name, VDETER / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_modules_and_configs_have_functional_file_names():
    paths = [*list((VDETER / "src").rglob("*.py")),
             *list((VDETER / "configs").rglob("*.toml")),
             *list((VDETER / "configs").rglob("*.json")),
             *list((VDETER / "apps").glob("*.py")),
             *list((VDETER / "tools").glob("*.py"))]
    paths = [p for p in paths if "__pycache__" not in p.parts]
    assert not [str(p.relative_to(ROOT)) for p in paths
                if re.search(r"stage\d", p.name, re.IGNORECASE)]


def test_service_runtime_is_the_b210_endpoint_dependency():
    from vdeter.runtime.service_runtime import Stage5Endpoint, Stage5Support
    from vdeter.b210_system import endpoint, support
    assert endpoint.Stage5Endpoint is Stage5Endpoint
    assert support.Stage5Support is Stage5Support
    assert not (VDETER / HISTORICAL_RUNTIME).exists()


def test_runtime_relative_imports_do_not_use_the_removed_module():
    for path in (VDETER / "src/vdeter/runtime").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        assert not [node for node in ast.walk(tree)
                    if isinstance(node, ast.ImportFrom) and node.module == "stage5"], path


@pytest.mark.parametrize("historical,changed", [(True, False), (False, False), (True, True)])
def test_frozen_audit_uses_exact_reference_blob_after_rename(historical, changed):
    tool = _load_tool("b210_frozen_hash_audit")
    base_rel = HISTORICAL_RUNTIME if historical else CURRENT_RUNTIME
    base_data = b"immutable historical source\n"
    calls = []

    def git(root, *args):
        calls.append(args)
        if args == ("rev-parse", "--show-prefix"):
            return b"VDETER/\n"
        if args == ("rev-parse", "HEAD"):
            return b"a" * 40 + b"\n"
        if args == ("status", "--porcelain"):
            return b""
        if len(args) == 2 and args[0] == "hash-object" and Path(args[1]) == Path(root) / CURRENT_RUNTIME:
            return b"current-blob\n"
        if args == ("rev-parse", "approved:VDETER/" + base_rel):
            return b"base-blob\n"
        if args == ("cat-file", "blob", "base-blob"):
            return base_data
        raise subprocess.CalledProcessError(128, args)

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        current = root / CURRENT_RUNTIME
        current.parent.mkdir(parents=True)
        current.write_bytes(base_data + (b"real change\n" if changed else b""))
        with patch.object(tool, "FROZEN_FILES", (CURRENT_RUNTIME,)), patch.object(tool, "_git", git):
            result = tool.audit(str(root), "approved")
    assert result["all_unchanged"] is (not changed)
    assert result["files"][0]["file"] == CURRENT_RUNTIME
    assert result["files"][0]["base_file"] == base_rel
    assert ("cat-file", "blob", "base-blob") in calls
    if not historical:
        assert ("rev-parse", "approved:VDETER/" + HISTORICAL_RUNTIME) not in calls


def test_frozen_audit_does_not_fallback_for_unknown_missing_paths():
    tool = _load_tool("b210_frozen_hash_audit")

    def git(root, *args):
        if args == ("rev-parse", "--show-prefix"):
            return b"VDETER/\n"
        raise subprocess.CalledProcessError(128, args)

    with patch.object(tool, "FROZEN_FILES", ("src/missing.py",)), patch.object(tool, "_git", git):
        with pytest.raises(subprocess.CalledProcessError):
            tool.audit("unused", "approved")
