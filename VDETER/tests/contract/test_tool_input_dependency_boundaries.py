"""Development tools must not select historical or external inputs implicitly."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path


VDETER_ROOT = Path(__file__).resolve().parents[2]
PHY11_GENERATOR = VDETER_ROOT / "tools" / "generate_phy11_vectors.py"
PHY11_FIXTURE = (
    VDETER_ROOT
    / "tests"
    / "vectors"
    / "phy"
    / "link11"
    / "official_constants_v1.json"
)


def _load_phy11_generator():
    spec = importlib.util.spec_from_file_location(
        "generate_phy11_vectors_dependency_test", PHY11_GENERATOR
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_phy11_profile_comes_from_tracked_machine_readable_fixture():
    module = _load_phy11_generator()
    expected = json.loads(PHY11_FIXTURE.read_text(encoding="utf-8"))["profile"]

    actual = module.baseline_profile(VDETER_ROOT)

    assert actual == expected
    assert module.registry_fingerprint(actual)[0] == module.REGISTRY_FINGERPRINT


def test_phy11_generator_has_no_repository_external_markdown_dependency():
    source = PHY11_GENERATOR.read_text(encoding="utf-8")

    assert "stage2_phy_link11_baseline.md" not in source
    assert "project_root" not in source
    assert "script.parents[3]" not in source
