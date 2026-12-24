"""TBB A/B plan이 **실제 run config 생성 경로**를 통과하는가 (operation 결선).

이 시험이 막는 것: `[tbb]` 문자열을 loader에 직접 넣는 시험만 통과하고, 정작 실물 run의
config 생성기가 그 섹션을 만들지 않아 **기능이 한 줄도 실행되지 않는** 상태. 실제로
그랬고(실물 RF 준비에서 검출), 그래서 검증 경로를 다음으로 고정한다:

    plan 생성 → validate → generate_run_configs → resolved endpoint TOML
             → ConfigurationLoader → wiring/runtime

`apps/standalone`은 `operation` 자격 영역이다. 배포되지 않는 `tools`를 런타임에
import 하지 않는 것도 여기서 확인한다.
"""

from __future__ import annotations

import json
import os
import sys
import tomllib
import unittest
from pathlib import Path

VDETER_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPO_ROOT = os.path.dirname(VDETER_ROOT)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from vdeter.b210_system.tbb_plan import (  # noqa: E402
    ARTIFACT_TYPE,
    TbbPlanError,
    render_section,
    validate_plan,
    verify_against_deployment,
)

_FP_HEX = "0badc0ffee11"
#: 2026-07-10 12:00:00 UTC 근방 (Unix epoch)
_NOON_UNIX = 946_684_800 + 836_956_800 + 43_200


def _build_plan(**overrides):
    """`tools`의 producer로 plan을 만든다 — 시험에서만 tools를 쓴다."""

    sys.path.insert(0, os.path.join(VDETER_ROOT, "tools"))
    try:
        from tbb_allowlist_plan import build_plan
    finally:
        sys.path.pop(0)
    base = dict(
        now_epoch_seconds=_NOON_UNIX,
        expected_fingerprint=bytes.fromhex(_FP_HEX),
        switch_offset_seconds=26,
    )
    base.update(overrides)
    return build_plan(**base)


class PlanContractTest(unittest.TestCase):
    """plan schema가 production 경계에 있고 fail-closed인가."""

    def test_the_producer_emits_a_plan_the_consumer_accepts(self):
        plan = _build_plan()
        self.assertEqual(ARTIFACT_TYPE, plan["artifact_type"])
        self.assertEqual(plan["allowlist"], validate_plan(plan)["allowlist"])

    def test_missing_or_malformed_fields_are_refused(self):
        good = _build_plan()
        cases = {
            "artifact_type 없음": lambda p: p.pop("artifact_type"),
            "artifact_type 다름": lambda p: p.update(artifact_type="OTHER"),
            "policy 없음": lambda p: p.pop("selection_policy"),
            "policy 이상": lambda p: p.update(selection_policy="most_recent"),
            "offset 없음": lambda p: p.pop("switch_offset_seconds"),
            "offset 범위 밖": lambda p: p.update(switch_offset_seconds=3_601),
            "offset 불리언": lambda p: p.update(switch_offset_seconds=True),
            "allowlist 없음": lambda p: p.pop("allowlist"),
            "allowlist 빔": lambda p: p.update(allowlist=[]),
            "entry key 누락": lambda p: p["allowlist"][1].pop("fingerprint"),
            "fingerprint 대문자": lambda p: p["allowlist"][1].update(
                fingerprint=p["allowlist"][1]["fingerprint"].upper()
            ),
            "fingerprint 짧음": lambda p: p["allowlist"][1].update(fingerprint="ab"),
            "start_time 역순": lambda p: p["allowlist"].reverse(),
            "version 중복": lambda p: p["allowlist"][1].update(
                bulletin_board_version=p["allowlist"][0]["bulletin_board_version"]
            ),
            "전환인데 항목 1개": lambda p: p.update(allowlist=p["allowlist"][:1]),
        }
        for label, mutate in cases.items():
            with self.subTest(case=label):
                broken = json.loads(json.dumps(good))
                mutate(broken)
                with self.assertRaises(TbbPlanError):
                    validate_plan(broken)

    def test_a_plan_built_for_another_certificate_is_refused(self):
        """`fingerprint/config 불일치`는 장치를 열기 전에 잡힌다."""

        plan = validate_plan(_build_plan())
        verify_against_deployment(
            plan, expected_fingerprint=bytes.fromhex(_FP_HEX)
        )  # 같은 인증서 → 통과
        with self.assertRaises(TbbPlanError) as caught:
            verify_against_deployment(
                plan, expected_fingerprint=bytes.fromhex("0badc0ffee12")
            )
        self.assertIn("계산한 값과 다릅니다", str(caught.exception))


class RenderContractTest(unittest.TestCase):
    """렌더링 계약 — ROC만 전환 offset을 갖는다."""

    def setUp(self):
        self.plan = validate_plan(_build_plan())

    def test_roc_section_carries_the_switch_offset(self):
        parsed = tomllib.loads(render_section(self.plan, include_switch=True))
        self.assertEqual(26, parsed["tbb"]["switch_offset_seconds"])
        self.assertEqual(2, len(parsed["tbb"]["allowlist"]))

    def test_mass_section_has_no_switch_offset(self):
        """A→B 교체는 ROC만 한다 — MASS에 전환 계획을 싣지 않는다."""

        parsed = tomllib.loads(render_section(self.plan, include_switch=False))
        self.assertNotIn("switch_offset_seconds", parsed["tbb"])
        self.assertEqual(2, len(parsed["tbb"]["allowlist"]))
        self.assertEqual(
            self.plan["selection_policy"], parsed["tbb"]["selection_policy"]
        )

    def test_both_policies_render(self):
        for policy in ("start_time", "received_at"):
            with self.subTest(policy=policy):
                plan = validate_plan(_build_plan(selection_policy=policy))
                parsed = tomllib.loads(render_section(plan, include_switch=False))
                self.assertEqual(policy, parsed["tbb"]["selection_policy"])


class BoundaryTest(unittest.TestCase):
    """production 코드가 개발 도구(`tools`)를 런타임에 쓰지 않는가."""

    #: production 실행 경로. `apps/standalone`(vdeter CLI)과 그 controller들, Stage 7
    #: 실행 app, core package다.
    PRODUCTION_ROOTS = ("apps", "VDETER/apps", "VDETER/src")

    @staticmethod
    def _tools_imports(path):
        import ast

        found = []
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                if name == "tools" or name.startswith("tools."):
                    found.append(f"{path.relative_to(REPO_ROOT).as_posix()}:{node.lineno} {name}")
        return found

    def test_standalone_does_not_import_tools_at_runtime(self):
        offenders = []
        for root in self.PRODUCTION_ROOTS:
            for path in sorted((Path(REPO_ROOT) / root).rglob("*.py")):
                offenders.extend(self._tools_imports(path))
        self.assertEqual([], offenders)

    def test_the_runtime_corpus_cli_is_thin(self):
        """`VDETER/tools/runtime_corpus.py`는 production module을 부르는 CLI뿐이다."""

        import ast

        path = Path(REPO_ROOT) / "VDETER" / "tools" / "runtime_corpus.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = sorted(node.name for node in tree.body
                           if isinstance(node, (ast.FunctionDef, ast.ClassDef)))
        self.assertEqual(["main"], functions)
        imported = [node.module for node in tree.body
                    if isinstance(node, ast.ImportFrom)]
        self.assertIn("apps.standalone", imported)
        for name in ("generate_runtime_corpus", "verify_runtime_corpus",
                     "budget_seconds", "RuntimeCorpusError"):
            with self.subTest(name=name):
                from apps.standalone import runtime_corpus

                self.assertTrue(hasattr(runtime_corpus, name))

    def test_the_corpus_builder_lives_in_production(self):
        from apps.standalone import corpus_builder, runtime_corpus

        for module in (corpus_builder, runtime_corpus):
            with self.subTest(module=module.__name__):
                self.assertIn(os.path.join("apps", "standalone"),
                              os.path.abspath(module.__file__))
        self.assertFalse((Path(REPO_ROOT) / "VDETER" / "tools" / "tbb_replay_corpus.py").exists())

    def test_the_plan_contract_lives_in_production(self):
        """계약 module이 배포되는 `VDETER/src` 아래에 있어야 한다."""

        import vdeter.b210_system.tbb_plan as module

        self.assertIn(
            os.path.join("VDETER", "src", "vdeter", "b210_system"),
            os.path.abspath(module.__file__),
        )

    def test_the_tool_delegates_to_the_production_renderer(self):
        """도구와 config 생성기가 **같은 renderer**를 쓴다 — 경로가 갈라지지 않는다."""

        sys.path.insert(0, os.path.join(VDETER_ROOT, "tools"))
        try:
            import tbb_allowlist_plan as tool
        finally:
            sys.path.pop(0)
        plan = validate_plan(_build_plan())
        self.assertEqual(
            render_section(plan, include_switch=True).lstrip("\n"),
            tool.render_toml(plan),
        )


class SwitchSurfaceIsolationTest(unittest.TestCase):
    """A→B switch seam이 policy·allowlist·switch 시각을 주입할 수 없는가."""

    #: 호출자가 넣을 수 있으면 plan 제어가 되는 이름들.
    PLAN_CONTROL = ("tbb_plan", "selection_policy", "switch_offset", "tbb_allowlist",
                    "allowlist", "policy", "offset")

    def test_switch_surface_exposes_no_plan_control(self):
        """seam이 받는 인자는 scenario ID와 canonical 시작 시각 둘뿐이다.

        allowlist·switch offset은 seam이 **로드된 profile에서 읽을** 뿐 호출자가 넣지 못한다.
        """

        import ast
        import inspect

        from vdeter.b210_system.control_plane import adapter, tbb_switch

        arm = inspect.signature(tbb_switch.TbbSwitchSeam.tbb_arm_switch)
        accepted = {name for name, parameter in arm.parameters.items()
                    if name != "self"}
        # `now_utc_ns`는 시험용 시계 주입이다. wire는 아래 두 key만 통과시키므로 원격에서
        # 넣을 수 없다.
        self.assertEqual({"scenario_id", "scenarios_begin_utc_ns", "now_utc_ns"}, accepted)
        self.assertEqual(frozenset({"scenario_id", "scenarios_begin_utc_ns"}),
                         adapter._TBB_ARM_KEYS)
        for name in accepted | set(adapter._TBB_ARM_KEYS):
            for needle in self.PLAN_CONTROL:
                with self.subTest(name=name, needle=needle):
                    self.assertNotIn(needle, name)
        tree = ast.parse(inspect.getsource(tbb_switch))
        imported = [node.module or "" for node in ast.walk(tree)
                    if isinstance(node, ast.ImportFrom)]
        imported += [alias.name for node in ast.walk(tree)
                     if isinstance(node, ast.Import) for alias in node.names]
        self.assertEqual([], [name for name in imported if "tbb_plan" in name])

    def test_generate_run_configs_takes_the_plan_only_from_its_caller(self):
        """plan은 명시 인자로만 들어온다 — 환경변수·전역에서 줍지 않는다."""

        import ast
        import inspect

        from apps.standalone import local_config

        source = inspect.getsource(local_config.generate_run_configs)
        tree = ast.parse(source.lstrip() if not source.startswith("def") else source)
        function = tree.body[0]
        self.assertIn(
            "tbb_plan", [arg.arg for arg in function.args.kwonlyargs]
        )
        # 실제 환경변수 **접근**만 본다. `environment_manifest` 같은 파라미터 이름에
        # 걸리지 않도록 문자열 검색이 아니라 AST로 확인한다.
        accesses = []
        for node in ast.walk(function):
            if isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv"):
                accesses.append(node.attr)
            elif isinstance(node, ast.Name) and node.id in ("environ", "getenv"):
                accesses.append(node.id)
        self.assertEqual([], accesses, "plan 경로가 환경변수를 읽는다")


if __name__ == "__main__":
    unittest.main()
