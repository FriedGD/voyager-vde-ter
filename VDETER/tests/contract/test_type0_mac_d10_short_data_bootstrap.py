"""launcher D-10 short-data compatibility bootstrap 반례시험.

production launcher(`VDETER/apps/endpoint_launcher.py`)는 helper
(`vdeter.b210_system.short_data_promotion.wrap_short_data_submission`)를 설치한다.
이 파일은 그 helper의 계약만 고정한다. RF-off straight-line harness는 이 helper를
설치하지 않으며(§13.1 `STRAIGHT_LINE_HARNESS_LIMITATION`), 정상 SC-VDE-005/006
application 전달은 정식 acceptance의 첫 baseline run이 검증한다.

이 파일이 고정하는 것:

- production launcher와 기존 RF-off session이 같은 helper를 쓴다
- Link 11이 실을 수 없는 Short Data 후보만 Data Session으로 승격된다
- 기존 641 B 승격 상한과 idempotent guard가 그대로다
- SC-VDE-005의 실제 39 B route command(presentation 42 B)가 그 경로로 완주하고,
  방출 문자열이 실장비 ROC launcher log와 **같은 문장**이다
- wrapper가 없으면 Link 11 size failure가 그대로 재현된다 (부정 대조)
- SC-VDE-006의 작은 transfer들은 승격되지 않고 Short Data/RAC 경로를 그대로 탄다
- `supported_link_ids`는 실배포와 같은 `[11, 17, 19]` 그대로다
"""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vdeter.b210_system import short_data_promotion  # noqa: E402
from vdeter.common.contracts.link import (  # noqa: E402
    LinkTransferProfileRequirement,
)
from vdeter.common.identifiers import LinkId  # noqa: E402
from vdeter.mac.coordinator import MacCoordinator  # noqa: E402

#: 실장비 run `case-62`의
#: `logs/ROC.launcher.log:49`. 같은 39 B route command에서 나온 원문이다.
_REAL_HARDWARE_LOG_LINE = (
    "[launcher] short->session 승격 (link11 미적합, size=42)")

#: SC-VDE-005 route command의 실제 크기 (app 39 B -> presentation 42 B).
_ROUTE_COMMAND_PRESENTATION = 42


def _requirement(presentation_size: int, *, link11_eligible: bool,
                 with_link11: bool = True):
    """wrapper가 읽는 필드만 실제 DTO로 채운 분석 결과."""

    profiles = []
    if with_link11:
        profiles.append(LinkTransferProfileRequirement(
            link_id=LinkId(11), short_data_eligible=link11_eligible,
            data_session_fragment_count=2, minimum_tdma_frame_count=1))
    profiles.append(LinkTransferProfileRequirement(
        link_id=LinkId(19), short_data_eligible=True,
        data_session_fragment_count=1, minimum_tdma_frame_count=1))

    class _Requirement:
        pass

    requirement = _Requirement()
    requirement.profiles = tuple(profiles)
    requirement.presentation_size = presentation_size
    return requirement


class _FakeCoordinator:
    """`_submit_short_data`/`_submit_data_session` 두 갈래만 기록한다."""

    def __init__(self):
        self.calls = []

    def _submit_data_session(self, state, requirement, causation_event_id):
        self.calls.append("DATA_SESSION")
        return "DATA_SESSION"


def _original(self_c, state, requirement, causation_event_id):
    self_c.calls.append("SHORT_DATA")
    return "SHORT_DATA"


def _route(presentation_size, *, link11_eligible, with_link11=True):
    """wrapper 한 번 호출. (선택 결과, stderr 원문)을 돌려준다."""

    wrapped = short_data_promotion.wrap_short_data_submission(_original)
    coordinator = _FakeCoordinator()
    captured = io.StringIO()
    with contextlib.redirect_stderr(captured):
        outcome = wrapped(coordinator, object(),
                          _requirement(presentation_size,
                                       link11_eligible=link11_eligible,
                                       with_link11=with_link11),
                          "cause")
    return outcome, captured.getvalue()


class WrapperContractTest(unittest.TestCase):
    """기존 helper의 규칙 자체를 고정한다. 새 정책을 만들지 않는다."""

    def test_the_existing_promotion_ceiling_is_641_presentation_bytes(self):
        self.assertEqual(3 * 215 - 4,
                         short_data_promotion.PROMOTION_PRESENTATION_LIMIT)
        self.assertEqual(641, short_data_promotion.PROMOTION_PRESENTATION_LIMIT)

    def test_wrapping_is_idempotent(self):
        once = short_data_promotion.wrap_short_data_submission(_original)
        twice = short_data_promotion.wrap_short_data_submission(once)
        self.assertIs(once, twice)
        self.assertTrue(getattr(once, "_d10_promotion", False))

    def test_importing_the_module_does_not_patch_the_coordinator(self):
        """import만으로 process-global patch가 일어나지 않는다."""

        code = "\n".join((
            "import sys",
            "sys.path[:0] = %r" % ([str(_REPO_ROOT), str(_VDETER_ROOT),
                                    str(_VDETER_ROOT / "src")],),
            "from vdeter.b210_system import short_data_promotion",
            "from vdeter.mac.coordinator import MacCoordinator",
            "print(getattr(MacCoordinator._submit_short_data,"
            " '_d10_promotion', False))",
        ))
        done = subprocess.run([sys.executable, "-c", code],
                              capture_output=True, text=True, timeout=180)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("False", done.stdout.strip(), done.stdout)

    def test_a_link11_capable_short_data_is_not_promoted(self):
        """Link 11에 실제로 들어가는 작은 단문은 기존 경로 그대로다."""

        outcome, err = _route(6, link11_eligible=True)
        self.assertEqual("SHORT_DATA", outcome)
        self.assertEqual("", err)

    def test_a_link11_incapable_short_data_is_promoted(self):
        outcome, err = _route(_ROUTE_COMMAND_PRESENTATION,
                              link11_eligible=False)
        self.assertEqual("DATA_SESSION", outcome)
        self.assertIn(_REAL_HARDWARE_LOG_LINE, err)

    def test_the_promotion_boundary_is_inclusive_at_641(self):
        outcome, _err = _route(641, link11_eligible=False)
        self.assertEqual("DATA_SESSION", outcome)

    def test_above_the_ceiling_is_left_to_the_frozen_path(self):
        outcome, err = _route(642, link11_eligible=False)
        self.assertEqual("SHORT_DATA", outcome)
        self.assertIn("승격 거부", err)

    def test_a_missing_link11_profile_is_treated_as_incapable(self):
        outcome, _err = _route(_ROUTE_COMMAND_PRESENTATION,
                               link11_eligible=False, with_link11=False)
        self.assertEqual("DATA_SESSION", outcome)


class ProductionInstallSitesTest(unittest.TestCase):
    """같은 helper를 쓰는 기존 production 설치 지점이 그대로인지 본다."""

    def test_the_launcher_installs_the_same_helper(self):
        text = (_VDETER_ROOT / "apps" / "endpoint_launcher.py").read_text(
            encoding="utf-8")
        self.assertIn(
            "from vdeter.b210_system.short_data_promotion import "
            "wrap_short_data_submission", text)
        self.assertIn(
            "_MC._submit_short_data = wrap_short_data_submission("
            "_MC._submit_short_data)", text)

class DeploymentParityTest(unittest.TestCase):
    """`supported_link_ids`는 실배포와 같은 `[11, 17, 19]` 그대로다."""

    def test_the_wideband_fixture_keeps_the_deployment_link_set(self):
        for name in ("wideband_software_ship.toml",
                     "wideband_software_control.toml"):
            text = (_VDETER_ROOT / "configs" / name).read_text(
                encoding="utf-8")
            self.assertIn("supported_link_ids = [11, 17, 19]", text, name)

    def test_the_b210_deployment_declares_the_same_link_set(self):
        for name in ("mass-a.toml", "mass-b.toml", "roc.toml"):
            text = (_VDETER_ROOT / "configs" / "b210_system" / "endpoints"
                    / name).read_text(encoding="utf-8")
            self.assertIn("supported_link_ids = [11, 17, 19]", text, name)

    def test_the_b210_resolver_still_requires_that_set(self):
        text = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                / "configuration.py").read_text(encoding="utf-8")
        self.assertIn("if supported != {11, 17, 19}:", text)


class _WidebandPathTest(unittest.TestCase):
    """실제 wideband group에서 실제 payload를 흘려보낸다."""

    @classmethod
    def setUpClass(cls):
        cls._saved = MacCoordinator._submit_short_data

    @classmethod
    def tearDownClass(cls):
        MacCoordinator._submit_short_data = cls._saved

    def setUp(self):
        MacCoordinator._submit_short_data = type(self)._saved

    @staticmethod
    def _route_command_payload() -> bytes:
        from ROC import RocAgent
        from apps.console_transport import strip_envelope
        from common import config
        from common.messages import route_instruction as route

        waypoints = [
            route.waypoint_from_degrees(
                129.076, 35.102, turn_radius_nm=0.5, planned_sog_knots=12.5,
                leg_geometry=route.LEG_GEOMETRY_LEXODROME),
            route.waypoint_from_degrees(
                129.333, 35.208, turn_radius_nm=1.2, planned_sog_knots=8.0,
                leg_geometry=route.LEG_GEOMETRY_ORTHODROME),
            route.waypoint_from_degrees(129.500, 35.300),
        ]
        command = RocAgent().issue_route(
            config.MASS_MMSI, waypoints, now=0.0,
            route_type=route.ROUTE_TYPE_MANDATORY)
        payload, _mid = strip_envelope(command.payload)
        return payload

    def _run_transfer(self, payload: bytes, payload_format: str):
        """ROC -> MASS-A 한 건. (analysis, terminal, stderr)를 돌려준다."""

        from tests.support.stage4 import MASS_A_STATION_ID, ROC_STATION_ID
        from tests.support.stage5 import (
            drive_stage5_group, start_stage5_group,
        )
        from tests.support.type0_endpoint_child import _enable_mass_b_upper_tx
        from tests.support.wideband import build_wideband_software_group
        from vdeter.common.addressing import Addressed
        from vdeter.common.contracts.service import (
            SubmitTransferRequest, TransferState, TransferStatusRequest,
        )
        from vdeter.common.identifiers import PayloadFormat
        from vdeter.link import transfer as link_transfer

        seen: dict = {}
        original_analyze = link_transfer.LinkTransferManager.analyze_transfer

        def _analyze(self_l, request):
            result = original_analyze(self_l, request)
            if result.is_ok and not seen:
                seen["presentation_size"] = len(request.presentation_data)
                seen["candidate"] = result.value.candidate
                seen["eligible"] = {
                    item.link_id.value: item.short_data_eligible
                    for item in result.value.profiles}
            return result

        link_transfer.LinkTransferManager.analyze_transfer = _analyze
        captured = io.StringIO()
        terminal = None
        try:
            clock, group = build_wideband_software_group(
                with_type0=False, peer_links=True,
                configuration_mutator=_enable_mass_b_upper_tx)
            try:
                with contextlib.redirect_stderr(captured):
                    start_stage5_group(clock, group, acquisition_steps=80)
                    roc = group.by_station()[ROC_STATION_ID.value]
                    accepted = roc.submit(SubmitTransferRequest(
                        destination=Addressed(MASS_A_STATION_ID),
                        payload_format=PayloadFormat(payload_format),
                        payload=payload, ack_required=True))
                    self.assertTrue(accepted.is_ok,
                                    getattr(accepted, "error", None))
                    transfer_id = accepted.value.transfer_id
                    for _step in range(900):
                        drive_stage5_group(clock, group, 1)
                        status = roc.status(
                            TransferStatusRequest(transfer_id=transfer_id))
                        state = status.value.state if status.is_ok else None
                        if state in (TransferState.COMPLETED,
                                     TransferState.FAILED,
                                     TransferState.CANCELLED):
                            terminal = state
                            break
            finally:
                group.stop()
        finally:
            link_transfer.LinkTransferManager.analyze_transfer = (
                original_analyze)
        return seen, terminal, captured.getvalue()


class RouteCommandPathTest(_WidebandPathTest):

    def test_without_the_bootstrap_the_link11_size_failure_reproduces(self):
        """부정 대조 — wrapper가 없으면 지금의 실패가 그대로 난다."""

        from vdeter.common.contracts.service import TransferState

        analysis, terminal, err = self._run_transfer(
            self._route_command_payload(), "sc_vde.route_control.command")
        self.assertEqual(_ROUTE_COMMAND_PRESENTATION,
                         analysis["presentation_size"])
        self.assertFalse(analysis["eligible"][11])
        self.assertTrue(analysis["eligible"][19])
        self.assertIs(TransferState.FAILED, terminal)
        self.assertNotIn("short->session", err)

    def test_with_the_bootstrap_the_real_005_payload_completes(self):
        """실제 39 B route command가 승격되어 완주한다."""

        from vdeter.common.contracts.service import TransferState

        MacCoordinator._submit_short_data = (
            short_data_promotion.wrap_short_data_submission(
                MacCoordinator._submit_short_data))
        analysis, terminal, err = self._run_transfer(
            self._route_command_payload(), "sc_vde.route_control.command")
        self.assertEqual(_ROUTE_COMMAND_PRESENTATION,
                         analysis["presentation_size"])
        # 분석은 여전히 Short Data 후보를 낸다 — frozen 선택 규칙은 그대로다.
        self.assertEqual("SHORT_DATA", analysis["candidate"].name)
        self.assertFalse(analysis["eligible"][11])
        self.assertIs(TransferState.COMPLETED, terminal)
        # 실장비 log와 같은 문장이 같은 자리에서 나온다.
        self.assertIn(_REAL_HARDWARE_LOG_LINE, err)


class SteeringTransferPathTest(_WidebandPathTest):
    """SC-VDE-006의 작은 transfer는 승격 대상이 아니다."""

    #: 실장비 `sc-vde-006.json`의 app payload 크기.
    REAL_006_PAYLOAD_SIZES = (29, 3, 10)

    def test_the_006_transfer_sizes_stay_on_the_short_data_path(self):
        from vdeter.common.contracts.service import TransferState

        MacCoordinator._submit_short_data = (
            short_data_promotion.wrap_short_data_submission(
                MacCoordinator._submit_short_data))
        for size in self.REAL_006_PAYLOAD_SIZES:
            with self.subTest(payload_bytes=size):
                analysis, terminal, err = self._run_transfer(
                    b"x" * size, "test.stage0.opaque")
                self.assertTrue(analysis["eligible"][11],
                                analysis["presentation_size"])
                self.assertIs(TransferState.COMPLETED, terminal)
                self.assertNotIn("short->session", err)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
