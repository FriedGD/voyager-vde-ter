"""정체 진단 관측 계약시험 — snapshot 관측 field와 MAC 오류 transfer 결속.

실물 run `case-65`에서 표적 ACK가 오류 없이
328.6초 QUEUED에 머물렀다. 추적한 코드 경로는 (a) 즉시 거부이거나 (b) 수 frame 내
slot 예약이라 그 관측과 맞지 않았고, 원인은 미확정으로 남았다. 원인을 가르려면 다음
두 가지가 필요하다.

- 표적 제출 직후 MAC이 **계획을 했는지**(tx intent 존재) 아니면 **대기열/미실행**인지
- 거부가 났다면 그 원문이 **어느 전송의 것인지**

이 시험은 그 관측 수단만 고정한다. 판정 기준·실행 순서·수용 기준은 바꾸지 않는다.
관측 field는 기록 전용이며 quiescence gate로 쓰지 않는다.

닫는 반례:

- 관측 field가 없거나 형이 다르면 거부
- target을 주지 않으면 target field가 전부 None
- 모르는 target ID는 오류가 아니라 None
- 잘못된 target ID는 fail-closed
- 관측 field 없는 기존 응답도 그대로 통과 (하위호환)
- 006 ACK의 `ack_required=False`가 MAC 계약까지 유지되고 placement가 RAC/LOWER
- RAC·예산 거부 원문이 **정확한 transfer_id**로 결속되고 code/category/details 불변
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vdeter.b210_system.control_plane import scenario_type0 as seam  # noqa: E402

#: 관측 count field (있으면 음이 아닌 정수).
_COUNTS = ("nonterminal_local_transfer_count",
           "nonterminal_local_data_session_count",
           "local_fifo_depth", "pending_tx_intent_count")
#: target 질의에서만 값이 생기는 field.
_TARGET_FIELDS = ("target_transfer_id", "pending_tx_intent_for_target",
                  "target_transfer_phase", "target_transfer_public_state",
                  "target_tx_intent_transmit_at_utc_ns")


class SnapshotRequestContractTest(unittest.TestCase):
    """요청에 선택적 target을 실을 수 있고 잘못된 값은 fail-closed다."""

    #: `SESSION_BINDING_FIELDS`가 요구하는 결속을 그대로 채운다.
    SESSION = {
        "scenario_id": "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
        "scenario_family_id": "SC-VDE-006-TYPE0-MAC",
        "run_id": "type0-run-obs-1",
        "controller_instance_id": "controller-1",
        "endpoint_instance_id": "mass-a-instance",
        "session_generation": 1,
        "resolved_config_sha256": "11" * 32,
        "resolved_config_set_sha256": "22" * 32,
        "tbb_manifest_sha256": "aa" * 32,
    }

    def session(self):
        return dict(self.SESSION)

    def test_without_target_the_request_is_unchanged(self):
        body = seam.build_snapshot_request(self.session(), endpoint_id="MASS-A",
                                           query_id="q1")
        self.assertNotIn("target_transfer_id", body)
        self.assertEqual(seam.SNAPSHOT, body["command"])

    def test_target_is_carried_verbatim(self):
        body = seam.build_snapshot_request(self.session(), endpoint_id="MASS-A",
                                           query_id="q1",
                                           target_transfer_id="tid-1")
        self.assertEqual("tid-1", body["target_transfer_id"])

    def test_a_malformed_target_is_refused(self):
        for bad in ("", 7, True, object()):
            with self.subTest(target=repr(bad)):
                with self.assertRaises(seam.ScenarioType0Error) as caught:
                    seam.build_snapshot_request(
                        self.session(), endpoint_id="MASS-A", query_id="q1",
                        target_transfer_id=bad)
                self.assertEqual("SNAPSHOT_TARGET_INVALID",
                                 caught.exception.reason_code)


class SnapshotObservationValidationTest(unittest.TestCase):
    """응답 검증은 관측 field를 **선택**으로 보고, 실렸으면 형을 고정한다.

    기존 계약시험(`test_type0_mac_command_seam.py`)이 쓰는 것과 같은 응답 조립을
    써서 실제 `validate_snapshot`을 통과시킨 뒤 관측 field 하나만 손상시킨다.
    """

    def response(self, **observation):
        from tests.contract.test_type0_mac_command_seam import (
            _FAMILY,
            _GENERATION,
            _INSTANCE,
            _RUN,
            _SCENARIO,
            _snapshot_payload,
        )

        body = {
            "schema": seam.RESPONSE_SCHEMA,
            "profile_id": seam.PROFILE_ID,
            "scenario_id": _SCENARIO,
            "scenario_family_id": _FAMILY,
            "run_id": _RUN,
            "endpoint_instance_id": _INSTANCE["MASS-A"],
            "session_generation": _GENERATION,
            "endpoint_id": "MASS-A",
            "command": seam.SNAPSHOT,
            "call_outcome": "OK",
            "reason_code": None,
            "query_id": "q1",
            "observation_seq": 1,
        }
        body.update(_snapshot_payload(observed_at_monotonic_ns=500))
        body.update(observation)
        return body

    def validate(self, body):
        return seam.validate_snapshot(
            body, endpoint_id="MASS-A", query_id="q1",
            request_sent_monotonic_ns=0, response_received_monotonic_ns=1000)

    def test_a_response_without_observation_fields_still_validates(self):
        """하위호환 — 관측 field가 없어도 기존 소비자는 그대로 통과한다."""

        validated = self.validate(self.response())
        self.assertEqual(1, validated["observation_seq"])

    def test_well_formed_observation_fields_validate(self):
        payload = {name: 0 for name in _COUNTS}
        payload["outstanding_request_present"] = False
        payload.update({name: None for name in _TARGET_FIELDS})
        validated = self.validate(self.response(**payload))
        self.assertEqual(0, validated["local_fifo_depth"])

    def test_a_malformed_count_is_refused(self):
        for bad in (-1, "3", True, 1.5):
            with self.subTest(value=repr(bad)):
                with self.assertRaises(seam.ScenarioType0Error) as caught:
                    self.validate(self.response(local_fifo_depth=bad))
                self.assertEqual("SNAPSHOT_OBSERVATION_INVALID",
                                 caught.exception.reason_code)

    def test_a_malformed_presence_flag_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            self.validate(self.response(outstanding_request_present="yes"))
        self.assertEqual("SNAPSHOT_OBSERVATION_INVALID",
                         caught.exception.reason_code)

    def test_a_malformed_target_string_field_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            self.validate(self.response(target_transfer_phase=7))
        self.assertEqual("SNAPSHOT_OBSERVATION_INVALID",
                         caught.exception.reason_code)

    def test_a_malformed_intent_time_is_refused(self):
        with self.assertRaises(seam.ScenarioType0Error) as caught:
            self.validate(
                self.response(target_tx_intent_transmit_at_utc_ns="soon"))
        self.assertEqual("SNAPSHOT_OBSERVATION_INVALID",
                         caught.exception.reason_code)

    def test_observation_names_are_declared_in_the_contract(self):
        for name in _COUNTS:
            self.assertIn(name, seam._SNAPSHOT_OBSERVATION_COUNTS)

    def test_observation_fields_are_not_required(self):
        """기존 소비자 하위호환 — 필수 목록에 들어가면 안 된다."""

        for name in _COUNTS + _TARGET_FIELDS + ("outstanding_request_present",):
            self.assertNotIn(name, seam._SNAPSHOT_FIELDS)


class AckRequiredDeliveryRegressionTest(unittest.TestCase):
    """006 ACK 경로의 `ack_required=False`가 MAC 계약까지 유지된다."""

    def test_the_006_ack_call_site_uses_ack_required_false(self):
        source = (_REPO_ROOT / "apps"
                  / "mass_roc_workload_controller.py").read_text(
                      encoding="utf-8")
        marker = ('payload_format=bridge.PAYLOAD_FORMAT_ROUTE_CONTROL_ACK,\n'
                  '                app_payload=app_ack, ack_required=False,')
        self.assertIn(marker, source)

    def test_message_type_93_is_selected_for_no_ack(self):
        from vdeter.link import transfer as link_transfer

        source = Path(link_transfer.__file__).read_text(encoding="utf-8")
        self.assertIn("message_type = 92 if request.ack_required else 93",
                      source)

    def test_link_11_declares_capacity_for_type_93(self):
        from vdeter.profiles.link_phy import operational_link_entries

        entry = next(item for item in operational_link_entries()
                     if item.link_id.value == 11)
        capacities = dict(entry.message_payload_capacities)
        self.assertIn(93, capacities)
        self.assertGreaterEqual(capacities[93], 38)

    def test_mass_to_roc_short_data_is_rac_on_lower_for_both_ack_modes(self):
        from vdeter.common.addressing import (
            Addressed,
            NodeDestination,
            NodeSource,
            OriginalDestination,
            OriginalSource,
            RouteAddresses,
        )
        from vdeter.mac.tbb import SlotFunction
        from vdeter.common.identifiers import StationId
        from vdeter.b210_system.deployment import (
            build_deployment_profile,
            build_tbb_fixture,
        )
        from vdeter.mac.routing import resolve_short_data_direction
        from vdeter.mac.tbb import WIDEBAND_LOWER_CHANNEL, WIDEBAND_UPPER_CHANNEL

        deployment = build_deployment_profile(
            expected_fingerprint=bytes.fromhex("cba4a77be8a1"),
            tbb_fixture=build_tbb_fixture(start_time=843_588_367,
                                          validity=133))
        mass_a = StationId(111_111_111)
        roc = deployment.roc_station_id
        route = RouteAddresses(
            original_source=OriginalSource(mass_a),
            original_destination=OriginalDestination(Addressed(roc)),
            node_source=NodeSource(mass_a),
            node_destination=NodeDestination(Addressed(roc)),
        )
        for ack_required in (True, False):
            with self.subTest(ack_required=ack_required):
                result = resolve_short_data_direction(
                    profile=deployment, local_station_id=mass_a, route=route,
                    ack_required=ack_required,
                    lower=WIDEBAND_LOWER_CHANNEL, upper=WIDEBAND_UPPER_CHANNEL)
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                placement = result.value
                self.assertIs(SlotFunction.RAC, placement.tx_slot_function)
                self.assertEqual(WIDEBAND_LOWER_CHANNEL.name,
                                 placement.tx_physical_channel.name)


class CausalErrorCorrelationTest(unittest.TestCase):
    """MAC 거부 원문이 정확한 전송으로 결속된다 (D2 범위).

    바뀌는 것은 `correlation.transfer_id` 하나다. code·category·message·
    retryable·기존 details는 그대로이고 공개 `ServiceError`도 영향을 받지 않는다.
    """

    def failure(self):
        from vdeter.common.errors import ErrorCategory, ErrorCode
        from vdeter.common.results import Err
        from vdeter.mac.access import _error

        return Err(_error(ErrorCode.MAC_RESOURCE_UNAVAILABLE,
                          ErrorCategory.RESOURCE,
                          "SI 두 번 안에서 최소 RAC 후보를 확보하지 못했습니다",
                          minimum_candidates=8,
                          selection_interval_source="TYPE0").error)

    def state(self, generation=1):
        from vdeter.mac.models import INITIAL_MAC_STATE

        return INITIAL_MAC_STATE.evolve(type0_policy_generation=generation)

    #: `TransferId`는 정규 소문자 UUID만 받는다 (identifiers.py 계약).
    TARGET = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
    OTHER = "9c858901-8a57-4791-81fe-4c455b099bc9"

    def apply(self, transfer_id=None):
        from vdeter.common.identifiers import TransferId
        from vdeter.mac.coordinator import MacCoordinator

        return MacCoordinator._with_type0_causal_details(
            self.state(), self.failure(),
            transfer_id=(None if transfer_id is None
                         else TransferId(transfer_id)))

    def test_without_a_transfer_id_the_correlation_stays_empty(self):
        result = self.apply()
        self.assertIsNone(result.error.correlation.transfer_id)

    def test_the_exact_transfer_id_is_bound(self):
        result = self.apply(self.TARGET)
        self.assertEqual(self.TARGET,
                         result.error.correlation.transfer_id.value)

    def test_code_category_and_details_are_unchanged(self):
        plain = self.apply()
        bound = self.apply(self.TARGET)
        self.assertEqual(plain.error.code, bound.error.code)
        self.assertEqual(plain.error.category, bound.error.category)
        self.assertEqual(plain.error.message, bound.error.message)
        self.assertEqual(plain.error.retryable, bound.error.retryable)
        self.assertEqual(dict(plain.error.details.entries),
                         dict(bound.error.details.entries))
        entries = dict(bound.error.details.entries)
        self.assertEqual("SHORT_DATA", entries["procedure"])
        self.assertEqual("RAC", entries["slot_function"])
        self.assertEqual("TYPE0", entries["selection_interval_source"])
        self.assertEqual(8, entries["minimum_candidates"])
        self.assertEqual(1, entries["type0_policy_generation"])

    def test_both_refusal_call_sites_pass_the_requirement_transfer_id(self):
        import ast
        import inspect

        from vdeter.mac.coordinator import MacCoordinator

        source = inspect.getsource(
            MacCoordinator._plan_short_data_transmission)
        tree = ast.parse(source.lstrip())
        calls = [node for node in ast.walk(tree)
                 if isinstance(node, ast.Call)
                 and "_with_type0_causal_details" in ast.unparse(node.func)]
        self.assertEqual(2, len(calls), "RAC·예산 두 호출부여야 한다")
        for call in calls:
            keywords = {item.arg: ast.unparse(item.value)
                        for item in call.keywords}
            self.assertEqual("requirement.transfer_id",
                             keywords.get("transfer_id"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
