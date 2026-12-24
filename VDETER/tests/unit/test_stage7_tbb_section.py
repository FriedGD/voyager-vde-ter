"""endpoint TOML `[tbb]` 섹션 계약시험 (`TBB-C38`·`TBB-C39`, `DR-STAGE4-MAC-004` §3.1).

선택적 섹션이다 — 없으면 기존 단일 fixture 동작이 그대로 유지돼야 한다. 선언하면 unknown
key는 기존 정책대로 오류이고 값은 fail-closed로 검증한다.

`[[tbb.allowlist]]` 항목은 version·start_time·fingerprint를 함께 담는다. endpoint가 같은
파라미터로 board를 만들어 fingerprint를 **대조**할 수 있어야 하기 때문이다 — fingerprint만
있으면 수신 TBB의 slot map을 파생할 근거가 없다.
"""

from __future__ import annotations

import unittest

from tests.unit.test_stage7_configuration import DATA_PROFILE_17, build_source
from vdeter.b210_system.configuration import ConfigurationLoader

_FP_A = "a" * 64
_FP_B = "b" * 64


def _entry(version, start_time, fingerprint):
    return (
        "[[tbb.allowlist]]\n"
        f"bulletin_board_version = {version}\n"
        f"start_time = {start_time}\n"
        f'fingerprint = "{fingerprint}"\n'
    )


_AB = _entry(1, 836_956_800, _FP_A) + _entry(2, 836_957_400, _FP_B)


class TbbSectionTest(unittest.TestCase):
    def setUp(self):
        self.loader = ConfigurationLoader()

    def _load(self, extra=""):
        text = build_source()
        if extra:
            text = text + "\n" + extra
        return self.loader.load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="tbb-unit-run"
        )

    # --- 하위호환 ---

    def test_absent_section_keeps_single_fixture_behaviour(self):
        result = self._load()
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        resolved = result.value
        self.assertEqual("start_time", resolved.tbb_selection_policy)
        self.assertEqual((), resolved.tbb_allowlist)
        self.assertEqual(0, resolved.tbb_switch_offset_seconds)

    # --- 정상 선언 ---

    def test_both_policies_are_accepted(self):
        for policy in ("start_time", "received_at"):
            with self.subTest(policy=policy):
                result = self._load(
                    f'[tbb]\nselection_policy = "{policy}"\n'
                    "switch_offset_seconds = 24\n" + _AB
                )
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                resolved = result.value
                self.assertEqual(policy, resolved.tbb_selection_policy)
                self.assertEqual(2, len(resolved.tbb_allowlist))
                self.assertEqual(
                    (_FP_A, _FP_B),
                    tuple(item["fingerprint"] for item in resolved.tbb_allowlist),
                )
                self.assertEqual(
                    (1, 2),
                    tuple(
                        item["bulletin_board_version"] for item in resolved.tbb_allowlist
                    ),
                )
                self.assertEqual(24, resolved.tbb_switch_offset_seconds)

    def test_policy_defaults_to_start_time_when_omitted(self):
        """`TBB-C16`: 키가 없으면 fail-closed 기본값이다."""

        result = self._load("[tbb]\n" + _entry(1, 836_956_800, _FP_A))
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        self.assertEqual("start_time", result.value.tbb_selection_policy)

    # --- fail-closed 검증 ---

    def test_unknown_key_is_rejected(self):
        """`TBB-C39`: unknown key 거부 동작을 유지한다."""

        for extra in ('[tbb]\nbogus = 1\n', "[tbb]\n[[tbb.allowlist]]\nbogus = 1\n"):
            with self.subTest(extra=extra):
                self.assertTrue(self._load(extra).is_err)

    def test_unknown_or_miscased_policy_value_is_rejected(self):
        for value in ("most_recent", "START_TIME", "Received_At"):
            with self.subTest(value=value):
                self.assertTrue(
                    self._load(f'[tbb]\nselection_policy = "{value}"\n').is_err
                )

    def test_entry_requires_all_three_keys(self):
        partial = (
            "[tbb]\n[[tbb.allowlist]]\nbulletin_board_version = 1\nstart_time = 1\n"
        )
        self.assertTrue(self._load(partial).is_err)

    def test_malformed_fingerprint_is_rejected(self):
        for value in ("short", "A" * 64, "g" * 64):
            with self.subTest(value=value):
                self.assertTrue(
                    self._load("[tbb]\n" + _entry(1, 836_956_800, value)).is_err
                )

    def test_out_of_range_version_or_start_time_is_rejected(self):
        cases = (
            ("[tbb]\n" + _entry(-1, 836_956_800, _FP_A)),
            ("[tbb]\n" + _entry(65_536, 836_956_800, _FP_A)),
            ("[tbb]\n" + _entry(1, -1, _FP_A)),
            ("[tbb]\n" + _entry(1, 1 << 32, _FP_A)),
        )
        for extra in cases:
            with self.subTest(extra=extra[-40:]):
                self.assertTrue(self._load(extra).is_err)

    def test_duplicate_fingerprint_or_version_is_rejected(self):
        dup_fp = "[tbb]\n" + _entry(1, 1_000, _FP_A) + _entry(2, 2_000, _FP_A)
        dup_ver = "[tbb]\n" + _entry(1, 1_000, _FP_A) + _entry(1, 2_000, _FP_B)
        self.assertTrue(self._load(dup_fp).is_err)
        self.assertTrue(self._load(dup_ver).is_err)

    def test_allowlist_is_bounded(self):
        many = "[tbb]\n" + "".join(
            _entry(index + 1, 1_000 * (index + 1), chr(97 + index) * 64)
            for index in range(5)
        )
        self.assertTrue(self._load(many).is_err)

    def test_start_time_must_ascend(self):
        """`TBB-C63`: B가 A보다 늦다는 성질을 설정 단계에서 못박는다."""

        descending = "[tbb]\n" + _entry(1, 2_000, _FP_A) + _entry(2, 1_000, _FP_B)
        equal = "[tbb]\n" + _entry(1, 1_000, _FP_A) + _entry(2, 1_000, _FP_B)
        self.assertTrue(self._load(descending).is_err)
        self.assertTrue(self._load(equal).is_err)

    def test_switch_offset_range_is_enforced(self):
        for value in ("-1", "3601", "true", '"24"'):
            with self.subTest(value=value):
                extra = f"[tbb]\nswitch_offset_seconds = {value}\n" + _AB
                self.assertTrue(self._load(extra).is_err)

    def test_switch_without_two_entries_is_rejected(self):
        """전환 계획이 있는데 교체 대상이 없으면 시작 전에 막는다."""

        extra = (
            "[tbb]\nswitch_offset_seconds = 24\n" + _entry(1, 836_956_800, _FP_A)
        )
        self.assertTrue(self._load(extra).is_err)



class TbbSectionBindingTest(unittest.TestCase):
    """`[tbb]` 값이 run 결속 해시에 실제로 들어가는가.

    `_resolved_json_value`는 `[tbb]`를 직접 싣지 않지만 endpoint TOML **원문의**
    `source_sha256`을 싣는다. 따라서 정책·allowlist를 바꾸면 `resolved_sha256`이 바뀐다.
    이것이 깨지면 서로 다른 A/B 구성이 같은 run 결속으로 통과해 버린다.
    """

    def setUp(self):
        self.loader = ConfigurationLoader()

    def _resolved(self, extra=""):
        text = build_source()
        if extra:
            text = text + "\n" + extra
        result = self.loader.load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="tbb-binding-run"
        )
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        return result.value

    def test_every_tbb_variation_changes_the_resolved_hash(self):
        head = '[tbb]\nselection_policy = "%s"\nswitch_offset_seconds = %d\n'
        cases = {
            "absent": "",
            "start_time": (head % ("start_time", 26)) + _AB,
            "received_at": (head % ("received_at", 26)) + _AB,
            "other_offset": (head % ("start_time", 24)) + _AB,
            "other_fingerprint": (head % ("start_time", 26))
            + _entry(1, 836_956_800, _FP_A)
            + _entry(2, 836_957_400, "c" * 64),
        }
        digests = {}
        for name, extra in cases.items():
            with self.subTest(case=name):
                digests[name] = self._resolved(extra).resolved_sha256
        self.assertEqual(
            len(cases), len(set(digests.values())), f"결속 해시가 겹쳤다: {digests}"
        )

    def test_the_same_declaration_is_reproducible(self):
        extra = '[tbb]\nselection_policy = "start_time"\nswitch_offset_seconds = 26\n' + _AB
        self.assertEqual(
            self._resolved(extra).resolved_sha256,
            self._resolved(extra).resolved_sha256,
        )


if __name__ == "__main__":
    unittest.main()
