#!/usr/bin/env python3
"""run 준비: A/B TBB의 정확한 start_time·version·fingerprint를 한 번 확정한다.

Stage 8 TBB replay 지원 명세 `TBB-C41`·`TBB-C42`·`TBB-C57`~`TBB-C66`.

산출은 endpoint TOML에 넣을 `[tbb]` 블록이다. 값은 **매 run 준비 때 그때의 UTC로 새로
생성**하며 사전 고정 상수를 쓰지 않는다. 이 도구는 `VDETER/tools/`에 있으므로 자격
`tooling` 영역이고 RF 재자격을 유발하지 않는다.

규칙
- 단일 기준 시각 `T_prep`(정수 초, 2000-epoch)에서 A와 B를 **함께** 파생한다 (`TBB-C64`).
- `switch_offset_seconds`는 v1.5부터 **SC-VDE-006 `scenarios_begin` 기준 상대값**이다
  (`TBB-C57c`). `publish_service_start` COMMIT 기준이 아니다 — 그 사이의 Link 17 probe
  소요(17~52 s)가 흡수 불가능한 변동이었다.
- `A.start_time` = `T_prep`이 속한 UTC 날짜의 자정. `B.start_time` = `T_prep`.
- `T_prep`이 정확히 자정이면 1초 뒤로 밀어 `A < B`를 보장한다 (`TBB-C65`).
- 두 TBB 모두 workload 시작 전에 이미 유효해야 한다 (`TBB-C66`).
- A와 B는 version과 start_time만 다르고 slot map은 동일해야 한다 (`TBB-C20`·`TBB-C55`).

계측·trace·evidence schema를 만들지 않는다. 표준 출력에 TOML 조각과 요약만 낸다.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.join(os.path.dirname(_HERE), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vdeter.b210_system.deployment import (  # noqa: E402
    SERVICE_AREA,
    UTC_DAY_TBB_VALIDITY_MINUTES,
    build_deployment_profile,
    build_tbb_fixture,
)
from vdeter.b210_system.tbb_plan import (  # noqa: E402
    ARTIFACT_TYPE,
    render_section,
    validate_plan,
)
from vdeter.mac.tbb import (  # noqa: E402
    TBB_START_TIME_EPOCH_SECONDS,
    build_allowlist_tbb_profile,
)

SECONDS_PER_DAY = 86_400
NS_PER_SECOND = 1_000_000_000
FRAME_NS = 2_400_000_000

#: `TBB-C59`/`TBB-C57c` (v1.5): **SC-VDE-006 `scenarios_begin`에서** A→B 교체까지의 offset.
#:
#: **기준점이 바뀌었다.** v1.4까지는 `publish_service_start` COMMIT 기준이었다. 그 사이에는
#: 운용 readiness 경로의 Link 17 probe가 끼고 소요가 실측 **17~52 s**로 변동하는데,
#: offset은 probe가 돌기 **전에** plan에 고정되므로 그 변동을 흡수할 수 없었다. 같은 후보의
#: 연속 두 run에서 probe가 23 s -> 45 s로 뛰며 교체가 관측 창의 정반대 끝에 떨어졌다:
#:
#:   `sample-b4` (probe 23 s): 교체가 창+40.8 s -> 활성화 증명이 4.8 s 부족
#:   `sample-b5` (probe 45 s): 교체가 창 **이전** -> A를 한 번도 못 봄
#:
#: 두 조건의 허용 절대 offset band는 [36,54]와 [58,107]로 **겹치지 않는다**. 고정 절대
#: offset으로는 해가 없다. scenario 시작을 기준점으로 삼으면 probe 소요가 식에서 사라진다.
#:
#: **옛 절대값 48·63을 재사용하지 않는다.** 좌표가 달라 의미가 없다.
#:
#: 값의 유도 (frame = 2.4 s, cycle = 4 frame = 9.6 s, span = 3 frame = 7.2 s):
#:
#:   A 4조각 완전 포착            span                     7.2 s
#:   교체는 Type 22 sequence 경계  최대 +cycle              9.6 s
#:   B 첫 sequence + 활성화 증명   cycle + span            16.8 s
#:   v1.4 순차 replay 4조각        4 frame(BBSC 1/frame)    9.6 s
#:                                                       -------
#:   교체 이후 필요                                        26.4 s
#:
#: 모든 위상 phi에서 `C1: 교체 >= A 포착 완료`와 `C7: 교체 + 26.4 <= 관측 창`을 만족하는
#: frame 정렬 값을 훑으면, 실측 관측 창 13건에 대해 **12.0 s(5 frame)**가 최다 충족
#: (12/13)이면서 창 여유가 가장 크다(6.65 s). 필요 최소 창은 48.0 s다.
#:
#:   u = 12.0 (5 frame)  C1 여유 2.40  C7 여유 6.65  필요 창 48.0  12/13
#:   u = 14.4 (6 frame)  C1 여유 2.40  C7 여유 4.20  필요 창 50.4  12/13
#:   u = 16.8 (7 frame)  C1 여유 2.40  C7 여유 1.80  필요 창 52.9  12/13
#:   u = 19.2 (8 frame)  C1 여유 2.40  C7 여유 2.85  필요 창 55.2  11/13
#:
#: 과거 권고 21.6 s(9 frame)는 **A 재시도(k=1)까지 허용하는 해**다(필요 창 57.6 s, 11/13).
#: 실물에서 A 재시도는 관측된 적이 없어 k=0 해를 채택하고, 21.6은 근거와 함께 기록만 남긴다.
#:
#: **미충족 1건**: 실측 최단 창 47.7 s가 필요 창 48.0 s에 0.3 s 모자란다. 그 부류 창에서
#: 실패가 재현될 때만 SC-VDE-006 한정 관측 수명 연장을 검토한다 — 전역 시나리오 시간 변경은
#: 이 문제의 해결 범위 밖이다.
#:
#: 시험 고정: `VDETER/tests/contract/test_tbb_scenario_relative_switch.py`.
DEFAULT_SWITCH_OFFSET_SECONDS = 12


def utc_midnight_of(prep_2000_seconds: int) -> int:
    """`T_prep`이 속한 UTC 날짜의 자정 (2000-epoch 초)."""

    return (prep_2000_seconds // SECONDS_PER_DAY) * SECONDS_PER_DAY


def resolve_prep_seconds(now_epoch_seconds: int) -> int:
    """`T_prep`을 정한다. 정확히 자정이면 1초 뒤로 민다 (`TBB-C65`)."""

    prep = int(now_epoch_seconds) - TBB_START_TIME_EPOCH_SECONDS
    if prep % SECONDS_PER_DAY == 0:
        prep += 1
    return prep


def build_plan(
    *,
    now_epoch_seconds: int,
    expected_fingerprint: bytes,
    validity_minutes: int = UTC_DAY_TBB_VALIDITY_MINUTES,
    switch_offset_seconds: int = DEFAULT_SWITCH_OFFSET_SECONDS,
    selection_policy: str = "start_time",
    wideband: bool = True,
) -> dict:
    """A/B 계획 하나를 만든다. 순수 계산이며 파일을 쓰지 않는다."""

    if selection_policy not in ("start_time", "received_at"):
        raise ValueError("selection_policy는 start_time|received_at이어야 합니다")
    prep = resolve_prep_seconds(now_epoch_seconds)
    a_start = utc_midnight_of(prep)
    b_start = prep
    if not a_start < b_start:
        raise ValueError("A.start_time < B.start_time 이 성립하지 않습니다")

    deployment = build_deployment_profile(
        expected_fingerprint=expected_fingerprint,
        tbb_fixture=build_tbb_fixture(
            start_time=a_start, validity=validity_minutes, service_area=SERVICE_AREA
        ),
    )
    entries = []
    for version, start_time in ((1, a_start), (2, b_start)):
        profile = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=version,
            start_time=start_time,
            wideband=wideband,
        )
        valid_from = (TBB_START_TIME_EPOCH_SECONDS + start_time) * NS_PER_SECOND
        entries.append(
            {
                "bulletin_board_version": version,
                "start_time": start_time,
                "fingerprint": profile.canonical_tbb_fingerprint,
                "valid_from_ns": valid_from,
                "valid_until_ns": valid_from + validity_minutes * 60 * NS_PER_SECOND,
                "slot_signature": tuple(
                    (
                        item.physical_channel.name,
                        item.tdma_channel,
                        item.slot_in_frame,
                        item.function.value,
                        item.logical_channel,
                        item.transmit_enabled,
                    )
                    for item in profile.slot_map.slots
                ),
            }
        )

    a_entry, b_entry = entries
    # `TBB-C20`·`TBB-C55`: A/B는 version·start_time만 달라야 하고 slot map은 동일해야 한다.
    if a_entry["slot_signature"] != b_entry["slot_signature"]:
        raise ValueError("A/B의 slot map이 다릅니다 — 데이터-plane 불변이 깨집니다")
    if a_entry["fingerprint"] == b_entry["fingerprint"]:
        raise ValueError("A/B fingerprint가 같습니다")

    prep_ns = (TBB_START_TIME_EPOCH_SECONDS + prep) * NS_PER_SECOND
    # `TBB-C66`: 두 TBB 모두 `T_prep` 시점에 이미 유효해야 한다.
    for entry in entries:
        if not entry["valid_from_ns"] <= prep_ns < entry["valid_until_ns"]:
            raise ValueError(
                "TBB-C66 위반: T_prep 시점에 유효하지 않은 항목이 있습니다 "
                f"(version={entry['bulletin_board_version']})"
            )

    # launcher는 시작할 때 `build_utc_day_tbb_fixture(now)`로 배치 canonical을 **스스로**
    # 계산한다 — 곧 그 날 UTC 자정이다. A를 같은 규칙으로 뽑았으므로 평소에는 일치하지만,
    # 준비와 launcher 시작 사이에 UTC 자정을 넘기면 A가 달라져 endpoint가 시작을 거부한다
    # (wiring의 "allowlist에 배치 canonical TBB가 없습니다"). 미리 경고한다.
    seconds_to_midnight = SECONDS_PER_DAY - (prep % SECONDS_PER_DAY)

    plan = {
        "artifact_type": ARTIFACT_TYPE,
        "t_prep_2000_seconds": prep,
        "t_prep_utc_ns": prep_ns,
        "validity_minutes": validity_minutes,
        "selection_policy": selection_policy,
        "switch_offset_seconds": switch_offset_seconds,
        "allowlist": [
            {key: entry[key] for key in ("bulletin_board_version", "start_time", "fingerprint")}
            for entry in entries
        ],
        "slot_map_identical": True,
        "seconds_to_utc_midnight": seconds_to_midnight,
        "a_valid_until_ns": a_entry["valid_until_ns"],
        "b_valid_until_ns": b_entry["valid_until_ns"],
    }
    # 계약 소유자는 production module이다. 여기서 바로 통과시켜, 소비자가 거부할
    # plan을 애초에 내놓지 않는다.
    validate_plan(plan)
    return plan


#: 이 여유보다 UTC 자정이 가까우면 A가 launcher 계산과 어긋날 수 있다.
MIDNIGHT_WARNING_SECONDS = 3_600


def render_toml(plan: dict) -> str:
    """endpoint TOML에 붙일 `[tbb]` 블록 (ROC 기준 — 전환 offset 포함).

    렌더링 계약도 production module이 소유한다. 이 도구는 **producer**일 뿐이며,
    실제 run의 config 생성은 `apps/standalone/local_config.py`가 같은 함수로 수행한다
    — 두 경로가 갈라지지 않게 한다.
    """

    return render_section(plan, include_switch=True).lstrip("\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="run 준비: A/B TBB allowlist 계획을 산출한다 (파일을 쓰지 않는다)"
    )
    parser.add_argument(
        "--policy", choices=("start_time", "received_at"), default="start_time"
    )
    parser.add_argument(
        "--switch-offset-seconds", type=int, default=DEFAULT_SWITCH_OFFSET_SECONDS
    )
    parser.add_argument(
        "--now-epoch-seconds",
        type=int,
        default=None,
        help="재현용 고정 시각. 생략하면 현재 UTC",
    )
    parser.add_argument(
        "--expected-fingerprint-hex",
        default="00" * 6,
        help="배치 provision된 certificate fingerprint (12 hex)",
    )
    parser.add_argument("--json", action="store_true", help="TOML 대신 JSON으로 출력")
    arguments = parser.parse_args(argv)

    now = (
        int(time.time())
        if arguments.now_epoch_seconds is None
        else arguments.now_epoch_seconds
    )
    try:
        plan = build_plan(
            now_epoch_seconds=now,
            expected_fingerprint=bytes.fromhex(arguments.expected_fingerprint_hex),
            switch_offset_seconds=arguments.switch_offset_seconds,
            selection_policy=arguments.policy,
        )
    except ValueError as error:
        print(f"계획 산출 실패: {error}", file=sys.stderr)
        return 2
    remaining = plan["seconds_to_utc_midnight"]
    if remaining <= MIDNIGHT_WARNING_SECONDS:
        print(
            f"경고: UTC 자정까지 {remaining} s 남았습니다. launcher가 자정을 넘겨 시작하면"
            " 배치 canonical(A)이 달라져 endpoint가 시작을 거부합니다 — 자정 뒤에 다시"
            " 준비하십시오.",
            file=sys.stderr,
        )
    if arguments.json:
        print(json.dumps(plan, indent=2))
    else:
        print(render_toml(plan))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
