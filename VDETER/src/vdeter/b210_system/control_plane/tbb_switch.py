"""launcher 소유 endpoint의 TBB A→B 교체 arm seam (TEST adapter `tbb_arm_switch`).

stage-4 MAC baseline `DR-STAGE4-MAC-004` R-08은 배치가 선언한 **한 번의** A→B 전환을 세션의
첫 workload 시작(`t0`)에 결속한다. workload controller가 SC-VDE-006 시작 시각을 canonical 값으로
실어 보내면 이 seam이 control station(ROC)의 MAC coordinator에 기준점을 한 번 결속한다
(`accept_workload_reference`). 활성 A/B plan(`--tbb-plan`)이 없는 배치에서는 거부하고 단일 TBB로 돈다.

wire op 이름은 `tbb_arm_switch`다. 2026-09-29 이전 run evidence의 controller command log에는
Stage 8 시절 이름이 남아 있으며, 그것은 immutable 과거 기록일 뿐 이 module이 받지 않는다(호환
alias 없음).

설계 규칙:

- **상위 계층 미의존**: Stage 7 것만 쓴다. 다루는 값은 int·str뿐이다.
- **상태를 만들지 않는다**: 기준점은 MAC coordinator가 소유한다. 호출자가 준 canonical 시각을 그대로 쓴다.
- **fail-closed**: control station이 아니거나 publish 전이거나 A/B plan이 없거나 시각이 한계를
  벗어나면 거부한다.
"""

from __future__ import annotations

#: A→B 교체를 arm할 수 있는 scenario. 이 seam은 **일반 backdoor가 아니다** — 활성 TBB
#: plan이 있는 ROC의, 이 scenario에서만 동작한다.
TBB_ARM_SCENARIO_ID = "SC-VDE-006"

#: `scenarios_begin_utc_ns`가 수신 시각보다 **과거로** 벗어날 수 있는 범위(ns).
#:
#: canonical timestamp를 쓰는 이유는 socket 왕복 지연이 교체 기준점에 섞이지 않게 하려는
#: 것이다. 그러나 임의 시각을 받으면 그 자체가 backdoor가 된다. 그래서 과거로는 한
#: frame(2.4 s)까지만 받는다. 이 값은 v1.5에서 바뀌지 않았다.
TBB_ARM_MAX_STALE_NS = 2_400_000_000

#: 시계 양자 위에 더하는 **명시적 guard**(ns). anchor drift 실측 -6.2 ns/s
#: (시간당 0.02 ms)를 덮고도 남는 작은 값이며, 양자 자체를 대신하지 않는다.
TBB_ARM_CLOCK_GUARD_NS = 1_000_000


def _source_ahead_tolerance_ns(coordinator) -> int:
    """source timestamp가 coordinator now보다 **앞설 수 있는** 허용치(ns).

    실물에서 arm이 두 번 거부됐다(`sample-b6`, `sample-b8`). 원인은
    clock domain 불일치가 아니라 **coordinator 시계의 구조**였다.

    운용 launcher는 MAC 주기 정합을 위해 `_AnchoredSystemTimeSource`로 시계를 override한다:

        utc_est = anchor_utc + (monotonic - anchor_mono)
        utc_q   = utc_est - (utc_est % QUANTUM)        # 내림

    그래서 `now_utc()`는 실제 시각보다 **최대 한 양자만큼 뒤처진다**. controller가 찍는
    `time.time_ns()`는 원시 REALTIME이므로, 그 차이가 그대로 "미래"로 보인다. 허용치가
    그 양자보다 작으면 arm은 **확률적으로** 거부된다 — 실측 skew는 U(0, quantum) 균등분포였다
    (n=20 000: median 9.97 ms · P99 19.80 ms · max 19.97 ms · 양자 초과 0건).

    상한은 구조적으로 증명된다: `utc_est - utc_q ∈ [0, QUANTUM)`. anchor drift는 실측
    −6.2 ns/s(시간당 0.02 ms)로 무시할 수준이지만 0은 아니므로 **명시적 guard**를 더한다.

    허용치는 **그 시계가 스스로 선언한 양자**에서 파생한다. 이전 구현은
    `radio.timing.max_mapping_uncertainty_ns`를 썼는데, 그것은 host↔B210 하드웨어 affine
    bridge의 매핑 불확실성이며 launcher 시계 양자화와 **무관한 계약값**이다(값도 10 ms로
    부족했다). 시계를 못 읽으면 거부한다(fail-closed).
    """

    source = getattr(coordinator, "_time_source", None)
    quantum = getattr(source, "utc_quantum_ns", None)
    if type(quantum) is not int or quantum <= 0:
        raise TbbSwitchUnavailable(
            "coordinator 시계가 utc_quantum_ns를 선언하지 않아 arm 허용치를 정할 수 "
            f"없습니다(quantum={quantum!r})")
    return quantum + TBB_ARM_CLOCK_GUARD_NS


class TbbSwitchUnavailable(RuntimeError):
    """arm 전제가 충족되지 않았다(control station 아님·publish 전·A/B plan 없음 등). 성공으로 위장하지 않는다."""


class TbbSwitchSeam:
    """launcher 프로세스 안에서 endpoint의 MAC coordinator에 A→B 교체 기준점을 결속하는 seam."""

    __slots__ = ("_endpoint", "endpoint_id")

    def __init__(self, *, endpoint_id: str, endpoint) -> None:
        self.endpoint_id = endpoint_id
        self._endpoint = endpoint

    # --- A→B 교체 arm (scenario-relative 기준점) ---------------------------------

    def tbb_arm_switch(self, *, scenario_id: str, scenarios_begin_utc_ns: int,
                       now_utc_ns: int | None = None) -> dict:
        """SC-VDE-006의 `scenarios_begin`을 A→B 교체 기준점으로 **한 번** 결속한다.

        왜 이 경계인가: 교체 기준점이 `publish_service_start` COMMIT이던 시절에는 그 뒤에
        오는 Link 17 probe 소요(실측 17~52 s)가 통째로 기준점과 scenario 사이에 끼었다.
        `T_switch`는 probe가 돌기 **전에** plan에 고정되므로 그 변동을 흡수할 수 없었고,
        같은 후보의 연속 두 run에서 교체가 관측 창의 정반대 끝에 떨어졌다
        (`sample-b4` 너무 늦음 / `sample-b5` 창 이전).

        scenario 시작을 기준점으로 삼으면 probe 소요가 식에서 사라진다.

        **일반 TEST backdoor가 아니다.** 다음을 모두 만족할 때만 동작한다:

        - scenario가 `SC-VDE-006`이다
        - 이 endpoint가 **활성 A/B plan을 가진 control station(ROC)**이다
        - endpoint가 publish 뒤 `RUNNING`이다
        - `scenarios_begin_utc_ns`가 canonical이고 stale/future 한계 안이다
        - 기준점이 아직 정해지지 않았다(세션당 1회 — 재arm은 coordinator가 막는다)

        상태를 만들지 않는다. 시각을 프로세스 밖에서 새로 만들지 않고 **호출자가 준
        canonical 값**을 그대로 쓴다 — socket 지연이 기준점에 들어가지 않게 하려는 것이다.

        `now_utc_ns`는 **wire로 주입할 수 없다.** adapter의 body 키 집합이
        `{scenario_id, scenarios_begin_utc_ns}`로 fail-closed라 이 인자는 in-process
        호출자(시험)만 줄 수 있다. 생략하면 coordinator 자신의 시계를 쓴다.
        """

        if scenario_id != TBB_ARM_SCENARIO_ID:
            raise ValueError(f"tbb_arm_switch는 {TBB_ARM_SCENARIO_ID}에서만 허용됩니다")
        if type(scenarios_begin_utc_ns) is not int or scenarios_begin_utc_ns <= 0:
            raise ValueError("scenarios_begin_utc_ns는 양의 정수여야 합니다")
        coordinator = self._control_coordinator()
        now_ns = int(now_utc_ns) if now_utc_ns is not None else int(
            coordinator._now_utc_nanoseconds())
        skew = now_ns - int(scenarios_begin_utc_ns)
        if skew > TBB_ARM_MAX_STALE_NS:
            raise ValueError(f"scenarios_begin_utc_ns가 오래됐습니다(stale {skew} ns)")
        # `source <= now + tolerance`. tolerance는 coordinator now의 양자화(= 이 endpoint의
        # time-mapping 계약)에서 파생한다. **source timestamp는 보정하지 않는다** — 허용만
        # 하고, 교체 시각은 아래에서 그대로 source + relative offset으로 정해진다.
        ahead_tolerance = _source_ahead_tolerance_ns(coordinator)
        if -skew > ahead_tolerance:
            raise ValueError(
                f"scenarios_begin_utc_ns가 미래입니다({-skew} ns, 허용 {ahead_tolerance} ns)")
        armed = bool(coordinator.accept_workload_reference(int(scenarios_begin_utc_ns)))
        switch_at = self._switch_at_nanoseconds(coordinator)
        return {
            "armed": armed,
            "scenario_id": scenario_id,
            # 지연을 사후 검산할 수 있도록 셋을 모두 남긴다(지시: source/변환/실제 경계).
            "source_scenarios_begin_utc_ns": int(scenarios_begin_utc_ns),
            "arm_received_utc_ns": now_ns,
            "delivery_skew_ns": skew,
            "source_ahead_tolerance_ns": ahead_tolerance,
            "switch_at_utc_ns": switch_at,
        }

    def _control_coordinator(self):
        """활성 A/B plan을 가진 control station의 MAC coordinator. 아니면 거부한다."""

        stage4 = getattr(self._endpoint, "stage4", None)
        coordinator = getattr(getattr(stage4, "mac", None), "coordinator", None)
        if coordinator is None:
            raise TbbSwitchUnavailable("endpoint에 MAC coordinator가 없습니다")
        if not getattr(coordinator, "is_control", False):
            raise TbbSwitchUnavailable("control station(ROC)이 아닙니다")
        # publish COMMIT 이전에는 arm하지 않는다. 권위 플래그는 endpoint가 publish COMMIT에서
        # 세우는 `public_service_published`다 — runtime client의 문자열 상태를 흉내 내지 않는다.
        #
        # `getattr(..., None)`로 **넘어가지 않는다**: 속성이 없으면 publish 여부를 모르는
        # 것이고, 모름을 "published"로 바꾸면 이 검사가 조용히 무력해진다(fail-closed).
        published = getattr(self._endpoint, "public_service_published", None)
        if published is not True:
            raise TbbSwitchUnavailable(
                f"service publish가 commit되지 않았습니다(published={published!r})")
        profile = getattr(coordinator, "_profile", None)
        allowlist = getattr(profile, "tbb_allowlist", ())
        offset = getattr(profile, "tbb_broadcast_switch_offset_nanoseconds", 0)
        if len(allowlist) < 2 or offset <= 0:
            raise TbbSwitchUnavailable("활성 A/B 교체 계획이 없습니다")
        return coordinator

    @staticmethod
    def _switch_at_nanoseconds(coordinator):
        broadcast = getattr(getattr(coordinator, "state", None), "tbb_broadcast", None)
        value = getattr(broadcast, "switch_at_nanoseconds", None)
        return int(value) if value is not None else None


__all__ = ("TbbSwitchSeam", "TbbSwitchUnavailable", "TBB_ARM_SCENARIO_ID",
           "TBB_ARM_MAX_STALE_NS", "TBB_ARM_CLOCK_GUARD_NS")
