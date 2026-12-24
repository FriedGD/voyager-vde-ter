"""B210 시스템 scenario overlay package.

`SC-VDE-006-TBB-REPLAY`처럼 정상 scenario와 분리된 공격 variant의 **immutable
overlay**를 담는다. 기존 정상 scenario의 handler·config·result 경로는 건드리지
않는다 (`three-scenario-rf-delivery-spec.md` §5.1·§5.5).

이 package는 `vdeter.b210_system.tbb_plan`을 import하지 않는다.
"""

from __future__ import annotations

__all__ = ()
