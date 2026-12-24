# VDETER

VDE-TER 프로토콜 구현 패키지입니다. Service → Presentation → Link → MAC → PHY → Radio
계층과 B210 기반 MASS-A·MASS-B·ROC 실행 환경을 제공합니다.

## 디렉터리

| 경로 | 내용 |
| --- | --- |
| `src/vdeter/common/` | 공통 계약·자료형·오류·시간 처리 |
| `src/vdeter/config/` | 설정 모델과 TOML 로딩·검증 |
| `src/vdeter/service/` | 애플리케이션의 전송 요청·취소·상태 조회 API |
| `src/vdeter/presentation/` | 애플리케이션 payload 형식 처리 |
| `src/vdeter/link/` | 메시지·패킷 인코딩, CRC, 분할·재조립과 인증 |
| `src/vdeter/mac/` | TBB 선택·활성화, 송수신 자원 계획과 전송 제어 |
| `src/vdeter/phy/` | PHY profile, FEC, 변조·복조와 burst 처리 |
| `src/vdeter/radio/` | Fake·Software·B210 radio adapter |
| `src/vdeter/profiles/` | 메시지·payload·PHY profile registry |
| `src/vdeter/runtime/` | 계층 조립, 서비스 실행과 이벤트 전달 |
| `src/vdeter/b210_system/` | 세 endpoint의 coordinator·worker·IPC·시나리오 실행 |
| `apps/` | coordinator·endpoint launcher와 개발용 실행 예제 |
| `configs/` | 실행 설정 템플릿, 시험용 설정과 fixture |
| `tests/` | 단위·계약·통합·실물 시험과 기준 벡터 |
| `tools/` | 시험 실행·배포·진단·evidence 검증 도구 |

저장소 전체 소개는 [상위 README](../README.md), 실장비 운용은
[standalone README](../apps/standalone/README.md)를 참고하세요.
