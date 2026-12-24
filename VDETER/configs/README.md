# Configuration files

이 디렉터리는 실행용 설정 템플릿과 개발·시험용 입력을 함께 보관합니다.
이름 정리는 파일 경로만 변경하며, 설정값과 protocol·schema 식별자는 유지합니다.

| 경로·파일 | 용도 |
| --- | --- |
| `b210_system/system.toml`, `endpoints/`, `endpoints-pi-powered-usb3-hub/`, `profiles/` | B210 시스템 조립과 standalone 실행 설정 생성에 쓰는 템플릿 |
| `b210_system/testing/`, `b210_system/scenarios/`의 TOML | 시험·시나리오용 설정 |
| `b210_system/trust/` | 개발·시험용 공개 인증 자료. standalone 실행은 해당 root에서 생성한 identity를 사용 |
| `b210_system/scenarios/tbb-replay-received-at/corpus/` | 과거 evidence 재검증과 시험용 frozen corpus. 현재 standalone run은 root identity로 runtime corpus를 새로 생성 |
| `endpoint_fake.toml`, `endpoint_*_skeleton.toml` | 기본 endpoint 조립·설정 검증용 예제 |
| `radio_{b210,software}_{control,ship}.toml` | Radio 시험과 진단 도구용 설정 |
| `radio_b210_*.json` | Radio fixture·보호 조건·apt stack 검증 입력과 예제 |
| `service_software_{control,ship}.toml` | 서비스 종단 소프트웨어 시험용 설정 |
| `wideband_software_{control,ship}.toml` | Wideband 소프트웨어 시험용 설정 |

시험에서 쓰는 설정과 frozen corpus는 정상 실행에서 직접 소비하지 않더라도
회귀·과거 evidence 재검증에 필요하므로 삭제하지 않습니다.
