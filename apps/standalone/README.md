# VDETER Standalone — 실행 계층 설계·계약

`apps/standalone/`(`vdeter` CLI)의 동작 계약을 적는다. 코드 계약과 어긋나는 서술이
있으면 코드가 우선한다. 운용자는 §0~§2·§10~§11, 구현·감사자는 전체를 본다.

---

## 0. Quick Start

```
git clone <repository>
cd <repository>
./bin/vdeter setup            # 기계당 1회, 멱등
# hardware.toml 편집 · wiring.approved = true
vdeter qualify --yes          # software 묶음 → RF 사다리 → reference 발급
vdeter run SC-VDE-005         # 시나리오 ID 하나를 명시 (메뉴·all batch 없음)
vdeter results
vdeter status                 # current_authority / operational_readiness / qualification (장치 미개방)
```

- **운용 readiness(§16)**: `vdeter run`은 qualification과 별도로 설치의 운용
  가능 상태(`UNVERIFIED / OPERATIONAL_READY / QUALIFIED`)를 세션마다 실증한다. 자격이
  없거나 stale이면 같은 세션 안에서 gain 확보(동축 powered-hub profile은 RX gain seed 69 dB 재검증,
  실패하면 cold calibration 1회 / seed 없는 profile은 cold calibration; OTA는 적용 가능한 artifact 유무와
  무관하게 운영자 RX gain preset 45/45/41 dB를 적용·재검증하고, 실패해도 같은 run에서 cold를 열지 않는다 —
  OTA cold는 `--cold-calibration` 명시 run으로만 연다, §4.1·§16.3) → readiness 준비 →
  내부 Link 17 probe → (사용자 workload) → cleanup·재발견 → readiness 승격을 수행한다.
  `OPERATIONAL_READY`는 qualification이 아니다 — 공식 release·공개 evidence·baseline
  동결에는 여전히 `vdeter qualify` 전체가 필요하다.

- `setup` 이후 Git 불필요: setup·qualify·run·results는 `git`을 호출하지 않고
  `.git`·기준선 Markdown을 읽지 않는다. `.git` 없는
  tar/USB 복사본도 동일하게 동작한다. 일반 실행은 오프라인이다.
- `bin/vdeter`는 venv가 없으면 `setup`만 시스템 python3로 허용하고, 있으면
  `var/venv/bin/python3`로 CLI를 exec한다. setup이 `~/.local/bin/vdeter` 사용자
  launcher를 설치한다(멱등, 다른 프로그램 덮어쓰기 없음). 최상위 `vdeter` 파일이
  아닌 이유는 `VDETER/` 디렉터리와 대소문자 무시 파일시스템 충돌 때문이다.
- 자격은 외부 공인 인증이 아닌 RESEARCH_READY 내부 자격. amd64 지원 코드는
  구현됐지만 실제 amd64 시험은 유보.

**결속 요약(v2)** — `setup`이 설치 파일을 실측해 `var/installation/`에 네 manifest
(`installation-manifest.json`, `rf-manifest.json`, `operation-manifest.json`,
`tooling-manifest.json`; canonical JSON, 파일별 SHA-256, 영역별 SHA-256, atomic
write, `var/` 제외)를 만든다. 영역 분류는 `qualification_domains.py` 한곳이다:
**rf**(`VDETER/src/vdeter/**`·coordinator·launcher·RF config·RF phase 인자/run
mode 생성 코드) / **operation**(run_cmd·local_session·local_config·local_preflight·
identity·MASS/ROC 응용·scenario controller) / **tooling**(setup·qualify 비RF·
verification bundle·final builder·reference 발급/검증·자격 시험 코드) /
**non_binding**(Markdown·보고서·이미지). 미분류 실행 파일은 operation, 교차영향
파일은 여러 영역에 중복 결속. reference **v2**는 installation/rf/operation/tooling
digest·파일별 SHA map·라이브러리 버전·B210 serial과 역할·USB speed_class·배선
승인·gain artifact·identity fingerprint·resolved config SHA·TC 결과·evidence SHA·
qualification method·limitations를 결속한다. `provenance.git`은 항상 null이다.

**진행 표시** — `progress.py`(표준 라이브러리). TTY: 20칸 바를 같은 줄에서 갱신,
단계 전환 시 확정. non-TTY/nohup/redirect: CR·ANSI 없는 UTC 줄 로그, 상태 변화·30초
heartbeat. 각 줄의 퍼센트는 그 단계 자체의 진행률, 전체는 `overall=NN%`. 의미 세 가지:
exact / estimated(퍼센트 뒤 `estimated`) / waiting(퍼센트 정지). `--no-progress`로
줄 단위 상태만 출력. READY 이후 시나리오 구간은 저 I/O 경로 — `running SC-…` 한 줄,
workload trace 행, 종료 시 `result: PASS/FAIL · 소요 · quiescence` 요약만 낸다.
상세는 종료 후 evidence(`workloads/<id>/`, `evidence/service_events/`)와
`vdeter results`. CLI 출력·오류 메시지·hardware.toml 초안 주석은 영어, 소스 주석·
이 README는 한국어. coordinator·launcher가 직접 내는 콘솔 원문은 그대로다.

## 1. 개요와 명령 생애주기

목표: **코드 + 장비(B210 3대)만으로** 임의의 native Ubuntu(arm64/amd64)에서
MASS-A/MASS-B/ROC 3-endpoint Stage 7 시스템을 단독 기동·자격·운용한다.
Windows host, SSH(자기참조 포함), Git(host·대상 모두), baseline Markdown, 외부
네트워크 서비스, 실행 중 dependency 다운로드에 의존하지 않는다.

```
./bin/vdeter setup # 기계당 1회. apt(온라인 허용)+venv+lock, identity 생성,
                   # hardware.toml 초안, installation manifest, 사용자 launcher.
                   # 멱등 — 기존 identity·hardware.toml 불변경.
(사용자)           # hardware.toml 편집·승인 (역할↔serial, MASS-B 전원, 배선)
vdeter qualify     # 단독 RR 재자격 (수 시간, RF 송신). 전체 PASS 시에만
                   # active reference(v2) 원자적 발급. 그 전까지 UNQUALIFIED.
vdeter run <ID>    # 일상 실행 (완전 오프라인). 시나리오 ID 하나를 명시한다.
                   # 한 프로세스 안에서 static preflight → B210 open → host/RF-time →
                   # admission → 내부 Link 17 probe → READY_FOR_WORKLOAD → workload →
                   # STOP/cleanup/재발견 → readiness 승격(§16). bring-up 재시도 0회.
vdeter status      # 권위 투영(current_authority 등)만 출력. 장치 미개방·송신 없음.
vdeter results     # 최근 run 목록·요약 재열람.
```

새 기계·의존성 버전 변경·`--new-identity` 재생성 환경은 `UNVERIFIED`로 시작한다.
`vdeter run`은 이 상태에서 일반 scenario RF를 **곧바로** 허용하지 않고, 같은
세션의 유계 readiness 준비(cold calibration 포함, §16.3)가 PASS한 뒤에만 workload를
받는다. `diag`·critical-check 경로(legacy gate,
`readiness_enabled=False`)는 예전처럼 UNQUALIFIED를 exit 4로 거부한다
(결정 7·10·11·13은 qualification 권위에 대해 그대로다).

## 2. 상태 배치

설치 root = 저장소 checkout root. 코드 배포·업데이트가 삭제·덮어쓰지 않는
영속 state는 전부 아래 두 디렉터리에 있다 (`.gitignore` 등재, 결정 15).

```
<root>/var/
  qualification/
    releases/<id>/     # 자격 결과 불변 보관 (reference·final-result·verification)
    candidate/         # qualify 진행 중 scratch (승격 전)
    active.json        # 활성 release **포인터** — tmp fsync→os.replace→
                       # 디렉터리 fsync로 교체한다 (대상 Ubuntu 기준 전원
                       # 장애 내구). release 이동(fsync)→포인터 교체 순서라
                       # 어느 순간에도 "active 없음" 창이 없다. 적재는
                       # 포인터의 reference_sha256 결속으로만 한다.
                       # 이전 release가 곧 불변 이력이다.
  installation/        # setup 실측 manifest 4종 (installation/rf/operation/tooling)
                       #   + marker readiness_state_required=true / readiness_state_schema_version=1
  readiness/           # 운용 readiness (§16) — qualification namespace와 분리
    state.json         #   단일 writer(generation 단조)·lock-free reader 상태 파일
    releases/<id>/     #   불변 readiness record + .sha256 sidecar + evidence-index
    inhibits/<id>/     #   불변 inhibit record (readiness 실패 사유 코드)
    candidate/         #   run 진행 중 scratch (승격 전)
  diagnostic/          # vdeter diag authorization·ledger (§7A)
  runs/<run-id>/       # run별 evidence (resolved-configs/, session/, logs/, ...)
  lock                 # 단일 인스턴스 flock 대상 (내용은 진단 정보만)
<root>/identity/        # 이 deployment root 전용 (다른 root와 공유·승계·symlink 없음)
  private/             # 개인키 (0600). 어떤 산출물에도 원문·해시 불기재.
  certificates/        # 인증서 (공개)
  trust/               # trust store (= 인증서, byte-exact)
  identity-manifest.json   # 기존 V1 기록 (fingerprint)
<root>/identity-archive/ # --new-identity 시 이전 identity의 공개 기록만 보관 (개인키는 폐기)
```

identity 계약:

- root마다 독립 identity다. `setup`은 `<root>/identity/`가 **완전히 없을 때만** 같은
  filesystem의 staging에서 만든 뒤 `os.replace`로 한 번에 확정한다(중간 실패는 권위 identity 0).
  일부만 있거나 손상·symlink면 보충·재생성하지 않고 거부한다 — 정리는 `--new-identity`뿐이다.
- 검증은 고정 승인값 없이 현재 root 자료끼리 exact 대조한다: manifest fingerprint ↔ 실제
  인증서 fingerprint·SHA-256 ↔ trust store(byte-exact) ↔ 개인키 유도 공개키, 개인키 0600.
  디렉터리와 다섯 파일 각각이 symlink이거나 `<root>/identity/` 밖으로 풀리면 거부한다.
- identity 경로는 `StatePaths.identity_dir`로만 정해진다(환경변수·배포 tree의 trust
  디렉터리·이전 root fallback 없음). config 생성기는 resolved config 옆에
  `identity-binding.json`(fingerprint·certificate SHA-256)을 쓰고, launcher는 B210을 열기 전에
  자기 root의 trust store를 그것과 대조한다. run.json과 readiness binding도 두 값을 기록한다.
- runtime corpus는 현재 root identity로 매번 서명되고, manifest의 fingerprint·certificate
  SHA와 공개 인증서가 현재 root 값과 다르면 B210 open 전에 거부한다. offline verifier는 live
  root를 읽지 않고 corpus에 보존된 인증서로 서명을 다시 검증한다.
- `--new-identity` 뒤에는 이전 identity에 결속된 corpus·readiness·qualification·run 결속이
  fingerprint·certificate SHA 불일치로 재사용되지 않는다. 과거 evidence는 고치지 않는다.

- 자동 run-id: `run-YYYYMMDD-HHMMSS` (UTC), 같은 초 충돌 시 `-2`, `-3` 접미사.
- 사용자 지정 run-id: 기존 디렉터리 존재 시 **시작 전 거부** (evidence 보호).
- 자동 삭제 없음. 시작 시 여유 공간 검사 — 경고 임계 미만이면 경고,
  세션 완주 불가 수준이면 시작 거부.

## 3. 프로세스 구조 (결정 6·17)

```
vdeter run                       # 로컬 실행 계층 (이 패키지)
└─ coordinator_main.py    # 무수정. 명시적 argv로 Popen (shell 문자열 금지)
   ├─ MASS-A endpoint launcher   # coordinator가 spawn (기존 그대로)
   ├─ MASS-B endpoint launcher
   ├─ ROC endpoint launcher
   └─ workload child (mass_roc_workload_controller.py)
```

로컬 실행 계층의 책임 (구현 계약):

1. 충돌하지 않는 새 session/run 디렉터리 생성 (§2 규칙).
2. coordinator를 shell 문자열이 아닌 **명시적 argv**로 `subprocess.Popen`.
3. 필요한 환경변수·설정 경로를 명시적으로 전달 (ambient 상태 상속 금지).
4. READY(`session/ready.json`)/FAILED/`done.rc`를 **bounded timeout**으로 감시.
5. request 파일은 임시 파일 작성 후 **atomic rename**으로 발행.
6. result 파일은 완성된 뒤에만 읽는다 (임시명→rename 규약 + JSON 파싱 성공 기준).
7. shutdown 마커 발행으로 종료 요청.
8. 정상 종료를 bounded 대기하고, 필요할 때만 bounded terminate→kill.
9. coordinator exit code와 실패 원인을 사용자에게 그대로 전달.
10. Ctrl+C에서도 shutdown→cleanup→B210 반환 순서 유지 (§10).

구현은 `subprocess`·`pathlib` 등 표준 라이브러리로 Ubuntu arm64/amd64에서
동일 경로로 동작한다. SSH 호출 0회. systemd 없음(향후 wrapper 옵션만).
endpoint별 재시작 없음 — 어떤 fault든 세션 전체 fail-closed.

동시 실행 보호: `var/lock`에 대한 **OS file lock(`fcntl.flock`)**. lock 판정에
PID를 쓰지 않는다(PID·run-id는 진단 기록만). flock은 프로세스 종료 시 OS가
자동 해제하므로 stale lock 문제가 없다.

## 4. 설정 계층과 hardware.toml

4계층 + identity (결정 7). resolved config 조립 규칙 (결정 14):

```
resolved = 배포 template(②, read-only)
         + hardware.toml(①)의 provisioning 필드 치환   # REQUIRED_UNSET 계열만
         + 자격 산물(③)의 주입                        # gain, 결속 SHA들
→ 기존 ConfigurationLoader로 검증 (무수정 재사용) → 실패 시 RF 전 중단
```

hardware.toml은 **사용자가 승인한 환경 의도만** 담는다. USB 포트 경로·실측
속도처럼 기계마다 달라지는 관측값은 선언이 아니라 자격 산물(③)에 기록한다.

```toml
# hardware.toml 스키마 (템플릿: templates/hardware.toml.example)
schema_version = 1
platform_profile = "pi"            # "pi" | "generic-pc" (§9 검사 프로파일 선택)

[endpoints.MASS-A]
serial = "REQUIRED_FILL"                 # 사용자 입력 — 이 serial의 B210이 MASS-A

[endpoints.MASS-B]
serial = "REQUIRED_FILL"
external_power_asset = "REQUIRED_FILL"   # 사용자만 아는 물리 자산 ID (probe 불가)

[endpoints.ROC]
serial = "REQUIRED_FILL"

[wiring]
profile = "C1-C6-STANDARD"         # 승인된 배선 profile 식별자
approved = true                    # "현재 배선이 선언대로"를 사용자가 승인
```

- `vdeter setup`이 장비 탐지 결과로 **초안**을 만들 수 있으나, `approved =
  true`는 사용자만 기록한다. 초안 자동 승인 금지 (결정 1·7).
- 초안의 각 `REQUIRED_FILL`을 현장의 장비 번호로 바꾼다. 역할별 B210
  시리얼은 실물 배선과 대조하고, 전원 또는 허브 자산 번호는 장비 라벨에서 확인한다.
  로컬 `hardware.toml`과 장비 식별자가 담긴 실행 기록은 공개하지 않는다.
- station identity·주파수·sample-rate·channel·판정 기준은 ②에 고정 — ①로
  변경 불가(치환 대상 필드가 아님). ② 변경은 manifest 검증이 fail-closed.
- `schema_version = 2`는 Pi powered-USB3-hub host
  profile 전용이다 — §15. schema 1은 위 legacy Pi profile 그대로다.

### 4.1 RF 운용 프로필 — 동축과 무선(OTA)

RF 운용 방식은 실행 전에 `hardware.toml`의 `[wiring]`에서 고르며, CLI 옵션으로는 바꿀 수 없다.

```toml
[wiring]
profile = "OTA-SINGLE-TX-RX-V1"   # 무선. 동축은 "C1-C6-STANDARD"
approved = true
```

- 허용되는 이름은 `C1-C6-STANDARD`(동축)와 `OTA-SINGLE-TX-RX-V1`(무선) 두 가지뿐이다. 값이 없거나
  비어 있거나, 알 수 없는 이름이거나, 대소문자가 다르거나 앞뒤에 공백이 있으면 장비를 열기 전에
  거부한다(`EXIT_CONFIG`). 동축으로 대신 실행하는 fallback은 없다. 예전에 쓰던 사용자 정의 동축
  이름은 `C1-C6-STANDARD`로 바꿔야 한다.
- **gain 입력은 정수 dB만**: 운용 RX gain 입력(0..75 dB)은 `int`만 받는다. 소수(40.5)는 물론 값이
  정수인 실수형(40.0)이나 bool도 절삭·형 변환 없이 설정 생성 단계에서 거부한다(`정수 dB가 아닙니다`,
  `EXIT_CONFIG`). 동축은 추가로 3 dB step만 허용하고(61 거부·60 허용), OTA는 운영자 preset의 1 dB 값을
  그대로 받는다. 둘 다 장비를 열기 전의 loader 검사다.
- `approved = true`는 여전히 운용자 본인의 선언이다. 프로그램은 실제 연결을 검증하지 않으며 이 값을
  바꾸지도 않는다.
- **무선 연결**: 세 B210 모두 RF-A(UHD channel 0)만 쓴다. 송신 안테나는 RF-A `TX/RX`, 수신 안테나는
  RF-A `RX2`에 연결한다. RF-B(channel 1)는 열지 않는다. 안테나 장착 여부는 자동으로 감지하지 않는다.
- **바뀌지 않는 것**: 주파수(하위 2,447,237,500 Hz / 상위 2,451,837,500 Hz), 파형, 변조, 논리 채널,
  device 307,200 S/s, MCR 30,720,000 Hz, waveform 100,000 Hz, analog 200,000 Hz.
- **OTA에서 지원하는 실행**: readiness를 거치는 일반 `vdeter run`(시나리오 ID 명시, `--repeat` 포함) —
  SC-VDE-005, SC-VDE-006(내장 TBB A/B arm 전환 명령 포함 — 단, A/B 교체 계획 아래의 전환 구간은 알려진
  한계 I-4, 아래 "현재 상태와 한계"), SC-VDE-001 정상/위조, 내장 TBB replay 시나리오,
  Type0 baseline과 네 가지 변형. OTA cold 보정은 `vdeter run <ID> --cold-calibration`으로 명시한다.
- **OTA에서 거부하는 실행**: `vdeter diag run`(진단 경로)과 `vdeter qualify`는 장비를 열기 전에
  `EXIT_CONFIG`로 거부한다. legacy/pairwise coordinator phase와의 결합, 세 노드의 프로필이 서로
  다른 경우는 coordinator가 process를 띄우기 전에 설정 오류로 거부한다.
- **전환**: 프로필은 세션 사이에 `hardware.toml`을 고쳐서만 바꾼다. 실행 중 전환은 없으며, 운용 도중
  프로필이 바뀌면 거부한다. 동축과 OTA를 오가면 readiness 결속이 stale이 된다. 동축은 host profile에
  따른 seed 재검증 또는 cold 보정으로, OTA는 운영자 RX gain preset의 적용·재검증(아래 "OTA에서의 보정")으로
  새로 준비한다. 두 방식 사이에 보정 결과를 재사용하지 않는다. 동축은 같은 RF 프로필·identity·장비
  조건에서 적용 가능한 측정 결과가 있으면 warm으로 준비하고, OTA는 적용 가능한 artifact가 있어도 preset을
  다시 적용·재검증한다.

**동작 방식.** 논리 방향 C1..C6과 상위/하위 논리 채널은 그대로 유지하고, 물리적으로는 모든 송신이
RF-A lane 0을 쓴다. ROC 방송은 동축의 두 사본 대신 단일 물리 TX burst(`OTA_ROC_BROADCAST`) 하나로
보낸다. OTA 증거 기록에는 `rf_profile_id`, `medium=OTA`, `path_semantics=LOGICAL_DIRECTED_LINK`,
`logical_path_ids`, `intended_receiver_endpoints`가 남는다. 이 값들은 해당 송신이 의도한 논리 수신자를
나타낼 뿐 수신 성공을 뜻하지 않으며, 수신 여부는 각 수신 노드의 RX/service 증거로 판정한다. 전파는
물리적으로 다른 노드에도 닿을 수 있지만 논리 주소 지정, 채널, 수신 정책은 바뀌지 않는다.

**OTA에서의 보정.** powered-hub에서도 host profile RX gain seed(`PROFILE_SEED`, 69 dB)는 쓰지 않는다.
OTA의 자동 선택은 활성 readiness release·qualification reference의 적용 가능 여부와 무관하게 언제나
운영자 RX gain preset이다(`rf_profiles.OTA_WARM_RX_GAIN_PRESET`, `preset_id
OTA_WARM_RX_GAIN_45_45_41_20261009`, ROC 45 / MASS-A 45 / MASS-B 41 dB, 출처 정책
`OPERATOR_PRESET`, 정책 ID `VDETER_OPERATOR_PRESET_APPLY_AND_REVERIFY_V1`). preset은 측정 artifact가 아닌
선언 문서이며, 그 문서의 SHA-256이 OPERATIONAL config의 gain 출처로 결속된다 — 이전 run이 봉인한 측정
gain을 재사용하는 것이 아니다. preset은 seed와 같은 phase `mass-roc-session-seed`에서 매 warm 시도마다
**같은 B210 open 세션** 안에서 CFO(C1·C3·C5, probe TX 40 / RX 60 dB) → preset 적용 → `APPLY_AND_REVERIFY`
여섯 경로 재검증을 통과해야 service에 들어가며, 통과 시 candidate
`VDETER_GAIN_OPERATOR_PRESET_REVALIDATED_V1`(source `readiness_preset_revalidation:<id>`)을 봉인한다.
coordinator는 OTA에서 `PROFILE_SEED` 입력을, 동축에서 `OPERATOR_PRESET` 입력을 barrier 전에 거부하고,
선언 문서·digest·gain이 프로필 정의와 다르면 역시 거부한다. 재검증 FAIL이면 workload 0으로 끝내고 같은
invocation에서 cold를 열지 않는다(plan `seed_fallback.mode = none`). cold 탐색(`mass-roc-session-cold`,
`ADAPTIVE_SEARCH_AND_SEAL`)은 운영자가 `vdeter run <ID> --cold-calibration`으로 명시할 때만 열며, 자동
선택 결과와 그 이유는 `calibration_selection.operator_override`에 남는다. cold가 봉인한 artifact가 활성
release가 돼도 다음 OTA warm 시도는 다시 preset이다. preset·cold 모두 CFO는 대표 경로 C1·C3·C5,
gain/RF-time은 여섯 경로를 그대로 쓰며 모두 lane 0에서 수행한다. cold의 endpoint별 공통 RX gain은 그
탐색에서 나온 경로별 후보의 최댓값이고, 모든 경로가 후보를 가져야 하며 그 gain에서 재검증을 통과해야
한다. 후보가 없는 경로가 하나라도 있으면 탐색은 실패한다.

**OTA의 CFO 추정과 허용 범위.** OTA의 CFO 측정은 무선 전용 추정기 `OTA_TONE_ISOLATED_CFO_V1`
(`VDETER/src/vdeter/b210_system/cfo_ota.py`; `pi_runtime.run_cfo`가 `rf_profile is OTA_PROFILE`일 때만
`hw_operations.measure_cfo_path_rx(..., ota_estimator=True)`)을 쓴다. 블록마다 기존 검사(RMS·peak·
clipping·tone/floor)를 그대로 거친 뒤 periodic Hann 스펙트럼에서 톤 bin `k0`를 찾아 `k0±3` bin만 남긴
lag-1 위상으로 추정하고, 100 블록 중 유효 블록 80 이상(`OTA_MIN_VALID_BLOCKS`)이어야 burst가 유효하며,
`u_k`에 계통 편향 예산 15 Hz(`OTA_U_BIAS_MARGIN_HZ`)를 더한다. 경로 판정은 `MEASUREMENT_FAILED`(80 블록
미만·산포·추세 불일치·수신 실패) / `CFO_LIMIT_EXCEEDED`(유효 측정, b_cfo > 상한) / `PASS` 셋이다. OTA의
CFO 최종 합격 상한은 3000 Hz(`OTA_PROFILE.cfo_accept_bound_hz`), PHY 수신 CFO 탐색 포락선은 ±3000 Hz
(`phy_cfo_search_max_hz`), gain step 판정의 수신 RMS 창은 −42~−12 dBFS(`gain_step_rms_window_dbfs`)다.
동축은 종전 추정기(`cfo.py`, 전대역 lag-1, 최소 유효 블록 90, 상한 1800 Hz, PHY ±2200 Hz, RMS −32~−12
dBFS)를 그대로 쓴다. OTA 상한 3000 Hz와 RMS 하한 −42 dBFS는 시험용 설정이다.

**현재 상태와 한계.** `OPERATIONAL_READY`는 장비 자격을 보증하지 않는다.
약신호·간섭 조건, 안테나 배치와 거리, 자기 송신 누설, 동시 송신 영향, 반복 안정성 및 동축 회귀는
추가 검증이 필요하다. TBB A/B 전환 구간에서는 ACK 수신이 누락될 수 있다.

CFO probe 밖의 장치
TX gain(gain 탐색·RF-time·데이터)은 RF 프로필 값 `data_tx_gain_db`로, 동축 0 dB·OTA 40 dB다. 설정 파일의
`tx_gain_db = 0` 고정값은 그대로다. RF 소스를 바꾸면 기존 설치·자격 재검증이 여전히 필요하며, 1차
버전에서는 OTA 자체를 `vdeter qualify`로 자격 부여할 수 없다.

## 5. 배포 결속

대상 기계의 결속은 §0의 installation manifest를 기준으로 한다.

**배포 패키지**: `VDETER/tools/deploy_standalone_to_pi.py --commit <sha> --host <user@host>
--remote-root <dir>`가 지정 commit의 추적 파일(`git archive`) + 자기 기술 manifest
(`deploy-package-manifest.json`)를 SSH/SCP **1회**로 전송하고 원격에서 전수 SHA와
manifest source head를 대조한다. results/·var/·identity/·hardware.toml·.git 제외.
패키지는 같은 commit이면 byte 단위로 같다(시각은 모두 commit의 committer 시각, manifest의
`source_commit_utc`; gzip header mtime 0). 전송 뒤 setup·qualify·run은 host 없이 동작한다.

## 6. git_state.json 호환 생성 (승인 조건 1)

coordinator `_load_run_metadata`/`validate_rr_binding`은 configs-dir의
`git_state.json`을 읽는다. **파일명·스키마를 유지**하되 내용은 Git·Markdown
없이 구성한다. 필드별 출처 (v2 현행; "기존" 열은 host prepare 도구의 v1
이력이다):

| 필드 | 기존(host prepare, v1) 출처 | standalone v2 출처 |
|---|---|---|
| `run_id` | 요청 run-id | 동일 (현재 run) |
| `qualification_profile` | `"RESEARCH_READY_MINIMAL"` | 동일 상수 |
| `rr_phase` | profile 지정 | run: `"rr-p2-17"` (서비스 workload 결속 규약 유지) / qualify: 해당 RR phase |
| `data_link_id` | phase 말미 17/19 | 동일 규칙 |
| 문서 version / SHA | host Markdown 재해시 | **생성·검증하지 않음** — 문서는 runtime 입력이 아니다 |
| `git_commit` / `git_branch` / `git_dirty` | host `git rev-parse`·`git status` | **항상 null** — 실행 환경에서 git 명령도 `.git` 읽기도 하지 않으며 coordinator는 대조하지 않는다 |
| 무결성 결속 (additive) | 없음 | `installation_sha256`·`rf/operation/tooling_manifest_sha256`·`installation_verified` (= `var/installation/` manifest 재측정 통과) + 별도 `installation-state.json`; 미통과면 config 생성 자체를 거부 |
| `environment_manifest_sha256` | SSH probe | 로컬 환경 probe 실측 |
| `hardware` | SSH probe usb_devices | 로컬 sysfs 실측 |
| `implicit_retry` | `0` | 동일 상수 (coordinator가 0 강제) |
| `phase_deadlines_s` | prepare 하드코드 | 동일 값 — coordinator `RR_PHASE_DEADLINE_S` 정본과 일치 필수: rr-p0=900, rr-p1=3600, rr-p2-17/19=4200, rr-p3-fault=2400 (rr-p1-gain=1200, soak=600은 비판정 기록용) |

coordinator 검증 계약 (실측, 무수정 준수 대상):

- `mass-roc-session`: profile=RESEARCH_READY_MINIMAL, `rr_phase ∈ {rr-p2-17,
  rr-p2-19}`, run_id 일치, implicit_retry=0,
  디버그 env(`STAGE7_SVCDBG_ALLOW_RX_READY`·`STAGE7_SCENARIO_FILTER`) 금지.
- RR phase: 위에 더해 `rr_phase == phase`, p2는 link 결속(17/19),
  `phase_deadlines_s[phase] == 실행기 정본` 대조.

run·qualify 공통 config 생성기(`local_config.py`)가 이 표를 구현한다.
fixtures(start-*/submit-*/stop)는 기존 prepare 도구와 동일 규칙·동일
canonical JSON으로 로컬 생성한다.

## 7. vdeter qualify — RR 사다리와 reference 발급 (결정 20, 승인 조건 2·3)

사다리:

```
0. verification bundle         # RF 앞. 실패하면 RF phase 0건·승격 0건
1. RR-P0                      → TC-STAGE7-RR-001
2. RR-P1 (+gain 측정)         → TC-STAGE7-RR-002·003·004 + gain artifact
3. candidate reference 생성    # 이후 단계·향후 run이 쓸 결속값 확정
4. RR-P2-17                   → TC-STAGE7-RR-005
5. RR-P3-fault                → TC-STAGE7-RR-007 (판정 필수)
6. 0단계 묶음 재확인 → final builder 검증   # 묶음을 다시 돌리지 않는다
7. 전체 PASS → candidate를 releases/<id>로 이동 후 active 포인터 원자 교체
```

**묶음 선행·같은 실행 재사용**: software 묶음은 한 실행에 정확히 1회다. 묶음 옆
`verification/bundle-binding.json`에 `ladder_id`·installation digest·영역별 digest·
환경 manifest digest·python 실행파일·시험 선택 조건(`UNIT_CONTRACT_TARGETS`·
`INTEGRATION_TARGETS`·`GOVERNANCE_DESELECT`)·묶음 판정·산출물 4개의 SHA-256을
남기고, **RF 진입 직전**과 **승격 직전**에 설치 manifest를 다시 적재·재측정해
대조한다. 하나라도 어긋나면 묶음을 조용히 다시 돌리지 않고 fail-closed로 끝낸다
(RF 미시작 또는 미승격, 기존 active 유지). 다른 run·과거 자격·수동 사전 점검의
묶음은 `ladder_id` 불일치로 거부되고, 손상·부분 기록·산출물 누락도 PASS로 해석하지
않는다. 성공 경로의 RF 시간은 줄지 않는다.

**verification bundle**(대상 기계에서 생성, final builder `--verification-root` 입력):

- `frozen-hash-audit.json` — v2 installation audit(`installation_sha256`·
  `installation_verified`·rf 영역 파일별 대조). builder는 v1(`head_commit` ↔ git HEAD)과
  v2(`installation_sha256` ↔ 현행 digest)를 필드명으로 구분해 병행 지원한다(40-hex ≠
  64-hex). 하나라도 불일치·검증 불능이면 fail-closed.
- `unit-contract.log` — `VDETER/tests/unit`+`contract` 완주 로그. 별도 인터프리터가 필요한 import 검사
  2건은 `GOVERNANCE_DESELECT`로 명시 deselect(목록·사유를 evidence에 기록).
- `integration-stage7.log` — `VDETER/tests/integration -k stage7` 완주 로그.

**phase별 run_mode 고정**(`qualify_cmd.PHASE_RUN_MODE`): rr-p0 = RF_OFF_QUALIFICATION,
rr-p1 = GAIN_CALIBRATION(gain 입력 없음, 새 gain artifact 산출), rr-p2-17·rr-p3-fault =
OPERATIONAL(rr-p1 산출 gain 결속). endpoint runtime은 GAIN_CALIBRATION에서만 gain
탐색을 수락한다. final builder 판정 필수 TC = RR-001~005 + RR-007
(`b210_rr_final_builder.REQUIRED_TCS`). RR-006은 DEFERRED(기록 전용), RR-008 soak은
범위 제외. 어느 단계든 실패 시 candidate 미승격, 기존 active reference 유지. gain
재측정 결과는 기록·비교만 한다(자동 해소로 간주하지 않음).

**fail-closed 보강**:

- 각 phase는 독립 process group으로 실행한다. timeout·중단 시 group 전체를 TERM→KILL로
  정리하고 group 소멸을 bounded 재확인한다. leader가 rc=0으로 끝나도 손자가 남으면
  `cleanup_anomaly`로 기록하고 강제 정리한다 — **정리에 성공해도 anomaly가 있으면 그
  phase는 자격 실패**다. verification pytest 실행에도 timeout이 있다.
- GNU Radio·UHD·numpy·cryptography 버전 4종이 비어 있지 않은 문자열로 실측되지 않으면
  P0 시작 전에 거부한다.

**범위 제외(정책, `limitations`에 명시)**:

- **Link 19**: RR-P2-19(TC-RR-006)는 사다리에서 제거. 운용 시나리오 3종은 Link 11/17만
  쓴다. Link 19 코드는 삭제·수정하지 않는다(`qualify_cmd.LINK19_LIMITATION`).
- **RR-P3-fault 물리 USB detach**: TC-RR-007은 소프트웨어 장애 소항목 6개
  (stale-generation-command, worker-kill, coordinator-ipc-loss,
  restart-generation-fencing, scenario-controller-ipc-loss, stale-callback)로만
  판정한다 — 전부 PASS면 PASS. B210 hot-unplug·재열거 복구는 미보증
  (`qualify_cmd.USB_DETACH_LIMITATION`). 판정 완화가 아니라 범위 제외다.

**reference 발급**: `b210_issue_qualification_reference.py` CLI는 SSH·Git 결합이라
직접 호출하지 않고 import 폐포 계산·critical manifest 조립·reference 스키마
(`STAGE7_QUALIFICATION_REFERENCE` schema 1)·atomic publish·발급 직후 `run_profile`
재검증만 재사용한다. 기준은 로컬 설치 tree 실측 단일 기준 + installation manifest
검증이다. final builder에는 현행 installation digest를 돌려주는 `head_provider`를
주입한다(계약 시험 `VDETER/tests/unit/test_b210_rr_final_builder_installation_audit.py`).

**evidence_reuse 발급**(`qualify_cmd.run_qualify_reuse`, CLI 옵션 아님): rf 영역 파일과
RF-critical symbol(사다리 순서·run mode·phase 인자·gain 소비 phase·`default_phase_runner`)
이 함수 단위 byte-identical이고 operation 영역도 byte-identical일 때만 이전 release의 RF
evidence를 재사용해 `qualification_method=evidence_reuse` reference를 발급한다. 하나라도
다르면 거부한다. `vdeter qualify` CLI는 항상 전체 사다리(`run_qualify`)다.

## 7A. vdeter diag — 개발용 통제 RF 진단

미자격 후보에서 승인된 범위의 소규모 실물 진단을 수행하는 별도 경로. **qualification이 아니며**
reference를 발급·승격하지 않고, §7·§8의 정상 run 거부 규칙을 바꾸지 않는다.

```
vdeter diag authorize --calibration-reference <reference.json> --plan <plan.json>
vdeter diag run [SCENARIO ...] [--hold-after-ready S]
vdeter diag status
```

- `authorize`(RF-off, 장치 open 없음): 배선 승인 → installation 적재·재측정 → identity → 필수
  preflight(sysfs·키) → 출처 reference 적재(sidecar·TC PASS) → 후보 결속 블록 조립(§8과 같은 항목)
  → **교정 적합성**(출처와 후보의 platform/host profile·배선 profile·endpoints·hub topology·
  라이브러리 4종·RF-critical 심볼 동일; 아니면 발급 거부 + 필요한 교정 보고) → 정상 run과 같은
  블록 검사로 자기 검증 → `var/diagnostic/authorization.json` + `.sha256`. `var/qualification`에는
  쓰지 않는다. plan: `label, allowed_scenarios, max_runs, max_workloads_per_run,
  expires_utc[, max_hold_after_ready_s ≤ 600][, allowed_workloads]`.
  `allowed_workloads`(선택)는 `{scenario, case}` 객체 목록으로 **조합**을 표현한다 —
  `case`는 `normal`/`forged`(기본 `normal`). 이것이 있어야 SC-VDE-001 `forged`를 비대화형
  진단에서 지정할 수 있다. 각 `scenario`는 `allowed_scenarios`에 있어야 하고, 항목 수는
  `max_workloads_per_run`을 넘을 수 없다. 없으면 종전대로 `allowed_scenarios × normal`로
  해석한다(기존 계획 파일 호환). 실행은 정상 run과 **같은** `run_cmd.execute` 경로이며
  별도 실행 엔진을 만들지 않는다.
- `run`: authorization(sidecar·만료·plan)과 ledger(한도)를 **장치 접근 전** 검사 → `run_cmd.execute`
  를 그대로 호출(주입: 진단 loader·블록 검사·비대화형 계획·**재시도 없음**). 인자 없이 실행하면
  RX-only 세션(bring-up → `--hold-after-ready` 동안 READY 유지 → close). run id 접두 `diag-`.
  coordinator는 빈 측정을 설계대로 fail-closed 판정하므로 RX-only 세션은 coordinator rc=1로 끝난다.
  진단 계층은 실패 사유가 빈 측정 하나뿐이고 `service_stop_rc=0`·cleanup PASS·잔존 worker 0·
  inhibit 아님·인터럽트 아님·close 후 topology 정상일 때만 이를 "기대된 빈 측정"으로 보고 진단
  종료코드를 0으로 기록한다(명세 §5A.3). coordinator의 rc·status·error 원문과 보정 사실은
  ledger의 `rx_only_assessment`·`diagnostic_exit_code_override`에 그대로 남으며, 반환값·콘솔·
  ledger는 같은 종료코드를 말한다. 사유가 하나라도 더 섞이면 FAIL 그대로다.
  배너 `DIAGNOSTIC, NOT_QUALIFIED`; run.json/summary.json은 `reference_sha256=null`,
  `qualification_status=NOT_QUALIFIED`, `diagnostic_authorization_sha256`; `RESULT … qualification=NOT_QUALIFIED`.
  종료 후 `active.json`·`releases/` 불변을 확인해 ledger에 기록한다.
- 한도: run 수·run당 workload·시나리오 집합·READY 유지·만료는 CLI가 강제(장치 접근 전).
  bring-up 2700 s·workload 900 s·close 600 s·단일 인스턴스는 기존 세션 코드가 강제(불변). burst 단위
  RF 계수는 evidence에 없다(transfer 단위 counters만) — 강제한다고 주장하지 않는다.
- 종료 코드는 §11과 같다(`4`=authorization 없음/변조/만료/stale, `2`=plan 범위·한도 초과).

## 7B. 진단 스위치(`STAGE7_DIAG`)가 바꾸는 것

이름과 켜는 방법은 그대로다. 바뀐 것은 **무엇이 이 스위치를 따르는가**이다. 이전에는 세 갈래였다
— env 소비자만 스위치를 따르고, coordinator trace 는 항상 상세, workload trace 는 항상 기본.
지금은 한 갈래다.

### 7B.1 우선순위와 단일 출처

1. `vdeter run --diagnostics` 가 **유일한 출처**다. 별도 `--no-diagnostics` 는 없다(생략 = off).
2. `local_session.build_child_env` 가 자식 env 를 만든다 — 상위 환경의 `STAGE7_*` 는 **전부 제거**되므로
   ambient `STAGE7_DIAG=1` 만으로는 켜지지 않는다(정식 run 오염 방지, 종전 동작).
3. coordinator·launcher·workload controller 는 그 env 하나만 읽는다. 새 설정 계층·새 옵션은 없다.
   coordinator 는 자식 workload controller 에게 같은 상태를 `--diagnostics` 로 넘긴다.
4. `vdeter qualify` 의 RR 사다리는 `diagnostics` 를 넘기지 않는다 → 항상 off(종전대로).

`run.json`·`summary.json` 의 `diagnostics` 필드는 **요청값이 아니라 적용값**이다 — 자식 env 를 만드는
같은 함수에서 읽어 적는다.

### 7B.2 항상 남는 기록 (off 에서도)

| 기록 | 왜 |
| --- | --- |
| `service_events/*.jsonl` | 시나리오 판정 입력 + stall guard liveness |
| 단계 시각·`phase_elapsed_s` | RR-004 PASS 조건, `vdeter results` 단계표 |
| coordinator trace 의 판정 원인·요약 이벤트 | `session_ready`·`intents_complete`·`tbb_complete`·`workload_result`·`session_closed`, 그리고 진행바가 읽는 `rf_time_pre/post_summary` |
| `closed.json`·RR evidence·재현 환경 필드 | 자격·재현 입력 |
| lead 여유 3키·tuning readback/복원·lease 소유권 | 성공·실패 공통 계약 |
| 실패 사유·거부 코드·취소/정리 카운터·잔존 0 | 진단 여부로 달라지면 안 되는 것 |

`session-coordinator-trace.jsonl` **파일 자체는 양쪽에서 생긴다.** 파일을 켜고 끄는 것이 아니라 그
안의 선택적 이벤트만 나뉜다. guard 진행 통지도 스위치와 무관하게 계속 돈다.

### 7B.3 on 에서만 남는 기록

| 기록 | 성격 |
| --- | --- |
| coordinator trace 의 `phase_mark`·`intent_wait`·`tbb_wait` | 주기·표식 자료. 기계 소비자 0 |
| launcher `_COST` 누적과 `[diag] cost` 한 줄 요약 | 병목 해부 |
| launcher 창 추적(`_win_trace`)·제출 시각(`_submit_utc`)·큐 적재 시각(`_c_stamp`) | 소비자가 이미 on 전용이었다 — 적재를 소비 조건에 맞췄다 |
| workload trace 상세도 | 부모가 적용 상태를 자식에게 넘긴다 |

### 7B.4 바꾸지 않은 것

RF·PHY·MAC·TDMA·타이밍·임계값·시나리오 판정·재시도·RX gate·tuning 정책은 그대로다.
IQ 원파형 덤프(`evidence/iq_debug/`)는 이번에 **손대지 않았다** — 그 JSON sidecar 가
`collect_phase_evidence_sha256` 를 통해 reference 의 evidence SHA map 에 실리므로, 게이트를 걸면
자격 reference 가 기록하는 범위가 달라진다(별도 승인 사항).

**이는 제한적 동작 변경이다.** off 로 돌린 실행의 `session-coordinator-trace.jsonl` 에는 이전보다
이벤트가 적고(7B.3 의 3종), launcher 의 선택적 적재가 돌지 않는다. 자격 판정·필수 evidence·진행
통지는 유지된다. 비용 절감은 **측정하지 않았고**
수치로 주장하지 않는다 — 근거는 구조 일관성(적재와 소비가 같은 조건)이다.

## 7C. launcher 종료 대기 — 공통 마감시각 동시 관찰

같은 phase 의 launcher 종료를 endpoint 별로 **직렬** 대기하던 네 경로
(`run_rr_p0`·`run_mass_roc_service`·`run_mass_roc_session` finally·`main`
teardown)를, 하나의 monotonic 마감시각까지 **함께 관찰**하도록 바꿨다.

```
기존: MASS-A 60초 → MASS-B 60초 → ROC 60초   (최악 180초)
변경: 세 endpoint 를 함께 관찰, 공통 마감시각까지 최대 60초
```

| 유지 | 내용 |
| --- | --- |
| 상한 값 | 60 s(세 경로)·30 s(`main` teardown) 그대로. 낮추지 않았다 |
| 종료 요청 순서 | STOP barrier·start 대행 회수 순서 불변 |
| 자연 종료 판정 | `poll()` 기준 불변. 마감시각에 딱 끝난 것도 종료로 본다 |
| escalation | 마감 뒤 **남은 프로세스에만** 기존 정책 적용 — `run_mass_roc_session` 은 `_terminate_process_bounded`(TERM→KILL), `main` 은 terminate. 원래 강제 종료가 없던 두 경로에는 새로 넣지 않았다 |
| 합격 기준 | `launcher_clean_exit`·cleanup·소유권·inhibit 판정 불변. 종료되지 않은 endpoint 를 성공으로 합성하지 않는다 |

endpoint 별 종료 상태를 `launcher_exits`(자연 종료 여부·exit code·대기 시간,
강제 종료 시 `cleanup`)로 evidence 에 남긴다 — 먼저 끝난 endpoint 의 결과가
나중 것 때문에 유실되지 않는다. 관찰기는 신호를 보내지 않고 아무것도 제출하지
않는다. 새 async framework·thread pool·scheduler 는 만들지 않았고 상한 값과
마감 뒤 정책은 호출자가 명시한다(경로마다 의미가 다르다).

**시간 효과는 최악 경로에서만 주장한다.** 정상 경로(launcher 가 곧바로
종료)는 종전에도 몇 초였고 이번 변경으로 줄지 않는다. 취소·무응답처럼 실제로
기다리던 경로에서만 줄며, 그 값은 실측으로만 보고한다.

## 8. qualification-critical 경계 (결정 13·14 정합 정의)

일반 `vdeter run`이 reference와 **대조하는** critical 값 (불일치 = UNQUALIFIED,
RF 거부):

- (v2) installation manifest 적재·현재 파일 재측정 검증 + installation/rf/
  operation/tooling digest ↔ reference v2 대조 (영역별 조치 안내: rf/operation
  변경 → `vdeter qualify`, tooling 변경 → software bundle 재실행). Git 상태는
  대조하지 않는다. v1 reference(legacy git 결속)는 run에서 거부된다.
- (v1 이력) deploy manifest 검증 결과 (배포 tree 파일 전수 sha256)
- B210 serial↔역할 매핑, USB **속도 등급** (legacy Pi profile: MASS-A/ROC=
  super-speed, MASS-B=high-speed; Pi powered-USB3-hub profile: 3대 super-speed
  + `host_profile`·`usb_topology` 결속 — §15)
- **GNU Radio·UHD·numpy·cryptography 버전** — reference에 기록된 critical
  subset과 일치 (qualify 시점 실측이 기준)
- gain artifact SHA, identity fingerprint, platform_profile
- 필수 preflight: 키 존재·0600·key-cert 일치, config schema, 잔존 프로세스,
  디스크 여유

**기록만 하고 차단하지 않는 값** (결정 12·13): USB 포트 경로, 위 4종 외의
패키지 버전. 환경 manifest **정확 일치**는 qualify·audit 전용.

**readiness 실행 게이트(§16.2)** — 일반 `run`은 위 대조에 앞서 설치
closure를 세 층으로 검증한다: (1) record 무결성(installation manifest 4종 canonical
digest·sidecar), (2) readiness-bound closure(rf·operation 영역 전 파일 + tooling
allowlist 8종 재측정; 하나라도 다르면 현재 투영 `UNVERIFIED`), (3) inventory-only
(나머지 tooling·non_binding은 기록만). 통과한 closure sha256이 readiness binding의
`installation` 그룹이다. qualification의 `active.json`·reference 대조 규칙은 변경하지
않았다 — readiness는 qualification namespace를 읽기만 하고 쓰지 않는다.

## 9. Preflight (결정 12·13)

- platform_profile=`pi`: `vcgencmd get_throttled == throttled=0x0` 필수 +
  기종 기록. `generic-pc`: CPU governor·thermal 상태는 **기록만** — Phase I
  에서는 정의되지 않은 최소 기준을 강제하지 않는다.
- 잔존 프로세스: 기존 `_COMPETING_PROCESS_PATTERN`과 동일 패턴을 로컬
  `pgrep`으로. 발견 시 **자동 kill 없이 시작 거부** + 수동 조치 안내.
- MASS-B 외부 전원: 전기적 probe 불가 — hardware.toml 선언 존재만 확인.

## 10. 정상 종료 순서 (결정 17·19 — 명문화 항목)

coordinator cleanup의 순서 계약 (기존 구현 그대로, 로컬 계층은 이 완료를
검증만 한다):

```
1. shutdown 마커 감지 → 새 workload 접수 중단 (요청 루프 탈출)
2. 진행 중 workload child가 있으면 session_shutdown abort → bounded 회수
3. endpoint STOP barrier (신규 RX 차단·진행 작업 정리 포함)
4. endpoint launcher 프로세스 회수 (terminate→wait→kill bounded) — decode
   worker는 launcher 종료에 따라 회수된다 (별도의 명시적 pool shutdown을
   주장하지 않는다)
5. 종료 후 worker 프로세스 0 검증 (잔존 검사)
6. B210 3대 handle 반환
7. closed.json (cleanup pass 여부) → done.rc 기록
```

로컬 계층의 신호 의미론:

- **첫 Ctrl+C / SIGTERM**: 위 정상 절차 개시. close 제한시간 초과 시 자동
  terminate→kill 에스컬레이션.
- **두 번째 Ctrl+C**: 제한시간을 기다리지 않고 즉시 에스컬레이션.
- 강제 종료 후 `closed.json`·`done.rc` 부재 또는 cleanup 미확인이면 **성공으로
  간주하지 않는다** — 실패로 정직 보고하고 잔존 검사 결과를 함께 출력.
- 오류 종료도 동일 close 경로. 어떤 경로든 그 시점까지의 evidence 보존.

bring-up 자동 재시도 (결정 16)는 **readiness 경로에서 0회로 고정**됐다
(`--no-retry`는 호환용 no-op, 도움말에 명시). 첫 시도가 fail-closed면 그 사유를
classifier(§16.4)가 분류해 inhibit record 또는 "no issuance"로 기록하고 종료한다 —
같은 세션에서 RF를 다시 열지 않는다. 호출자가 원인·변경·기대 판별을 기록한 뒤
새 `run`으로 재시도한다. legacy/diag 경로의 재시도 코드는 남아 있으나 readiness
경로에서는 호출되지 않는다.

## 11. CLI 출력 규격 (결정 21)

- 모든 출력 **영어**. 요약 원칙: 터미널=상위 진행·판정·소요·evidence 경로,
  상세=evidence 파일.
- 시나리오 진행은 **발생 즉시 실시간 출력** — 로컬 `workload-trace.jsonl`
  tail(0.2~0.5초 폴링), 표시 알갱이는 기존 trace 이벤트(submit/transfer/
  received/verdict) 단위. controller에 이벤트 추가 없음.
- 타임스탬프: bring-up 줄 = 세션 시작 기준 `[MM:SS]`, 시나리오 줄 = 해당
  workload 시작 기준(각 0:00부터). 절대시각은 evidence trace에 이미 존재.
- 실행 마지막 줄: `RESULT overall=<PASS|FAIL> scenarios=<n>/<m> run-id=<id>
  evidence=<path> authority=<…> readiness=<…> qualification=<…>` (접미
  3필드 추가).
  `--json` 시 요약 JSON 출력(`termination`·`readiness`·`readiness_probe` 포함).
  시작 시 `current_authority=… operational_readiness=… qualification=…` 한 줄과
  cold 경로 여부(`[readiness] …`)를 먼저 출력한다.
- 색상: TTY에서만 PASS/FAIL 강조, 비-TTY 자동 무색. spinner·progress bar 금지.
- 오류 3요소 고정 형식: what was rejected & why / impact / what to do.

종료 코드: `0`=PASS · `1`=실행 FAIL(시나리오/세션/cleanup) · `2`=사용자 설정
오류 · `3`=장비 불일치 · `4`=UNQUALIFIED · `5`=내부/환경 오류 ·
`130`=사용자 중단.

## 12. 검증 범위

소프트웨어 시험은 모의 coordinator를 사용한다. 설치 환경의 자격은 해당 환경에서 별도로 확인한다.

## 13. 알려진 제약

기존 동작에서 승계한 검토 항목은 `_stale_events`, `depth.inflight`, 무잡음 RX 에너지 게이트,
중복 ACK 처리 범위다.

## 14. 자격 확인

현재 자격 상태는 설치 root의 `var/qualification/active.json`이 가리키는 release의
reference와 `.sha256` sidecar로 확인한다. 자격은 해당 설치본, 장비, identity와 라이브러리
조합에 한정된다. 다른 환경에 기존 결과를 적용할 수 없다.

Link 19는 운용 범위에서 제외된다. USB hot-unplug 복구와 장기 운용 안정성은 보증하지 않는다.
host-time bracket 재획득에는 알려진 가용성 제한이 있고 amd64 generic-pc는 실제 환경 검증이 필요하다.

## 15. Pi powered-USB3-hub host profile

같은 Raspberry Pi 5에서 B210 3대를 **하나의 self-powered USB3 hub**(uplink =
Pi SuperSpeed root 포트) 아래에 두는 topology를 위한 두 번째 host profile.
기존 legacy Pi profile은 값·판정·reference 모양 모두 **그대로**다.

| | legacy `STAGE7_PI5_NATIVE_2XUSB3_1XUSB2_V1` | `STAGE7_PI5_POWERED_USB3_HUB_3XUSB3_V1` |
|---|---|---|
| hardware.toml | `schema_version = 1` (hardware_profile·usb_hub 키 금지 = 모순) | `schema_version = 2` + `hardware_profile` + `[usb_hub]` |
| speed class | MASS-A super / **MASS-B high(480M)** / ROC super | 세 endpoint 전부 **super(5000M)** |
| 전원 | MASS-A/ROC `PI_BUS_POWER`, MASS-B 실제 외부 DC asset(`external_power_asset`) | 세 endpoint `POWERED_USB3_HUB_BUS_POWER`; 개별 DC asset 선언 금지 |
| usb_transport | `DIRECT_USB3_5000M` / `DIRECT_USB2_480M_EXTERNAL_DC` | `POWERED_USB3_HUB_5000M` ×3 |
| topology 검사 | serial↔역할 + 속도 등급 | + 세 장치가 **같은** class-09 SuperSpeed hub 아래, hub는 root 포트 직결, descriptor self-powered 비트, 승인 VID:PID, 초과 B210 없음 |
| endpoint template | `VDETER/configs/b210_system/endpoints/` (serial·host_machine_id provisioning) | `VDETER/configs/b210_system/endpoints-pi-powered-usb3-hub/` (serial·usb_physical_path·host_machine_id provisioning) |
| reference 결속 | 종전 critical subset | + `standalone_critical.host_profile`, `standalone_critical.usb_topology`(hub asset/VID:PID·역할별 serial/speed_class/transport·전원 출처), `hardware_observations`(기록만) |

규칙의 단일 출처는 `VDETER/src/vdeter/b210_system/host_profiles.py`다. `local_preflight.
ROLE_SPEED_CLASS`·coordinator `_EXPECTED_USB_SPEED`는 legacy 표 값 그대로이며
(시험이 정의와의 동일성을 고정), preflight·config loader·RR-P0는 hardware.toml /
resolved config의 profile에서 기대값을 가져온다. RR-P0는 powered-hub profile일 때
만 sysfs 공유 hub 검사를 추가로 수행한다(`usb_hub_topology`).

관측값과 선언값의 분리: USB path·hub port·link speed·device number·hub descriptor
`self-powered` 비트(bmAttributes bit 6)는 sysfs **관측**이며 기록만 한다(device
number는 결속 아님). "hub 외부 전원이 연결돼 있다"와 "B210 개별 DC 전원이 없다"는
소프트웨어가 측정할 수 없는 **operator attestation**이며 `[usb_hub]`에 출처
(`operator_attested`)와 함께 기록한다. 둘 다 필요하다 — descriptor가 bus-powered로
관측되면 attestation이 있어도 거부, attestation이 없으면 descriptor 비트가 있어도
거부.

```toml
schema_version = 2
platform_profile = "pi"
hardware_profile = "STAGE7_PI5_POWERED_USB3_HUB_3XUSB3_V1"

[usb_hub]
asset_id = "REQUIRED_FILL"     # 운용자 inventory ID (probe 불가)
vid_pid = "2109:0817"                 # sysfs 관측값과 일치해야 함
self_powered = true                   # operator attestation
self_powered_source = "operator_attested"
individual_b210_dc = false            # operator attestation
individual_b210_dc_source = "operator_attested"

[endpoints.MASS-A]
serial = "REQUIRED_FILL"
[endpoints.MASS-B]
serial = "REQUIRED_FILL"            # 5000M hub link — external_power_asset 없음
[endpoints.ROC]
serial = "REQUIRED_FILL"

[wiring]
profile = "C1-C6-STANDARD"
approved = true
```

`vdeter setup`은 정확히 세 B210이 하나의 self-powered SuperSpeed hub 아래에
5000M로 관측될 때 이 schema의 초안을 쓰고, 그 밖에는 legacy 초안을 쓴다
(`var/setup-usb-topology.json`에 관측 topology와 초안 결정 기록). 초안의 시리얼과 허브 자산 번호는 직접 입력한다. 전원을 확인하기 전에는 기본값(`self_powered=false`,
`individual_b210_dc=true`, `*_source` 줄 주석 처리)과 `approved=false`를 유지한다. `vdeter run`은 close 뒤 sysfs를 재관측해 세 장치가 같은 hub
아래 5000M로 돌아왔는지 기록·판정한다(`usb_topology_after_close`).

fail-closed 목록(전부 RF 전 거부): 어느 장치든 480M, 다른 hub/root 아래, hub
없음·cascade·480M link·class 비-hub·descriptor bus-powered·VID:PID 불일치, 초과
B210, serial/역할 불일치, asset/attestation 누락·모순, 개별 `external_power_asset`
선언, schema 1에 powered-hub 키 혼입, 알 수 없는 필드, host_machine_id/usb path
provisioning 불가. legacy profile에서 MASS-B 5000M 또는 DC asset 누락은 종전처럼
거부되며, hub 전원 token(`POWERED_USB3_HUB_BUS_POWER`)은 DC asset으로 받지 않는다.

관련 시험은 `tests/test_standalone_pi_powered_hub.py`와
`VDETER/tests/unit/test_stage7_configuration.py::TC_STAGE7_HOST_PROFILE_PI_POWERED_HUB`에서 확인할 수 있다.

## 16. 운용 readiness

구현 모듈: `readiness.py`(상태 저장소·record·권위 투영), `readiness_closure.py`(설치 closure),
`readiness_classifier.py`(실패 분류), `readiness_probe.py`(내부 Link 17 probe),
`readiness_run.py`(binding·calibration 출처·계획·admission·판정), `status_cmd.py`(`vdeter status`),
`run_cmd.py`(경로 통합). coordinator 쪽은 `VDETER/apps/coordinator_main.py`의 phase
`mass-roc-session-cold`·`mass-roc-session-seed`(§16.3)와 `ready.json` 확장뿐이다.

### 16.1 상태와 권위 투영

- 상태 세 단계 `UNVERIFIED / OPERATIONAL_READY / QUALIFIED`. 투영 규칙: qualification
  reference가 현재 결속에 적용 가능하면 `QUALIFIED`; 아니면 active readiness record가
  적용 가능하면 `OPERATIONAL_READY`; 둘 다 아니면 `UNVERIFIED`. `OPERATIONAL_READY`는
  qualification 명칭·판정·evidence를 사칭하지 않으며 자동으로 `QUALIFIED`가 되지 않는다.
- `operational_readiness` 세부 상태: `APPLICABLE / STALE / INHIBITED / ABSENT /
  MIGRATION_REQUIRED`(+ 읽기 실패 `STATE_UNREADABLE`, 손상 `STATE_CORRUPT`는 fail-closed).
  `var/readiness/state.json`은 generation 단조 증가 단일 writer(`var/lock` 아래)만 쓰고,
  reader는 lock 없이 3×50 ms 재시도로 읽는다. `promotion_history`/`inhibit_history`는
  append-only이며 orphan(state에 없는 release 디렉터리)은 승격하지 않고 `INHIBITED`로 닫는다.
- installation manifest marker(`readiness_state_required=true`,
  `readiness_state_schema_version=1`)가 없는 설치는 `MIGRATION_REQUIRED`다. `vdeter setup`이
  marker와 초기 state(generation 1, active/inhibit 없음)를 RF 없이 만든다(기존 manifest는
  marker만 추가 — digest 불변).
- readiness binding 그룹: `rf`(resolved RF config canonical digest)·`hardware`(B210 serial·
  역할·speed_class·USB topology·host profile)·`platform`(machine-id·kernel·라이브러리
  critical subset)·`installation`(§16.2 closure)·`calibration`(gain artifact SHA와 출처 정책 —
  seed 경로는 seed 문서 digest, 마지막에 비교). 하나라도 다르면 `STALE`이며 과거 record는 이력으로 보존한다.

### 16.2 설치 closure (실행 게이트)

§8의 세 층 검증. tooling allowlist는 `qualify_cmd`·`qualification_domains`·`setup_cmd`·
`installation_manifest`·`provenance`·`run_profile`·`requirements-standalone.lock`·`bin/vdeter`
8종이다. closure 결과는 run evidence `readiness/closure-report.json`에 남는다.

### 16.3 warm / seed / cold 경로 (한 `vdeter run` 프로세스)

| 구간 | warm(`mass-roc-session`) | seed(`mass-roc-session-seed`) | cold(`mass-roc-session-cold`) |
| --- | --- | --- | --- |
| 언제 | 동축에서 결속이 일치하는 측정 gain이 있다: qualification reference · stale-qualification의 calibration · readiness release (OTA는 측정 gain이 있어도 이 열을 쓰지 않는다) | 동축: 적용 가능한 측정 gain이 없고 host profile이 RX gain seed를 선언한다(powered-hub: 69/69/69 dB, `PROFILE_SEED`). OTA: 적용 가능한 artifact 유무와 무관하게 **모든 warm 시도**가 운영자 RX gain preset 45/45/41(`OPERATOR_PRESET`)이다 | 운영자 `--cold-calibration` 명시(자동 선택이 warm/seed여도 cold로 덮어쓴다; OTA cold는 이 경로만), seed 없는 동축(legacy Pi), 또는 동축 seed 재검증 FAIL 뒤 1회 |
| config | OPERATIONAL + 측정 artifact gain | OPERATIONAL + 선언 gain(gain input `gain_source_policy = PROFILE_SEED`(동축) 또는 `OPERATOR_PRESET`(OTA), 출처 SHA = 선언 문서 digest) | GAIN_CALIBRATION(gain 없음) |
| gain 확보 | — | `start_cfo`(probe gain은 프로필 값: 동축 40/40, OTA 40/60) → fit #1 → `APPLY_AND_REVERIFY`(재검증 6 × (3+100), applied gain readback 포함) — **같은 B210 open 세션**, 탐색 없음 | RR-P1과 같은 `start_cfo` + `ADAPTIVE_SEARCH_AND_SEAL`(bursts {120: 501, 240: 313}) + 공통 gain 재검증을 **같은 B210 open 세션**에서 수행 |
| host-time | fit 1회 | fit #1(재검증 전) + fit #2(재검증 뒤, fresh) | fit #1(교정 전) + fit #2(교정 뒤, fresh) |
| bring-up 상한 | 2700 s (`WARM_BRINGUP_TIMEOUT_S`) | 3900 s (cold 상한을 그대로 쓴다 — seed 경로는 cold의 부분집합) | 3900 s (`READINESS_COLD_PREPARATION_S`; coordinator cold guard도 3900) |
| 이후 | PRE → bridge → POST → admission → 내부 Link 17 probe → `READY_FOR_WORKLOAD` | 동일 | 동일 |

seed 계약:

- seed는 **측정 artifact가 아니다.** host profile 정의(`vdeter.b210_system.host_profiles`,
  `VDETER_HOST_PROFILE_RX_GAIN_SEED_V1`, `measured=false`)에서만 나오며 run이 고치지 않는다.
- 재검증 PASS → `evidence/seed_revalidation.json`(PASS) + candidate
  `VDETER_GAIN_SEED_REVALIDATED_V1`(출처 `PROFILE_SEED`·`APPLY_AND_REVERIFY`)을 봉인하고 같은 세션에서
  workload로 간다. release의 calibration은 `readiness_seed_revalidation:<id>`,
  정책 `VDETER_PROFILE_SEED_APPLY_AND_REVERIFY_V1`로 남고 다음 run은 그 artifact로 warm이다.
- 재검증 FAIL → 결과 기록만 남기고 service admission 전에 닫는다(workload·TBB·Type 0·RF
  scenario 0). 동축 `PROFILE_SEED`는 **같은 invocation에서** cold session을 정확히 한 번 새로 연다(새 run-id,
  `attempts`에 두 시도 기록, `SEED_COLD_FALLBACK_MAX = 1`). cold가 다른 gain을 내면 그 값을 쓴다. cold도
  FAIL이면 fail-closed다. seed 재검증 FAIL이 아닌 bring-up 실패는 cold를 열지 않는다(implicit retry 0 그대로).
- OTA `OPERATOR_PRESET` 계약: 같은 phase·같은 재검증 절차를 쓰되 출처가 다르다 — preset은 RF 프로필
  정의(`rf_profiles.OTA_WARM_RX_GAIN_PRESET`, `measured=false`)에서만 나오고 run이 고치지 않는다. 재검증 PASS →
  candidate `VDETER_GAIN_OPERATOR_PRESET_REVALIDATED_V1`(source `readiness_preset_revalidation:<id>`, 정책 ID
  `VDETER_OPERATOR_PRESET_APPLY_AND_REVERIFY_V1`)을 봉인한다. 재검증 FAIL → workload 0으로 끝내며 **같은
  invocation에서 cold를 열지 않는다**(plan `seed_fallback.mode = none`); cold는 운영자가 새 run-id로
  `vdeter run <ID> --cold-calibration`을 시작할 때만 연다. cold가 봉인한 artifact가 활성 release가 돼도 다음 OTA
  warm 시도는 다시 preset이다(측정 artifact로 warm하는 동축과 다르다). coordinator는 OTA에서 `PROFILE_SEED`
  입력을, 동축에서 `OPERATOR_PRESET` 입력을 barrier 전에 거부한다.
- `--cold-calibration`(운영자 명시 cold): 자동 선택이 warm/seed여도 이 run은 cold(CALIBRATION_PREPARATION)로
  간다. 자동 선택 결과와 이유는 `calibration_selection.operator_override`에 남고 기존 readiness 기록·artifact는
  삭제·변경하지 않는다. 플래그가 없으면 자동 선택 동작은 종전과 같다.
- gain 출처는 현재 root의 `var/qualification`·`var/readiness`뿐이다. 다른 deployment root의
  artifact를 복사·symlink·참조하지 않는다. hardware(serial·topology)·wiring·RF 결속이 바뀌면
  이전 artifact를 쓰지 않고 seed 재검증(또는 cold)으로 간다.

공통 상수: session 절대 마감 14400 s(`ready.json`의
`session_absolute_deadline_monotonic_s`), workload 900 s, close 600 s, child term/kill 30/10 s,
안전 여유 60 s, **workload admission reserve 1600 s**(= 900+600+30+10+60; READY 시점과 각
workload 직전(`--repeat` trial 포함), 잔여 시간이 이보다 작으면 workload를 받지 않고 정상 종료).
내부 probe `READINESS-LINK17-PROBE`는 SC-VDE-005 evidence에서 고정한 벡터 2건(sha 결속,
전송당 240 s, payload ≤ 65531 B)이며 `workload_kind=readiness_probe`로 사용자 workload와
구분해 기록한다. 종료 분류: `plan_complete` · `workload_stop` · `admission_reserve` = 정상;
`user_cancelled`(Ctrl+C/SIGTERM) · `session_error` · `probe_failed` · `bringup_failed` ·
`not_admitted`는 readiness를 **발급하지 않는다**.

### 16.4 판정·classifier·발급

- readiness 승격 조건: 준비 PASS ∧ probe PASS ∧ 종료 정상 ∧ close cleanup PASS ∧ 잔존
  프로세스 0 ∧ USB fd 0 ∧ B210 3대 재발견. application 판정(scenario FAIL)은 readiness와
  분리한다: `VDETER_READINESS_FAILURE_CLASSIFIER_V1`은 구조화 코드만 보며
  allowlist(`SCENARIO_ASSERTION_FAILED`, `EXPECTED_APPLICATION_OUTCOME_NOT_OBSERVED`)는
  application-only, 그 외 transport/timing/closure 계열 prefix는 inhibit 사유다.
- 승격은 `var/readiness/candidate/` → releases 이동(fsync) → state generation+1 원자 교체
  순서다. 실패는 inhibit record(`operational-inhibit.json`)로 남기고 active를 `INHIBITED`로
  닫는다. run evidence에는 `plans/readiness-plan.json`·`readiness/closure-report.json`·
  `readiness/preparation.json`·probe 결과·evidence-index(SHA)가 남는다.
- `vdeter status`는 위 투영과 사유 코드·조치, readiness 이력, orphan, qualification
  reference 적용 여부를 출력한다(장치 미개방, 송신 없음, `--json`).

### 16.5 시간 최적화 결정 (OPT-01 / OPT-02)

- **OPT-01 host-time bracket 선택**: 후보 규칙 `REJECT_BRACKET_KEEP_SERIES_V1`(wide bracket만
  reject, 시리즈 유지)은 `hw_operations.HostTimeSelectionShadow`로 **shadow 평가만** 하고
  production은 baseline `RESTART_SERIES_V1` 그대로다(fit gate 상수 불변). 저장 evidence
  replay 143/143 동일·regime-change false accept 0 (`VDETER/tools/readiness_host_time_replay.py`).
  활성화는 별도 승인 항목이며 상태는 `PROPOSED/DISABLED`.
- **OPT-02 RF-time 부분 병렬**: 정적 점유 matrix(`VDETER/tools/readiness_rf_time_occupancy.py`)
  에서 명세 후보 그룹이 전부 같은 device의 동시 TX 또는 동시 RX를 요구해 적격 그룹이
  없다 → `DISABLED`, 순차 처리 유지.

### 16.6 변경하지 않은 것 · qualification 호환

RF/PHY/MAC/TDMA·timing threshold·scenario 판정·warm phase 명령 순서·`mark()` 구조·
cleanup 합격 기준·launcher 종료 대기·`vdeter qualify` 사다리/plan/schema·reference builder
RF-off 계약·domain 분류·`active.json`은 변경하지 않았다. readiness는 qualification
namespace를 쓰지 않고, qualification은 readiness inhibit를 우회하지 않는다.
이 기능의 첫 상태는 **OPERATIONAL_FREEZE / OPERATIONALLY_VALIDATED /
NOT_QUALIFIED**이며 full qualification은 별도 일정이다.
