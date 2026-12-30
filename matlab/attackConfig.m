function cfg = attackConfig()
%ATTACKCONFIG  AIS 서명 공격 시뮬레이션의 모든 조건. 값을 바꿀 때는 이 파일만 고친다.
%   [G1192]  IALA G1192 Ed1.0 (VDES Authentication Techniques)
%   [M2092]  ITU-R M.2092-2
%   [시나리오] 서명 취약점 시나리오 정의
%   [답변]   시뮬레이션 세부 조건 확인
%   [가정]   문서·표준에 없어 우리가 정한 값. 결과 공유 때 함께 알린다

% ── 재현성 ──
cfg.seed  = 20260930;
cfg.nRuns = 100;                    % 시나리오·가정·링크마다 반복 [답변 6]

% ── 시간 자원: AIS와 VDE-TER 모두 1분 = 2,250 slot, 두 채널은 동기화 [시나리오]
cfg.slotsPerMin = 2250;
cfg.slot_s      = 60 / cfg.slotsPerMin;   % 26.67 ms
cfg.frameSlots  = 90;               % VDE-TER TDMA frame = 15 hexslot = 90 slot [M2092 A4-4.14]

% ── 거리·주파수 ──
cfg.fc_Hz = 161.8375e6;             % VDE-TER upper leg (shore → ship) [M2092 A4-4.14]
cfg.shoreVictim_km = 5;             % 정상 shore – 피해 ship [시나리오, 답변 1: 고정]
cfg.s1.attackerVictim_km = 0.5;     % 시나리오 1 공격자 – 피해 ship [답변 2026-10-01]
cfg.s2.attackerVictim_km = 0.5;     % 시나리오 2 공격자 – 피해 ship. 시나리오 1과 같게 [답변 2026-10-01]
% 링크별 신호 대역 (Hz). 재밍 전력 J를 이 대역에 고르게 펴서 I0 = J / 대역 [M2092 Table 8]
cfg.bandwidth_Hz = containers.Map({11, 17, 19}, {25e3, 100e3, 100e3});

% ── 송수신기 [시나리오, 답변 3] ──
cfg.shore = struct('Pt_dBm', 41, 'Gain_dBi', 6, 'Cable_dB', 2.0, 'NF_dB', 6);
cfg.ship  = struct('Gain_dBi', 2.15, 'Cable_dB', 1.5, 'NF_dB', 7);   % 정상·공격자 ship 공통
% 공격자 ship 송신 전력은 Link ID별 [시나리오, M2092 Table 8의 출력과 같음]
cfg.attackerPt_dBm = containers.Map({11, 17, 19}, {41, 41, 38.1});

% ── 수신 판정: C/(N0+I0) ≥ 임계값이면 수신 성공 [답변 2]
% 임계값은 G1192 Table 6의 C/N0 threshold (dB-Hz)
cfg.cn0Threshold = containers.Map({11, 17, 19}, {43.8, 49.9, 59.1});
% 재밍·충돌 신호는 비율로 주지 않고 공격자 송신 전력과 거리로 링크 예산을 계산한다 [답변 2026-10-01]
% 같은 슬롯에 여러 신호가 오면 각 신호를 C로, 나머지를 I0로 놓고 따로 판정한다 (센 쪽이 살아남을 수 있다) [가정]

% ── 메시지 크기 ──
% Type 93 최대 payload, Data Session 조각 최대 payload (bit) [G1192 Table 7]
cfg.type93Bits   = containers.Map({11, 17, 19}, {304, 1744, 5488});
cfg.fragmentBits = containers.Map({11, 17, 19}, {280, 1720, 5464});
cfg.segHeader_B  = 4;               % Segment 헤더 [main link/segment/codec.py, 4.5-3 환경과 같음]
cfg.sigMsgBits   = 624;             % Signature message 전체 [G1192 Table 15]

% ── AIS Virtual AtoN (Type 21) [시나리오, G1192 6.1.1]
cfg.ais.msgId      = 21;
cfg.ais.slots      = 2;             % 2 slot을 차지한다
cfg.ais.channelId  = 0;             % AIS 1 (G1192 Table 15 Channel ID: 0=AIS1)
cfg.ais.startMode  = "random";      % "random": 매 회 1분(2,250 slot) 안에서 무작위로 [답변 5 해석]
                                    % "first" : 문서대로 첫 슬롯 고정

% ── VDE-TER 규칙 ──
cfg.frameDelay = 1;                 % 할당 뒤 다음 TDMA frame부터 DC 전송 [시나리오, M2092]
cfg.dataTdma   = 1;                 % DC는 TDMA 1 (upper leg LC 15, M2092 Fig 28) [가정: 문서의 LC 2는 lower leg]
% RAC 선택 (시나리오 2 가정 2의 shore) [시나리오: 후보 최소 8개 중 무작위]
cfg.racSelectionInterval = 235;     % slot = 6.3 s [M2092 A3-4.5.3과 같은 절의 SI] [가정]
cfg.racMinCandidates     = 8;

% ── 식별자·키·시각 ──
cfg.shoreMmsi = 4401001;            % 정상 shore MMSI (해안국 형식 00MIDxxxx, MID 440 = 한국) [시나리오: 임의 생성]
cfg.shoreKeySecret    = 20261001;   % shore 비밀 키 스칼라 (ECDSA P-256) [시나리오: 미리 생성]
cfg.attackerKeySecret = 20261002;   % 공격자 가짜 키 스칼라
cfg.epoch_s = posixtime(datetime(2026, 10, 1, 'TimeZone', 'UTC'));   % 슬롯 0의 UTC 시각 (Timestamp 기준)

% ── 서명 검증 규칙 [G1192 7.1.8] ──
cfg.freshness_s = 60;               % Timestamp가 수신 시각보다 60초 넘게 이르면 버린다
cfg.cacheLife_s = 60;               % 60초 안에 서명이 매칭되지 않은 AIS는 캐시에서 지운다
cfg.policy      = "first";          % "first": 먼저 온 서명으로 확정 [답변 4]
                                    % "wait" : 정상 서명이 올 때까지 기다려 실패 상태를 덮어쓴다 [B-2 방어]

% ── 시나리오 ──
cfg.s1.link = 11;                   % 시나리오 1: 링크 11 Data Session [시나리오]
cfg.s2.links = [17 19];             % 시나리오 2: 링크 17·19 Type 93 [시나리오]
cfg.s2.assumptions = ["asc", "rac"];  % 가정 1: 가장 가까운 ASC, 가정 2: RAC 무작위 선택

% ── 공격 실험 변형 (A: 공격자를 더 현실적으로) ──
% A-3) 재밍할 조각 번호. 1=Start(세션 자체가 안 열림), 2·3=첫 조각 수신 후 조립 실패
cfg.s1.jamFrag = 1;
% A-2) Rician 페이딩: 거리 스윕에서 수신 전력에 패킷 단위 무작위를 준다. 시나리오 1만
cfg.s1.fading     = false;          % true면 shore·공격자 수신 전력에 ricianFade를 더한다
cfg.s1.fadingK_dB = 6;              % 라이시안 K 팩터 [rician_fading_spec.md]
cfg.s1.sweep_km   = [0.5 2.0 3.5 5.0 10.0];   % 공격자–피해 ship 거리 스윕
% A-1) 공격자가 쓰는 슬롯 종류. 기본은 RAC·ASC 아무거나, "RAC"만 두면 RAC 전용
cfg.s2.attackerSlotKinds = ["RAC" "ASC"];

% ── 방어 기법 (B: 표준 절차에 대응책을 얹었을 때) ──
% B-1) 시나리오 1: Signature message 조각 3개를 TDMA 1 DC 14개 슬롯 중 무작위로 배치
%      공격자는 여전히 1~3번째 DC 슬롯 하나만 재밍(cfg.s1.jamFrag). 그 슬롯에 조각이 있어야 공격 성공
cfg.s1.defense = false;
% B-2) 시나리오 2: 수신기가 정상 서명을 기다려 가짜 서명 실패를 덮어쓴다. cfg.policy = "wait"

% ── 출력 ──
here = fileparts(mfilename('fullpath'));
cfg.resultsDir = fullfile(here, 'results');
end
