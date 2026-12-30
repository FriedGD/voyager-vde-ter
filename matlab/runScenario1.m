function out = runScenario1(cfg, ctx, aisStart, attack)
%RUNSCENARIO1  시나리오 1: Data Session 타이밍 예측 재밍 (링크 11) 한 회
%   aisStart : AIS 송신을 시작하는 슬롯 번호 n
%   attack   : true면 공격자가 첫 DC 슬롯을 재밍, false면 공격 없는 기준선
%
%   흐름 (슬롯 번호 n으로 진행, 반복 한 번 = 한 슬롯)
%   1) shore → ship (AIS): Virtual AtoN, 슬롯 n, n+1. AIS 채널은 공격하지 않으므로 항상 수신 [시나리오]
%   2) shore → ship (VDE-TER ASC): AIS가 끝난 뒤 가장 가까운 ASC에 Type 90, 그다음 ASC에 Type 4 [M2092 Fig 32]
%      [가정: 문서에 시점이 없어 가장 가까운 ASC 두 개로. 공격자는 Type 4를 보고 DC를 알므로 결과와 무관]
%   3) shore → ship (DC): Type 4가 있는 frame의 다음 frame부터 TDMA 1 DC에 조각 전송 [frame delay 1]
%      Signature message 78 B + Segment 헤더 4 B = 82 B → 링크 11 조각(35 B) 3개. broadcast라 ACK·재전송 없음 [M2092 A4-4.28.1]
%      공격자(피해 ship에서 0.5 km)는 첫 DC 슬롯에 같은 링크 11 신호를 송신 [답변 2026-10-01]
%   4) 피해 ship: 첫 조각(Start)이 있어야 세션이 열리고, 조각이 모두 와야 Signature message가 완성된다
%      완성되면 검증, 아니면 서명이 오지 않은 것 → 60초 뒤에도 Unverified [G1192 7.1.8]
link = cfg.s1.link;
slot_s = cfg.slot_s;
tOf = @(n) cfg.epoch_s + n * slot_s;          % 슬롯 n이 시작하는 UTC 시각

% 1) AIS
n0 = aisStart;
aisBits = aisType21(cfg.shoreMmsi, mod(floor(tOf(n0)), 60));
rx = shipReceiver("new", cfg, ctx.store);
rx = shipReceiver("ais", rx, aisBits, struct('msgId', cfg.ais.msgId, 'mmsi', cfg.shoreMmsi, ...
    'channelId', cfg.ais.channelId, 'slot', mod(n0, cfg.slotsPerMin), 'time_s', tOf(n0)));

% 2) Type 90, Type 4 (ASC)
n90 = nextSlot(n0 + cfg.ais.slots, "ASC");
n4  = nextSlot(n90 + 1, "ASC");
C = linkBudget(cfg, "shore", link, cfg.shoreVictim_km);
assert(decodeSlot(cfg, link, C), 'runScenario1:ctrl', 'Type 90/4가 방해 없이도 수신되지 않음');

% 3) DC 조각
nFrag = ceil((cfg.sigMsgBits / 8 + cfg.segHeader_B) / (cfg.fragmentBits(link) / 8));
frameStart = (floor(n4 / cfg.frameSlots) + cfg.frameDelay) * cfg.frameSlots;
% 이 frame의 TDMA 1 DC 슬롯 전부 (14개) [M2092 Fig 26]
ns = frameStart + (0:cfg.frameSlots - 1);
[kind, tdma] = slotMap(ns);
dcAll = ns(kind == "DC" & tdma == cfg.dataTdma);
% [B-1] 방어: 조각 3개를 14개 DC 슬롯 중 무작위로 배치. 기본은 앞 3개 연속(기존)
if cfg.s1.defense
    dc = sort(dcAll(randperm(numel(dcAll), nFrag)));
else
    dc = dcAll(1:nFrag);
end
jamSlot = dcAll(cfg.s1.jamFrag);              % 공격자가 재밍하는 DC 위치 (1·2·3번째 슬롯) [A-3, B-1]
% [A-2] 패킷 단위 Rician 페이딩: Signature message는 한 패킷이라 세 조각에 같은 shore 값,
% 공격자 재밍은 독립된 값. 꺼 두면 둘 다 0 dB (시나리오 1만)
fadeShore = 0;  fadeAtt = 0;
if cfg.s1.fading
    fadeShore = ricianFade(cfg.s1.fadingK_dB);
    fadeAtt   = ricianFade(cfg.s1.fadingK_dB);
end
Cdc  = C + fadeShore;
Jatt = linkBudget(cfg, "attacker", link, cfg.s1.attackerVictim_km) + fadeAtt;
fragOk = false(1, nFrag);
cn0 = zeros(1, nFrag);
for k = 1:nFrag
    P = Cdc;
    if attack && dc(k) == jamSlot        % 재밍 슬롯에 놓인 조각만 간섭 [A-3 재밍 위치, B-1 무작위 배치]
        P = [Cdc, Jatt];
    end
    [ok, c] = decodeSlot(cfg, link, P);
    fragOk(k) = ok(1);
    cn0(k) = c(1);
end

% 4) 피해 ship: Start가 없으면 세션이 열리지 않고, 하나라도 빠지면 Segment가 완성되지 않는다
m = struct('aisMsgId', cfg.ais.msgId, 'mmsi', cfg.shoreMmsi, 'channelId', cfg.ais.channelId, ...
    'slot', mod(n0, cfg.slotsPerMin), 'timestamp', floor(tOf(n0)));
sigResult = "none";
if all(fragOk)
    sig = sigMessage("sign", m, aisBits, ctx.shore);
    [rx, sigResult] = shipReceiver("sig", rx, m, sig, tOf(dc(end)));
end
rx = shipReceiver("tick", rx, tOf(n0) + cfg.cacheLife_s + 1);

out.status  = rx.entries(1).status;
out.success = out.status ~= "Authenticated";   % 공격 성공 = 정상 서명으로 인증되지 못함 [시나리오]
out.sigResult = sigResult;
out.slots   = struct('ais', n0, 'type90', n90, 'type4', n4, 'dc', dc);
out.fragOk  = fragOk;
out.cn0     = cn0;
out.jamFrag = cfg.s1.jamFrag;
end
