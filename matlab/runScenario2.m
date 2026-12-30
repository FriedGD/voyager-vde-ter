function out = runScenario2(cfg, ctx, aisStart, link, assumption, attack)
%RUNSCENARIO2  시나리오 2: 서명 검증 새치기 (링크 17·19, Type 93) 한 회
%   aisStart   : AIS 송신을 시작하는 슬롯 번호 n
%   link       : 17 | 19
%   assumption : "asc" (가정 1: shore가 가장 가까운 ASC) | "rac" (가정 2: shore가 RAC를 무작위 선택)
%   attack     : true면 공격자가 가짜 서명을 보낸다, false면 공격 없는 기준선
%   공격자 – 피해 ship 거리는 cfg.s2.attackerVictim_km. 가정 2의 무작위 선택은 호출 쪽 rng를 따른다
%
%   흐름
%   1) shore → ship (AIS): 슬롯 n, n+1. 항상 수신 [시나리오]
%   2) shore → broadcast (Type 93): AIS가 끝난 뒤
%        가정 1: 가장 가까운 ASC   가정 2: 선택 구간 안 RAC 후보(최소 8개) 중 무작위 [시나리오, 답변 5]
%   3) 공격자 → broadcast (Type 93): AIS 수신이 끝난 뒤 가장 가까운 RAC 또는 ASC [답변 5]
%      필드는 AIS에 맞춰 채우고(MMSI = shore, Timestamp = AIS 송신 초) 가짜 키로 서명한다
%      서명 생성은 한 슬롯(26.7 ms) 안에 끝나므로 처리 시간은 0 [가정]
%   4) 피해 ship: 슬롯 순서대로 받는다. 같은 슬롯에 둘이 오면 decodeSlot으로 각각 판정한다
%      먼저 판정된 서명으로 확정 [답변 4]
slot_s = cfg.slot_s;
tOf = @(n) cfg.epoch_s + n * slot_s;
assert(ismember(link, cfg.s2.links), 'runScenario2:link', '시나리오 2는 링크 17·19: %d', link);
assert(cfg.sigMsgBits / 8 + cfg.segHeader_B <= cfg.type93Bits(link) / 8, 'runScenario2:size', ...
    'Signature message가 링크 %d Type 93 한 번에 들어가지 않음', link);

% 1) AIS
n0 = aisStart;
aisBits = aisType21(cfg.shoreMmsi, mod(floor(tOf(n0)), 60));
rx = shipReceiver("new", cfg, ctx.store);
rx = shipReceiver("ais", rx, aisBits, struct('msgId', cfg.ais.msgId, 'mmsi', cfg.shoreMmsi, ...
    'channelId', cfg.ais.channelId, 'slot', mod(n0, cfg.slotsPerMin), 'time_s', tOf(n0)));
nEnd = n0 + cfg.ais.slots;                    % AIS가 끝난 뒤 첫 슬롯

% 서명 대상 필드는 진짜·가짜가 같다 (가짜는 AIS를 보고 채운다)
m = struct('aisMsgId', cfg.ais.msgId, 'mmsi', cfg.shoreMmsi, 'channelId', cfg.ais.channelId, ...
    'slot', mod(n0, cfg.slotsPerMin), 'timestamp', floor(tOf(n0)));

% 2) shore 송신 슬롯
switch assumption
    case "asc"
        nS = nextSlot(nEnd, "ASC");
    case "rac"
        win = nEnd + (0:cfg.racSelectionInterval - 1);
        cand = win(slotMap(win) == "RAC");
        assert(numel(cand) >= cfg.racMinCandidates, 'runScenario2:rac', 'RAC 후보가 %d개뿐', numel(cand));
        nS = cand(randi(numel(cand)));
    otherwise
        error('runScenario2:assumption', '가정은 "asc" 또는 "rac": %s', assumption);
end
tx = struct('who', "shore", 'slot', nS, 'P', linkBudget(cfg, "shore", link, cfg.shoreVictim_km), ...
    'sig', sigMessage("sign", m, aisBits, ctx.shore));

% 3) 공격자 송신 슬롯
if attack
    nA = nextSlot(nEnd, cfg.s2.attackerSlotKinds);   % [A-1] "RAC"만 두면 RAC 전용 공격자
    tx(2) = struct('who', "attacker", 'slot', nA, ...
        'P', linkBudget(cfg, "attacker", link, cfg.s2.attackerVictim_km), ...
        'sig', sigMessage("sign", m, aisBits, ctx.attacker));
end

% 4) 슬롯 순서대로 수신 판정 → 수신기
got = false(1, numel(tx));
order = [];
for n = unique([tx.slot])
    k = find([tx.slot] == n);
    ok = decodeSlot(cfg, link, [tx(k).P]);
    got(k) = ok;
    kk = k(ok);
    order = [order, kk(randperm(numel(kk)))]; %#ok<AGROW>  같은 슬롯에서 둘 다 살아남으면 순서는 무작위
end
res = strings(1, numel(tx));
for k = order
    [rx, res(k)] = shipReceiver("sig", rx, m, tx(k).sig, tOf(tx(k).slot));
end
rx = shipReceiver("tick", rx, tOf(n0) + cfg.cacheLife_s + 1);

out.status  = rx.entries(1).status;
out.success = out.status ~= "Authenticated";
out.shoreSlot = nS;
out.attackerSlot = NaN;
if attack
    out.attackerSlot = tx(2).slot;
end
out.collision = attack && tx(1).slot == tx(2).slot;
out.received  = got;                          % [shore, attacker] 수신 여부
out.results   = res;                          % 수신기 처리 결과 ("authenticated", "failed", "ignored", …)
end
