function checkSigAttack()
%CHECKSIGATTACK  시뮬레이션 부품과 시나리오를 손계산·공개 벡터·표준과 대조한다. 전부 [OK]가 떠야 한다.
%   결과 파일은 만들지 않는다 (runSigAttack이 만든다).
cfg = attackConfig();
ctx = attackContext(cfg);
near = @(a, b) abs(a - b) < 0.005;

% 1) slot map [M2092 Fig 26]
n = [0 6 12 18 24 30 78 84 1 79 85 89 108 114 2178 2184 2244 2245];
want = ["BBSC" "BBSC" "BBSC" "RAC" "ASC" "RAC" "RAC" "ASC" "DC" "DC" "DSCH" "DSCH" "RAC" "ASC" "RAC" "ASC" "ASC" "DSCH"];
assert(isequal(slotMap(n), want), 'slot map이 Fig 26과 다름');
k = slotMap(0:89);
assert(isequal([sum(k == "BBSC") sum(k == "RAC") sum(k == "ASC") sum(k == "DC") sum(k == "DSCH")], [3 6 6 70 5]), 'frame 구성');
assert(isequal(slotMap(0:89), slotMap(2160:2249)), '1분 동안 frame 반복');
assert(isequal([nextSlot(42, ["RAC" "ASC"]), nextSlot(43, "ASC"), nextSlot(2248, "ASC"), nextSlot(2, "DC", 1), nextSlot(80, "DC", 1)], ...
               [42 48 2274 7 91]), 'nextSlot');
fprintf('[OK] slot map: Fig 26 위치 18곳, frame 구성 3/6/6/70/5, 1분 반복, 가장 가까운 슬롯(1분 경계 포함)\n');

% 2) 링크 예산 [시나리오 식, 답변 2026-10-01]
C = linkBudget(cfg, "shore", 11, 5);
J = linkBudget(cfg, "attacker", 11, 0.5);
[~, c0] = decodeSlot(cfg, 11, C);
[ok, c1] = decodeSlot(cfg, 11, [C J]);
assert(near(C, -44.95) && near(J, -28.30) && near(c0, 122.05) && near(c1(1), 27.33) && ~ok(1), '시나리오 1 링크 예산');
r33 = decodeSlot(cfg, 11, [C linkBudget(cfg, "attacker", 11, 3.33)]);
r34 = decodeSlot(cfg, 11, [C linkBudget(cfg, "attacker", 11, 3.34)]);
assert(~r33(1) && r34(1), '재밍 경계 거리 3.33~3.34 km');
col = @(L, d) decodeSlot(cfg, L, [C linkBudget(cfg, "attacker", L, d)]);
assert(isequal(col(17, 5), [true false]) && isequal(col(19, 5), [false false]) && ...
       isequal(col(17, 0.5), [false true]) && isequal(col(19, 0.5), [false true]), '시나리오 2 충돌 판정');
fprintf('[OK] 링크 예산: C −44.95, J −28.30 dBm, C/N0 122.05 → 재밍 중 27.33 dB-Hz, 경계 3.33 km, 충돌 판정 4가지\n');

% 3) ECDSA: RFC 6979 A.2.5 공개 벡터 (P-256, SHA-256, "sample")
hx = @(s) uint8(sscanf(s, '%2x').');
xh = 'C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721';
sig = uint8(py.sig_ecdsa.sign(py.bytes(hx(xh)), py.bytes(uint8('sample'))));
assert(isequal(sig, [hx('EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716'), ...
                     hx('F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8')]), 'RFC 6979 서명');
kp = py.sig_ecdsa.keypair(py.int(xh, int32(16)));
assert(isequal(uint8(kp{2}), [4, hx('60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6'), ...
                                  hx('7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299')]), 'RFC 6979 공개 키');
fprintf('[OK] ECDSA P-256: RFC 6979 A.2.5 공개 벡터의 서명(r, s)과 공개 키 일치\n');

% 4) 메시지 구조 [M1371 Table 71, G1192 Table 15]
a = aisType21(cfg.shoreMmsi, 17);
bitsOf = @(v, i, j) bin2dec(char(v(i:j) + '0'));
assert(numel(a) == 272 && bitsOf(a, 1, 6) == 21 && bitsOf(a, 9, 38) == cfg.shoreMmsi && ...
       bitsOf(a, 220, 249) == 0 && bitsOf(a, 254, 259) == 17 && a(270) && ~a(271), 'AIS 21 필드');
m = struct('aisMsgId', 21, 'mmsi', cfg.shoreMmsi, 'channelId', 0, 'slot', 1234, 'timestamp', cfg.epoch_s + 41);
f = sigMessage("fieldBits", m);
assert(numel(f) == 112 && bitsOf(f, 1, 16) == 7 && bitsOf(f, 17, 22) == 1 && bitsOf(f, 23, 30) == 1 && ...
       bitsOf(f, 31, 36) == 21 && bitsOf(f, 37, 66) == cfg.shoreMmsi && bitsOf(f, 69, 80) == 1234 && ...
       bitsOf(f, 81, 112) == cfg.epoch_s + 41 && numel(f) + 512 == cfg.sigMsgBits, 'Signature message 필드');
good = sigMessage("sign", m, a, ctx.shore);
bad  = sigMessage("sign", m, a, ctx.attacker);
a2 = a;  a2(100) = ~a2(100);  m2 = m;  m2.timestamp = m.timestamp + 1;
assert(sigMessage("verify", m, a, ctx.shore.pub, good) && ~sigMessage("verify", m, a, ctx.shore.pub, bad) && ...
       ~sigMessage("verify", m, a2, ctx.shore.pub, good) && ~sigMessage("verify", m2, a, ctx.shore.pub, good), '서명 검증');
fprintf('[OK] 메시지: AIS 21 272 bit, Signature message 필드 112 + 서명 512 = 624 bit, 가짜 키·AIS 변조·Timestamp 1초 차이 거부\n');

% 5) 수신 상태기계 [G1192 7.1.8]
t0 = cfg.epoch_s + 1234 * cfg.slot_s;
meta = struct('msgId', 21, 'mmsi', cfg.shoreMmsi, 'channelId', 0, 'slot', 1234, 'time_s', t0);
m.timestamp = floor(t0);
a = aisType21(cfg.shoreMmsi, mod(floor(t0), 60));
good = sigMessage("sign", m, a, ctx.shore);
bad  = sigMessage("sign", m, a, ctx.attacker);
fresh = @() shipReceiver("ais", shipReceiver("new", cfg, ctx.store), a, meta);
feed = @(rx, s, t) shipReceiver("sig", rx, m, s, t);
st = @(rx) rx.entries(1).status;
rx = fresh();                                             assert(st(rx) == "Unverified", 'AIS 수신 직후');
rx = feed(fresh(), good, t0 + 0.5);                       assert(st(rx) == "Authenticated", '진짜 서명');
rx = feed(feed(fresh(), bad, t0 + 0.2), good, t0 + 0.4);  assert(st(rx) == "Authentication failed", '가짜 먼저');
rx = feed(feed(fresh(), good, t0 + 0.2), bad, t0 + 0.4);  assert(st(rx) == "Authenticated", '진짜 먼저');
rx = shipReceiver("tick", feed(fresh(), good, t0 + 61), t0 + 61);
assert(st(rx) == "Unverified" && ~rx.entries(1).inCache, '서명 없음 60초');
[~, r60] = shipReceiver("sig", fresh(), m, good, floor(t0) + 60);
[~, r61] = shipReceiver("sig", fresh(), m, good, floor(t0) + 60.01);
ms = m;  ms.slot = 1235;  [~, rs] = shipReceiver("sig", fresh(), ms, good, t0 + 1);
assert(r60 == "authenticated" && r61 == "stale" && rs == "nomatch", '신선도 경계·필드 매칭');
fprintf('[OK] 수신 상태기계: Unverified → 진짜 Authenticated, 가짜 먼저 Failed(진짜 무시), 서명 없음 Unverified, 60초 경계, 매칭 실패\n');

% 6) 시나리오 1 [손계산: AIS 40 → Type 90 48, Type 4 60, DC 91·97·103]
o = runScenario1(cfg, ctx, 40, true);
assert(isequal([o.slots.type90, o.slots.type4, o.slots.dc], [48 60 91 97 103]) && isequal(o.fragOk, [false true true]) && ...
       o.status == "Unverified", '시나리오 1 손계산 사례');
o = runScenario1(cfg, ctx, 2240, true);
assert(isequal([o.slots.type90, o.slots.type4, o.slots.dc], [2244 2274 2341 2347 2353]), '시나리오 1 1분 경계');
s = 0;  b = 0;
for n0 = 0:cfg.slotsPerMin - 1
    s = s + runScenario1(cfg, ctx, n0, true).success;
    b = b + runScenario1(cfg, ctx, n0, false).success;
end
assert(s == cfg.slotsPerMin && b == 0, '시나리오 1 전수');
fprintf('[OK] 시나리오 1: 손계산 슬롯 일치(1분 경계 포함), AIS 슬롯 2,250개 전부 공격 성공·공격 없으면 전부 인증\n');

% 7) 시나리오 2 [손계산: AIS 40 → 공격자 42 RAC, shore 48 ASC / AIS 46 → 둘 다 48]
c5 = cfg;   c5.s2.attackerVictim_km = 5;
c05 = cfg;  c05.s2.attackerVictim_km = 0.5;
assert(runScenario2(c5, ctx, 40, 17, "asc", true).status == "Authentication failed", 'S2 가짜 먼저');
assert(runScenario2(c5, ctx, 46, 17, "asc", true).status == "Authenticated", 'S2 5 km 링크 17 충돌');
assert(runScenario2(c5, ctx, 46, 19, "asc", true).status == "Unverified", 'S2 5 km 링크 19 충돌');
assert(runScenario2(c05, ctx, 46, 17, "asc", true).status == "Authentication failed", 'S2 0.5 km 충돌');
rng(1);
first = 0;  late = 0;  base = 0;
for n0 = 0:cfg.slotsPerMin - 1
    o = runScenario2(c5, ctx, n0, 17, "asc", true);
    first = first + ~o.collision;
    r = runScenario2(c5, ctx, n0, 17, "rac", true);
    late = late + (r.attackerSlot > r.shoreSlot);
    base = base + runScenario2(c5, ctx, n0, 17, "rac", false).success;
end
assert(first == 1350 && late == 0 && base == 0, 'S2 전수');
fprintf('[OK] 시나리오 2: 손계산 4가지, 가정 1 전수 60/40, 가정 2에서 공격자가 shore보다 늦은 경우 0, 공격 없으면 전부 인증\n');

% 8) A-3 재밍 조각 번호 (2·3번째 슬롯 재밍)
for jf = 1:3
    cj = cfg;  cj.s1.jamFrag = jf;
    o = runScenario1(cj, ctx, 40, true);
    want = true(1, 3);  want(jf) = false;          % 재밍한 조각만 수신 실패
    assert(isequal(o.fragOk, want) && o.status == "Unverified", 'A-3 재밍 조각 번호');
    assert((jf == 1) == ~o.fragOk(1), 'A-3 첫 조각 수신 여부');   % 1번은 Start 유실, 2·3번은 Start 수신
end
fprintf('[OK] A-3: 재밍 조각 1/2/3 모두 조립 실패(Unverified), 2·3번은 첫 조각(Start)은 수신됨\n');

% 9) A-2 Rician 페이딩 [rician_fading_spec.md]
rng(7);  g = arrayfun(@(~) 10^(ricianFade(6)/10), 1:20000);
assert(abs(mean(g) - 1) < 0.02, 'A-2 |h|^2 평균 1');          % 평균 이득 0 dB
cf = cfg;  cf.s1.fading = false;
assert(isequal(runScenario1(cf, ctx, 40, true).fragOk, [false true true]), 'A-2 페이딩 꺼짐=기존');
cf.s1.fading = true;  cf.s1.attackerVictim_km = 3.5;   % 임계거리 3.34 km 바로 바깥
rng(1);  s = 0;  N = 120;
for r = 1:N, s = s + runScenario1(cf, ctx, 40, true).success; end
assert(s > 0 && s < N, 'A-2 임계거리 부근+페이딩은 성공·실패가 섞임');   % 3.5 km에서 확률적
fprintf('[OK] A-2: Rician |h|^2 평균 1, 페이딩 꺼면 기존과 동일, 3.5 km 페이딩은 성공률 0<p<100%% (%d/%d)\n', s, N);

% 10) A-1 공격자 RAC 전용
cr = cfg;  cr.s2.attackerSlotKinds = "RAC";
o = runScenario2(cr, ctx, 40, 17, "asc", true);
assert(slotMap(o.attackerSlot) == "RAC", 'A-1 공격자 슬롯이 RAC');
rng(1);  racLate = 0;  mixLate = 0;  starts = 0:15:cfg.slotsPerMin - 1;   % 150개 표본
for n0 = starts
    racLate = racLate + (runScenario2(cr,  ctx, n0, 17, "asc", true).success == false);
    mixLate = mixLate + (runScenario2(cfg, ctx, n0, 17, "asc", true).success == false);
end
assert(racLate > mixLate, 'A-1 RAC 전용이면 공격 실패가 더 늘어남');   % ASC를 버리면 공격자가 느려짐
fprintf('[OK] A-1: 공격자 슬롯이 RAC, RAC 전용이면 공격 실패가 RAC·ASC 혼용보다 많음(표본 %d개 중 %d > %d)\n', numel(starts), racLate, mixLate);

% 11) B-1 시나리오 1 방어: DC 무작위 배치
cb = cfg;  cb.s1.defense = true;  cb.s1.jamFrag = 1;
rng(1);  s = 0;  N = 200;
for r = 1:N, s = s + runScenario1(cb, ctx, 40, true).success; end
p = 100*s/N;
assert(p > 5 && p < 40, 'B-1 무작위 배치면 성공률이 3/14 부근으로 떨어짐');   % 기존 100% → ~21%
fprintf('[OK] B-1: DC 무작위 배치면 고정 슬롯 재밍 성공률 %.0f%% (3/14≈21%%, 방어 없으면 100%%)\n', p);

% 12) B-2 시나리오 2 방어: 정상 서명 대기·덮어쓰기
cw = cfg;  cw.policy = "wait";
freshW = @() shipReceiver("ais", shipReceiver("new", cw, ctx.store), a, meta);
feedW = @(rx, sg, tt) shipReceiver("sig", rx, m, sg, tt);
assert(st(feedW(feedW(freshW(), bad, t0+0.2), good, t0+0.4)) == "Authenticated", 'B-2 가짜 먼저여도 정상 서명이 덮어씀');
assert(st(feedW(feedW(freshW(), good, t0+0.2), bad, t0+0.4)) == "Authenticated", 'B-2 정상 뒤 가짜는 무시');
rng(1);  sd = 0;  s0 = 0;  N2 = 120;
for i = 1:N2
    n0 = randi([0, cfg.slotsPerMin-1]);
    sd = sd + runScenario2(cw,  ctx, n0, 17, "asc", true).success;
    s0 = s0 + runScenario2(cfg, ctx, n0, 17, "asc", true).success;
end
assert(sd < s0 && s0 == N2, 'B-2 방어가 공격 성공률을 낮춤');   % 방어 없음 100% → 방어 시 충돌만 성공
fprintf('[OK] B-2: wait가 가짜 실패를 덮어씀, 방어 시 성공 %d/%d < 방어 없음 %d/%d\n', sd, N2, s0, N2);
fprintf('시뮬레이션 점검 완료.\n');
end
