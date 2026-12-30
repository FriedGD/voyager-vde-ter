function [S, T] = runSigAttack()
%RUNSIGATTACK  공격 변형(A)과 방어 기법(B)을 조건별로 cfg.nRuns회 돌려 공격 성공률을 낸다
%   [S, T] = runSigAttack()        S: 조건별 요약, T: 회차별 결과
%
%   모든 조건이 같은 AIS 송신 슬롯 목록을 쓴다 (조건끼리 짝지어 비교할 수 있게).
%   공격 성공 = 최종 상태가 Authenticated가 아님. 공격을 끈 기준선도 같은 슬롯으로 돌린다.
%   조건 묶음:
%     s1_dist : 시나리오 1 거리 스윕 + Rician 페이딩 [A-2]
%     s1_def  : 시나리오 1 재밍 조각 1·2·3 × DC 무작위 배치 방어 [A-3, B-1]
%     s2      : 시나리오 2 링크·가정 × {기존, RAC 전용, 서명 대기 방어} [A-1, B-2]
%   결과: results/sigattack_summary.csv, sigattack_runs.csv,
%         fig_s1_distance.png, fig_s1_defense.png, fig_s2.png
cfg = attackConfig();
ctx = attackContext(cfg);
if ~exist(cfg.resultsDir, 'dir'), mkdir(cfg.resultsDir); end

rng(cfg.seed);
starts = randi([0, cfg.slotsPerMin - 1], cfg.nRuns, 1);

cond = buildConditions(cfg);
rows = cell(numel(cond), 1);
for c = 1:numel(cond)
    rows{c} = runCondition(cfg, ctx, cond(c), starts, c);
end
T = vertcat(rows{:});
S = summarize(T);

writetable(S, fullfile(cfg.resultsDir, 'sigattack_summary.csv'));
writetable(T, fullfile(cfg.resultsDir, 'sigattack_runs.csv'));
disp(S(:, {'group', 'label', 'success_pct', 'ci95_low', 'ci95_high', 'collision_pct', 'baseline_not_auth'}));
plotS1Distance(cfg, S);
plotS1Defense(cfg, S);
plotS2(cfg, S);
end


function cond = buildConditions(cfg)
% 조건 하나 = 설정값 묶음. group으로 그래프를 가른다
mkc = @(g, lab, sc, L, a, km, fad, jf, def, am, pol) struct('group', g, 'label', lab, ...
    'scenario', sc, 'link', L, 'assumption', a, 'km', km, 'fading', fad, 'jamFrag', jf, ...
    'defense', def, 'attackerMode', am, 'policy', pol);
cond = struct([]);
% [A-2] 시나리오 1 거리 스윕 (페이딩 ON, 재밍 1번, 방어 없음)
for d = cfg.s1.sweep_km
    cond = [cond, mkc("s1_dist", sprintf("%.1f km", d), 1, cfg.s1.link, "-", d, true, 1, false, "-", "first")]; %#ok<AGROW>
end
% [A-3, B-1] 시나리오 1 재밍 조각 1·2·3 × 방어 없음/적용 (0.5 km, 페이딩 OFF)
for jf = 1:3
    cond = [cond, mkc("s1_def", sprintf("조각 %d·방어없음", jf), 1, cfg.s1.link, "-", cfg.s1.attackerVictim_km, false, jf, false, "-", "first")]; %#ok<AGROW>
    cond = [cond, mkc("s1_def", sprintf("조각 %d·방어",   jf), 1, cfg.s1.link, "-", cfg.s1.attackerVictim_km, false, jf, true,  "-", "first")]; %#ok<AGROW>
end
% [A-1, B-2] 시나리오 2 링크·가정 × {기존(RAC+ASC), RAC 전용, 방어(wait)}
for L = cfg.s2.links
    for a = cfg.s2.assumptions
        cond = [cond, mkc("s2", sprintf("링크%d·%s·기존",    L, a), 2, L, a, cfg.s2.attackerVictim_km, false, 1, false, "mix", "first")]; %#ok<AGROW>
        cond = [cond, mkc("s2", sprintf("링크%d·%s·RAC전용", L, a), 2, L, a, cfg.s2.attackerVictim_km, false, 1, false, "rac", "first")]; %#ok<AGROW>
        cond = [cond, mkc("s2", sprintf("링크%d·%s·방어",    L, a), 2, L, a, cfg.s2.attackerVictim_km, false, 1, false, "mix", "wait")];  %#ok<AGROW>
    end
end
end


function T = runCondition(cfg, ctx, cd, starts, idx)
% 한 조건을 nRuns회. 공격·기준선을 같은 seed로 돌려 무작위 선택(페이딩·RAC·배치)을 맞춘다
n = numel(starts);
c = cfg;  c.policy = cd.policy;
if cd.scenario == 1
    c.s1.attackerVictim_km = cd.km;  c.s1.fading = cd.fading;
    c.s1.jamFrag = cd.jamFrag;       c.s1.defense = cd.defense;
else
    c.s2.attackerVictim_km = cd.km;
    if cd.attackerMode == "rac", c.s2.attackerSlotKinds = "RAC"; else, c.s2.attackerSlotKinds = ["RAC" "ASC"]; end
end
% 시드 키: 시나리오 2는 (링크·가정)으로 묶어 기존·RAC전용·방어가 shore의 RAC 무작위 선택을
% 똑같이 쓰게 한다. 그래야 같은 조건의 충돌이 일치해 기존↔방어를 바로 비교할 수 있다
if cd.scenario == 2
    key = cfg.seed + 100000 * cd.link + 1000 * (cd.assumption == "rac");
else
    key = cfg.seed + 1000 * idx;
end
collision = false(n, 1);  status = strings(n, 1);  base = strings(n, 1);
for r = 1:n
    rng(key + r);
    if cd.scenario == 1
        o = runScenario1(c, ctx, starts(r), true);
        rng(key + r);
        b = runScenario1(c, ctx, starts(r), false);
    else
        o = runScenario2(c, ctx, starts(r), cd.link, cd.assumption, true);
        collision(r) = o.collision;
        rng(key + r);
        b = runScenario2(c, ctx, starts(r), cd.link, cd.assumption, false);
    end
    status(r) = o.status;  base(r) = b.status;
end
T = table(repmat(idx, n, 1), repmat(cd.group, n, 1), repmat(cd.label, n, 1), repmat(cd.scenario, n, 1), ...
    repmat(cd.link, n, 1), repmat(string(cd.assumption), n, 1), repmat(cd.km, n, 1), repmat(cd.fading, n, 1), ...
    repmat(cd.jamFrag, n, 1), repmat(cd.defense, n, 1), repmat(string(cd.attackerMode), n, 1), repmat(string(cd.policy), n, 1), ...
    (1:n).', starts, collision, status, base, ...
    'VariableNames', {'cond_id', 'group', 'label', 'scenario', 'link', 'assumption', 'km', 'fading', ...
                      'jamFrag', 'defense', 'attackerMode', 'policy', 'run', 'ais_slot', 'collision', 'status', 'baseline_status'});
end


function S = summarize(T)
[g, id] = findgroups(T.cond_id);
first = @(v) splitapply(@(x) x(1), v, g);
S = table(id, 'VariableNames', {'cond_id'});
S.group        = first(T.group);
S.label        = first(T.label);
S.scenario     = first(T.scenario);
S.link         = first(T.link);
S.assumption   = first(T.assumption);
S.km           = first(T.km);
S.fading       = first(T.fading);
S.jamFrag      = first(T.jamFrag);
S.defense      = first(T.defense);
S.attackerMode = first(T.attackerMode);
S.policy       = first(T.policy);
S.runs         = splitapply(@numel, T.run, g);
S.success_pct  = splitapply(@(s) 100 * mean(s ~= "Authenticated"), T.status, g);
[lo, hi] = splitapply(@wilson, T.status ~= "Authenticated", g);
S.ci95_low  = lo;
S.ci95_high = hi;
S.auth_failed   = splitapply(@(s) sum(s == "Authentication failed"), T.status, g);
S.unverified    = splitapply(@(s) sum(s == "Unverified"), T.status, g);
S.authenticated = splitapply(@(s) sum(s == "Authenticated"), T.status, g);
S.collision_pct = splitapply(@(x) 100 * mean(x), T.collision, g);
S.baseline_not_auth = splitapply(@(s) sum(s ~= "Authenticated"), T.baseline_status, g);
S = sortrows(S, 'cond_id');
end


function [lo, hi] = wilson(x)
% 성공률의 95% Wilson 구간 (%). 100% 같은 극단값에서도 구간이 0이 되지 않는다
n = numel(x);  p = mean(x);  z = 1.96;
ctr = (p + z^2 / (2*n)) / (1 + z^2 / n);
hw  = z * sqrt(p * (1 - p) / n + z^2 / (4*n^2)) / (1 + z^2 / n);
lo = 100 * (ctr - hw);
hi = 100 * (ctr + hw);
end


function plotS1Distance(cfg, S)
% [A-2] 거리별 공격 성공률 곡선 (페이딩으로 임계거리가 완만한 곡선이 된다)
D = sortrows(S(S.group == "s1_dist", :), 'km');
fig = figure('Name', '시나리오 1 거리 스윕', 'Theme', 'light', 'Position', [100 100 760 430]);
errorbar(D.km, D.success_pct, D.success_pct - D.ci95_low, D.ci95_high - D.success_pct, ...
    '-o', 'LineWidth', 1.5, 'Color', [0.80 0.25 0.20], 'MarkerFaceColor', [0.80 0.25 0.20]);
ylim([0 110]);  xlim([0 max(D.km) + 0.5]);  grid on;
xlabel('공격자–피해 ship 거리 (km)');  ylabel('공격 성공률 (%)');
title(sprintf('시나리오 1 거리 스윕 + Rician 페이딩 (링크 11, K=%d dB, 조건당 %d회, 막대는 95%% 구간)', ...
    cfg.s1.fadingK_dB, cfg.nRuns));
exportgraphics(fig, fullfile(cfg.resultsDir, 'fig_s1_distance.png'), 'Resolution', 200);
end


function plotS1Defense(cfg, S)
% [A-3, B-1] 재밍 조각별 방어 없음 vs DC 무작위 배치
D = S(S.group == "s1_def", :);
jf = [1 2 3];  Y = zeros(3, 2);
for i = 1:3
    Y(i, 1) = D.success_pct(D.jamFrag == jf(i) & ~D.defense);
    Y(i, 2) = D.success_pct(D.jamFrag == jf(i) &  D.defense);
end
fig = figure('Name', '시나리오 1 방어', 'Theme', 'light', 'Position', [100 100 700 430]);
b = bar(categorical("재밍 조각 " + string(jf)), Y);
b(1).FaceColor = [0.80 0.25 0.20];  b(2).FaceColor = [0.30 0.55 0.75];
ylim([0 110]);  ylabel('공격 성공률 (%)');  grid on;
legend({'방어 없음', 'DC 슬롯 무작위 배치'}, 'Location', 'northeast');
title(sprintf('시나리오 1 방어: DC 슬롯 무작위 배치 (링크 11, %.1f km, 조건당 %d회)', ...
    cfg.s1.attackerVictim_km, cfg.nRuns));
exportgraphics(fig, fullfile(cfg.resultsDir, 'fig_s1_defense.png'), 'Resolution', 200);
end


function plotS2(cfg, S)
% [A-1, B-2] 링크·가정별 {기존, RAC 전용, 방어}
D = S(S.group == "s2", :);
grps = strings(1, 4);  Y = zeros(4, 3);  k = 0;
for L = cfg.s2.links
    for ai = 1:numel(cfg.s2.assumptions)
        a = cfg.s2.assumptions(ai);  k = k + 1;
        grps(k) = sprintf("링크 %d · 가정 %d", L, ai);
        Y(k, 1) = s2val(D, L, a, "mix", "first");
        Y(k, 2) = s2val(D, L, a, "rac", "first");
        Y(k, 3) = s2val(D, L, a, "mix", "wait");
    end
end
fig = figure('Name', '시나리오 2 변형·방어', 'Theme', 'light', 'Position', [100 100 900 450]);
b = bar(categorical(grps, grps), Y);
b(1).FaceColor = [0.80 0.25 0.20];  b(2).FaceColor = [0.95 0.65 0.20];  b(3).FaceColor = [0.30 0.55 0.75];
ylim([0 110]);  ylabel('공격 성공률 (%)');  grid on;
legend({'기존 (RAC·ASC)', 'RAC 전용 공격', '서명 대기 방어'}, 'Location', 'northoutside', 'Orientation', 'horizontal');
title(sprintf('시나리오 2: 공격자 변형과 방어 (링크 17·19, %.1f km, 조건당 %d회)', ...
    cfg.s2.attackerVictim_km, cfg.nRuns));
exportgraphics(fig, fullfile(cfg.resultsDir, 'fig_s2.png'), 'Resolution', 200);
end


function v = s2val(D, L, a, mode, pol)
v = D.success_pct(D.link == L & D.assumption == a & D.attackerMode == mode & D.policy == pol);
end
