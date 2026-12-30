function plotScenarioFlow()
%PLOTSCENARIOFLOW  시나리오 1·2를 실제로 한 회씩 돌려 슬롯 흐름을 그린다
%   슬롯 번호는 runScenario1·2가 돌려준 값을 그대로 쓴다 (손으로 그린 그림이 아님).
%   AIS 슬롯 40·46은 checkSigAttack의 손계산 사례와 같다.
%   결과: results/fig_flow_s1.png, fig_flow_s2.png
cfg = attackConfig();
ctx = attackContext(cfg);
if ~exist(cfg.resultsDir, 'dir'), mkdir(cfg.resultsDir); end

% 시나리오 1: AIS 슬롯 40
o = runScenario1(cfg, ctx, 40, true);
lanes = ["AIS (shore)", "VDE-TER ASC (shore)", "VDE-TER DC, TDMA 1 (shore)", "공격자"];
b = {1, o.slots.ais, cfg.ais.slots, "ais", "AIS 21"
     2, o.slots.type90, 1, "shore", "Type 90"
     2, o.slots.type4,  1, "shore", "Type 4"
     4, o.slots.dc(1),  1, "attacker", "재밍"};
for k = 1:numel(o.slots.dc)
    b(end + 1, :) = {3, o.slots.dc(k), 1, "shore", sprintf("조각 %d", k)}; %#ok<AGROW>
end
fig = figure('Theme', 'light', 'Position', [100 100 1100 330]);
ax = axes(fig);
drawLanes(ax, lanes, b, [o.slots.ais - 2, o.slots.dc(end) + 4], ...
    struct('lane', 2, 'kind', "ASC"), struct('lane', 3, 'kind', "DC", 'tdma', cfg.dataTdma));
xline(ax, floor(o.slots.type4 / cfg.frameSlots + cfg.frameDelay) * cfg.frameSlots - 0.5, '--', '다음 TDMA frame →', ...
    'LabelOrientation', 'horizontal', 'LabelVerticalAlignment', 'top', 'LabelHorizontalAlignment', 'left', 'FontSize', 9);
lost = o.slots.dc(~o.fragOk);
text(ax, lost + 0.7, ones(size(lost)), '수신 실패', 'Color', [0.80 0.25 0.20], 'FontSize', 9, 'VerticalAlignment', 'middle');
xlabel(ax, xlab(cfg));
title(ax, sprintf('시나리오 1 (링크 11): AIS 슬롯 %d → 첫 DC 슬롯 재밍 → 최종 %s', o.slots.ais, o.status));
exportgraphics(fig, fullfile(cfg.resultsDir, 'fig_flow_s1.png'), 'Resolution', 200);

% 시나리오 2: 가정 1 두 경우와 가정 2 한 경우 (링크 17)
cases = {40, "asc", '가정 1 (ASC), AIS 슬롯 40'
         46, "asc", '가정 1 (ASC), AIS 슬롯 46: 같은 슬롯 충돌'
         40, "rac", '가정 2 (RAC 무작위), AIS 슬롯 40'};
fig = figure('Theme', 'light', 'Position', [100 100 1100 780]);
t = tiledlayout(fig, size(cases, 1), 1, 'TileSpacing', 'compact');
lanes = ["AIS (shore)", "VDE-TER (공격자)", "VDE-TER (shore)"];
for c = 1:size(cases, 1)
    [n0, a, name] = cases{c, :};
    rng(cfg.seed);
    o = runScenario2(cfg, ctx, n0, 17, a, true);
    b = {1, n0, cfg.ais.slots, "ais", "AIS 21"
         2, o.attackerSlot, 1, "attacker", "가짜 서명"
         3, o.shoreSlot, 1, "shore", "진짜 서명"};
    shoreKind = "ASC";
    if a == "rac", shoreKind = "RAC"; end
    drawLanes(nexttile(t), lanes, b, [n0 - 2, max(o.shoreSlot, n0 + 12) + 4], ...
        struct('lane', 2, 'kind', ["RAC" "ASC"]), struct('lane', 3, 'kind', shoreKind));
    title(sprintf('%s → 최종 %s', name, o.status), 'FontWeight', 'normal');
end
title(t, '시나리오 2 (링크 17): 서명 검증 새치기', 'FontWeight', 'bold');
xlabel(t, xlab(cfg));
exportgraphics(fig, fullfile(cfg.resultsDir, 'fig_flow_s2.png'), 'Resolution', 200);
end


function drawLanes(ax, lanes, blocks, xr, varargin)
% 레인마다 쓸 수 있는 슬롯을 옅게 깔고, 그 위에 송신 블록을 그린다
col = dictionary(["ais" "shore" "attacker"], {[0.45 0.45 0.45], [0.20 0.45 0.75], [0.80 0.25 0.20]});
hold(ax, 'on');
nL = numel(lanes);
y = @(lane) nL - lane;                          % 위에서부터 레인 1
for s = varargin                                % 후보 슬롯 배경
    s = s{1}; %#ok<FXSET>
    n = xr(1):xr(2);
    [kind, tdma] = slotMap(n);
    pick = ismember(kind, s.kind);
    if isfield(s, 'tdma'), pick = pick & tdma == s.tdma; end
    for x = n(pick)
        rectangle(ax, 'Position', [x - 0.5, y(s.lane) - 0.22, 1, 0.44], 'FaceColor', [0.92 0.92 0.92], 'EdgeColor', 'none');
    end
end
for k = 1:size(blocks, 1)
    [lane, n, w, who, label] = blocks{k, :};
    rectangle(ax, 'Position', [n - 0.5, y(lane) - 0.22, w, 0.44], 'FaceColor', col{who}, 'EdgeColor', 'none');
    text(ax, n - 0.5, y(lane) + 0.27, sprintf('%s (%d)', label, n), ...
        'HorizontalAlignment', 'left', 'VerticalAlignment', 'bottom', 'FontSize', 9);
end
set(ax, 'YTick', 0:nL - 1, 'YTickLabel', flip(lanes), 'TickLabelInterpreter', 'none', 'YLim', [-0.4, nL - 0.4], ...
    'XLim', [xr(1) - 0.5, xr(2) + 0.5], 'Box', 'off');
grid(ax, 'off');
end


function s = xlab(cfg)
s = sprintf('슬롯 번호 n (1 slot = %.1f ms), 회색 = 해당 레인이 쓸 수 있는 슬롯', cfg.slot_s * 1000);
end
