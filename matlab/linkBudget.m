function P_dBm = linkBudget(cfg, tx, link, d_km)
%LINKBUDGET  피해 ship이 받는 전력(dBm). 자유공간 경로 손실만 쓴다 [시나리오 문서 식]
%   tx   : "shore" | "attacker"
%   link : Link ID (11, 17, 19). 공격자 송신 전력이 Link ID별로 다르다
%   d_km : 송신자 – 피해 ship 거리
%
%   P = Pt − 송신 케이블 + 송신 안테나 − FSPL + 수신 안테나 − 수신 케이블
%   FSPL = 32.44 + 20 log10(d_km) + 20 log10(f_MHz)
switch tx
    case "shore"
        t = cfg.shore;
        Pt = t.Pt_dBm;
    case "attacker"
        t = cfg.ship;
        Pt = cfg.attackerPt_dBm(link);
    otherwise
        error('linkBudget:tx', '송신자는 "shore" 또는 "attacker": %s', tx);
end
fspl = 32.44 + 20*log10(d_km) + 20*log10(cfg.fc_Hz / 1e6);
P_dBm = Pt - t.Cable_dB + t.Gain_dBi - fspl + cfg.ship.Gain_dBi - cfg.ship.Cable_dB;
end
