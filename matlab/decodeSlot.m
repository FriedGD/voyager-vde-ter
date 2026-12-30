function [ok, cn0_dBHz] = decodeSlot(cfg, link, P_dBm)
%DECODESLOT  한 슬롯에 같은 주파수로 들어온 신호들 각각이 피해 ship에서 수신되는지 [답변 2]
%   P_dBm : 그 슬롯에 들어온 신호들의 수신 전력(dBm) 벡터. 재밍 신호도 여기에 넣는다
%   ok    : 신호별 수신 성공 여부 (C/(N0+I0) ≥ Link ID 임계값, G1192 Table 6)
%
%   신호 i를 C로, 나머지 신호의 합을 간섭 전력 J로 본다. 간섭은 링크 대역에 고르게 퍼진다고 보고
%   I0 = J / 대역. N0는 피해 ship 열잡음(−174 dBm/Hz + NF). N0와 I0는 선형(mW/Hz)으로 더한다.
%   그래서 둘이 겹쳐도 한쪽이 충분히 세면 그쪽은 살아남는다 [가정]
P_mW   = 10.^(P_dBm(:).' / 10);
N0_mW  = 10^((-174 + cfg.ship.NF_dB) / 10);
I0_mW  = (sum(P_mW) - P_mW) / cfg.bandwidth_Hz(link);
cn0_dBHz = P_dBm(:).' - 10*log10(N0_mW + I0_mW);
ok = cn0_dBHz >= cfg.cn0Threshold(link);
end
