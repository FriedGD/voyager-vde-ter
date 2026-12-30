function [kind, tdma] = slotMap(n)
%SLOTMAP  VDE-TER upper leg(shore → ship) 슬롯 n의 기능 [M2092 A4-4.14, Fig 26]
%   n은 시나리오 시작부터 센 슬롯 번호(0부터, 1분을 넘어도 계속 증가). 배열도 받는다.
%   kind : "BBSC" | "RAC" | "ASC" | "DC" | "DSCH"
%   tdma : TDMA 채널 번호 0~5 (= n mod 6)
%
%   90 slot frame이 1분에 25번 똑같이 반복된다 (M2092: 모든 TDMA frame의 slotmap은 같다).
%   frame 안 위치 p = n mod 90 기준으로
%     TDMA 0 (p mod 6 = 0): p = 0, 6, 12는 BBSC, 그 뒤로 RAC(18, 30, …, 78)와 ASC(24, 36, …, 84)가 번갈아
%     TDMA 1~5          : p < 84면 DC(채널당 14개), 마지막 한 칸(p = 85~89)은 DSCH
p    = mod(n, 90);
tdma = mod(n, 6);
kind = strings(size(n));

t0 = tdma == 0;
kind(t0 & p < 18)                     = "BBSC";
kind(t0 & p >= 18 & mod(p/6, 2) == 1) = "RAC";
kind(t0 & p >= 18 & mod(p/6, 2) == 0) = "ASC";
kind(~t0 & p < 84)                    = "DC";
kind(~t0 & p >= 84)                   = "DSCH";
end
