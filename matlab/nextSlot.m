function n = nextSlot(n0, kinds, tdma)
%NEXTSLOT  슬롯 n0부터(n0 포함) 가장 가까운, 기능이 kinds 중 하나인 슬롯 번호.
%   nextSlot(42, "ASC")            가장 가까운 ASC
%   nextSlot(42, ["RAC" "ASC"])    가장 가까운 RAC 또는 ASC (시나리오 2 공격자)
%   nextSlot(42, "DC", 1)          가장 가까운 TDMA 1의 DC
%   한 frame(90 slot) 안에 모든 기능이 있으므로 90칸만 보면 된다.
cand = n0 + (0:89);
[kind, t] = slotMap(cand);
ok = ismember(kind, kinds);
if nargin >= 3
    ok = ok & t == tdma;
end
n = cand(find(ok, 1));
end
