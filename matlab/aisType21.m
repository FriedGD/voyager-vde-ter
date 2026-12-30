function bits = aisType21(mmsi, utcSecond)
%AISTYPE21  Virtual AtoN 보고(AIS 메시지 21)의 비트열 272 bit (Name extension 없음)
%   [M1371 A7-3.19 Table 71, 시나리오 문서의 필드 값]
%   서명 대상으로만 쓰므로 의미 해석은 하지 않는다. 시나리오 문서가 정한 값
%   (Message ID 21, Source ID = shore MMSI, Virtual 1, Assigned 0, Dimension 0) 외에는 그럴듯한 값으로 채운다.
%   utcSecond: 보고 시각의 UTC 초(0~59). Time stamp 필드에 들어간다
lon = round(129.08 * 600000);       % 경도 1/10000분 단위 (부산 앞바다, 임의)
lat = round(35.08  * 600000);       % 위도
f = { ...
    21,          6      % Message ID
    0,           2      % Repeat indicator
    mmsi,        30     % Source ID = 정상 shore MMSI [시나리오]
    1,           5      % Type of AtoN (임의)
    [],          120    % Name (아래에서 6-bit ASCII로 채움)
    0,           1      % Position accuracy
    lon,         28     % Longitude (2의 보수)
    lat,         27     % Latitude
    0,           30     % Dimension A=B=C=D=0 [시나리오]
    7,           4      % EPFD: 7 = surveyed (임의)
    utcSecond,   6      % Time stamp
    0,           1      % Off-position
    0,           8      % AtoN status
    0,           1      % RAIM
    1,           1      % Virtual AtoN flag = 1 [시나리오]
    0,           1      % Assigned mode flag = 0 [시나리오]
    0,           1      % Spare
    };
f{5, 1} = sixBit('VIRTUAL ATON TEST', 20);
parts = cell(1, size(f, 1));
for k = 1:size(f, 1)
    if k == 5
        parts{k} = f{k, 1};
    else
        parts{k} = uintBits(f{k, 1}, f{k, 2});
    end
end
bits = [parts{:}];
assert(numel(bits) == 272, 'aisType21:length', 'AIS 21 비트 수가 272가 아님: %d', numel(bits));
end


function b = uintBits(v, n)
% 정수 v를 n bit로 (MSB 먼저). 음수는 2의 보수
if v < 0
    v = v + 2^n;
end
assert(v >= 0 && v < 2^n, 'aisType21:range', '%d는 %d bit에 들어가지 않음', v, n);
b = logical(dec2bin(v, n) - '0');
end


function b = sixBit(s, nChar)
% M.1371 Table 45의 6-bit ASCII. '@'~'_'는 0~31, ' '~'?'는 32~63. 빈 칸은 '@'(0)로 채운다
s = upper(char(s));
s = [s repmat('@', 1, nChar - numel(s))];
c = double(s(1:nChar));
code = c - 64 .* (c >= 64);
assert(all(code >= 0 & code < 64), 'aisType21:char', '6-bit ASCII로 쓸 수 없는 문자');
b = logical(reshape((dec2bin(code, 6) - '0').', 1, []));
end
