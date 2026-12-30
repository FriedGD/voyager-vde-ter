function out = sigMessage(op, varargin)
%SIGMESSAGE  G1192 Signature message(Table 15) 만들기·서명·검증
%   key는 구조체: key.priv (비밀 스칼라 32 B), key.pub (비압축 공개 키 65 B)
%
%   key  = sigMessage("keypair", secret)            비밀 스칼라(정수)로 키 쌍
%   bits = sigMessage("fieldBits", m)               필드 1~8의 비트열 (112 bit)
%   sig  = sigMessage("sign",   m, aisBits, key)    서명 64 B (r || s)
%   ok   = sigMessage("verify", m, aisBits, pubKey, sig)
%
%   m은 필드 구조체: aisMsgId, mmsi, channelId, slot, timestamp. 필드 1~3은 G1192 고정값
%   (VPFI 7, Message ID 1, Authentication Scheme ID 1)이다.
%   서명 대상 = 필드 1~8 || AIS 메시지 비트열 (AIS가 하위 비트) [G1192 Table 15 필드 9]
%   112 + 272 = 384 bit = 48 B라 바이트 경계에 딱 맞는다.
persistent ready
if isempty(ready)
    here = string(fileparts(mfilename('fullpath')));
    if ~any(string(cell(py.sys.path)) == here)
        insert(py.sys.path, int32(0), here);
    end
    ready = true;
end

switch op
    case "keypair"
        r = py.sig_ecdsa.keypair(py.int(varargin{1}));
        out = struct('priv', uint8(r{1}), 'pub', uint8(r{2}));
    case "fieldBits"
        out = fieldBits(varargin{1});
    case "sign"
        [m, aisBits, key] = varargin{:};
        out = uint8(py.sig_ecdsa.sign(py.bytes(key.priv), py.bytes(toBytes(m, aisBits))));
    case "verify"
        [m, aisBits, pub, sig] = varargin{:};
        out = logical(py.sig_ecdsa.verify(py.bytes(pub), py.bytes(toBytes(m, aisBits)), py.bytes(uint8(sig))));
    otherwise
        error('sigMessage:op', '알 수 없는 동작: %s', op);
end
end


function b = fieldBits(m)
% 필드 1~8 [G1192 Table 15]
spec = { ...
    7,           16     % 1 VPFI = 7 (Cryptographic Authentication)
    1,           6      % 2 Message ID = 1
    1,           8      % 3 Authentication Scheme ID = 1
    m.aisMsgId,  6      % 4 AIS Message ID
    m.mmsi,      30     % 5 MMSI
    m.channelId, 2      % 6 Channel ID (0: AIS1, 1: AIS2)
    m.slot,      12     % 7 Slot number (0~2249)
    m.timestamp, 32     % 8 Timestamp (UTC 초, 1970 기준)
    };
parts = cell(1, size(spec, 1));
for k = 1:size(spec, 1)
    [v, n] = spec{k, :};
    assert(v >= 0 && v < 2^n && v == floor(v), 'sigMessage:range', '필드 %d 값 %g가 %d bit 범위 밖', k, v, n);
    parts{k} = logical(dec2bin(v, n) - '0');
end
b = [parts{:}];
end


function bytes = toBytes(m, aisBits)
% 서명 대상 비트열을 바이트로 (MSB 먼저)
bits = [fieldBits(m), logical(aisBits(:).')];
assert(mod(numel(bits), 8) == 0, 'sigMessage:align', '서명 대상이 바이트 경계에 맞지 않음: %d bit', numel(bits));
bytes = uint8(bin2dec(char(reshape(bits, 8, []).' + '0'))).';
end
