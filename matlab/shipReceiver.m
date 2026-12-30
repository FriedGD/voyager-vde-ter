function [rx, result] = shipReceiver(op, varargin)
%SHIPRECEIVER  피해 ship의 AIS 인증 처리 [G1192 7.1.8]
%   rx = shipReceiver("new", cfg, certStore)
%        certStore: containers.Map(MMSI → 공개 키 65 B). 선박에 미리 저장된 인증서 [G1192 7.1.3.5]
%   rx = shipReceiver("ais", rx, bits, meta)
%        AIS 수신. meta: msgId, mmsi, channelId, slot(0~2249), time_s(수신 시각, UTC 초)
%        캐시에 넣고 곧바로 Unverified로 표시한다
%   [rx, result] = shipReceiver("sig", rx, m, sig, time_s)
%        Signature message 수신. m은 필드 구조체(sigMessage와 같음), time_s는 수신 시각
%        result: "stale"     Timestamp가 수신 시각보다 60초 넘게 이름 → 버림
%                "nomatch"   캐시에 맞는 AIS 없음 → 버림
%                "ignored"   이미 서명으로 판정된 AIS → 먼저 온 서명으로 확정 [답변 4]
%                "authenticated" | "failed"
%   rx = shipReceiver("tick", rx, time_s)
%        60초 안에 서명과 매칭되지 않은 AIS를 캐시에서 지운다. 상태는 Unverified 그대로
%
%   AIS 상태: "Unverified" → "Authenticated" | "Authentication failed"
%   매칭 키: AIS Message ID, MMSI, Channel ID, Slot number, Timestamp.
%   AIS의 Timestamp는 송신 슬롯이 시작한 UTC 초로 본다. 5 km 전파 지연(17 µs)은 무시한다 [가정]
switch op
    case "new"
        [cfg, store] = varargin{:};
        assert(ismember(cfg.policy, ["first" "wait"]), 'shipReceiver:policy', ...
            '정책은 "first" 또는 "wait": %s', cfg.policy);
        rx = struct('cfg', cfg, 'store', store, 'entries', struct( ...
            'msgId', {}, 'mmsi', {}, 'channelId', {}, 'slot', {}, 'tsec', {}, 'rxTime', {}, ...
            'bits', {}, 'status', {}, 'decided', {}, 'inCache', {}));
        result = "";
    case "ais"
        [rx, bits, meta] = varargin{:};
        e = struct('msgId', meta.msgId, 'mmsi', meta.mmsi, 'channelId', meta.channelId, ...
            'slot', meta.slot, 'tsec', floor(meta.time_s), 'rxTime', meta.time_s, 'bits', bits, ...
            'status', "Unverified", 'decided', false, 'inCache', true);
        rx.entries(end + 1) = e;
        result = "";
    case "sig"
        [rx, m, sig, t] = varargin{:};
        [rx, result] = onSignature(rx, m, sig, t);
    case "tick"
        [rx, t] = varargin{:};
        for k = find([rx.entries.inCache] & ~[rx.entries.decided])
            if t - rx.entries(k).rxTime > rx.cfg.cacheLife_s
                rx.entries(k).inCache = false;
            end
        end
        result = "";
    otherwise
        error('shipReceiver:op', '알 수 없는 동작: %s', op);
end
end


function [rx, result] = onSignature(rx, m, sig, t)
% G1192 7.1.8 2.3의 순서 그대로
if t - m.timestamp > rx.cfg.freshness_s                 % 2.3.2 신선도
    result = "stale";
    return
end
E = rx.entries;
hit = find([E.inCache] & [E.msgId] == m.aisMsgId & [E.mmsi] == m.mmsi & ...
           [E.channelId] == m.channelId & [E.slot] == m.slot & [E.tsec] == m.timestamp, 1);
if isempty(hit)                                         % 2.3.3.3 매칭 실패
    result = "nomatch";
    return
end
if E(hit).decided                                       % 확정된 AIS는 더 온 서명 무시
    result = "ignored";                                 %   first: 먼저 온 서명으로 확정 [답변 4]
    return                                              %   wait : 정상 서명으로 이미 인증됨 [B-2]
end
assert(isKey(rx.store, m.mmsi), 'shipReceiver:cert', 'MMSI %d의 인증서가 선박 저장소에 없음', m.mmsi);
if sigMessage("verify", m, E(hit).bits, rx.store(m.mmsi), sig)   % 2.3.3.2 검증
    rx.entries(hit).status = "Authenticated";
    rx.entries(hit).decided = true;                     % 정상 서명으로 최종 확정
    result = "authenticated";
else
    rx.entries(hit).status = "Authentication failed";
    % first: 먼저 온 가짜로 확정(최종). wait: 뒤에 올 정상 서명이 덮어쓸 수 있게 미확정 유지 [B-2]
    rx.entries(hit).decided = rx.cfg.policy == "first";
    result = "failed";
end
end
