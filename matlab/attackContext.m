function ctx = attackContext(cfg)
%ATTACKCONTEXT  모든 반복에서 같이 쓰는 키와 선박 인증서 저장소 (한 번만 만든다)
%   shore 키와 공격자 가짜 키는 미리 만들어 둔다 [시나리오]. 선박 저장소에는 shore 인증서만 있다.
ctx.shore    = sigMessage("keypair", cfg.shoreKeySecret);
ctx.attacker = sigMessage("keypair", cfg.attackerKeySecret);
ctx.store = containers.Map('KeyType', 'double', 'ValueType', 'any');
ctx.store(cfg.shoreMmsi) = ctx.shore.pub;
end
