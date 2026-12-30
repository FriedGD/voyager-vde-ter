function fading_dB = ricianFade(K_dB)
%RICIANFADE  패킷 단위 Rician 페이딩 이득(dB) [rician_fading_spec.md]
%   K_dB : 라이시안 K 팩터(dB). 직접파(LOS)와 산란파의 전력 비
%   강한 직접파(우리 신호)에 주변 반사·산란파가 더해져 수신 전력이 패킷마다 무작위로 변하는 현상.
%   |h|^2의 평균이 1이라 평균 이득은 0 dB이고, 패킷마다 그 주위로 흔들린다.
K = 10^(K_dB / 10);
g = (randn + 1j*randn) / sqrt(2);               % 산란파: 평균 0, 분산 1인 복소 가우시안
h = sqrt(K / (K + 1)) + sqrt(1 / (K + 1)) * g;   % 직접파 + 산란파
fading_dB = 10*log10(abs(h)^2);
end
