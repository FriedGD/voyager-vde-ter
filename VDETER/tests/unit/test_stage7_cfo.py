"""Stage 7 CFO estimator 시험 (`stage7` §9.3).

numeric profile `STAGE7_NUMPY_FFT3072_BINARY64_V1`은 NumPy를 결속하므로 NumPy가
없는 환경에서는 skip한다 (Pi 실행환경 numpy 1.26.4에서 실행).
"""

import hashlib
import math
import struct
import unittest

try:
    import numpy  # noqa: F401

    HAS_NUMPY = True
except Exception:  # pragma: no cover - 환경 의존
    HAS_NUMPY = False

from vdeter.b210_system.cfo import (
    BLOCK_SAMPLES,
    BLOCKS_PER_BURST,
    PROBE_AMPLITUDE,
    PROBE_SAMPLES,
    CfoError,
    estimate_burst,
    fit_path,
    generate_probe_vector,
    median_even_binary64,
)


def _tone_burst(cfo_hz: float, amplitude: float = 0.125) -> bytes:
    """`f_tone+cfo` Hz tone 1초 (307,200 sample) cf32le."""

    out = bytearray()
    pack = struct.Struct("<2f").pack
    frequency = 25_000.0 + cfo_hz
    for n in range(BLOCK_SAMPLES * BLOCKS_PER_BURST):
        phase = 2.0 * math.pi * frequency * n / 307_200.0
        out += pack(amplitude * math.cos(phase), amplitude * math.sin(phase))
    return bytes(out)


class TC_STAGE7_PROBE_VECTOR(unittest.TestCase):
    def test_probe_vector_shape_and_first_sample(self):
        probe = generate_probe_vector()
        self.assertEqual(len(probe), PROBE_SAMPLES * 8)
        real, imag = struct.unpack("<2f", probe[:8])
        self.assertEqual(real, PROBE_AMPLITUDE)
        self.assertEqual(imag, 0.0)

    def test_probe_vector_deterministic_digest(self):
        first = hashlib.sha256(generate_probe_vector()).hexdigest()
        second = hashlib.sha256(generate_probe_vector()).hexdigest()
        self.assertEqual(first, second)


@unittest.skipUnless(HAS_NUMPY, "NumPy 결속 환경(Pi)에서 실행")
class TC_STAGE7_CFO_ESTIMATOR(unittest.TestCase):
    def test_zero_cfo(self):
        estimate = estimate_burst(_tone_burst(0.0))
        self.assertEqual(estimate.valid_block_count, BLOCKS_PER_BURST)
        self.assertLess(abs(estimate.f_k_hz), 0.01)
        self.assertGreaterEqual(estimate.u_k_hz, 10.0)

    def test_positive_and_negative_cfo(self):
        for cfo in (137.0, -512.0, 1799.0, -1799.0):
            estimate = estimate_burst(_tone_burst(cfo))
            self.assertLess(abs(estimate.f_k_hz - cfo), 0.05, cfo)

    def test_clipping_blocks_invalid(self):
        burst = bytearray(_tone_burst(100.0))
        # 앞 11개 block을 clipping시켜 유효 89개로 만든다 → 측정 실패.
        for block in range(11):
            offset = block * BLOCK_SAMPLES * 8
            struct.pack_into("<2f", burst, offset, 1.5, 0.0)
        with self.assertRaises(CfoError):
            estimate_burst(bytes(burst))

    def test_boundary_90_valid_blocks(self):
        burst = bytearray(_tone_burst(100.0))
        for block in range(10):
            offset = block * BLOCK_SAMPLES * 8
            struct.pack_into("<2f", burst, offset, 1.5, 0.0)
        estimate = estimate_burst(bytes(burst))
        self.assertEqual(estimate.valid_block_count, 90)

    def test_low_amplitude_rms_gate(self):
        # RMS -36 dBFS 미만은 invalid → 전 block invalid → 실패.
        with self.assertRaises(CfoError):
            estimate_burst(_tone_burst(0.0, amplitude=0.001))


@unittest.skipUnless(HAS_NUMPY, "NumPy 결속 환경(Pi)에서 실행")
class TC_STAGE7_CFO_FIT(unittest.TestCase):
    def _estimates(self, a=100.0, b=0.5, u=10.0):
        from vdeter.b210_system.cfo import BurstEstimate

        t_values = [-63.0 + 7.0 * i for i in range(10)]
        estimates = [
            BurstEstimate(
                f_k_hz=a + b * t, u_k_hz=u, valid_block_count=100, block_estimates=()
            )
            for t in t_values
        ]
        return estimates, t_values

    def test_linear_fit_exact(self):
        estimates, t_values = self._estimates()
        fit = fit_path(estimates, t_values, 120.0)
        self.assertAlmostEqual(fit.a_hz, 100.0, places=9)
        self.assertAlmostEqual(fit.b_hz_per_s, 0.5, places=9)
        self.assertAlmostEqual(fit.r_max_hz, 10.0, places=9)
        self.assertAlmostEqual(fit.b_cfo_hz, 100.0 + 0.5 * 120.0 + 10.0, places=9)
        self.assertTrue(fit.passed)

    def test_bound_boundary(self):
        estimates, t_values = self._estimates(a=1789.0, b=0.0, u=10.0)
        fit = fit_path(estimates, t_values, 120.0)
        self.assertAlmostEqual(fit.b_cfo_hz, 1799.0, places=9)
        self.assertTrue(fit.passed)
        estimates, t_values = self._estimates(a=1791.0, b=0.0, u=10.0)
        fit = fit_path(estimates, t_values, 120.0)
        self.assertFalse(fit.passed)

    def test_short_span_rejected(self):
        from vdeter.b210_system.cfo import BurstEstimate

        t_values = [-45.0 + 5.0 * i for i in range(10)]
        estimates = [
            BurstEstimate(f_k_hz=0.0, u_k_hz=10.0, valid_block_count=100, block_estimates=())
            for _ in t_values
        ]
        with self.assertRaises(CfoError):
            fit_path(estimates, t_values, 120.0)


class TC_STAGE7_MEDIAN_EVEN(unittest.TestCase):
    def test_even_median_is_binary64_midpoint(self):
        self.assertEqual(median_even_binary64([1.0, 2.0]), 1.5)
        self.assertEqual(median_even_binary64([1.0, 2.0, 3.0]), 2.0)


if __name__ == "__main__":
    unittest.main()


class ProfileAcceptBoundTests(unittest.TestCase):
    """최종 합격 상한만 프로필별(동축 1800, 무선 3000)이다 — 추정·fit·r_max·b_cfo는 불변."""

    def _estimates(self, a=2400.0, b=0.0, u=10.0):
        from vdeter.b210_system.cfo import BurstEstimate

        t_values = [-9.0 * 6.8 + k * 6.8 for k in range(10)]
        estimates = [
            BurstEstimate(f_k_hz=a + b * t, u_k_hz=u, valid_block_count=100, block_estimates=())
            for t in t_values
        ]
        return estimates, t_values

    def test_profiles_carry_the_bounds_and_the_shared_default_is_still_1800(self):
        from vdeter.b210_system.cfo import CFO_ACCEPT_BOUND_HZ
        from vdeter.b210_system.rf_profiles import COAX_PROFILE, OTA_PROFILE

        self.assertEqual(CFO_ACCEPT_BOUND_HZ, 1800.0)
        self.assertEqual(COAX_PROFILE.cfo_accept_bound_hz, 1800.0)
        self.assertEqual(OTA_PROFILE.cfo_accept_bound_hz, 3000.0)

    def test_explicit_bound_changes_only_passed(self):
        estimates, t_values = self._estimates(a=2400.0, b=0.0, u=10.0)
        default = fit_path(estimates, t_values, 120.0)
        coax = fit_path(estimates, t_values, 120.0, accept_bound_hz=1800.0)
        ota = fit_path(estimates, t_values, 120.0, accept_bound_hz=3000.0)
        for fit in (default, coax, ota):
            self.assertAlmostEqual(fit.a_hz, 2400.0, places=9)
            self.assertAlmostEqual(fit.b_hz_per_s, 0.0, places=9)
            self.assertAlmostEqual(fit.r_max_hz, 10.0, places=9)
            self.assertAlmostEqual(fit.b_cfo_hz, 2410.0, places=9)
            self.assertEqual(fit.horizon_s, 120.0)
        self.assertFalse(default.passed)
        self.assertFalse(coax.passed)
        self.assertTrue(ota.passed)
        self.assertEqual((default.accept_bound_hz, coax.accept_bound_hz, ota.accept_bound_hz),
                         (1800.0, 1800.0, 3000.0))
        # 증거: 판정에 쓴 상한과 비교용 1800 판정을 나눠 둔다.
        evidence = ota.evidence()
        self.assertEqual(evidence["accept_bound_hz"], repr(3000.0))
        self.assertTrue(evidence["passed"])
        self.assertEqual(evidence["reference_bound_hz"], repr(1800.0))
        self.assertFalse(evidence["passed_at_reference_bound"])
        self.assertEqual(evidence["a_hex"], default.evidence()["a_hex"])
        self.assertEqual(evidence["b_cfo_hex"], default.evidence()["b_cfo_hex"])
        self.assertEqual(evidence["r_max"], repr(10.0))
        self.assertEqual(evidence["horizon_s"], repr(120.0))

    def test_bound_boundaries_are_inclusive_per_profile(self):
        for bound, a_pass, a_fail in ((1800.0, 1789.0, 1791.0), (3000.0, 2989.0, 2991.0)):
            estimates, t_values = self._estimates(a=a_pass, b=0.0, u=10.0)
            self.assertTrue(fit_path(estimates, t_values, 120.0, accept_bound_hz=bound).passed, bound)
            estimates, t_values = self._estimates(a=a_fail, b=0.0, u=10.0)
            self.assertFalse(fit_path(estimates, t_values, 120.0, accept_bound_hz=bound).passed, bound)

    def test_trend_and_residual_still_count_toward_b_cfo_under_3000(self):
        # a 2000, b 5 Hz/s → a + b·120 = 2600; r_max 399 → b_cfo 2999 통과, r_max 401 → 3001 실패.
        # (추세 horizon 120 s와 잔차·불확실성이 그대로 b_cfo에 더해진다.)
        estimates, t_values = self._estimates(a=2000.0, b=5.0, u=399.0)
        fit = fit_path(estimates, t_values, 120.0, accept_bound_hz=3000.0)
        self.assertAlmostEqual(fit.b_cfo_hz, 2999.0, places=6)
        self.assertTrue(fit.passed)
        estimates, t_values = self._estimates(a=2000.0, b=5.0, u=401.0)
        fit = fit_path(estimates, t_values, 120.0, accept_bound_hz=3000.0)
        self.assertAlmostEqual(fit.b_cfo_hz, 3001.0, places=6)
        self.assertFalse(fit.passed)

    def test_invalid_bound_is_rejected(self):
        estimates, t_values = self._estimates()
        for bad in (0.0, -1.0, float("nan")):
            with self.assertRaises(CfoError):
                fit_path(estimates, t_values, 120.0, accept_bound_hz=bad)
