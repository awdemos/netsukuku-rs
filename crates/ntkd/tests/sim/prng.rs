// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Seeded PRNG for the simulation harness — Splitmix64.
//!
//! Hand-rolled (no `rand` dependency in this test tree) so a test seed maps to
//! the exact same delivery sequence on every toolchain, forever: the harness's
//! reproducibility contract (see `research/notes/07-deterministic-simulation.md`)
//! is worthless if the "random" layer drifts under us.

#[derive(Debug, Clone, Default)]
pub struct Prng(u64);

impl Prng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Next 64-bit value (Splitmix64 step).
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..bound` (bound must be > 0). Modulo bias is irrelevant
    /// here — this steers packet loss, not cryptography.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    /// `true` with probability `permille / 1000`.
    pub fn permille(&mut self, permille: u16) -> bool {
        self.below(1000) < u64::from(permille)
    }
}
