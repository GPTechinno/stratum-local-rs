// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! 256-bit little-endian proof-of-work target and difficulty helpers.
//!
//! All functions in this module are `#![no_std]` and zero-allocation.

use core::cmp::Ordering;

/// Bitcoin difficulty-1 target in little-endian byte order (`0xFFFF * 2^208`),
/// used as the implicit default target prior to `SetTarget` when
/// `nominalHashRate == 0` (Section 6.1).
pub const DIFF1_TARGET_LE: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
];

/// Exact IEEE-754 `f64` representation of `2^208` (biased exponent `1023 + 208 = 1231 = 0x4CF`).
const TWO_POW_208: f64 = f64::from_bits(0x4CF0_0000_0000_0000);

/// Exact IEEE-754 `f64` representation of `2^256` (biased exponent `1023 + 256 = 1279 = 0x4FF`).
const TWO_POW_256: f64 = f64::from_bits(0x4FF0_0000_0000_0000);

/// Compare two 256-bit little-endian unsigned integers.
#[must_use]
pub fn cmp_u256_le(a: &[u8; 32], b: &[u8; 32]) -> Ordering {
    for i in (0..32).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    Ordering::Equal
}

/// Return the smaller (harder) of two 256-bit little-endian targets.
#[must_use]
pub fn min_target_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    if cmp_u256_le(a, b) == Ordering::Less {
        *a
    } else {
        *b
    }
}

/// Return the larger (easier) of two 256-bit little-endian targets.
#[must_use]
pub fn max_target_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    if cmp_u256_le(a, b) == Ordering::Greater {
        *a
    } else {
        *b
    }
}

/// Decode a Bitcoin compact target (`nBits`) into a 32-byte little-endian
/// 256-bit target.
///
/// Returns `None` if `nbits` encodes a negative target, zero, or overflows
/// 256 bits.
#[must_use]
pub fn nbits_to_target_le(nbits: u32) -> Option<[u8; 32]> {
    let size = (nbits >> 24) as usize;
    let mantissa = nbits & 0x007F_FFFF;
    let negative = (nbits & 0x0080_0000) != 0;

    if mantissa == 0 || negative {
        return None;
    }

    let mut out = [0u8; 32];
    if size <= 3 {
        let shift = 8 * (3 - size);
        let word = mantissa >> shift;
        if word == 0 {
            return None;
        }
        out[0..4].copy_from_slice(&word.to_le_bytes());
        return Some(out);
    }

    let byte_offset = size - 3;
    let bytes = mantissa.to_le_bytes(); // [b0, b1, b2, 0]
    for (i, &b) in bytes[..3].iter().enumerate() {
        if b == 0 {
            continue;
        }
        let idx = byte_offset.checked_add(i)?;
        if idx >= 32 {
            return None;
        }
        out[idx] = b;
    }

    Some(out)
}

/// Convert a positive floating-point Bitcoin difficulty into a 32-byte
/// little-endian 256-bit target (`floor(diff1_target / diff)`), clamped to
/// `pow_limit_le` (never easier than `pow_limit_le`).
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn target_from_difficulty(diff: f64, pow_limit_le: &[u8; 32]) -> [u8; 32] {
    if !diff.is_finite() || diff <= 0.0 {
        return *pow_limit_le;
    }

    let diff1_f64 = f64::from(0xFFFFu32) * TWO_POW_208;
    let target_f64 = diff1_f64 / diff;
    if !target_f64.is_finite() || target_f64 >= TWO_POW_256 {
        return *pow_limit_le;
    }
    if target_f64 < 1.0 {
        let mut min_one = [0u8; 32];
        min_one[0] = 1;
        return min_target_le(&min_one, pow_limit_le);
    }

    let bits = target_f64.to_bits();
    let exp_biased = ((bits >> 52) & 0x7FF) as i32;
    let exp = exp_biased - 1023;
    let significand = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    let shift = exp - 52;

    let mut out = [0u8; 32];
    if shift >= 0 {
        let byte_shift = (shift / 8) as usize;
        let bit_shift = (shift % 8) as u32;
        let val = u128::from(significand) << bit_shift;
        let bytes = val.to_le_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            let idx = byte_shift + i;
            if idx < 32 {
                out[idx] = b;
            }
        }
    } else {
        let rshift = (-shift) as u32;
        if rshift < 64 {
            let val = significand >> rshift;
            out[..8].copy_from_slice(&val.to_le_bytes());
        }
    }

    min_target_le(&out, pow_limit_le)
}

/// Convert a 32-byte little-endian 256-bit target (or header hash) into its
/// floating-point Bitcoin difficulty (`diff1_target / target`).
///
/// Returns `0.0` for an all-zero target.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn difficulty_from_target(target_le: &[u8; 32]) -> f64 {
    // Accumulate the 256-bit LE integer as four u64 limbs into f64.
    let mut val = 0.0f64;
    for chunk in target_le.chunks_exact(8).rev() {
        let mut limb_bytes = [0u8; 8];
        limb_bytes.copy_from_slice(chunk);
        let limb = u64::from_le_bytes(limb_bytes);
        val = val * 18_446_744_073_709_551_616.0 + (limb as f64);
    }
    if val <= 0.0 || !val.is_finite() {
        return 0.0;
    }
    let diff1_f64 = f64::from(0xFFFFu32) * (1u128 << 104) as f64 * (1u128 << 104) as f64;
    diff1_f64 / val
}
