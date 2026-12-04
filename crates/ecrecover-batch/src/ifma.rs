//! Eight recoveries at a time on AVX-512 IFMA.
//!
//! Field elements are five 52-bit limbs, one `__m512i` per limb with lane `l` of each holding
//! signature `l` of a group of eight. Every value kept between operations satisfies the invariant
//! S: limbs 0..=3 below 2^52 and limb 4 below 2^48 + 2^16 (so the value is below 2p), since
//! `vpmadd52luq`/`vpmadd52huq` read only the low 52 bits of each operand.
//!
//! Per signature, `u1 G + u2 R` is computed with both scalars split by the GLV endomorphism into
//! halves below 2^128, written in odd signed digits of fixed windows (5 bits for `R` and
//! `lambda R`, 10 bits for `G` and `lambda G`), so all eight lanes take exactly the same steps:
//! 25 times five doublings, two `R` additions and, every other time, two `G` additions. `R`'s
//! table (1R, 3R, .., 31R) is built on the curve isomorphic by a common Z so its entries are
//! affine; `G`'s table (1G, 3G, .., 1023G) is built once.
//!
//! The additions are the incomplete mixed Jacobian formulas: when they meet equal or opposite
//! points (or infinity) the result's Z becomes 0 and stays 0, and every lane whose final Z is 0
//! is recovered again by libsecp256k1. So is every lane whose result is not on the curve, a
//! check that costs two products and catches arithmetic faults.
//!
//! Safety: every function here needs the `avx512f` and `avx512ifma` target features, which
//! [`recover_batch`] requires its caller to have checked. The only memory accesses besides
//! ordinary Rust arrays are the gathers from the two tables, whose indices are masked to the
//! table bounds where they are built (`R_ENTRIES`, `G_ENTRIES`).

use crate::{
    Input, recover,
    scalar::{self, N, P, U256},
};
use core::arch::x86_64::*;
use std::sync::OnceLock;

type V = __m512i;

const M52: u64 = (1 << 52) - 1;
const M48: u64 = (1 << 48) - 1;
/// 2^256 mod p.
const C1: u64 = 0x1000003D1;
/// 2^260 mod p.
const C10: u64 = 0x1000003D10;
/// p in 52-bit limbs.
const P52: [u64; 5] = [0xFFFFEFFFFFC2F, M52, M52, M52, M48];
/// beta, the cube root of unity mod p with lambda (x, y) = (beta x, y).
const BETA: U256 = [
    0xC1396C28719501EE,
    0x9CF0497512F58995,
    0x6E64479EAC3434E9,
    0x7AE96A2B657C0710,
];

/// R's table: 16 entries (odd multiples 1..=31) of four coordinates (x, beta x, y, -y), each
/// five limb vectors.
const R_ENTRIES: usize = 16;
const R_VECTORS: usize = R_ENTRIES * 4 * 5;
/// G's table: 512 entries (odd multiples 1..=1023) of 20 words: x, beta x, y, -y in 52-bit limbs.
const G_ENTRIES: usize = 512;
const G_WORDS: usize = 20;

/// Fewer valid signatures than this go to libsecp256k1 one at a time.
pub(crate) const MIN_BATCH: usize = 3;

static G_TABLE: OnceLock<Box<[u64]>> = OnceLock::new();

#[cfg(test)]
thread_local! {
    /// Lanes recovered by the vector code and lanes handed to libsecp256k1 after the vector code.
    pub(crate) static COUNTS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[derive(Clone, Copy)]
struct Fe([V; 5]);

#[derive(Clone, Copy)]
struct Jac {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// A signature that passed the range checks.
struct Item {
    /// Its position in the input.
    index: usize,
    z: U256,
    r: U256,
    s: U256,
    odd: bool,
    /// R's y, once its square root is known.
    y: U256,
}

/// One lane's digits: per half, the table index and whether to negate, at each position.
#[derive(Clone, Copy, Default)]
struct Digits {
    /// b1 and b2 (R and lambda R): entry index 0..16 and negation, 26 positions.
    r: [[(u16, bool); 26]; 2],
    /// a1 and a2 (G and lambda G): entry index 0..512 and negation, 13 positions.
    g: [[(u16, bool); 13]; 2],
    /// Per half (b1, b2, a1, a2): the half was even, so its point is subtracted once (negated as
    /// the second value says).
    fix: [(bool, bool); 4],
}

/// Recovers each input into `out` (same length): the 64-byte public key, or `None` exactly when
/// libsecp256k1 fails.
///
/// # Safety
///
/// The CPU must support `avx512f` and `avx512ifma`.
#[target_feature(enable = "avx512f,avx512ifma")]
pub(crate) unsafe fn recover_batch(inputs: &[Input], out: &mut [Option<[u8; 64]>]) {
    let mut items = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.iter().enumerate() {
        out[index] = None;
        let recid = input.sig[64];
        let r = scalar::from_be(input.sig[..32].try_into().expect("32 bytes"));
        let s = scalar::from_be(input.sig[32..64].try_into().expect("32 bytes"));
        // libsecp256k1 rejects r or s of n or more when parsing, and r or s of zero.
        if recid > 3
            || !scalar::lt(&r, &N)
            || !scalar::lt(&s, &N)
            || scalar::is_zero(&r)
            || scalar::is_zero(&s)
        {
            continue;
        }
        if recid > 1 {
            // R's x is r + n: rare, left to libsecp256k1.
            out[index] = recover(&input.msg, &input.sig);
            continue;
        }
        let z = scalar::reduce_n(&scalar::from_be(&input.msg));
        items.push(Item {
            index,
            z,
            r,
            s,
            odd: recid == 1,
            y: [0; 4],
        });
    }
    if items.len() < MIN_BATCH {
        for item in &items {
            out[item.index] = recover(&inputs[item.index].msg, &inputs[item.index].sig);
        }
        return;
    }

    // R = (r, y): y = sqrt(r^3 + 7) with the parity of the recovery id, eight at a time.
    let mut valid = vec![false; items.len()];
    for (chunk, ok) in items.chunks_mut(8).zip(valid.chunks_mut(8)) {
        let x = fe_from_u256(&lanes_of(chunk, |item| item.r));
        let rhs = lin([(fe_mul(&fe_sqr(&x), &x), 1)], 0, 7);
        let y = fe_sqrt(&rhs);
        let y2 = to_u256(&fe_sqr(&y));
        let rhs = to_u256(&rhs);
        let y = to_u256(&y);
        for (l, item) in chunk.iter_mut().enumerate() {
            ok[l] = y2[l] == rhs[l];
            // y is never 0: x^3 + 7 = 0 has no solution, as the group has odd order.
            item.y = if (y[l][0] & 1 == 1) == item.odd {
                y[l]
            } else {
                scalar::sub(&P, &y[l])
            };
        }
    }
    let items: Vec<Item> = items
        .into_iter()
        .zip(valid)
        .filter_map(|(item, ok)| ok.then_some(item))
        .collect();

    // u1 = -z / r and u2 = s / r (mod n), with one inversion for all of them.
    // In the Montgomery domain (times 2^256): rm_i = r_i, prefix_i = r_0 .. r_i.
    let rm: Vec<U256> = items.iter().map(|item| scalar::to_mont(&item.r)).collect();
    let mut prefix: Vec<U256> = Vec::with_capacity(items.len());
    for (i, r) in rm.iter().enumerate() {
        prefix.push(if i == 0 {
            *r
        } else {
            scalar::mont_mul(&prefix[i - 1], r)
        });
    }
    let mut digits = Vec::with_capacity(items.len());
    if let Some(last) = prefix.last() {
        let mut inv = scalar::to_mont(&scalar::inv_n(&scalar::from_mont(last)));
        let mut rinv = vec![[0u64; 4]; items.len()];
        for i in (0..items.len()).rev() {
            // inv = (r_0 .. r_i)^-1 here, so this is r_i^-1 (both in the Montgomery domain).
            rinv[i] = if i == 0 {
                inv
            } else {
                scalar::mont_mul(&inv, &prefix[i - 1])
            };
            inv = scalar::mont_mul(&inv, &rm[i]);
        }
        for (item, rinv) in items.iter().zip(&rinv) {
            // rinv = r^-1 2^256, so mont_mul(a, rinv) = a / r.
            let u1 = scalar::neg_n(&scalar::mont_mul(&item.z, rinv));
            let u2 = scalar::mont_mul(&item.s, rinv);
            digits.push(lane_digits(&u1, &u2));
        }
    }
    let mut fast = Vec::with_capacity(items.len());
    for (item, d) in items.iter().zip(digits) {
        match d {
            Some(d) => fast.push((item, d)),
            None => out[item.index] = recover(&inputs[item.index].msg, &inputs[item.index].sig),
        }
    }
    if fast.is_empty() {
        return;
    }

    let g_table = G_TABLE.get_or_init(|| {
        // SAFETY: this closure only runs inside recover_batch, whose caller checked the features.
        unsafe { build_g_table() }
    });
    let mut r_table = vec![_mm512_setzero_si512(); R_VECTORS];
    let mut results = Vec::with_capacity(fast.len().div_ceil(8));
    for group in fast.chunks(8) {
        let lane = |l: usize| &group[l.min(group.len() - 1)];
        let mut rx = [[0u64; 4]; 8];
        let mut ry = [[0u64; 4]; 8];
        let mut d = [Digits::default(); 8];
        for l in 0..8 {
            rx[l] = lane(l).0.r;
            ry[l] = lane(l).0.y;
            d[l] = lane(l).1;
        }
        results.push(group_mul(
            &fe_from_u256(&rx),
            &fe_from_u256(&ry),
            &d,
            &mut r_table,
            g_table,
        ));
    }

    // Z = 0 means an exceptional addition: those lanes go to libsecp256k1 and get Z = 1 here so
    // they don't spoil the shared inversion.
    let mut redo = vec![false; fast.len()];
    for (g, res) in results.iter_mut().enumerate() {
        let z = to_u256(&res.z);
        let mut fixed = z;
        for l in 0..8 {
            if scalar::is_zero(&z[l]) {
                fixed[l] = [1, 0, 0, 0];
                if let Some(r) = redo.get_mut(8 * g + l) {
                    *r = true;
                }
            }
        }
        res.z = fe_from_u256(&fixed);
    }
    let zinv = batch_inv(&results.iter().map(|r| r.z).collect::<Vec<_>>());
    for (g, (res, zi)) in results.iter().zip(&zinv).enumerate() {
        let zi2 = fe_sqr(zi);
        let x = fe_mul(&res.x, &zi2);
        let y = fe_mul(&res.y, &fe_mul(&zi2, zi));
        // On the curve: y^2 = x^3 + 7.
        let lhs = to_u256(&fe_sqr(&y));
        let rhs = to_u256(&lin([(fe_mul(&fe_sqr(&x), &x), 1)], 0, 7));
        let x = to_u256(&x);
        let y = to_u256(&y);
        for l in 0..8 {
            let Some((item, _)) = fast.get(8 * g + l) else {
                break;
            };
            let input = &inputs[item.index];
            if redo[8 * g + l] || lhs[l] != rhs[l] {
                #[cfg(test)]
                COUNTS.with(|c| c.set((c.get().0, c.get().1 + 1)));
                out[item.index] = recover(&input.msg, &input.sig);
                continue;
            }
            #[cfg(test)]
            COUNTS.with(|c| c.set((c.get().0 + 1, c.get().1)));
            let mut key = [0u8; 64];
            scalar::to_be(&x[l], &mut key[..32]);
            scalar::to_be(&y[l], &mut key[32..]);
            out[item.index] = Some(key);
        }
    }
}

/// The digits of `u1 G + u2 R` for one lane, or `None` when a GLV half does not fit.
fn lane_digits(u1: &U256, u2: &U256) -> Option<Digits> {
    let [b1, b2] = scalar::split_lambda(u2)?;
    let [a1, a2] = scalar::split_lambda(u1)?;
    let mut d = Digits::default();
    for (h, (neg, m)) in [b1, b2].into_iter().enumerate() {
        let (digits, even) = scalar::recode::<5, 26>(m);
        for (p, &x) in digits.iter().enumerate() {
            d.r[h][p] = (((x.unsigned_abs() - 1) / 2) as u16, (x < 0) != neg);
        }
        d.fix[h] = (even, !neg);
    }
    for (h, (neg, m)) in [a1, a2].into_iter().enumerate() {
        let (digits, even) = scalar::recode::<10, 13>(m);
        for (p, &x) in digits.iter().enumerate() {
            d.g[h][p] = (((x.unsigned_abs() - 1) / 2) as u16, (x < 0) != neg);
        }
        d.fix[2 + h] = (even, !neg);
    }
    Some(d)
}

/// Each item's value of `f` for the eight lanes, repeating the first item past the end.
fn lanes_of(chunk: &[Item], f: impl Fn(&Item) -> U256) -> [U256; 8] {
    std::array::from_fn(|l| f(&chunk[l.min(chunk.len() - 1)]))
}

/// The Jacobian result of one group.
struct GroupResult {
    x: Fe,
    y: Fe,
    z: Fe,
}

/// `u1 G + u2 R` for eight lanes, Jacobian (true curve).
#[target_feature(enable = "avx512f,avx512ifma")]
fn group_mul(rx: &Fe, ry: &Fe, d: &[Digits; 8], r_table: &mut [V], g_table: &[u64]) -> GroupResult {
    let one = fe_small(1);
    // D = 2R; on the curve isomorphic by Z(D), D is affine and R is (x Z^2, y Z^3).
    let dbl_r = dbl(&Jac {
        x: *rx,
        y: *ry,
        z: one,
    });
    let dz2 = fe_sqr(&dbl_r.z);
    let dz3 = fe_mul(&dz2, &dbl_r.z);
    let mut xs = [one; R_ENTRIES];
    let mut ys = [one; R_ENTRIES];
    let mut hs = [one; R_ENTRIES];
    let mut acc = Jac {
        x: fe_mul(rx, &dz2),
        y: fe_mul(ry, &dz3),
        z: one,
    };
    xs[0] = acc.x;
    ys[0] = acc.y;
    for k in 1..R_ENTRIES {
        let (next, h) = madd(&acc, &dbl_r.x, &dbl_r.y);
        hs[k - 1] = h;
        acc = next;
        xs[k] = acc.x;
        ys[k] = acc.y;
    }
    // Entry k has Z = h_0 .. h_(k-1); bring each to the last entry's Z by rho = h_k .. h_14.
    let mut rho = one;
    for k in (0..R_ENTRIES - 1).rev() {
        rho = fe_mul(&rho, &hs[k]);
        let rho2 = fe_sqr(&rho);
        xs[k] = fe_mul(&xs[k], &rho2);
        ys[k] = fe_mul(&ys[k], &fe_mul(&rho2, &rho));
    }
    // The table's common Z on the true curve.
    let zt = fe_mul(&acc.z, &dbl_r.z);
    let zt2 = fe_sqr(&zt);
    let zt3 = fe_mul(&zt2, &zt);
    let beta = fe_from_u256(&[BETA; 8]);
    for k in 0..R_ENTRIES {
        let coords = [xs[k], fe_mul(&xs[k], &beta), ys[k], fe_neg(&ys[k])];
        for (c, v) in coords.iter().enumerate() {
            r_table[(k * 4 + c) * 5..(k * 4 + c) * 5 + 5].copy_from_slice(&v.0);
        }
    }

    let r_point = |h: usize, p: usize, r_table: &[V]| {
        let x: [i64; 8] = std::array::from_fn(|l| r_index(d[l].r[h][p].0, h));
        let y: [i64; 8] =
            std::array::from_fn(|l| r_index(d[l].r[h][p].0, 2 + usize::from(d[l].r[h][p].1)));
        // SAFETY: r_index keeps every index inside the table (R_VECTORS vectors).
        unsafe { (gather_r(r_table, &x), gather_r(r_table, &y)) }
    };
    let g_point = |h: usize, p: usize| {
        let x: [i64; 8] = std::array::from_fn(|l| g_index(d[l].g[h][p].0, h));
        let y: [i64; 8] =
            std::array::from_fn(|l| g_index(d[l].g[h][p].0, 2 + usize::from(d[l].g[h][p].1)));
        // SAFETY: g_index keeps every index inside the table (G_ENTRIES entries).
        unsafe { (gather_g(g_table, &x), gather_g(g_table, &y)) }
    };

    let (x, y) = r_point(0, 25, r_table);
    let mut acc = Jac { x, y, z: one };
    let (x, y) = r_point(1, 25, r_table);
    acc = madd(&acc, &x, &y).0;
    for p in (0..25).rev() {
        for _ in 0..5 {
            acc = dbl(&acc);
        }
        for h in 0..2 {
            let (x, y) = r_point(h, p, r_table);
            acc = madd(&acc, &x, &y).0;
        }
        if p % 2 == 0 {
            for h in 0..2 {
                let (x, y) = g_point(h, p / 2);
                acc = madd(&acc, &fe_mul(&x, &zt2), &fe_mul(&y, &zt3)).0;
            }
        }
    }
    // Halves that were even were computed plus one point: subtract it in those lanes.
    for h in 0..4 {
        let mask = (0..8).fold(0u8, |m, l| m | (u8::from(d[l].fix[h].0) << l));
        if mask == 0 {
            continue;
        }
        let (x, y) = if h < 2 {
            let x: [i64; 8] = std::array::from_fn(|_| r_index(0, h));
            let y: [i64; 8] = std::array::from_fn(|l| r_index(0, 2 + usize::from(d[l].fix[h].1)));
            // SAFETY: r_index keeps every index inside the table.
            unsafe { (gather_r(r_table, &x), gather_r(r_table, &y)) }
        } else {
            let x: [i64; 8] = std::array::from_fn(|_| g_index(0, h - 2));
            let y: [i64; 8] = std::array::from_fn(|l| g_index(0, 2 + usize::from(d[l].fix[h].1)));
            // SAFETY: g_index keeps every index inside the table.
            let (x, y) = unsafe { (gather_g(g_table, &x), gather_g(g_table, &y)) };
            (fe_mul(&x, &zt2), fe_mul(&y, &zt3))
        };
        let (next, _) = madd(&acc, &x, &y);
        acc = Jac {
            x: blend(mask, &acc.x, &next.x),
            y: blend(mask, &acc.y, &next.y),
            z: blend(mask, &acc.z, &next.z),
        };
    }
    GroupResult {
        x: acc.x,
        y: acc.y,
        z: fe_mul(&acc.z, &zt),
    }
}

/// Index of lane l's coordinate `c` (0 x, 1 beta x, 2 y, 3 -y) of R table entry `e`, in words
/// from the table start (lane `l` is added by `gather_r`).
fn r_index(e: u16, c: usize) -> i64 {
    ((((e as usize) & (R_ENTRIES - 1)) * 4 + (c & 3)) * 5 * 8) as i64
}

/// Index of coordinate `c` of G table entry `e`, in words.
fn g_index(e: u16, c: usize) -> i64 {
    (((e as usize) & (G_ENTRIES - 1)) * G_WORDS + (c & 3) * 5) as i64
}

/// Lane l's five limbs at word `idx[l] + 8 i + l` (limb i) of the R table.
///
/// # Safety
///
/// Every `idx[l]` must come from [`r_index`] and `table` must hold `R_VECTORS` vectors.
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn gather_r(table: &[V], idx: &[i64; 8]) -> Fe {
    debug_assert_eq!(table.len(), R_VECTORS);
    let lanes = _mm512_set_epi64(7, 6, 5, 4, 3, 2, 1, 0);
    // SAFETY: idx is in bounds by the caller; the load reads 64 bytes from an [i64; 8].
    let vidx = _mm512_add_epi64(unsafe { _mm512_loadu_si512(idx.as_ptr().cast()) }, lanes);
    let base = table.as_ptr().cast::<i64>();
    // SAFETY: the largest index is (15 * 4 + 3) * 40 + 7 + 8 * 4 = R_VECTORS * 8 - 1.
    Fe(std::array::from_fn(|i| unsafe {
        _mm512_i64gather_epi64::<8>(vidx, base.add(8 * i))
    }))
}

/// Lane l's five limbs at word `idx[l] + i` (limb i) of the G table.
///
/// # Safety
///
/// Every `idx[l]` must come from [`g_index`] and `table` must hold `G_ENTRIES * G_WORDS` words.
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn gather_g(table: &[u64], idx: &[i64; 8]) -> Fe {
    debug_assert_eq!(table.len(), G_ENTRIES * G_WORDS);
    // SAFETY: the load reads 64 bytes from an [i64; 8].
    let vidx = unsafe { _mm512_loadu_si512(idx.as_ptr().cast()) };
    let base = table.as_ptr().cast::<i64>();
    // SAFETY: the largest index is 511 * 20 + 15 + 4 = G_ENTRIES * G_WORDS - 1.
    Fe(std::array::from_fn(|i| unsafe {
        _mm512_i64gather_epi64::<8>(vidx, base.add(i))
    }))
}

/// The odd multiples 1G, 3G, .., 1023G as x, beta x, y, -y in 52-bit limbs.
///
/// # Safety
///
/// The CPU must support `avx512f` and `avx512ifma`.
#[target_feature(enable = "avx512f,avx512ifma")]
unsafe fn build_g_table() -> Box<[u64]> {
    use secp256k1::{PublicKey, SecretKey};
    let mut table = vec![0u64; G_ENTRIES * G_WORDS].into_boxed_slice();
    let beta = fe_from_u256(&[BETA; 8]);
    for chunk in 0..G_ENTRIES / 8 {
        let mut xs = [[0u64; 4]; 8];
        let mut ys = [[0u64; 4]; 8];
        for l in 0..8 {
            let mut k = [0u8; 32];
            k[24..].copy_from_slice(&(2 * (8 * chunk + l) as u64 + 1).to_be_bytes());
            let key = SecretKey::from_secret_bytes(k).expect("small nonzero scalar");
            let point = PublicKey::from_secret_key(&key).serialize_uncompressed();
            xs[l] = scalar::from_be(point[1..33].try_into().expect("32 bytes"));
            ys[l] = scalar::from_be(point[33..].try_into().expect("32 bytes"));
        }
        let bx = to_u256(&fe_mul(&fe_from_u256(&xs), &beta));
        for l in 0..8 {
            let e = &mut table[(8 * chunk + l) * G_WORDS..][..G_WORDS];
            e[..5].copy_from_slice(&limbs52(&xs[l]));
            e[5..10].copy_from_slice(&limbs52(&bx[l]));
            e[10..15].copy_from_slice(&limbs52(&ys[l]));
            e[15..].copy_from_slice(&limbs52(&scalar::sub(&P, &ys[l])));
        }
    }
    table
}

/// Inverts every lane of every element (none may be 0) with one inversion per lane.
#[target_feature(enable = "avx512f,avx512ifma")]
fn batch_inv(zs: &[Fe]) -> Vec<Fe> {
    let mut prefix = Vec::with_capacity(zs.len());
    for (i, z) in zs.iter().enumerate() {
        prefix.push(if i == 0 {
            *z
        } else {
            fe_mul(&prefix[i - 1], z)
        });
    }
    let mut out = vec![fe_small(0); zs.len()];
    let mut u = fe_inv(&prefix[zs.len() - 1]);
    for i in (0..zs.len()).rev() {
        out[i] = if i == 0 {
            u
        } else {
            fe_mul(&u, &prefix[i - 1])
        };
        u = fe_mul(&u, &zs[i]);
    }
    out
}

/// A canonical value in 52-bit limbs.
fn limbs52(a: &U256) -> [u64; 5] {
    [
        a[0] & M52,
        ((a[0] >> 52) | (a[1] << 12)) & M52,
        ((a[1] >> 40) | (a[2] << 24)) & M52,
        ((a[2] >> 28) | (a[3] << 36)) & M52,
        a[3] >> 16,
    ]
}

/// A value under invariant S (below 2^257) reduced to `[0, p)`.
fn canonical(l: &[u64; 5]) -> U256 {
    let mut w = [
        l[0] | (l[1] << 52),
        (l[1] >> 12) | (l[2] << 40),
        (l[2] >> 24) | (l[3] << 28),
        (l[3] >> 36) | (l[4] << 16),
        l[4] >> 48,
    ];
    loop {
        let v = [w[0], w[1], w[2], w[3]];
        if w[4] == 0 && scalar::lt(&v, &P) {
            return v;
        }
        let mut borrow = false;
        for i in 0..5 {
            let p = if i < 4 { P[i] } else { 0 };
            let (d1, b1) = w[i].overflowing_sub(p);
            let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
            w[i] = d2;
            borrow = b1 | b2;
        }
    }
}

#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_from_u256(lanes: &[U256; 8]) -> Fe {
    let l: [[u64; 5]; 8] = std::array::from_fn(|i| limbs52(&lanes[i]));
    Fe(std::array::from_fn(|i| {
        let row: [u64; 8] = std::array::from_fn(|lane| l[lane][i]);
        // SAFETY: reads 64 bytes from a [u64; 8].
        unsafe { _mm512_loadu_si512(row.as_ptr().cast()) }
    }))
}

/// Each lane reduced to `[0, p)`.
#[target_feature(enable = "avx512f,avx512ifma")]
fn to_u256(a: &Fe) -> [U256; 8] {
    let mut rows = [[0u64; 8]; 5];
    for (row, v) in rows.iter_mut().zip(&a.0) {
        // SAFETY: writes 64 bytes into a [u64; 8].
        unsafe { _mm512_storeu_si512(row.as_mut_ptr().cast(), *v) };
    }
    std::array::from_fn(|lane| canonical(&std::array::from_fn(|i| rows[i][lane])))
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn splat(x: u64) -> V {
    _mm512_set1_epi64(x as i64)
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_small(x: u64) -> Fe {
    let z = _mm512_setzero_si512();
    Fe([splat(x), z, z, z, z])
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn blend(mask: u8, a: &Fe, b: &Fe) -> Fe {
    Fe(std::array::from_fn(|i| {
        _mm512_mask_blend_epi64(mask, a.0[i], b.0[i])
    }))
}

/// Limbs below 2^62 to invariant S: the bits from 2^256 up folded into limb 0 by 2^256 = C1, then
/// one carry chain (limb 4 ends below 2^48 + 2^10).
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn norm(mut l: [V; 5]) -> Fe {
    let m52 = splat(M52);
    let top = _mm512_srli_epi64::<48>(l[4]);
    l[4] = _mm512_and_si512(l[4], splat(M48));
    // top < 2^14, so top C1 < 2^47 fits the low half of the product.
    l[0] = _mm512_madd52lo_epu64(l[0], top, splat(C1));
    for i in 0..4 {
        let c = _mm512_srli_epi64::<52>(l[i]);
        l[i] = _mm512_and_si512(l[i], m52);
        l[i + 1] = _mm512_add_epi64(l[i + 1], c);
    }
    Fe(l)
}

/// Ten product columns (each below 2^56) to invariant S.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn reduce(t: [V; 10]) -> Fe {
    let m52 = splat(M52);
    let c10 = splat(C10);
    let mut r = [t[0], t[1], t[2], t[3], t[4]];
    let mut c5 = _mm512_setzero_si512();
    // Column k >= 5 has weight 2^260 2^(52 (k - 5)) = C10 2^(52 (k - 5)): its low 52 bits l times
    // C10 go to columns k - 5 (low half) and k - 4 (high half), its bits h above 52 times C10
    // (below 2^41) to column k - 4.
    for k in 5..10 {
        let h = _mm512_srli_epi64::<52>(t[k]);
        let l = _mm512_and_si512(t[k], m52);
        r[k - 5] = _mm512_madd52lo_epu64(r[k - 5], l, c10);
        if k < 9 {
            r[k - 4] = _mm512_madd52hi_epu64(r[k - 4], l, c10);
            r[k - 4] = _mm512_madd52lo_epu64(r[k - 4], h, c10);
        } else {
            c5 = _mm512_madd52hi_epu64(c5, l, c10);
            c5 = _mm512_madd52lo_epu64(c5, h, c10);
        }
    }
    // The bits from 2^256 up (limb 4 from bit 48, and column 5 at 2^260 = 16 2^256), below 2^47,
    // times C1 into limbs 0 and 1.
    let top = _mm512_add_epi64(_mm512_srli_epi64::<48>(r[4]), _mm512_slli_epi64::<4>(c5));
    r[4] = _mm512_and_si512(r[4], splat(M48));
    let c1 = splat(C1);
    r[0] = _mm512_madd52lo_epu64(r[0], top, c1);
    r[1] = _mm512_madd52hi_epu64(r[1], top, c1);
    for i in 0..4 {
        let c = _mm512_srli_epi64::<52>(r[i]);
        r[i] = _mm512_and_si512(r[i], m52);
        r[i + 1] = _mm512_add_epi64(r[i + 1], c);
    }
    Fe(r)
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let z = _mm512_setzero_si512();
    let mut lo = [z; 10];
    let mut hi = [z; 10];
    for i in 0..5 {
        for j in 0..5 {
            lo[i + j] = _mm512_madd52lo_epu64(lo[i + j], a.0[i], b.0[j]);
            hi[i + j + 1] = _mm512_madd52hi_epu64(hi[i + j + 1], a.0[i], b.0[j]);
        }
    }
    reduce(std::array::from_fn(|k| _mm512_add_epi64(lo[k], hi[k])))
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_sqr(a: &Fe) -> Fe {
    let z = _mm512_setzero_si512();
    let mut lo = [z; 10];
    let mut hi = [z; 10];
    for i in 0..5 {
        for j in i + 1..5 {
            lo[i + j] = _mm512_madd52lo_epu64(lo[i + j], a.0[i], a.0[j]);
            hi[i + j + 1] = _mm512_madd52hi_epu64(hi[i + j + 1], a.0[i], a.0[j]);
        }
    }
    let mut t: [V; 10] =
        std::array::from_fn(|k| _mm512_slli_epi64::<1>(_mm512_add_epi64(lo[k], hi[k])));
    for i in 0..5 {
        t[2 * i] = _mm512_madd52lo_epu64(t[2 * i], a.0[i], a.0[i]);
        t[2 * i + 1] = _mm512_madd52hi_epu64(t[2 * i + 1], a.0[i], a.0[i]);
    }
    reduce(t)
}

#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_sqr_n(a: &Fe, n: usize) -> Fe {
    let mut r = *a;
    for _ in 0..n {
        r = fe_sqr(&r);
    }
    r
}

/// `sum c_i a_i + k p + add` under invariant S. `k` must be at least twice the sum of the
/// negative coefficients' magnitudes (each p limb then covers a limb of a value under S), and
/// coefficients are 1, 2, 3, 4 or 8 in magnitude.
#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn lin<const T: usize>(terms: [(Fe, i64); T], k: u64, add: u64) -> Fe {
    let mut l: [V; 5] = std::array::from_fn(|i| splat(k * P52[i] + if i == 0 { add } else { 0 }));
    for (a, c) in terms {
        for i in 0..5 {
            let v = a.0[i];
            let m = match c.unsigned_abs() {
                1 => v,
                2 => _mm512_slli_epi64::<1>(v),
                3 => _mm512_add_epi64(v, _mm512_slli_epi64::<1>(v)),
                4 => _mm512_slli_epi64::<2>(v),
                8 => _mm512_slli_epi64::<3>(v),
                _ => unreachable!("coefficient {c}"),
            };
            l[i] = if c > 0 {
                _mm512_add_epi64(l[i], m)
            } else {
                _mm512_sub_epi64(l[i], m)
            };
        }
    }
    norm(l)
}

#[inline]
#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_neg(a: &Fe) -> Fe {
    lin([(*a, -1)], 2, 0)
}

/// 2A (a = 0): dbl-2009-l, 2M + 5S. Doubling a point with Z = 0 keeps Z = 0.
#[target_feature(enable = "avx512f,avx512ifma")]
fn dbl(a: &Jac) -> Jac {
    let xx = fe_sqr(&a.x);
    let yy = fe_sqr(&a.y);
    let yyyy = fe_sqr(&yy);
    let t = fe_sqr(&lin([(a.x, 1), (yy, 1)], 0, 0));
    let d = lin([(t, 2), (xx, -2), (yyyy, -2)], 8, 0);
    let e = lin([(xx, 3)], 0, 0);
    let f = fe_sqr(&e);
    let x = lin([(f, 1), (d, -2)], 4, 0);
    let y = lin(
        [(fe_mul(&e, &lin([(d, 1), (x, -1)], 2, 0)), 1), (yyyy, -8)],
        16,
        0,
    );
    let z = lin([(fe_mul(&a.y, &a.z), 2)], 0, 0);
    Jac { x, y, z }
}

/// A + (px, py) with the second point affine: 8M + 3S. Also returns H, with Z3 = Z1 H; H = 0
/// (equal or opposite points) leaves Z3 = 0.
#[target_feature(enable = "avx512f,avx512ifma")]
fn madd(a: &Jac, px: &Fe, py: &Fe) -> (Jac, Fe) {
    let z1z1 = fe_sqr(&a.z);
    let u2 = fe_mul(px, &z1z1);
    let s2 = fe_mul(py, &fe_mul(&a.z, &z1z1));
    let h = lin([(u2, 1), (a.x, -1)], 2, 0);
    let r = lin([(s2, 1), (a.y, -1)], 2, 0);
    let hh = fe_sqr(&h);
    let hhh = fe_mul(&h, &hh);
    let v = fe_mul(&a.x, &hh);
    let x = lin([(fe_sqr(&r), 1), (hhh, -1), (v, -2)], 6, 0);
    let y = lin(
        [
            (fe_mul(&r, &lin([(v, 1), (x, -1)], 2, 0)), 1),
            (fe_mul(&a.y, &hhh), -1),
        ],
        2,
        0,
    );
    let z = fe_mul(&a.z, &h);
    (Jac { x, y, z }, h)
}

/// (x^2, x^3, x^22 - 1 ones, x^223 - 1 ones): the common prefix of libsecp256k1's addition chains
/// for the square root and the inverse (x2 = x^(2^2 - 1), x22 = x^(2^22 - 1), x223 = x^(2^223 - 1)).
#[target_feature(enable = "avx512f,avx512ifma")]
fn chain_223(a: &Fe) -> (Fe, Fe, Fe) {
    let x2 = fe_mul(&fe_sqr(a), a);
    let x3 = fe_mul(&fe_sqr(&x2), a);
    let x6 = fe_mul(&fe_sqr_n(&x3, 3), &x3);
    let x9 = fe_mul(&fe_sqr_n(&x6, 3), &x3);
    let x11 = fe_mul(&fe_sqr_n(&x9, 2), &x2);
    let x22 = fe_mul(&fe_sqr_n(&x11, 11), &x11);
    let x44 = fe_mul(&fe_sqr_n(&x22, 22), &x22);
    let x88 = fe_mul(&fe_sqr_n(&x44, 44), &x44);
    let x176 = fe_mul(&fe_sqr_n(&x88, 88), &x88);
    let x220 = fe_mul(&fe_sqr_n(&x176, 44), &x44);
    let x223 = fe_mul(&fe_sqr_n(&x220, 3), &x3);
    (x2, x22, x223)
}

/// a^((p + 1) / 4): the square root when one exists.
#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_sqrt(a: &Fe) -> Fe {
    let (x2, x22, x223) = chain_223(a);
    let t = fe_mul(&fe_sqr_n(&x223, 23), &x22);
    let t = fe_mul(&fe_sqr_n(&t, 6), &x2);
    fe_sqr_n(&t, 2)
}

/// a^(p - 2) = 1 / a for a != 0.
#[target_feature(enable = "avx512f,avx512ifma")]
fn fe_inv(a: &Fe) -> Fe {
    let (x2, x22, x223) = chain_223(a);
    let t = fe_mul(&fe_sqr_n(&x223, 23), &x22);
    let t = fe_mul(&fe_sqr_n(&t, 5), a);
    let t = fe_mul(&fe_sqr_n(&t, 3), &x2);
    fe_mul(&fe_sqr_n(&t, 2), a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256 as Ru;
    use rand_09::{Rng, SeedableRng, rngs::StdRng};

    fn have() -> bool {
        std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512ifma")
    }

    /// An operation's result and the reference for it.
    type Case = (Fe, fn(Ru, Ru) -> Ru);

    fn p() -> Ru {
        Ru::from_limbs(P)
    }

    /// Values that exercise limb boundaries and the reduction, below 2^256 (canonical or not).
    fn field_values(rng: &mut StdRng) -> Vec<U256> {
        let mut v: Vec<U256> = vec![
            [0; 4],
            [1, 0, 0, 0],
            scalar::sub(&P, &[1, 0, 0, 0]),
            scalar::sub(&P, &[2, 0, 0, 0]),
            [u64::MAX; 4],
            [M52, 0, 0, 0],
            [1 << 52, 0, 0, 0],
            [0, 0, 0, 1 << 63],
            [u64::MAX, u64::MAX, u64::MAX, M48],
            BETA,
        ];
        for i in 0..256 {
            let mut a = [0u64; 4];
            a[i / 64] = 1 << (i % 64);
            v.push(a);
            v.push(scalar::sub(&P, &a));
        }
        for _ in 0..4000 {
            v.push(match rng.random_range(0..4) {
                0 => rng.random(),
                1 => {
                    // Long runs of ones and zeros.
                    let mut a = [0u64; 4];
                    for limb in &mut a {
                        *limb = if rng.random() {
                            u64::MAX << rng.random_range(0..64)
                        } else {
                            rng.random::<u64>() >> rng.random_range(0..64)
                        };
                    }
                    a
                }
                2 => scalar::sub(&P, &[rng.random_range(0..1 << 20), 0, 0, 0]),
                _ => [rng.random(), 0, 0, rng.random::<u64>() >> 16],
            });
        }
        v
    }

    fn check_s(a: &Fe) {
        let mut rows = [[0u64; 8]; 5];
        for (row, v) in rows.iter_mut().zip(&a.0) {
            unsafe { _mm512_storeu_si512(row.as_mut_ptr().cast(), *v) };
        }
        for l in 0..8 {
            for (i, row) in rows.iter().take(4).enumerate() {
                assert!(row[l] < 1 << 52, "limb {i} = {:#x}", row[l]);
            }
            assert!(
                rows[4][l] < (1 << 48) + (1 << 16),
                "limb 4 = {:#x}",
                rows[4][l]
            );
        }
    }

    #[target_feature(enable = "avx512f,avx512ifma")]
    fn field_ops(xs: &[U256]) {
        let red = |a: &U256| Ru::from_limbs(*a).reduce_mod(p());
        for (i, chunk) in xs.chunks(8).enumerate() {
            let a: [U256; 8] = std::array::from_fn(|l| chunk[l % chunk.len()]);
            let b: [U256; 8] = std::array::from_fn(|l| xs[(i * 37 + l * 11) % xs.len()]);
            // Inputs straight from bytes may be above p; that is fine under S.
            let (fa, fb) = (fe_from_u256(&a), fe_from_u256(&b));
            let cases: [Case; 6] = [
                (fe_mul(&fa, &fb), |x: Ru, y: Ru| x.mul_mod(y, p())),
                (fe_sqr(&fa), |x: Ru, _| x.mul_mod(x, p())),
                (lin([(fa, 1), (fb, 1)], 0, 0), |x: Ru, y: Ru| {
                    x.add_mod(y, p())
                }),
                (lin([(fa, 1), (fb, -1)], 2, 0), |x: Ru, y: Ru| {
                    x.add_mod(p() - y, p())
                }),
                (lin([(fa, 3), (fb, -8)], 16, 7), |x: Ru, y: Ru| {
                    let p = p();
                    x.mul_mod(Ru::from(3), p)
                        .add_mod((p - y).mul_mod(Ru::from(8), p), p)
                        .add_mod(Ru::from(7), p)
                }),
                (fe_neg(&fa), |x: Ru, _| (p() - x).reduce_mod(p())),
            ];
            for (got, want) in cases {
                check_s(&got);
                let got = to_u256(&got);
                for l in 0..8 {
                    assert_eq!(
                        Ru::from_limbs(got[l]),
                        want(red(&a[l]), red(&b[l])),
                        "a {:x?} b {:x?}",
                        a[l],
                        b[l]
                    );
                }
            }
            // Outputs of operations feed operations again.
            let c = fe_mul(&fe_sqr(&fa), &lin([(fb, 1), (fa, -1)], 2, 0));
            check_s(&c);
            let got = to_u256(&c);
            for l in 0..8 {
                let (x, y) = (red(&a[l]), red(&b[l]));
                assert_eq!(
                    Ru::from_limbs(got[l]),
                    x.mul_mod(x, p()).mul_mod(y.add_mod(p() - x, p()), p())
                );
            }
            let inv = to_u256(&fe_inv(&fa));
            let root = to_u256(&fe_sqrt(&fa));
            for l in 0..8 {
                let x = red(&a[l]);
                if x != Ru::ZERO {
                    assert_eq!(Ru::from_limbs(inv[l]).mul_mod(x, p()), Ru::from(1));
                }
                let e = (p() + Ru::from(1)) >> 2;
                assert_eq!(Ru::from_limbs(root[l]), x.pow_mod(e, p()));
            }
        }
    }

    #[test]
    fn field_matches_reference() {
        if !have() {
            return;
        }
        let mut rng = StdRng::seed_from_u64(7);
        let xs = field_values(&mut rng);
        unsafe { field_ops(&xs) };
    }

    #[test]
    fn g_table_entries() {
        if !have() {
            return;
        }
        let t = unsafe { build_g_table() };
        let unlimb = |w: &[u64]| canonical(w.try_into().unwrap());
        let beta = Ru::from_limbs(BETA);
        for e in [0usize, 1, 2, 255, 511] {
            let w = &t[e * G_WORDS..][..G_WORDS];
            let (x, bx, y, ny) = (
                unlimb(&w[..5]),
                unlimb(&w[5..10]),
                unlimb(&w[10..15]),
                unlimb(&w[15..]),
            );
            assert_eq!(Ru::from_limbs(bx), Ru::from_limbs(x).mul_mod(beta, p()));
            assert_eq!(Ru::from_limbs(ny), p() - Ru::from_limbs(y));
            // On the curve.
            let (xr, yr) = (Ru::from_limbs(x), Ru::from_limbs(y));
            assert_eq!(
                yr.mul_mod(yr, p()),
                xr.mul_mod(xr, p())
                    .mul_mod(xr, p())
                    .add_mod(Ru::from(7), p())
            );
        }
    }
}
