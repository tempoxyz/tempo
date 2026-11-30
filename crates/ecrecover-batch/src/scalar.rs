//! Scalar arithmetic for the batched path: 256-bit integers as four little-endian `u64` limbs,
//! Montgomery products modulo the group order `n`, the GLV split of a scalar and its odd-digit
//! recoding.

/// A 256-bit integer, least significant limb first.
pub(crate) type U256 = [u64; 4];

/// The group order `n`.
pub(crate) const N: U256 = [
    0xBFD25E8CD0364141,
    0xBAAEDCE6AF48A03B,
    0xFFFFFFFFFFFFFFFE,
    0xFFFFFFFFFFFFFFFF,
];

/// The field prime `p = 2^256 - 2^32 - 977`.
pub(crate) const P: U256 = [
    0xFFFFFFFEFFFFFC2F,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
];

/// `-n^-1 mod 2^64`, for Montgomery reduction.
const N0_INV: u64 = {
    let mut inv: u64 = 1;
    let mut i = 0;
    while i < 7 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(N[0].wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
};

/// `2^512 mod n`, which takes a value into the Montgomery domain.
const R2: U256 = {
    // 2^256 mod n = 2^256 - n, then doubled 256 times modulo n.
    let mut x = [!N[0] + 1, !N[1], !N[2], !N[3]];
    let mut i = 0;
    while i < 256 {
        let top = x[3] >> 63;
        let mut d = [
            x[0] << 1,
            (x[1] << 1) | (x[0] >> 63),
            (x[2] << 1) | (x[1] >> 63),
            (x[3] << 1) | (x[2] >> 63),
        ];
        if top == 1 || !lt_const(&d, &N) {
            d = sub_const(&d, &N);
        }
        x = d;
        i += 1;
    }
    x
};

/// GLV: `g1 = round(2^384 b2 / n)` and `g2 = round(2^384 (-b1) / n)` (libsecp256k1's constants).
const G1: U256 = [
    0xE893209A45DBB031,
    0x3DAA8A1471E8CA7F,
    0xE86C90E49284EB15,
    0x3086D221A7D46BCD,
];
const G2: U256 = [
    0x1571B4AE8AC47F71,
    0x221208AC9DF506C6,
    0x6F547FA90ABFE4C4,
    0xE4437ED6010E8828,
];
/// The lattice basis `(a1, b1), (a2, b2)` with `a + b lambda = 0 mod n`: `-b1`, `a1 = b2`, `a2`.
const MINUS_B1: [u64; 3] = [0x6F547FA90ABFE4C3, 0xE4437ED6010E8828, 0];
const A1: [u64; 3] = [0xE86C90E49284EB15, 0x3086D221A7D46BCD, 0];
const A2: [u64; 3] = [0x57C1108D9D44CFD8, 0x14CA50F7A8E2F3F6, 0x1];

const fn lt_const(a: &U256, b: &U256) -> bool {
    let mut i = 4;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

const fn sub_const(a: &U256, b: &U256) -> U256 {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < 4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = (b1 | b2) as u64;
        i += 1;
    }
    r
}

/// Big-endian bytes to limbs.
pub(crate) fn from_be(b: &[u8; 32]) -> U256 {
    let mut r = [0u64; 4];
    for (i, limb) in r.iter_mut().enumerate() {
        let o = 24 - 8 * i;
        *limb = u64::from_be_bytes(b[o..o + 8].try_into().expect("8 bytes"));
    }
    r
}

/// Limbs to 32 big-endian bytes at the start of `out`.
pub(crate) fn to_be(a: &U256, out: &mut [u8]) {
    for (i, limb) in a.iter().enumerate() {
        let o = 24 - 8 * i;
        out[o..o + 8].copy_from_slice(&limb.to_be_bytes());
    }
}

pub(crate) const fn lt(a: &U256, b: &U256) -> bool {
    lt_const(a, b)
}

pub(crate) fn is_zero(a: &U256) -> bool {
    a.iter().all(|&l| l == 0)
}

pub(crate) const fn sub(a: &U256, b: &U256) -> U256 {
    sub_const(a, b)
}

/// `a mod n` for any 256-bit `a` (always below `2n`).
pub(crate) fn reduce_n(a: &U256) -> U256 {
    if lt(a, &N) { *a } else { sub(a, &N) }
}

/// `-a mod n` for `a < n`.
pub(crate) fn neg_n(a: &U256) -> U256 {
    if is_zero(a) { *a } else { sub(&N, a) }
}

/// Montgomery product `a b 2^-256 mod n` for `a, b < n`.
pub(crate) fn mont_mul(a: &U256, b: &U256) -> U256 {
    let mut t = [0u64; 6];
    for &bi in b {
        let mut c = 0u64;
        for j in 0..4 {
            let v = u128::from(t[j]) + u128::from(a[j]) * u128::from(bi) + u128::from(c);
            t[j] = v as u64;
            c = (v >> 64) as u64;
        }
        let v = u128::from(t[4]) + u128::from(c);
        t[4] = v as u64;
        t[5] = (v >> 64) as u64;

        let m = t[0].wrapping_mul(N0_INV);
        let v = u128::from(t[0]) + u128::from(m) * u128::from(N[0]);
        let mut c = (v >> 64) as u64;
        for j in 1..4 {
            let v = u128::from(t[j]) + u128::from(m) * u128::from(N[j]) + u128::from(c);
            t[j - 1] = v as u64;
            c = (v >> 64) as u64;
        }
        let v = u128::from(t[4]) + u128::from(c);
        t[3] = v as u64;
        t[4] = t[5] + (v >> 64) as u64;
    }
    let r = [t[0], t[1], t[2], t[3]];
    // The result is below 2n.
    if t[4] != 0 || !lt(&r, &N) {
        sub(&r, &N)
    } else {
        r
    }
}

/// `a` into the Montgomery domain (`a 2^256 mod n`).
pub(crate) fn to_mont(a: &U256) -> U256 {
    mont_mul(a, &R2)
}

/// `a` out of the Montgomery domain.
pub(crate) fn from_mont(a: &U256) -> U256 {
    mont_mul(a, &[1, 0, 0, 0])
}

/// `a^-1 mod n` for `0 < a < n` by Fermat (`a^(n-2)`), with a fixed 4-bit window.
pub(crate) fn inv_n(a: &U256) -> U256 {
    let am = to_mont(a);
    let mut table = [[0u64; 4]; 16];
    table[0] = to_mont(&[1, 0, 0, 0]);
    for i in 1..16 {
        table[i] = mont_mul(&table[i - 1], &am);
    }
    let e = sub(&N, &[2, 0, 0, 0]);
    let mut acc = table[0];
    for nib in (0..64).rev() {
        for _ in 0..4 {
            acc = mont_mul(&acc, &acc);
        }
        let d = ((e[nib / 16] >> (4 * (nib % 16))) & 15) as usize;
        if d != 0 {
            acc = mont_mul(&acc, &table[d]);
        }
    }
    from_mont(&acc)
}

/// Schoolbook product of little-endian limb slices into `out`, wrapping at its length.
fn mul_into(a: &[u64], b: &[u64], out: &mut [u64]) {
    out.fill(0);
    for (i, &ai) in a.iter().enumerate() {
        let mut c = 0u64;
        for (j, &bj) in b.iter().enumerate() {
            if i + j >= out.len() {
                break;
            }
            let v = u128::from(out[i + j]) + u128::from(ai) * u128::from(bj) + u128::from(c);
            out[i + j] = v as u64;
            c = (v >> 64) as u64;
        }
        let mut k = i + b.len();
        while c != 0 && k < out.len() {
            let v = u128::from(out[k]) + u128::from(c);
            out[k] = v as u64;
            c = (v >> 64) as u64;
            k += 1;
        }
    }
}

/// `round(k g / 2^384)`, below `2^129`.
fn mul_shift_384(k: &U256, g: &U256) -> [u64; 3] {
    let mut w = [0u64; 8];
    mul_into(k, g, &mut w);
    // Round by bit 383, then keep bits 384 and up.
    let round = u128::from(w[5] >> 63);
    let lo = (u128::from(w[6]) | (u128::from(w[7]) << 64)).wrapping_add(round);
    let carry = u64::from(lo < round);
    [lo as u64, (lo >> 64) as u64, carry]
}

/// Five-limb wrapping (two's complement) `a - b`.
fn sub5(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    let mut r = [0u64; 5];
    let mut borrow = false;
    for i in 0..5 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        r[i] = d2;
        borrow = b1 | b2;
    }
    r
}

/// A signed five-limb value as (negative, magnitude) when its magnitude is below 2^128.
fn small(v: &[u64; 5]) -> Option<(bool, u128)> {
    let neg = v[4] >> 63 == 1;
    let m = if neg { sub5(&[0; 5], v) } else { *v };
    (m[2] == 0 && m[3] == 0 && m[4] == 0)
        .then(|| (neg, u128::from(m[0]) | (u128::from(m[1]) << 64)))
}

/// Splits `k < n` into `(k1, k2)` with `k = k1 + k2 lambda mod n`, each as (negative, magnitude),
/// or `None` when a magnitude is 2^128 or more (libsecp256k1 proves it never is).
pub(crate) fn split_lambda(k: &U256) -> Option<[(bool, u128); 2]> {
    let c1 = mul_shift_384(k, &G1);
    let c2 = mul_shift_384(k, &G2);
    let mut t1 = [0u64; 5];
    let mut t2 = [0u64; 5];
    // k2 = c1 (-b1) - c2 b2, with b2 = a1.
    mul_into(&c1, &MINUS_B1, &mut t1);
    mul_into(&c2, &A1, &mut t2);
    let k2 = sub5(&t1, &t2);
    // k1 = k - c1 a1 - c2 a2.
    mul_into(&c1, &A1, &mut t1);
    mul_into(&c2, &A2, &mut t2);
    let kk = [k[0], k[1], k[2], k[3], 0];
    let k1 = sub5(&sub5(&kk, &t1), &t2);
    Some([small(&k1)?, small(&k2)?])
}

/// Odd signed digits in windows of `W` bits for a magnitude `m < 2^128`: `D` digits, each odd
/// and in `[-(2^W - 1), 2^W - 1]`, with `sum d_i 2^(W i) = m | 1`. Also returns whether `m` was
/// even (the caller then subtracts the point once at the end).
pub(crate) fn recode<const W: u32, const D: usize>(m: u128) -> ([i32; D], bool) {
    let even = m & 1 == 0;
    let mut v = m | 1;
    let mut d = [0i32; D];
    for digit in d.iter_mut().take(D - 1) {
        *digit = (v & ((1 << (W + 1)) - 1)) as i32 - (1 << W);
        // (v - d) / 2^W, which is odd; written as 2 floor(v / 2^(W+1)) + 1 so it cannot overflow.
        v = ((v >> (W + 1)) << 1) | 1;
    }
    d[D - 1] = v as i32;
    (d, even)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{I256, U256 as Ru};
    use rand_09::{Rng, SeedableRng, rngs::StdRng};

    fn ru(a: &U256) -> Ru {
        Ru::from_limbs(*a)
    }

    fn n() -> Ru {
        ru(&N)
    }

    fn lambda() -> Ru {
        Ru::from_str_radix(
            "5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72",
            16,
        )
        .unwrap()
    }

    fn rand_below_n(rng: &mut StdRng) -> U256 {
        loop {
            let a: U256 = rng.random();
            if lt(&a, &N) {
                return a;
            }
        }
    }

    fn edge_scalars() -> Vec<U256> {
        let half: U256 = (n() >> 1usize).into_limbs();
        vec![
            [0, 0, 0, 0],
            [1, 0, 0, 0],
            [2, 0, 0, 0],
            sub(&N, &[1, 0, 0, 0]),
            sub(&N, &[2, 0, 0, 0]),
            [u64::MAX, u64::MAX, 0, 0],
            [0, 0, 1, 0],
            [0, 0, 0, 1 << 63],
            half,
            (ru(&half) + Ru::from(1)).into_limbs(),
        ]
    }

    #[test]
    fn constants() {
        let r = (Ru::MAX.reduce_mod(n()) + Ru::from(1)).reduce_mod(n());
        assert_eq!(ru(&R2), r.mul_mod(r, n()));
        assert_eq!(N[0].wrapping_mul(N0_INV), u64::MAX);
        let a1 = Ru::from_limbs([A1[0], A1[1], 0, 0]);
        let a2 = Ru::from_limbs([A2[0], A2[1], A2[2], 0]);
        let mb1 = Ru::from_limbs([MINUS_B1[0], MINUS_B1[1], 0, 0]);
        // a1 + b1 lambda = 0 and a2 + b2 lambda = 0 (mod n), with b1 = -mb1 and b2 = a1.
        assert_eq!(a1.add_mod(n() - mb1.mul_mod(lambda(), n()), n()), Ru::ZERO);
        assert_eq!(a2.add_mod(a1.mul_mod(lambda(), n()), n()), Ru::ZERO);
    }

    #[test]
    fn mont_mul_matches_reference() {
        let mut rng = StdRng::seed_from_u64(1);
        let mut xs = edge_scalars();
        xs.extend((0..2000).map(|_| rand_below_n(&mut rng)));
        for a in &xs {
            for b in xs.iter().take(50) {
                let want = ru(a).mul_mod(ru(b), n());
                assert_eq!(ru(&mont_mul(&to_mont(a), b)), want);
                assert_eq!(ru(&from_mont(&mont_mul(&to_mont(a), &to_mont(b)))), want);
            }
        }
    }

    #[test]
    fn inverse_matches_reference() {
        let mut rng = StdRng::seed_from_u64(2);
        let mut xs = edge_scalars();
        xs.extend((0..500).map(|_| rand_below_n(&mut rng)));
        for a in xs.iter().filter(|a| !is_zero(a)) {
            assert_eq!(ru(&inv_n(a)).mul_mod(ru(a), n()), Ru::from(1));
        }
    }

    #[test]
    fn split_is_a_decomposition() {
        let mut rng = StdRng::seed_from_u64(3);
        let mut xs = edge_scalars();
        xs.extend((0..200_000).map(|_| rand_below_n(&mut rng)));
        let signed = |neg: bool, m: u128| {
            let m = Ru::from(m).reduce_mod(n());
            if neg { (n() - m).reduce_mod(n()) } else { m }
        };
        for k in &xs {
            let [(n1, m1), (n2, m2)] = split_lambda(k).expect("halves below 2^128");
            let got = signed(n1, m1).add_mod(signed(n2, m2).mul_mod(lambda(), n()), n());
            assert_eq!(got, ru(k));
        }
    }

    fn assert_digits<const W: u32, const D: usize>(m: u128) {
        let (d, even) = recode::<W, D>(m);
        assert_eq!(even, m & 1 == 0);
        let mut v = I256::ZERO;
        for &x in d.iter().rev() {
            assert!(x & 1 == 1 && x.abs() < (1 << W), "digit {x}");
            v = (v << W as usize) + I256::try_from(x).unwrap();
        }
        assert_eq!(v, I256::try_from(Ru::from(m | 1)).unwrap());
    }

    #[test]
    fn recode_reconstructs() {
        let mut rng = StdRng::seed_from_u64(4);
        let mut ms: Vec<u128> = vec![
            0,
            1,
            2,
            3,
            u128::MAX,
            u128::MAX - 1,
            1 << 127,
            (1 << 127) - 1,
        ];
        ms.extend((0..100_000).map(|_| rng.random::<u128>()));
        for &m in &ms {
            assert_digits::<5, 26>(m);
            assert_digits::<10, 13>(m);
        }
    }
}
