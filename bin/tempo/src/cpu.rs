//! Startup check for the x86 CPU features this binary was compiled for.

/// Exits with an error that names the missing features when the host CPU lacks an x86 feature this
/// binary was compiled for, such as AVX-512 in an `x86-64-v4` build, instead of crashing later
/// with an illegal instruction.
///
/// `is_x86_feature_detected!` can't be used: it returns `true` at compile time for features
/// enabled with `-C target-feature`. This reads CPUID and XCR0 directly and only compares bit masks,
/// so the check itself doesn't need any of the features it checks.
pub fn ensure_cpu_features() {
    #[cfg(target_arch = "x86_64")]
    x86_64::ensure();
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use std::arch::x86_64::{__cpuid, __cpuid_count, __get_cpuid_max};

    type Bits = &'static [(&'static str, u32, bool)];

    /// CPUID leaf 1 ECX bits.
    const LEAF1_ECX: Bits = &[
        ("sse3", 0, cfg!(target_feature = "sse3")),
        ("pclmulqdq", 1, cfg!(target_feature = "pclmulqdq")),
        ("ssse3", 9, cfg!(target_feature = "ssse3")),
        ("fma", 12, cfg!(target_feature = "fma")),
        ("cmpxchg16b", 13, cfg!(target_feature = "cmpxchg16b")),
        ("sse4.1", 19, cfg!(target_feature = "sse4.1")),
        ("sse4.2", 20, cfg!(target_feature = "sse4.2")),
        ("movbe", 22, cfg!(target_feature = "movbe")),
        ("popcnt", 23, cfg!(target_feature = "popcnt")),
        ("aes", 25, cfg!(target_feature = "aes")),
        ("xsave", 26, cfg!(target_feature = "xsave")),
        ("avx", 28, cfg!(target_feature = "avx")),
        ("f16c", 29, cfg!(target_feature = "f16c")),
    ];

    /// CPUID leaf 7, subleaf 0 EBX bits.
    const LEAF7_EBX: Bits = &[
        ("bmi1", 3, cfg!(target_feature = "bmi1")),
        ("avx2", 5, cfg!(target_feature = "avx2")),
        ("bmi2", 8, cfg!(target_feature = "bmi2")),
        ("avx512f", 16, cfg!(target_feature = "avx512f")),
        ("avx512dq", 17, cfg!(target_feature = "avx512dq")),
        ("adx", 19, cfg!(target_feature = "adx")),
        ("avx512cd", 28, cfg!(target_feature = "avx512cd")),
        ("avx512bw", 30, cfg!(target_feature = "avx512bw")),
        ("avx512vl", 31, cfg!(target_feature = "avx512vl")),
    ];

    /// CPUID leaf 0x8000_0001 ECX bits.
    const EXT1_ECX: Bits = &[("lzcnt", 5, cfg!(target_feature = "lzcnt"))];

    /// XCR0 state components the OS must enable: SSE and AVX (YMM) state for AVX, plus opmask
    /// and ZMM state for AVX-512.
    const XCR0: Bits = &[
        ("OS AVX state", 0b110, cfg!(target_feature = "avx")),
        (
            "OS AVX-512 state",
            0b1110_0110,
            cfg!(target_feature = "avx512f"),
        ),
    ];

    /// OSXSAVE in CPUID leaf 1 ECX: the OS enabled XGETBV.
    const OSXSAVE: u32 = 1 << 27;

    const fn required(bits: Bits) -> u32 {
        let mut mask = 0;
        let mut i = 0;
        while i < bits.len() {
            if bits[i].2 {
                mask |= 1 << bits[i].1;
            }
            i += 1;
        }
        mask
    }

    const fn required_xcr0() -> u32 {
        let mut mask = 0;
        let mut i = 0;
        while i < XCR0.len() {
            if XCR0[i].2 {
                mask |= XCR0[i].1;
            }
            i += 1;
        }
        mask
    }

    pub(super) fn ensure() {
        const REQUIRED1: u32 = required(LEAF1_ECX);
        const REQUIRED7: u32 = required(LEAF7_EBX);
        const REQUIRED_EXT1: u32 = required(EXT1_ECX);
        const REQUIRED_XCR0: u32 = required_xcr0();
        if REQUIRED1 == 0 && REQUIRED7 == 0 && REQUIRED_EXT1 == 0 && REQUIRED_XCR0 == 0 {
            return;
        }

        // SAFETY: CPUID is available on every x86_64 CPU; leaves 7 and 0x8000_0001 are read only
        // when supported.
        #[allow(unused_unsafe)]
        let (ecx1, ebx7, ext_ecx1) = unsafe {
            let max_leaf = __get_cpuid_max(0).0;
            let max_ext_leaf = __get_cpuid_max(0x8000_0000).0;
            (
                __cpuid(1).ecx,
                if max_leaf >= 7 {
                    __cpuid_count(7, 0).ebx
                } else {
                    0
                },
                if max_ext_leaf >= 0x8000_0001 {
                    __cpuid(0x8000_0001).ecx
                } else {
                    0
                },
            )
        };
        let xcr0 = if REQUIRED_XCR0 != 0 && ecx1 & OSXSAVE != 0 {
            // SAFETY: OSXSAVE is set, so XGETBV is available and enabled.
            unsafe { xgetbv0() }
        } else {
            0
        };
        let missing = [
            (LEAF1_ECX, REQUIRED1 & !ecx1),
            (LEAF7_EBX, REQUIRED7 & !ebx7),
            (EXT1_ECX, REQUIRED_EXT1 & !ext_ecx1),
        ];
        let xcr0_missing = XCR0
            .iter()
            .any(|&(_, mask, req)| req && xcr0 & mask != mask);
        if xcr0_missing || missing.iter().any(|&(_, m)| m != 0) {
            fail(missing, xcr0);
        }
    }

    /// Reads XCR0 with XGETBV. Inline assembly, since the intrinsic needs the `xsave` target
    /// feature.
    unsafe fn xgetbv0() -> u32 {
        let eax: u32;
        // SAFETY: the caller checked OSXSAVE.
        unsafe {
            std::arch::asm!(
                "xgetbv",
                in("ecx") 0,
                out("eax") eax,
                out("edx") _,
                options(nomem, nostack, preserves_flags),
            );
        }
        eax
    }

    #[cold]
    #[inline(never)]
    fn fail(missing: [(Bits, u32); 3], xcr0: u32) -> ! {
        let missing = missing
            .iter()
            .flat_map(|&(bits, m)| bits.iter().filter(move |(_, bit, _)| m & (1 << bit) != 0))
            .chain(
                XCR0.iter()
                    .filter(|&&(_, mask, req)| req && xcr0 & mask != mask),
            )
            .map(|(name, _, _)| *name)
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!(
            "error: this binary was built for x86 CPU features this CPU lacks: {missing}. \
             The x86_64 Linux release binaries and images require x86-64-v4 (AVX-512) with \
             AES-NI, PCLMULQDQ and ADX. Build from source for this CPU instead."
        );
        std::process::exit(1);
    }
}
