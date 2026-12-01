//! Startup check for the x86 CPU features this binary was compiled for.

/// Exits with an error that names the missing features when the host CPU lacks an x86 feature this
/// binary was compiled for, such as AVX-512 in an `x86-64-v4` build, instead of crashing later
/// with an illegal instruction.
///
/// `is_x86_feature_detected!` can't be used: it returns `true` at compile time for features
/// enabled with `-C target-feature`. This reads CPUID directly and only compares bit masks, so the
/// check itself doesn't need any of the features it checks.
pub fn ensure_cpu_features() {
    #[cfg(target_arch = "x86_64")]
    x86_64::ensure();
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use std::arch::x86_64::{__cpuid, __cpuid_count, __get_cpuid_max};

    /// CPUID leaf 1 ECX bits.
    const LEAF1_ECX: &[(&str, u32, bool)] = &[
        ("pclmulqdq", 1, cfg!(target_feature = "pclmulqdq")),
        ("fma", 12, cfg!(target_feature = "fma")),
        ("sse4.2", 20, cfg!(target_feature = "sse4.2")),
        ("popcnt", 23, cfg!(target_feature = "popcnt")),
        ("aes", 25, cfg!(target_feature = "aes")),
        ("avx", 28, cfg!(target_feature = "avx")),
    ];

    /// CPUID leaf 7, subleaf 0 EBX bits.
    const LEAF7_EBX: &[(&str, u32, bool)] = &[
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

    const fn required(bits: &[(&str, u32, bool)]) -> u32 {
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

    pub(super) fn ensure() {
        const REQUIRED1: u32 = required(LEAF1_ECX);
        const REQUIRED7: u32 = required(LEAF7_EBX);
        if REQUIRED1 == 0 && REQUIRED7 == 0 {
            return;
        }

        // SAFETY: CPUID is available on every x86_64 CPU; leaf 7 is read only when supported.
        #[allow(unused_unsafe)]
        let (ecx1, ebx7) = unsafe {
            let max_leaf = __get_cpuid_max(0).0;
            (
                __cpuid(1).ecx,
                if max_leaf >= 7 {
                    __cpuid_count(7, 0).ebx
                } else {
                    0
                },
            )
        };
        let (missing1, missing7) = (REQUIRED1 & !ecx1, REQUIRED7 & !ebx7);
        if missing1 != 0 || missing7 != 0 {
            fail(missing1, missing7);
        }
    }

    #[cold]
    #[inline(never)]
    fn fail(missing1: u32, missing7: u32) -> ! {
        let missing = LEAF1_ECX
            .iter()
            .filter(|(_, bit, _)| missing1 & (1 << bit) != 0)
            .chain(
                LEAF7_EBX
                    .iter()
                    .filter(|(_, bit, _)| missing7 & (1 << bit) != 0),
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
