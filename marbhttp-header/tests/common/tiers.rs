#[cfg(feature = "simd-tier-override")]
mod tier_override {
    use std::sync::{Mutex, MutexGuard};

    static TIER_LOCK: Mutex<()> = Mutex::new(());

    pub struct TierGuard {
        prev: u8,
        _lock: MutexGuard<'static, ()>,
    }

    impl TierGuard {
        pub fn set(mask: u8) -> Self {
            let lock = TIER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            Self { prev: marbhttp_header::__set_simd_tier_cap(mask), _lock: lock }
        }
    }

    impl Drop for TierGuard {
        fn drop(&mut self) {
            marbhttp_header::__set_simd_tier_cap(self.prev);
        }
    }
}

pub fn with_all_tiers<T: PartialEq + core::fmt::Debug>(label: &str, f: impl Fn() -> T) -> T {
    let base = {
        #[cfg(feature = "simd-tier-override")]
        let _g = tier_override::TierGuard::set(0);
        f()
    };
    #[cfg(feature = "simd-tier-override")]
    for cap in [1u8, 3u8, 7u8] {
        let _g = tier_override::TierGuard::set(cap);
        assert_eq!(f(), base, "{label}: SIMD tier cap={cap} diverged from scalar baseline");
    }
    #[cfg(not(feature = "simd-tier-override"))]
    assert_eq!(f(), base, "{label}: non-deterministic result");
    base
}
