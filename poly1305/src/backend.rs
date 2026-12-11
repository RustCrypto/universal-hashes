//! Poly1305 backends

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(poly1305_backend = "soft")
))]
pub(crate) mod avx2;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(poly1305_backend = "soft")
))]
pub(crate) mod autodetect;

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little",
    not(poly1305_backend = "soft")
))]
pub(crate) mod neon;

#[cfg(all(
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )
    ),
    not(poly1305_backend = "soft")
))]
pub(crate) mod simd;

// The NEON backend is selected at compile time, and then only uses this for its tests
// and for `crate::hazmat`.
#[cfg(any(
    test,
    target_pointer_width = "64",
    not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little",
        not(poly1305_backend = "soft")
    ))
))]
pub(crate) mod soft;
