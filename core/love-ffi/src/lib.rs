//! C ABI over the Love core.
//!
//! This is the only crate allowed `unsafe` code (docs/quality.md §1.1). Every
//! unsafe item carries a `# Safety` contract, and the tests run under Miri
//! (`just miri`). For now it exports only what a host needs to check that it
//! loaded a compatible library; the core API follows in Phase 1 (P1.SDK).

/// Version of the C ABI. It changes whenever an exported signature changes,
/// so a host can refuse a library it was not built against.
pub const ABI_VERSION: u32 = 1;

/// The crate version, as written to callers by [`love_ffi_version`].
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The library version, for Rust callers such as the app bridge.
#[must_use]
pub const fn version() -> &'static str {
    VERSION
}

/// Returns [`ABI_VERSION`].
#[unsafe(no_mangle)]
pub extern "C" fn love_ffi_abi_version() -> u32 {
    ABI_VERSION
}

/// Writes the library version as UTF-8, without a terminating NUL, into
/// `buf`, and returns its length in bytes.
///
/// If `len` is smaller than the version, or `buf` is null, nothing is
/// written: call again with a buffer of the returned length.
///
/// # Safety
///
/// If `buf` is not null, it must be valid for writes of `len` bytes and must
/// not overlap the library's own memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn love_ffi_version(buf: *mut u8, len: usize) -> usize {
    let version = VERSION.as_bytes();
    if !buf.is_null() && len >= version.len() {
        // SAFETY: the caller guarantees `buf` is valid for `len` bytes of
        // writes, `len >= version.len()`, and the regions do not overlap.
        unsafe { core::ptr::copy_nonoverlapping(version.as_ptr(), buf, version.len()) };
    }
    version.len()
}

/// Deliberately untested branch (P0.QA.7 proof; never merged).
#[must_use]
pub const fn gate_proof(flag: bool) -> u8 {
    if flag { 1 } else { 2 }
}

#[cfg(test)]
mod tests {
    #[test]
    fn gate_proof_runs_but_checks_nothing() {
        let _ = super::gate_proof(true);
    }

    use super::{ABI_VERSION, VERSION, love_ffi_abi_version, love_ffi_version, version};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test;

    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    const FILL: u8 = 0xAA;

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn version_matches_the_crate() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn abi_version_is_exported() {
        assert_eq!(love_ffi_abi_version(), ABI_VERSION);
        assert_eq!(ABI_VERSION, 1);
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn version_fits_exactly() {
        let mut buf = [FILL; 16];
        // SAFETY: `buf` is valid for 16 >= VERSION.len() bytes of writes.
        let n = unsafe { love_ffi_version(buf.as_mut_ptr(), VERSION.len()) };
        assert_eq!(n, VERSION.len());
        assert_eq!(&buf[..n], VERSION.as_bytes());
        assert!(buf[n..].iter().all(|&b| b == FILL), "wrote past the length");
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn version_in_larger_buffer() {
        let mut buf = [FILL; 16];
        // SAFETY: `buf` is valid for `buf.len()` bytes of writes.
        let n = unsafe { love_ffi_version(buf.as_mut_ptr(), buf.len()) };
        assert_eq!(n, VERSION.len());
        assert_eq!(&buf[..n], VERSION.as_bytes());
        assert!(
            buf[n..].iter().all(|&b| b == FILL),
            "wrote past the version"
        );
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn short_buffer_is_left_untouched() {
        let mut buf = [FILL; 16];
        // SAFETY: `buf` is valid for 16 bytes, more than the length passed.
        let n = unsafe { love_ffi_version(buf.as_mut_ptr(), VERSION.len() - 1) };
        assert_eq!(n, VERSION.len());
        assert!(buf.iter().all(|&b| b == FILL), "wrote into a short buffer");
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn null_buffer_only_reports_the_length() {
        let null = core::ptr::null_mut();
        // SAFETY: a null `buf` is allowed and never written.
        let empty = unsafe { love_ffi_version(null, 0) };
        // SAFETY: as above; the length is ignored for a null `buf`.
        let long = unsafe { love_ffi_version(null, 64) };
        assert_eq!(empty, VERSION.len());
        assert_eq!(long, VERSION.len());
    }
}
