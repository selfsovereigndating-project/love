//! The Love core as seen from the app. For now only what the shell needs to
//! show that it loaded a compatible library (P0.QA.1).

/// Version of the core's C ABI that this app was built against.
pub const EXPECTED_ABI_VERSION: u32 = 1;

/// Facts about the loaded core library.
pub struct CoreInfo {
    /// Crate version of `love-ffi`.
    pub version: String,
    /// C ABI version reported by `love-ffi`.
    pub abi_version: u32,
    /// Whether the ABI matches [`EXPECTED_ABI_VERSION`].
    pub compatible: bool,
}

/// Reports the version of the loaded core and whether the app can use it.
#[flutter_rust_bridge::frb(sync)]
#[must_use]
pub fn core_info() -> CoreInfo {
    let abi_version = love_ffi::love_ffi_abi_version();
    CoreInfo {
        version: love_ffi::version().to_owned(),
        abi_version,
        compatible: abi_version == EXPECTED_ABI_VERSION,
    }
}

/// Sets up logging and panic reporting; runs once when Dart loads the library.
#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
}

#[cfg(test)]
mod tests {
    use super::{EXPECTED_ABI_VERSION, core_info};

    #[test]
    fn reports_a_compatible_core() {
        let info = core_info();
        assert_eq!(info.abi_version, love_ffi::ABI_VERSION);
        assert_eq!(info.abi_version, EXPECTED_ABI_VERSION);
        assert!(info.compatible);
        assert_eq!(info.version, love_ffi::version());
        assert!(!info.version.is_empty());
    }
}
