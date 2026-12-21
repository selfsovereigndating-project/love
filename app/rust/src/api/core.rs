//! Core startup over the Flutter bridge (P0.SPK.5).

use crate::frb_generated::StreamSink;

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
pub async fn core_info() -> CoreInfo {
    loaded_core()
}

fn loaded_core() -> CoreInfo {
    let abi_version = love_ffi::love_ffi_abi_version();
    CoreInfo {
        version: love_ffi::version().to_owned(),
        abi_version,
        compatible: abi_version == EXPECTED_ABI_VERSION,
    }
}

/// Ordered milestones for a single bridge startup check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupEvent {
    Loaded,
    AbiVerified,
}

/// Close after the ABI check. A disconnected listener ends the probe early.
pub fn startup_events(sink: StreamSink<StartupEvent>, expected_abi: u32) {
    let info = loaded_core();
    if sink.add(StartupEvent::Loaded).is_err() {
        return;
    }
    if !info.compatible || info.abi_version != expected_abi {
        let _ = sink.add_error("Incompatible Love core ABI".to_owned());
        return;
    }
    let _ = sink.add(StartupEvent::AbiVerified);
}

/// Sets up logging and panic reporting; runs once when Dart loads the library.
#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
}

#[cfg(test)]
mod tests {
    use super::{EXPECTED_ABI_VERSION, loaded_core};

    #[test]
    fn reports_a_compatible_core() {
        let info = loaded_core();
        assert_eq!(info.abi_version, love_ffi::ABI_VERSION);
        assert_eq!(info.abi_version, EXPECTED_ABI_VERSION);
        assert!(info.compatible);
        assert_eq!(info.version, love_ffi::version());
        assert!(!info.version.is_empty());
    }
}
