//! Platform layer.
//!
//! Windows gets DPAPI, UAC elevation, named-pipe IPC with client
//! validation, Job Objects and the kill switch. Other platforms get
//! development stubs so the core logic and tests run anywhere.

use crate::error::{Error, Result};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

static HELPER_EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Asks the helper loop to exit after the current response.
pub fn request_helper_exit() {
    HELPER_EXIT_REQUESTED.store(true, Ordering::SeqCst);
}

/// Whether helper exit was requested.
#[must_use]
pub fn helper_exit_requested() -> bool {
    HELPER_EXIT_REQUESTED.load(Ordering::SeqCst)
}

/// Directory for engine logs/cache/run files. On Windows this is under
/// ProgramData and ACL-protected by the installer/helper.
pub fn protected_data_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let program_data = std::env::var_os("ProgramData")
            .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        Ok(program_data.join("WindBro"))
    }
    #[cfg(not(windows))]
    {
        Ok(std::env::temp_dir().join("windbro-data"))
    }
}

/// Writes a file that only administrators/system should read. On Windows the
/// parent directory ACL does the work and the file is created exclusively.
pub fn write_protected_file(path: &std::path::Path, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| Error::io(format!("create {}", path.display()), e))?;
    file.write_all(contents)
        .map_err(|e| Error::io(format!("write {}", path.display()), e))?;
    file.sync_all()
        .map_err(|e| Error::io(format!("sync {}", path.display()), e))?;
    Ok(())
}

/// Hides the console window for a child process on Windows.
#[allow(clippy::missing_const_for_fn)]
pub fn hide_console(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}

/// Flushes the DNS resolver cache after tunnel changes. Fire-and-forget
/// on a background thread: `ipconfig /flushdns` can take a second, and
/// the disconnect click must not wait for it.
#[allow(clippy::missing_const_for_fn)]
pub fn flush_dns() {
    #[cfg(windows)]
    {
        std::thread::spawn(|| {
            let system_root = std::env::var_os("SystemRoot")
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
            let ipconfig = system_root.join("System32").join("ipconfig.exe");
            let mut command = Command::new(ipconfig);
            command.arg("/flushdns");
            hide_console(&mut command);
            let _ = command.output();
        });
    }
}

#[cfg(not(windows))]
mod stub {
    use super::{Error, Result};
    use crate::helper::Helper;
    use std::path::Path;
    use std::process::Child;

    /// Development-only secret protection: base64 with a marker. The shipped
    /// Windows build always uses DPAPI.
    pub fn protect_secret(plain: &[u8]) -> Result<Vec<u8>> {
        use base64::Engine as _;
        Ok(format!(
            "dev-only:{}",
            base64::engine::general_purpose::STANDARD.encode(plain)
        )
        .into_bytes())
    }

    /// Reverses [`protect_secret`].
    pub fn unprotect_secret(protected: &[u8]) -> Result<Vec<u8>> {
        use base64::Engine as _;
        let text = String::from_utf8_lossy(protected);
        let encoded = text
            .strip_prefix("dev-only:")
            .ok_or_else(|| Error::Storage("stored session has an unknown format".into()))?;
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| Error::Storage("stored session is corrupt".into()))
    }

    /// Job Object guard stub.
    pub struct JobGuard;

    impl Drop for JobGuard {
        fn drop(&mut self) {}
    }

    impl JobGuard {
        /// Assigns a child to a kill-on-close job. Stub off Windows.
        pub const fn assign(_child: &Child) -> Option<Self> {
            None
        }
    }

    /// Kill-switch guard stub.
    pub struct KillSwitchGuard;

    impl Drop for KillSwitchGuard {
        fn drop(&mut self) {}
    }

    impl KillSwitchGuard {
        /// Applies kill-switch rules. Stub off Windows: reports inactive.
        pub const fn apply(
            _engine_path: &Path,
            _app_path: &Path,
            _extra_paths: &[std::path::PathBuf],
            _tun_index: u32,
            _allow_lan: bool,
        ) -> Result<Option<Self>> {
            Ok(None)
        }
    }

    /// TUN adapter byte counters. Stub off Windows: no adapter.
    #[must_use]
    pub const fn tun_counters() -> Option<(u64, u64)> {
        None
    }

    /// TUN interface index. Stub off Windows: no adapter.
    #[must_use]
    pub const fn tun_interface_index() -> Option<u32> {
        None
    }

    /// Whether this process is elevated.
    #[must_use]
    pub const fn is_elevated() -> bool {
        false
    }

    /// Acquires the single-instance lock. Stub off Windows.
    pub const fn acquire_single_instance() -> Result<bool> {
        Ok(true)
    }

    /// Serves helper IPC. Stub off Windows.
    pub fn serve_helper_pipe(_pipe_name: &str, _helper: &Helper, _parent_pid: u32) -> Result<()> {
        Err(Error::Helper(
            "the elevated helper is only available on Windows".into(),
        ))
    }

    /// Launches the elevated helper and returns a client handle.
    pub fn launch_helper() -> Result<HelperClient> {
        Err(Error::Helper(
            "the elevated helper is only available on Windows".into(),
        ))
    }

    /// IPC client stub.
    pub struct HelperClient;

    impl HelperClient {
        /// Sends one request to the helper.
        pub fn request(
            &self,
            _request: &crate::ipc::HelperRequest,
        ) -> Result<crate::ipc::HelperResponse> {
            Err(Error::Helper(
                "the elevated helper is only available on Windows".into(),
            ))
        }

        /// Sends one request with a timeout.
        pub fn request_with_timeout(
            &self,
            request: &crate::ipc::HelperRequest,
            _timeout: std::time::Duration,
        ) -> Result<crate::ipc::HelperResponse> {
            self.request(request)
        }

        /// Hard-stops the helper process (stub no-op).
        pub const fn terminate_process(&self) {
            let _ = self;
        }

        /// Whether the helper process is running (stub false).
        #[must_use]
        pub const fn is_running(&self) -> bool {
            false
        }
    }
}

/// CI-only helper pipe client (demo feature); Windows-only.
#[cfg(all(not(windows), feature = "demo"))]
pub fn helper_request_cli(_pipe_name: &str, _request_json: &str) -> Result<String> {
    Err(Error::Helper("helper pipe is Windows-only".into()))
}

#[cfg(not(windows))]
pub use stub::{
    HelperClient, JobGuard, KillSwitchGuard, acquire_single_instance, is_elevated, launch_helper,
    protect_secret, serve_helper_pipe, tun_counters, tun_interface_index, unprotect_secret,
};
#[cfg(all(windows, feature = "demo"))]
pub use windows_impl::helper_request_cli;

#[cfg(windows)]
mod windows_impl;
#[cfg(all(windows, feature = "demo"))]
pub use windows_impl::helper_request_cli;
#[cfg(windows)]
pub use windows_impl::{
    HelperClient, JobGuard, KillSwitchGuard, acquire_single_instance, is_elevated, launch_helper,
    protect_secret, serve_helper_pipe, tun_counters, tun_interface_index, unprotect_secret,
};
