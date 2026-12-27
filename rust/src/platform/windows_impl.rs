//! Windows implementation (filled in by the platform layer).
use crate::error::{Error, Result};
use crate::helper::Helper;
use std::path::Path;
use std::process::Child;

pub fn protect_secret(_plain: &[u8]) -> Result<Vec<u8>> {
    Err(Error::Storage("DPAPI not yet wired".into()))
}
pub fn unprotect_secret(_protected: &[u8]) -> Result<Vec<u8>> {
    Err(Error::Storage("DPAPI not yet wired".into()))
}
pub struct JobGuard;
impl JobGuard {
    pub fn assign(_child: &Child) -> Option<Self> { None }
}
pub struct KillSwitchGuard;
impl KillSwitchGuard {
    pub fn apply(_engine_path: &Path, _app_path: &Path, _allow_lan: bool) -> Result<Option<Self>> { Ok(None) }
}
#[must_use]
pub fn is_elevated() -> bool { false }
pub fn acquire_single_instance() -> Result<bool> { Ok(true) }
pub fn serve_helper_pipe(_pipe_name: &str, _helper: &Helper) -> Result<()> {
    Err(Error::Helper("helper pipe not yet wired".into()))
}
pub fn launch_helper() -> Result<HelperClient> {
    Err(Error::Helper("helper launch not yet wired".into()))
}
pub struct HelperClient;
impl HelperClient {
    pub fn request(&self, _request: &crate::ipc::HelperRequest) -> Result<crate::ipc::HelperResponse> {
        Err(Error::Helper("helper client not yet wired".into()))
    }
}
