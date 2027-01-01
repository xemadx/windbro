//! Windows implementation: DPAPI, UAC helper launch, named-pipe IPC with
//! ACL + client-process validation, Job Objects, single instance and the
//! WFP kill switch.
//!
//! Every `unsafe` block is a direct Win32 call with checked return values;
//! handles are owned by guards that close them on drop.

#![allow(unsafe_code, clippy::borrow_as_ptr, clippy::cast_ptr_alignment)]

use super::{Error, Result};
use crate::helper::Helper;
use crate::ipc::{HelperRequest, HelperResponse};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_INTERFACE_INDEX, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::core::{GUID, PWSTR};

/// TUN adapter `(download_bytes, upload_bytes)` cumulative counters from
/// IP Helper, for the UI's live speed display. Read-only and unprivileged;
/// `None` when the adapter does not exist (not connected).
#[must_use]
pub fn tun_counters() -> Option<(u64, u64)> {
    let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: table is an out-param; on success it owns a buffer that
    // FreeMibTable releases below on every path.
    let status = unsafe { GetIfTable2(&raw mut table) };
    if status != 0 || table.is_null() {
        return None;
    }
    // SAFETY: GetIfTable2 succeeded, so table points to NumEntries rows.
    let rows = unsafe {
        let count = usize::try_from((*table).NumEntries).unwrap_or(0);
        std::slice::from_raw_parts((*table).Table.as_ptr(), count)
    };
    let aliases: Vec<(String, u64, u64)> = rows
        .iter()
        .map(|row| {
            let end = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            (
                String::from_utf16_lossy(&row.Alias[..end]),
                row.InOctets,
                row.OutOctets,
            )
        })
        .collect();
    // SAFETY: table came from GetIfTable2 and is freed exactly once.
    unsafe { FreeMibTable(table.cast()) };
    crate::traffic::pick_tun_counters(
        aliases
            .iter()
            .map(|(alias, in_octets, out_octets)| (alias.as_str(), *in_octets, *out_octets)),
    )
}

/// TUN interface index (LUID index), used by the kill switch to permit
/// traffic entering the tunnel while blocking non-tunnel traffic.
#[must_use]
pub fn tun_interface_index() -> Option<u32> {
    let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: table is an out-param freed with FreeMibTable below.
    let status = unsafe { GetIfTable2(&raw mut table) };
    if status != 0 || table.is_null() {
        return None;
    }
    // SAFETY: GetIfTable2 succeeded.
    let rows = unsafe {
        let count = usize::try_from((*table).NumEntries).unwrap_or(0);
        std::slice::from_raw_parts((*table).Table.as_ptr(), count)
    };
    let mut found: Option<u32> = None;
    for row in rows {
        let end = row
            .Alias
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(row.Alias.len());
        let alias = String::from_utf16_lossy(&row.Alias[..end]);
        if alias == crate::traffic::TUN_INTERFACE_NAME {
            found = Some(row.InterfaceIndex);
            break;
        }
        if found.is_none() && alias.starts_with(crate::traffic::TUN_INTERFACE_NAME) {
            found = Some(row.InterfaceIndex);
        }
    }
    // SAFETY: table came from GetIfTable2 and is freed exactly once.
    unsafe { FreeMibTable(table.cast()) };
    found
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const RPC_C_AUTHN_DEFAULT: u32 = 0xffff_ffff;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
const MAX_IPC_BYTES: usize = 64 * 1024;

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain([0]).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn last_error(context: &str) -> Error {
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { GetLastError() };
    Error::Helper(format!("{context} failed (Windows error {code})"))
}

/// Owned Win32 handle, closed on drop.
struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel handles may be used from multiple threads; closing is
// serialized by ownership (OwnedHandle is only closed on its final drop).
unsafe impl Send for OwnedHandle {}
// SAFETY: shared references never close or mutate ownership of the handle.
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: handle was created by us and is closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Security descriptor built from SDDL, freed on drop.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        let sddl_wide = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: sddl_wide is NUL-terminated; descriptor is an out-param.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(last_error("build security descriptor"));
        }
        Ok(Self(descriptor))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: descriptor was allocated by the SDDL conversion API.
        unsafe { LocalFree(self.0.cast()) };
    }
}

/// Current user's SID as an SDDL string (for pipe/mutex ACLs).
fn current_user_sid() -> Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: token is an out-param.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(last_error("open process token"));
    }
    let token = OwnedHandle(token);
    let mut needed: u32 = 0;
    // SAFETY: first call only asks for the required buffer size.
    unsafe {
        GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_error("size token user info"));
    }
    let mut buffer = vec![0_u8; needed as usize];
    // SAFETY: buffer is exactly the size the API asked for.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("read token user info"));
    }
    // SAFETY: buffer holds a TOKEN_USER written by the API above.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_text: PWSTR = ptr::null_mut();
    // SAFETY: user.User.Sid points into buffer, still alive here.
    let ok = unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_text) };
    if ok == 0 || sid_text.is_null() {
        return Err(last_error("convert user SID"));
    }
    let mut len = 0_usize;
    // SAFETY: sid_text is a NUL-terminated string from the API.
    while unsafe { *sid_text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: len was measured from the NUL terminator.
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_text, len) });
    // SAFETY: sid_text was allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(sid_text.cast()) };
    Ok(sid)
}

/// Encrypts a secret with DPAPI for the current user.
pub fn protect_secret(plain: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len())
            .map_err(|_| Error::Storage("secret is too large to protect".into()))?,
        pbData: plain.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: input points at `plain`; output is an out-param freed below.
    let ok = unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(Error::Storage(
            "Windows DPAPI could not protect the session".into(),
        ));
    }
    // SAFETY: output describes a buffer allocated by DPAPI.
    let protected =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    // SAFETY: DPAPI output buffers are freed with LocalFree.
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(protected)
}

/// Decrypts a DPAPI-protected secret for the current user.
pub fn unprotect_secret(protected: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(protected.len())
            .map_err(|_| Error::Storage("stored session is too large".into()))?,
        pbData: protected.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: input points at `protected`; output is an out-param.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(Error::Storage(
            "Windows DPAPI could not decrypt the stored session".into(),
        ));
    }
    // SAFETY: output describes a buffer allocated by DPAPI.
    let plain =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    // SAFETY: DPAPI output buffers are freed with LocalFree.
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(plain)
}

/// Whether this process runs with an elevated token.
#[must_use]
pub fn is_elevated() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: token is an out-param.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return false;
    }
    let token = OwnedHandle(token);
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned: u32 = 0;
    // SAFETY: elevation is a correctly sized out buffer.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            (&raw mut elevation).cast(),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &mut returned,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

/// Acquires the per-user single-instance mutex. Returns false when another
/// WindBro UI is already running.
pub fn acquire_single_instance() -> Result<bool> {
    let sid = current_user_sid()?;
    let descriptor = SecurityDescriptor::from_sddl(&format!("D:P(A;;GA;;;{sid})"))?;
    let attributes = descriptor.attributes();
    let name = wide("Local\\WindBro.SingleInstance");
    // SAFETY: name is NUL-terminated; attributes outlive the call.
    let handle = unsafe { CreateMutexW(&attributes, 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(last_error("create single-instance mutex"));
    }
    // SAFETY: GetLastError right after CreateMutexW reports prior existence.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: closing our duplicate handle.
        unsafe { CloseHandle(handle) };
        return Ok(false);
    }
    std::mem::forget(OwnedHandle(handle));
    Ok(true)
}

/// Job Object guard: the engine dies with the helper, guaranteed by Windows.
pub struct JobGuard {
    _handle: OwnedHandle,
}

impl JobGuard {
    /// Assigns a child process to a kill-on-close job.
    pub fn assign(child: &Child) -> Option<Self> {
        // SAFETY: null attributes/name create an anonymous job.
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if job.is_null() {
            return None;
        }
        let guard = Self {
            _handle: OwnedHandle(job),
        };
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info is a correctly sized JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: child handle is valid while `child` is alive.
        let ok = unsafe { AssignProcessToJobObject(job, child.as_raw_handle().cast()) };
        if ok == 0 {
            return None;
        }
        Some(guard)
    }
}

const SUBLAYER_KEY: GUID = GUID::from_u128(0x8f2c_9a41_5b6d_4e07_a1c3_2d5e_7f90_1b24);
const SUBLAYER_NAME: &str = "WindBro kill switch";

/// Kill-switch guard. Holds a dynamic WFP session: filters vanish if the
/// helper process dies, which is the documented limitation.
pub struct KillSwitchGuard {
    engine: HANDLE,
}

// SAFETY: the WFP engine handle is only used to close the session on drop.
unsafe impl Send for KillSwitchGuard {}

impl Drop for KillSwitchGuard {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            // SAFETY: engine handle came from FwpmEngineOpen0.
            unsafe { FwpmEngineClose0(self.engine) };
        }
    }
}

fn display_data(name: &mut Vec<u16>) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: ptr::null_mut(),
    }
}

const fn weight_value(weight: u8) -> FWP_VALUE0 {
    let mut value: FWP_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_UINT8;
    value.Anonymous.uint8 = weight;
    value
}

fn add_filter(
    engine: HANDLE,
    layer: GUID,
    weight: u8,
    action: u32,
    conditions: &mut [FWPM_FILTER_CONDITION0],
    name: &str,
) -> Result<()> {
    let mut name_wide = wide(name);
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData = display_data(&mut name_wide);
    filter.layerKey = layer;
    filter.subLayerKey = SUBLAYER_KEY;
    filter.weight = weight_value(weight);
    filter.numFilterConditions =
        u32::try_from(conditions.len()).map_err(|_| Error::Helper("too many conditions".into()))?;
    filter.filterCondition = if conditions.is_empty() {
        ptr::null_mut()
    } else {
        conditions.as_mut_ptr()
    };
    filter.action = unsafe { std::mem::zeroed() };
    filter.action.r#type = action;
    let mut filter_id: u64 = 0;
    // SAFETY: filter and conditions are fully initialized and outlive the call.
    let status = unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut filter_id) };
    if status != 0 {
        return Err(Error::Helper(format!(
            "kill switch filter '{name}' failed (WFP error {status})"
        )));
    }
    Ok(())
}

const fn app_id_condition(app_id: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_BYTE_BLOB_TYPE;
    value.Anonymous.byteBlob = app_id;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

const fn remote_v4_condition(mask: &mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_V4_ADDR_MASK;
    value.Anonymous.v4AddrMask = mask;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

/// FWP app-id blob owned via FwpmFreeMemory0.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn from_path(path: &Path) -> Result<Self> {
        let path_wide = wide_path(path);
        let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: path_wide is NUL-terminated; app_id is an out-param.
        let status = unsafe { FwpmGetAppIdFromFileName0(path_wide.as_ptr(), &mut app_id) };
        if status != 0 || app_id.is_null() {
            return Err(Error::Helper(format!(
                "could not resolve app id for {} (WFP error {status})",
                path.display()
            )));
        }
        Ok(Self(app_id))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: app id was allocated by FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

const fn tun_index_condition(index: u32) -> FWPM_FILTER_CONDITION0 {
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_UINT32;
    value.Anonymous.uint32 = index;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_INTERFACE_INDEX,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

const fn protocol_condition(protocol: u8) -> FWPM_FILTER_CONDITION0 {
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_UINT8;
    value.Anonymous.uint8 = protocol;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

const fn remote_port_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_UINT16;
    value.Anonymous.uint16 = port;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

impl KillSwitchGuard {
    /// Applies kill-switch filters on `ALE_AUTH_CONNECT` that ALLOW traffic
    /// entering the TUN adapter (`tun_index`), WindBro and sing-box itself,
    /// loopback, DHCP and (optionally) LAN — and BLOCK only traffic that
    /// would bypass the tunnel.
    ///
    /// The previous version blocked *all* outbound connects except Badban
    /// and sing-box without permitting TUN-bound flows, so browsers could
    /// never reach the tunnel and the whole PC lost internet. It also stayed
    /// installed after a failed connect. Now it is installed only once the
    /// TUN adapter exists and is removed on disconnect, failure and exit.
    pub fn apply(
        engine_path: &Path,
        app_path: &Path,
        extra_paths: &[PathBuf],
        tun_index: u32,
        allow_lan: bool,
    ) -> Result<Option<Self>> {
        let mut session_name = wide("WindBro");
        let session = FWPM_SESSION0 {
            sessionKey: GUID::from_u128(0),
            displayData: display_data(&mut session_name),
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 0,
            processId: 0,
            sid: ptr::null_mut(),
            username: ptr::null_mut(),
            kernelMode: 0,
        };
        let mut engine: HANDLE = ptr::null_mut();
        // SAFETY: session is initialized; engine is an out-param.
        let status = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_DEFAULT,
                ptr::null(),
                &session,
                &mut engine,
            )
        };
        if status != 0 || engine.is_null() {
            return Err(Error::Helper(format!(
                "could not open Windows Filtering Platform (error {status})"
            )));
        }
        let guard = Self { engine };
        guard.install_filters(engine_path, app_path, extra_paths, tun_index, allow_lan)?;
        Ok(Some(guard))
    }

    fn install_filters(
        &self,
        engine_path: &Path,
        app_path: &Path,
        extra_paths: &[PathBuf],
        tun_index: u32,
        allow_lan: bool,
    ) -> Result<()> {
        // SAFETY: engine handle is open.
        let status = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if status != 0 {
            return Err(Error::Helper(format!(
                "kill switch transaction failed (WFP error {status})"
            )));
        }
        let outcome =
            self.install_filters_inner(engine_path, app_path, extra_paths, tun_index, allow_lan);
        // SAFETY: a transaction is active on this engine session.
        let status = unsafe {
            if outcome.is_ok() {
                FwpmTransactionCommit0(self.engine)
            } else {
                FwpmTransactionAbort0(self.engine)
            }
        };
        if outcome.is_ok() && status != 0 {
            return Err(Error::Helper(format!(
                "kill switch commit failed (WFP error {status})"
            )));
        }
        outcome
    }

    fn install_filters_inner(
        &self,
        engine_path: &Path,
        app_path: &Path,
        extra_paths: &[PathBuf],
        tun_index: u32,
        allow_lan: bool,
    ) -> Result<()> {
        let mut sublayer_name = wide(SUBLAYER_NAME);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: display_data(&mut sublayer_name),
            flags: 0,
            providerKey: ptr::null_mut(),
            providerData: unsafe { std::mem::zeroed() },
            weight: 0x8000,
        };
        // SAFETY: sublayer is fully initialized.
        let status = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, ptr::null_mut()) };
        if status != 0 {
            return Err(Error::Helper(format!(
                "kill switch sublayer failed (WFP error {status})"
            )));
        }

        let engine_app = AppId::from_path(engine_path)?;
        let ui_app = AppId::from_path(app_path)?;
        // Extra tunnel engines (Aether) must reach the real network
        // directly; without a permit the kill switch would block the
        // very process that carries the tunnel.
        let mut extra_apps: Vec<AppId> = Vec::new();
        for path in extra_paths {
            extra_apps.push(AppId::from_path(path)?);
        }

        for (layer, is_v4) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, true),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, false),
        ] {
            for (app, label) in [(&engine_app, "engine"), (&ui_app, "ui")] {
                let mut conditions = [app_id_condition(app.0)];
                add_filter(
                    self.engine,
                    layer,
                    15,
                    FWP_ACTION_PERMIT,
                    &mut conditions,
                    &format!("WindBro permit {label}"),
                )?;
            }
            for app in &extra_apps {
                let mut conditions = [app_id_condition(app.0)];
                add_filter(
                    self.engine,
                    layer,
                    15,
                    FWP_ACTION_PERMIT,
                    &mut conditions,
                    "WindBro permit aether",
                )?;
            }
            // Traffic going into the TUN adapter must ALWAYS be allowed,
            // otherwise browsers/apps cannot reach the tunnel itself.
            let mut tun_conditions = [tun_index_condition(tun_index)];
            add_filter(
                self.engine,
                layer,
                14,
                FWP_ACTION_PERMIT,
                &mut tun_conditions,
                "WindBro permit TUN interface",
            )?;
            if is_v4 {
                let mut loopback = FWP_V4_ADDR_AND_MASK {
                    addr: 0x7f00_0000,
                    mask: 0xff00_0000,
                };
                let mut conditions = [remote_v4_condition(&mut loopback)];
                add_filter(
                    self.engine,
                    layer,
                    14,
                    FWP_ACTION_PERMIT,
                    &mut conditions,
                    "WindBro permit loopback",
                )?;
                // DHCP renewals (UDP to port 67) so Wi-Fi never drops.
                let mut dhcp = [protocol_condition(17), remote_port_condition(67)];
                add_filter(
                    self.engine,
                    layer,
                    13,
                    FWP_ACTION_PERMIT,
                    &mut dhcp,
                    "WindBro permit DHCPv4",
                )?;
                if allow_lan {
                    for (addr, mask_bits, label) in [
                        (0x0a00_0000_u32, 0xff00_0000_u32, "10/8"),
                        (0xac10_0000, 0xfff0_0000, "172.16/12"),
                        (0xc0a8_0000, 0xffff_0000, "192.168/16"),
                        (0xa9fe_0000, 0xffff_0000, "169.254/16"),
                    ] {
                        let mut lan = FWP_V4_ADDR_AND_MASK {
                            addr,
                            mask: mask_bits,
                        };
                        let mut conditions = [remote_v4_condition(&mut lan)];
                        add_filter(
                            self.engine,
                            layer,
                            13,
                            FWP_ACTION_PERMIT,
                            &mut conditions,
                            &format!("WindBro permit LAN {label}"),
                        )?;
                    }
                }
            } else {
                let mut mask = FWP_V6_ADDR_AND_MASK {
                    addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    prefixLength: 128,
                };
                let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
                value.r#type = FWP_V6_ADDR_MASK;
                value.Anonymous.v6AddrMask = &mut mask;
                let mut conditions = [FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: value,
                }];
                add_filter(
                    self.engine,
                    layer,
                    14,
                    FWP_ACTION_PERMIT,
                    &mut conditions,
                    "WindBro permit loopback v6",
                )?;
            }
            add_filter(
                self.engine,
                layer,
                1,
                FWP_ACTION_BLOCK,
                &mut [],
                "WindBro kill switch block bypass",
            )?;
        }
        Ok(())
    }
}

fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

fn random_pipe_name() -> String {
    use sha2::Digest as _;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = sha2::Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    format!("WindBro.Helper.{}", hex::encode(&digest[..12]))
}

fn remaining_millis(deadline: Instant) -> Result<u32> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Error::Helper("helper pipe timed out".into()));
    }
    let ms = remaining.as_millis().clamp(1, 60_000);
    Ok(u32::try_from(ms).unwrap_or(1))
}

fn read_once(handle: HANDLE, buf: &mut [u8], timeout_ms: u32) -> Result<usize> {
    // SAFETY: manual-reset event, no security attributes, no name.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(last_error("create pipe read event"));
    }
    let event = OwnedHandle(event);
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.0;
    let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let mut immediate: u32 = 0;
    // SAFETY: handle is overlapped; ov and buf stay alive until completion.
    let ok = unsafe { ReadFile(handle, buf.as_mut_ptr(), len, &mut immediate, &mut ov) };
    if ok != 0 {
        let mut transferred: u32 = immediate;
        if unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 0) } == 0 {
            return Err(last_error("read sync result"));
        }
        return Ok(transferred as usize);
    }
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { GetLastError() };
    if code != ERROR_IO_PENDING {
        if code == ERROR_BROKEN_PIPE || code == ERROR_OPERATION_ABORTED {
            return Ok(0);
        }
        return Err(last_error("read from helper pipe"));
    }
    // SAFETY: ov and buf remain valid until the operation finishes or is cancelled.
    let wait = unsafe { WaitForSingleObject(event.0, timeout_ms) };
    if wait != WAIT_OBJECT_0 {
        unsafe { CancelIoEx(handle, &ov) };
        let mut transferred: u32 = 0;
        // Wait for cancellation so the stack buffer is never used after return.
        unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 1) };
        return Err(Error::Helper("helper pipe read timed out".into()));
    }
    let mut transferred: u32 = 0;
    // SAFETY: event was signaled, so the operation is complete.
    let got = unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 0) };
    if got == 0 {
        // SAFETY: read error code after failed GetOverlappedResult.
        let err = unsafe { GetLastError() };
        if err == ERROR_BROKEN_PIPE || err == ERROR_OPERATION_ABORTED {
            return Ok(0);
        }
        return Err(last_error("read from helper pipe result"));
    }
    Ok(transferred as usize)
}

fn write_all_timed(handle: HANDLE, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        let timeout_ms = remaining_millis(deadline)?;
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(last_error("create pipe write event"));
        }
        let event = OwnedHandle(event);
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event.0;
        let len = u32::try_from(bytes.len()).unwrap_or(64 * 1024);
        let mut immediate: u32 = 0;
        let ok = unsafe { WriteFile(handle, bytes.as_ptr(), len, &mut immediate, &mut ov) };
        let written = if ok != 0 {
            let mut transferred: u32 = immediate;
            if unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 0) } == 0 {
                return Err(last_error("write sync result"));
            }
            transferred
        } else {
            let code = unsafe { GetLastError() };
            if code != ERROR_IO_PENDING {
                return Err(last_error("write to helper pipe"));
            }
            let wait = unsafe { WaitForSingleObject(event.0, timeout_ms) };
            if wait != WAIT_OBJECT_0 {
                unsafe { CancelIoEx(handle, &ov) };
                let mut t: u32 = 0;
                unsafe { GetOverlappedResult(handle, &ov, &mut t, 1) };
                return Err(Error::Helper("helper pipe write timed out".into()));
            }
            let mut transferred: u32 = 0;
            if unsafe { GetOverlappedResult(handle, &ov, &mut transferred, 0) } == 0 {
                return Err(last_error("helper pipe write result"));
            }
            transferred
        };
        if written == 0 {
            return Err(Error::Helper("helper pipe closed during write".into()));
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

fn read_line_timed(handle: HANDLE, deadline: Instant) -> Result<Vec<u8>> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    loop {
        let timeout_ms = remaining_millis(deadline)?;
        let read = read_once(handle, &mut chunk, timeout_ms)?;
        if read == 0 {
            if buffer.is_empty() {
                return Err(Error::Helper("helper pipe closed before response".into()));
            }
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_IPC_BYTES {
            return Err(Error::Helper("helper message is too large".into()));
        }
        if let Some(pos) = buffer.iter().position(|b| *b == b'\n') {
            buffer.truncate(pos + 1);
            break;
        }
    }
    Ok(buffer)
}

fn open_client_pipe(path: &[u16], deadline: Instant) -> Result<OwnedHandle> {
    loop {
        let timeout_ms = remaining_millis(deadline)?.min(1000);
        // SAFETY: path is NUL-terminated.
        unsafe { WaitNamedPipeW(path.as_ptr(), timeout_ms) };
        // SAFETY: opening the client end with overlapped IO for timeouts.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(OwnedHandle(handle));
        }
        // SAFETY: error code right after CreateFileW.
        let code = unsafe { GetLastError() };
        // 2 = not found, 231 = pipe busy, 536 = pipe connecting: retry.
        if code != ERROR_FILE_NOT_FOUND && code != ERROR_PIPE_BUSY && code != 536 {
            return Err(last_error("open helper pipe"));
        }
        if Instant::now() >= deadline {
            return Err(Error::Helper("connect to helper pipe timed out".into()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Validates that the pipe client is this same WindBro executable.
fn validate_pipe_client(pipe: HANDLE) -> Result<()> {
    let mut client_pid: u32 = 0;
    // SAFETY: client_pid is an out-param.
    let ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
    if ok == 0 {
        return Err(last_error("identify helper pipe client"));
    }
    // SAFETY: opens a query-only handle to the client process.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) };
    if process.is_null() {
        return Err(last_error("open helper pipe client process"));
    }
    let process = OwnedHandle(process);
    let mut buffer = [0_u16; 1024];
    let mut len = u32::try_from(buffer.len()).unwrap_or(0);
    // SAFETY: buffer/len describe the out buffer for the image path.
    let ok = unsafe { QueryFullProcessImageNameW(process.0, 0, buffer.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return Err(last_error("read helper pipe client path"));
    }
    let client_path = PathBuf::from(String::from_utf16_lossy(&buffer[..len as usize]));
    let own_path = std::env::current_exe().map_err(|e| Error::io("locate own executable", e))?;
    let client_canon = client_path.canonicalize().unwrap_or(client_path);
    let own_canon = own_path.canonicalize().unwrap_or(own_path);
    if client_canon != own_canon {
        return Err(Error::Helper(format!(
            "rejected helper pipe client from unexpected path {}",
            client_canon.display()
        )));
    }
    Ok(())
}

fn serve_one_client(pipe: HANDLE, helper: &Helper) -> Result<()> {
    let io_deadline = Instant::now() + Duration::from_secs(15);
    validate_pipe_client(pipe)?;
    let request_bytes = read_line_timed(pipe, io_deadline)?;
    let request: HelperRequest = serde_json::from_slice(&request_bytes)
        .map_err(|e| Error::Helper(format!("invalid helper request: {e}")))?;
    let response = helper.handle(request);
    let mut response_bytes = serde_json::to_vec(&response)
        .map_err(|e| Error::Helper(format!("encode helper response: {e}")))?;
    response_bytes.push(b'\n');
    write_all_timed(pipe, &response_bytes, io_deadline)
}

/// Waits up to 1s for one pipe client on an overlapped pipe instance.
/// Returns `Ok(true)` when connected, `Ok(false)` on timeout/cancel.
fn accept_pipe(pipe: HANDLE) -> Result<bool> {
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(last_error("create accept event"));
    }
    let event = OwnedHandle(event);
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.0;
    let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
    if ok != 0 {
        return Ok(true);
    }
    let code = unsafe { GetLastError() };
    if code == ERROR_PIPE_CONNECTED {
        return Ok(true);
    }
    if code != ERROR_IO_PENDING {
        return Err(last_error("wait for helper pipe client"));
    }
    let wait = unsafe { WaitForSingleObject(event.0, 1000) };
    if wait != WAIT_OBJECT_0 {
        unsafe { CancelIoEx(pipe, &ov) };
        let mut transferred: u32 = 0;
        unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 1) };
        return Ok(false);
    }
    let mut transferred: u32 = 0;
    if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 0) } == 0 {
        return Err(last_error("accept helper pipe result"));
    }
    Ok(true)
}

/// Spawns the parent-process + idle watchdog. If the UI is closed, crashed
/// or killed from Task Manager, the helper disconnects the tunnel, drops the
/// kill switch and exits instead of leaving a headless VPN behind.
fn spawn_lifetime_watchdog(helper: Helper, parent_pid: u32) {
    std::thread::spawn(move || {
        // SYNCHRONIZE right (0x0010_0000) lets us wait on process exit.
        let parent_handle = if parent_pid != 0 {
            let raw = unsafe { OpenProcess(0x0010_0000, 0, parent_pid) };
            if raw.is_null() {
                None
            } else {
                Some(OwnedHandle(raw))
            }
        } else {
            None
        };
        loop {
            let parent_gone = parent_handle.as_ref().map_or_else(
                || {
                    std::thread::sleep(Duration::from_millis(500));
                    false
                },
                |handle| {
                    let wr = unsafe { WaitForSingleObject(handle.0, 500) };
                    wr == WAIT_OBJECT_0
                },
            );
            if parent_gone {
                helper.disconnect();
                super::request_helper_exit();
                std::process::exit(0);
            }
            if helper.should_idle_exit() {
                helper.disconnect();
                super::request_helper_exit();
                std::process::exit(0);
            }
        }
    });
}

/// Serves helper IPC on a named pipe until shutdown is requested.
/// Each connection is handled on its own thread so a slow request never
/// blocks `Status` or `Disconnect`.
pub fn serve_helper_pipe(pipe_name: &str, helper: &Helper, parent_pid: u32) -> Result<()> {
    let sid = current_user_sid()?;
    // SYSTEM + Administrators full, the interactive user read/write only.
    let descriptor =
        SecurityDescriptor::from_sddl(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"))?;
    let attributes = descriptor.attributes();
    let path = wide(&pipe_path(pipe_name));

    spawn_lifetime_watchdog(helper.clone(), parent_pid);

    loop {
        if super::helper_exit_requested() {
            return Ok(());
        }
        // SAFETY: path/attributes are valid for the call; unlimited instances
        // allow concurrent Status / Disconnect / Connect requests.
        let pipe = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(last_error("create helper pipe"));
        }
        let pipe = OwnedHandle(pipe);
        match accept_pipe(pipe.0) {
            Ok(false) => {}
            Ok(true) => {
                let helper = helper.clone();
                std::thread::spawn(move || {
                    let pipe = pipe;
                    let _ = serve_one_client(pipe.0, &helper);
                    // SAFETY: disconnect before closing the instance handle.
                    unsafe { DisconnectNamedPipe(pipe.0) };
                });
            }
            Err(error) => {
                if super::helper_exit_requested() {
                    return Ok(());
                }
                return Err(error);
            }
        }
    }
}

/// IPC client held by the UI process. Each request opens its own overlapped
/// pipe connection with a hard deadline, so requests can safely run in
/// parallel and never hang forever.
pub struct HelperClient {
    pipe_name: String,
    process: Option<OwnedHandle>,
}

impl HelperClient {
    /// Sends one request and waits up to 5 seconds for the response.
    pub fn request(&self, request: &HelperRequest) -> Result<HelperResponse> {
        self.request_with_timeout(request, Duration::from_secs(5))
    }

    /// Sends one request with an explicit total timeout.
    pub fn request_with_timeout(
        &self,
        request: &HelperRequest,
        timeout: Duration,
    ) -> Result<HelperResponse> {
        let deadline = Instant::now() + timeout;
        let path = wide(&pipe_path(&self.pipe_name));
        let handle = open_client_pipe(&path, deadline)?;
        let mut bytes = serde_json::to_vec(request)
            .map_err(|e| Error::Helper(format!("encode helper request: {e}")))?;
        bytes.push(b'\n');
        write_all_timed(handle.0, &bytes, deadline)?;
        let response_bytes = read_line_timed(handle.0, deadline)?;
        serde_json::from_slice(&response_bytes)
            .map_err(|e| Error::Helper(format!("invalid helper response: {e}")))
    }

    /// Hard-stops the helper process as a last-resort cleanup. Windows kills
    /// sing-box via its Job Object and removes the dynamic WFP kill-switch
    /// session as soon as the helper process exits.
    pub fn terminate_process(&self) {
        if let Some(process) = &self.process {
            // SAFETY: process is a handle returned by ShellExecuteExW; ignore errors if exited.
            if unsafe { TerminateProcess(process.0, 0) } != 0 {
                unsafe { WaitForSingleObject(process.0, 3000) };
            }
        }
    }

    /// Whether the helper process is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.process.as_ref().is_none_or(|process| {
            // SAFETY: WaitForSingleObject on an owned process handle.
            let wr = unsafe { WaitForSingleObject(process.0, 0) };
            wr != WAIT_OBJECT_0
        })
    }
}

/// CI-only helper pipe client (`--helper-request`, demo feature).
///
/// The pipe only accepts this exact executable as client, so the
/// hard-death reconnect test drives the helper through the app
/// itself instead of weakening that check for a script.
#[cfg(feature = "demo")]
pub fn helper_request_cli(pipe_name: &str, request_json: &str) -> Result<String> {
    // CI passes the request base64-encoded: PowerShell mangles raw
    // JSON quotes when calling a native exe.
    let decoded;
    let request_json = if let Some(encoded) = request_json.strip_prefix("b64:") {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| Error::Helper(format!("decode helper request: {e}")))?;
        decoded = String::from_utf8(bytes)
            .map_err(|e| Error::Helper(format!("helper request is not UTF-8: {e}")))?;
        &decoded
    } else {
        request_json
    };
    let request: HelperRequest = serde_json::from_str(request_json)
        .map_err(|e| Error::Helper(format!("invalid helper request json: {e}")))?;
    let client = HelperClient {
        pipe_name: pipe_name.to_owned(),
        process: None,
    };
    let response = client.request_with_timeout(&request, Duration::from_secs(15))?;
    serde_json::to_string(&response)
        .map_err(|e| Error::Helper(format!("encode helper response: {e}")))
}

/// Launches the elevated helper (UAC prompt) and waits until it answers.
pub fn launch_helper() -> Result<HelperClient> {
    let pipe_name = random_pipe_name();
    let exe = std::env::current_exe().map_err(|e| Error::io("locate own executable", e))?;
    let verb = wide("runas");
    let file = wide_path(&exe);
    let parent_pid = std::process::id();
    let params = wide(&format!("--helper {pipe_name} {parent_pid}"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        hwnd: ptr::null_mut(),
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: params.as_ptr(),
        lpDirectory: ptr::null(),
        nShow: SW_HIDE,
        hInstApp: ptr::null_mut(),
        lpIDList: ptr::null_mut(),
        lpClass: ptr::null(),
        hkeyClass: ptr::null_mut(),
        dwHotKey: 0,
        Anonymous: unsafe { std::mem::zeroed() },
        hProcess: ptr::null_mut(),
    };
    // SAFETY: info and its strings outlive the call.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        // SAFETY: error code from the failed ShellExecuteExW call.
        let code = unsafe { GetLastError() };
        if code == 1223 {
            return Err(Error::Helper(
                "administrator permission was declined; Badban needs it to create the tunnel"
                    .into(),
            ));
        }
        return Err(Error::Helper(format!(
            "could not start the elevated helper (Windows error {code})"
        )));
    }
    let process = if info.hProcess.is_null() {
        None
    } else {
        Some(OwnedHandle(info.hProcess))
    };
    let client = HelperClient { pipe_name, process };
    // Wait until the helper answers a status request (startup takes <2s).
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(proc_handle) = &client.process {
            if unsafe { WaitForSingleObject(proc_handle.0, 0) } == WAIT_OBJECT_0 {
                return Err(Error::Helper(
                    "the elevated helper exited during startup".into(),
                ));
            }
        }
        match client.request_with_timeout(&HelperRequest::Status, Duration::from_millis(1500)) {
            Ok(_) => return Ok(client),
            Err(error) => {
                if Instant::now() >= deadline {
                    client.terminate_process();
                    return Err(Error::Helper(format!(
                        "the elevated helper did not start in time ({error})"
                    )));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}
