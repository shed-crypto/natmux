//! Windows Named Pipe server helpers restricted to the current user SID.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct OwnedLocalMem(*mut c_void);

impl Drop for OwnedLocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `LocalAlloc`-backed Win32 APIs.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an open Win32 token handle owned by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Creates a Windows Named Pipe server instance accessible only by the current user SID.
///
/// The pipe rejects remote clients (`PIPE_REJECT_REMOTE_CLIENTS`) and uses byte mode.
///
/// # Errors
///
/// Returns an [`io::Error`] if querying the current process token, building the SDDL
/// security descriptor, or creating the Named Pipe instance fails.
pub fn create_owner_only_named_pipe(
    pipe_name: &str,
    first_instance: bool,
) -> io::Result<NamedPipeServer> {
    let sd = build_current_user_security_descriptor()?;
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };

    let mut opts = ServerOptions::new();
    opts.pipe_mode(PipeMode::Byte)
        .first_pipe_instance(first_instance)
        .reject_remote_clients(true);

    // SAFETY: `sa` and its inner `SECURITY_DESCRIPTOR` (`sd`) remain valid for the synchronous
    // `CreateNamedPipeW` call inside `create_with_security_attributes_raw`.
    unsafe { opts.create_with_security_attributes_raw(pipe_name, (&raw mut sa).cast()) }
}

fn build_current_user_security_descriptor() -> io::Result<OwnedLocalMem> {
    let mut token_handle: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token_handle` receives the opened handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = OwnedHandle(token_handle);

    let mut required_len: u32 = 0;
    // SAFETY: Querying buffer size by passing `null_mut()` and length `0`.
    let ok = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            ptr::null_mut(),
            0,
            &mut required_len,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
    }
    if required_len == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buf = vec![0u8; required_len as usize];
    // SAFETY: `buf` has `required_len` bytes, matching the preceding size query.
    let ok = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr().cast(),
            required_len,
            &mut required_len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at the start of `buf`.
    let token_user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_wide: *mut u16 = ptr::null_mut();
    // SAFETY: `token_user.User.Sid` is valid for the lifetime of `buf`.
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) };
    if ok == 0 || sid_wide.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _sid_guard = OwnedLocalMem(sid_wide.cast());

    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    let sid_len = unsafe {
        let mut len = 0usize;
        while *sid_wide.add(len) != 0 {
            len += 1;
        }
        len
    };
    // SAFETY: `sid_wide` is valid for `sid_len` `u16` elements.
    let sid_slice = unsafe { std::slice::from_raw_parts(sid_wide, sid_len) };
    let sid_str = String::from_utf16(sid_slice)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid user SID"))?;

    let sddl_wide: Vec<u16> = format!("{}\0", build_owner_pipe_sddl(&sid_str))
        .encode_utf16()
        .collect();

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_wide` is NUL-terminated; `sd` receives a `LocalAlloc`-allocated descriptor.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }

    Ok(OwnedLocalMem(sd))
}

fn build_owner_pipe_sddl(sid_str: &str) -> String {
    if sid_str == "S-1-5-18" {
        // When running as a LocalSystem Windows service, allow elevated Built-in Administrators
        // (`BA`) to manage the host over local IPC while still blocking non-admin users.
        format!("D:P(A;;GA;;;{sid_str})(A;;GA;;;BA)")
    } else {
        // Protected DACL granting Generic All strictly to the current user SID.
        format!("D:P(A;;GA;;;{sid_str})")
    }
}

#[cfg(test)]
mod tests {
    use super::build_owner_pipe_sddl;

    #[test]
    fn build_owner_pipe_sddl_grants_ba_only_for_local_system() {
        assert_eq!(
            build_owner_pipe_sddl("S-1-5-21-123-456-789-1001"),
            "D:P(A;;GA;;;S-1-5-21-123-456-789-1001)"
        );
        assert_eq!(
            build_owner_pipe_sddl("S-1-5-18"),
            "D:P(A;;GA;;;S-1-5-18)(A;;GA;;;BA)"
        );
    }
}
