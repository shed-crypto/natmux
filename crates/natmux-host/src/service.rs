//! Cross-platform system service installation, portable-to-service migration,
//! Windows Service (`natmux-svc`) supervisor, and Secure Attention Sequence (`Ctrl+Alt+Del`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::HostError;

/// Canonical Windows Service / systemd / launchd identifier.
pub const SERVICE_NAME: &str = "NatMuxHost";

/// Human-readable service display name.
pub const SERVICE_DISPLAY_NAME: &str = "NatMux Remote Multiplexer Host";

/// Files migrated from a portable config directory when installing the system service.
const MIGRATABLE_FILES: &[&str] = &[
    "host.key",
    "host.toml",
    "acl.toml",
    "peers.toml",
    "account.key",
];

/// Current installation and runtime status of the system service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceStatusInfo {
    /// Whether the service unit/registration is installed.
    pub installed: bool,
    /// Whether the service is currently running.
    pub running: bool,
    /// Platform-specific state label (`"running"`, `"stopped"`, `"not_installed"`, ...).
    pub state: String,
    /// Configuration directory used by the service.
    pub config_dir: PathBuf,
}

/// Returns the default system-wide configuration directory for service mode.
#[must_use]
pub fn default_service_config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        root.join("NatMux")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/natmux")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        PathBuf::from("/etc/natmux")
    }
}

/// Migrates `host.key`, `host.toml`, `acl.toml`, `peers.toml`, and `account.key` from
/// `from_dir` to `to_dir` without overwriting any files that already exist in `to_dir`.
///
/// Returns the number of files copied so paired devices are preserved across upgrade to service mode.
pub fn migrate_portable_config(from_dir: &Path, to_dir: &Path) -> Result<usize, HostError> {
    if from_dir == to_dir || !from_dir.exists() {
        return Ok(0);
    }
    fs::create_dir_all(to_dir).map_err(|e| HostError::io("create service config dir", e))?;
    let mut copied = 0usize;
    for name in MIGRATABLE_FILES {
        let src = from_dir.join(name);
        let dst = to_dir.join(name);
        if src.is_file() && !dst.exists() {
            fs::copy(&src, &dst).map_err(|e| HostError::io(format!("migrate {name}"), e))?;
            copied += 1;
        }
    }
    Ok(copied)
}

/// Renders the system-level `systemd` unit file for Linux (`--system`).
#[must_use]
pub fn render_systemd_system_unit(exe: &Path, config_dir: &Path) -> String {
    format!(
        "[Unit]\n\
         Description={SERVICE_DISPLAY_NAME}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{}\" --config-dir \"{}\" host start\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        exe.display(),
        config_dir.display()
    )
}

/// Renders the system-level `launchd` daemon plist for macOS (`/Library/LaunchDaemons`).
#[must_use]
pub fn render_launchd_system_plist(exe: &Path, config_dir: &Path) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key><string>io.natmux.host</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>{}</string>\n\
             <string>--config-dir</string>\n\
             <string>{}</string>\n\
             <string>host</string>\n\
             <string>start</string>\n\
           </array>\n\
           <key>RunAtLoad</key><true/>\n\
           <key>KeepAlive</key><true/>\n\
         </dict>\n\
         </plist>\n",
        exe.display(),
        config_dir.display()
    )
}

/// Installs and starts the system service (Windows SCM, Linux systemd, or macOS launchd).
pub fn install_service(
    exe: &Path,
    config_dir: &Path,
    migrate_from: Option<&Path>,
) -> Result<String, HostError> {
    let migrated = if let Some(src) = migrate_from {
        migrate_portable_config(src, config_dir)?
    } else {
        0
    };
    platform::install(exe, config_dir, migrated)
}

/// Stops and uninstalls the system service.
pub fn uninstall_service() -> Result<String, HostError> {
    platform::uninstall()
}

/// Queries the current installation and runtime status of the system service.
pub fn query_service_status(config_dir: &Path) -> Result<ServiceStatusInfo, HostError> {
    platform::status(config_dir)
}

/// Entrypoint invoked by the Windows Service Control Manager (`natmux host service run`).
pub fn run_service_main(config_dir: PathBuf) -> Result<(), HostError> {
    platform::run_service_main(config_dir)
}

/// Injects the Windows Secure Attention Sequence (`Ctrl+Alt+Del`) via `sas.dll!SendSAS`.
pub fn send_sas() -> Result<(), HostError> {
    platform::send_sas()
}

/// Switches the calling thread's desktop to the currently active input desktop (UAC / Winlogon).
#[must_use]
pub fn switch_to_active_input_desktop() -> bool {
    platform::switch_to_active_input_desktop()
}

/// Returns `true` when the current process is running in Windows Session 0 (service mode).
#[must_use]
pub fn is_running_in_service_session() -> bool {
    platform::is_running_in_service_session()
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::process::Command;
    use std::ptr;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    use natmux_net::ConfigPaths;
    use natmux_proto::ErrorCode;
    use windows_sys::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, GetLastError};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW,
        SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SC_STATUS_PROCESS_INFO,
        SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STATUS_PROCESS, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
    };
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, SetThreadDesktop,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    use super::{SERVICE_DISPLAY_NAME, SERVICE_NAME, ServiceStatusInfo};
    use crate::error::HostError;
    use crate::runtime::HostRuntime;

    static SVC_CONFIG_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    static SVC_STATUS_HANDLE: std::sync::atomic::AtomicIsize =
        std::sync::atomic::AtomicIsize::new(0);
    static SVC_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn install(exe: &Path, config_dir: &Path, migrated: usize) -> Result<String, HostError> {
        std::fs::create_dir_all(config_dir)
            .map_err(|e| HostError::io("create service config directory", e))?;
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err(HostError::io(
                "open Windows Service Control Manager (requires Administrator)",
                std::io::Error::last_os_error(),
            ));
        }

        let svc_name = wide(SERVICE_NAME);
        let disp_name = wide(SERVICE_DISPLAY_NAME);
        let bin_path = format!(
            "\"{}\" --config-dir \"{}\" host service run",
            exe.display(),
            config_dir.display()
        );
        let bin_wide = wide(&bin_path);

        let mut svc: SC_HANDLE = unsafe {
            CreateServiceW(
                scm,
                svc_name.as_ptr(),
                disp_name.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_wide.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        if svc.is_null() {
            svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS) };
            if svc.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe { CloseServiceHandle(scm) };
                return Err(HostError::io("create/open Windows service", err));
            }
        }

        // Best-effort crash recovery: auto-restart on unexpected failure (5s / 15s / 30s).
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 15_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
        ];
        let failure_actions = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: ptr::null_mut(),
            lpCommand: ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let cfg_ok = unsafe {
            ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                (&failure_actions as *const SERVICE_FAILURE_ACTIONSW).cast(),
            )
        };
        if cfg_ok == 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!(error = %err, "failed to configure SCM failure recovery actions");
        }

        let start_ok = unsafe { StartServiceW(svc, 0, ptr::null()) };
        let start_err = unsafe { GetLastError() };
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if start_ok == 0 && start_err != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(HostError::io(
                "start Windows service",
                std::io::Error::from_raw_os_error(start_err as i32),
            ));
        }

        // Best-effort Windows Firewall UDP rule for direct P2P QUIC.
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=NatMux Host (UDP)",
                "dir=in",
                "action=allow",
                "protocol=UDP",
                &format!("program={}", exe.display()),
            ])
            .output();

        Ok(format!(
            "installed and started service '{SERVICE_NAME}' (config: {}, migrated {migrated} file(s))",
            config_dir.display()
        ))
    }

    pub fn uninstall() -> Result<String, HostError> {
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err(HostError::io(
                "open Windows Service Control Manager (requires Administrator)",
                std::io::Error::last_os_error(),
            ));
        }
        let svc_name = wide(SERVICE_NAME);
        let svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS) };
        if svc.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { CloseServiceHandle(scm) };
            return Err(HostError::io("open Windows service", err));
        }
        let mut status = SERVICE_STATUS::default();
        unsafe {
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        }
        let del_ok = unsafe { DeleteService(svc) };
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if del_ok == 0 {
            return Err(HostError::io("delete Windows service", err));
        }
        Ok(format!("uninstalled service '{SERVICE_NAME}'"))
    }

    pub fn status(config_dir: &Path) -> Result<ServiceStatusInfo, HostError> {
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SERVICE_QUERY_STATUS) };
        if scm.is_null() {
            return Ok(ServiceStatusInfo {
                installed: false,
                running: false,
                state: "scm_unavailable".to_owned(),
                config_dir: config_dir.to_path_buf(),
            });
        }
        let svc_name = wide(SERVICE_NAME);
        let svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc.is_null() {
            unsafe { CloseServiceHandle(scm) };
            return Ok(ServiceStatusInfo {
                installed: false,
                running: false,
                state: "not_installed".to_owned(),
                config_dir: config_dir.to_path_buf(),
            });
        }

        let mut proc_status = SERVICE_STATUS_PROCESS::default();
        let mut needed: u32 = 0;
        let ok = unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&raw mut proc_status).cast(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            return Ok(ServiceStatusInfo {
                installed: true,
                running: false,
                state: "unknown".to_owned(),
                config_dir: config_dir.to_path_buf(),
            });
        }
        let running = proc_status.dwCurrentState == SERVICE_RUNNING;
        let state = if running {
            "running"
        } else if proc_status.dwCurrentState == SERVICE_STOPPED {
            "stopped"
        } else {
            "pending"
        };
        Ok(ServiceStatusInfo {
            installed: true,
            running,
            state: state.to_owned(),
            config_dir: config_dir.to_path_buf(),
        })
    }

    pub fn run_service_main(config_dir: std::path::PathBuf) -> Result<(), HostError> {
        let _ = SVC_CONFIG_DIR.set(config_dir);
        let mut svc_name = wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: svc_name.as_mut_ptr(),
                lpServiceProc: Some(service_main_entry),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            return Err(HostError::io(
                "StartServiceCtrlDispatcherW (must be started by Windows SCM)",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    unsafe extern "system" fn service_main_entry(_argc: u32, _argv: *mut *mut u16) {
        let svc_name = wide(SERVICE_NAME);
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                svc_name.as_ptr(),
                Some(service_ctrl_handler),
                ptr::null(),
            )
        };
        if handle.is_null() {
            return;
        }
        SVC_STATUS_HANDLE.store(handle as isize, Ordering::Release);
        report_status(handle, SERVICE_START_PENDING, 0);

        let cfg_dir = SVC_CONFIG_DIR
            .get()
            .cloned()
            .unwrap_or_else(super::default_service_config_dir);
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        else {
            report_status(handle, SERVICE_STOPPED, 1);
            return;
        };

        let res = rt.block_on(async move {
            let paths = ConfigPaths::from_dir(&cfg_dir);
            let host = HostRuntime::start_from_paths(&paths).await?;
            let shutdown = host.shutdown_handle();
            report_status(handle, SERVICE_RUNNING, 0);

            tokio::spawn(async move {
                while !SVC_STOP_REQUESTED.load(Ordering::Acquire) {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                shutdown.shutdown();
            });

            host.run().await
        });

        let exit_code = if res.is_ok() { 0 } else { 1 };
        report_status(handle, SERVICE_STOPPED, exit_code);
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        let handle = SVC_STATUS_HANDLE.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                SVC_STOP_REQUESTED.store(true, Ordering::Release);
                if !handle.is_null() {
                    report_status(handle, SERVICE_STOP_PENDING, 0);
                }
                0
            }
            SERVICE_CONTROL_SESSIONCHANGE | SERVICE_CONTROL_INTERROGATE => 0,
            _ => 0,
        }
    }

    fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32) {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_START_PENDING {
                0
            } else {
                0x0001 | 0x0004 | 0x0080 // STOP | SHUTDOWN | SESSIONCHANGE
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 3000,
        };
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }

    pub fn send_sas() -> Result<(), HostError> {
        let dll_name = wide("sas.dll");
        let hmod = unsafe { LoadLibraryW(dll_name.as_ptr()) };
        if hmod.is_null() {
            return Err(HostError::IpcRejected {
                code: ErrorCode::Unsupported,
                message: "sas.dll unavailable for Ctrl+Alt+Del injection".to_owned(),
            });
        }
        let proc = unsafe { GetProcAddress(hmod, c"SendSAS".as_ptr().cast()) };
        let Some(proc_fn) = proc else {
            return Err(HostError::IpcRejected {
                code: ErrorCode::Unsupported,
                message: "SendSAS symbol not found in sas.dll".to_owned(),
            });
        };
        type SendSasFn = unsafe extern "system" fn(i32);
        let send_sas_fn: SendSasFn = unsafe { std::mem::transmute(proc_fn) };
        unsafe { send_sas_fn(0) };
        Ok(())
    }

    pub fn switch_to_active_input_desktop() -> bool {
        const DESKTOP_GENERIC_ALL: u32 = 0x000F_01FF;
        const DF_ALLOWOTHERACCOUNTHOOK: u32 = 0x0001;
        let hdesk = unsafe { OpenInputDesktop(DF_ALLOWOTHERACCOUNTHOOK, 0, DESKTOP_GENERIC_ALL) };
        if hdesk.is_null() {
            return false;
        }
        let ok = unsafe { SetThreadDesktop(hdesk) } != 0;
        unsafe {
            let _ = CloseDesktop(hdesk);
        }
        ok
    }

    pub fn is_running_in_service_session() -> bool {
        let mut session_id: u32 = u32::MAX;
        let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
        if ok != 0 {
            return session_id == 0;
        }
        false
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;
    use std::process::Command;

    use natmux_proto::ErrorCode;

    #[cfg(target_os = "macos")]
    use super::render_launchd_system_plist;
    use super::{SERVICE_NAME, ServiceStatusInfo, render_systemd_system_unit};
    use crate::error::HostError;

    pub fn install(exe: &Path, config_dir: &Path, migrated: usize) -> Result<String, HostError> {
        std::fs::create_dir_all(config_dir)
            .map_err(|e| HostError::io("create service config directory", e))?;
        #[cfg(target_os = "macos")]
        {
            let plist_path = Path::new("/Library/LaunchDaemons/io.natmux.host.plist");
            let content = render_launchd_system_plist(exe, config_dir);
            std::fs::write(plist_path, content)
                .map_err(|e| HostError::io("write launchd plist", e))?;
            let _ = Command::new("launchctl")
                .args(["load", "-w", "/Library/LaunchDaemons/io.natmux.host.plist"])
                .output();
            Ok(format!(
                "installed launchd service (migrated {migrated} file(s))"
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let unit_path = Path::new("/etc/systemd/system/natmux.service");
            let content = render_systemd_system_unit(exe, config_dir);
            std::fs::write(unit_path, content)
                .map_err(|e| HostError::io("write systemd unit", e))?;
            let _ = Command::new("systemctl").args(["daemon-reload"]).output();
            let _ = Command::new("systemctl")
                .args(["enable", "--now", "natmux.service"])
                .output();
            Ok(format!(
                "installed systemd service '{SERVICE_NAME}' (migrated {migrated} file(s))"
            ))
        }
    }

    pub fn uninstall() -> Result<String, HostError> {
        #[cfg(target_os = "macos")]
        {
            let _ = Command::new("launchctl")
                .args([
                    "unload",
                    "-w",
                    "/Library/LaunchDaemons/io.natmux.host.plist",
                ])
                .output();
            let _ = std::fs::remove_file("/Library/LaunchDaemons/io.natmux.host.plist");
            Ok("uninstalled launchd service".to_owned())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = Command::new("systemctl")
                .args(["disable", "--now", "natmux.service"])
                .output();
            let _ = std::fs::remove_file("/etc/systemd/system/natmux.service");
            let _ = Command::new("systemctl").args(["daemon-reload"]).output();
            Ok(format!("uninstalled systemd service '{SERVICE_NAME}'"))
        }
    }

    pub fn status(config_dir: &Path) -> Result<ServiceStatusInfo, HostError> {
        #[cfg(target_os = "macos")]
        let (installed, running) = {
            let installed = Path::new("/Library/LaunchDaemons/io.natmux.host.plist").exists();
            let running = installed
                && Command::new("launchctl")
                    .args(["list", "io.natmux.host"])
                    .output()
                    .is_ok_and(|o| o.status.success());
            (installed, running)
        };
        #[cfg(not(target_os = "macos"))]
        let (installed, running) = {
            let installed = Path::new("/etc/systemd/system/natmux.service").exists();
            let running = installed
                && Command::new("systemctl")
                    .args(["is-active", "--quiet", "natmux.service"])
                    .output()
                    .is_ok_and(|o| o.status.success());
            (installed, running)
        };
        Ok(ServiceStatusInfo {
            installed,
            running,
            state: if running {
                "running".to_owned()
            } else if installed {
                "stopped".to_owned()
            } else {
                "not_installed".to_owned()
            },
            config_dir: config_dir.to_path_buf(),
        })
    }

    pub fn run_service_main(_config_dir: std::path::PathBuf) -> Result<(), HostError> {
        Err(HostError::IpcRejected {
            code: ErrorCode::Unsupported,
            message: "service run dispatcher is Windows-only".to_owned(),
        })
    }

    pub fn send_sas() -> Result<(), HostError> {
        Err(HostError::IpcRejected {
            code: ErrorCode::Unsupported,
            message: "Ctrl+Alt+Del (SAS) is only applicable on Windows".to_owned(),
        })
    }

    pub fn switch_to_active_input_desktop() -> bool {
        false
    }

    pub fn is_running_in_service_session() -> bool {
        #[cfg(target_os = "macos")]
        {
            std::env::var_os("XPC_SERVICE_NAME").is_some_and(|v| v == "io.natmux.host")
        }
        #[cfg(not(target_os = "macos"))]
        {
            std::env::var_os("INVOCATION_ID").is_some()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_migration_preserves_existing_and_copies_missing_files() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp/natmux_service_migration_test");
        let _ = fs::remove_dir_all(&base);
        let src = base.join("portable");
        let dst = base.join("service");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();

        fs::write(src.join("host.key"), b"portable-key").unwrap();
        fs::write(src.join("peers.toml"), b"paired-peer").unwrap();
        fs::write(dst.join("host.toml"), b"existing-service-toml").unwrap();

        let copied = migrate_portable_config(&src, &dst).unwrap();
        assert_eq!(copied, 2);
        assert_eq!(fs::read(dst.join("host.key")).unwrap(), b"portable-key");
        assert_eq!(fs::read(dst.join("peers.toml")).unwrap(), b"paired-peer");
        // Existing service config must not be overwritten.
        assert_eq!(
            fs::read(dst.join("host.toml")).unwrap(),
            b"existing-service-toml"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn service_unit_and_plist_render_expected_paths() {
        let exe = Path::new("/usr/local/bin/natmux");
        let cfg = Path::new("/etc/natmux");
        let unit = render_systemd_system_unit(exe, cfg);
        assert!(unit.contains(
            "ExecStart=\"/usr/local/bin/natmux\" --config-dir \"/etc/natmux\" host start"
        ));
        assert!(unit.contains("WantedBy=multi-user.target"));

        let plist = render_launchd_system_plist(exe, cfg);
        assert!(plist.contains("<string>io.natmux.host</string>"));
        assert!(plist.contains("<string>/etc/natmux</string>"));
    }
}
