//! Detached background host spawning (`--background`) and user autostart registration.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use natmux_net::write_atomic;

use crate::error::HostError;

/// Default autostart entry/unit/label identifiers.
pub const DEFAULT_AUTOSTART_NAME: &str = "natmux-host";
/// Default macOS LaunchAgent label.
pub const DEFAULT_LAUNCHD_LABEL: &str = "io.natmux.host";

/// Specification for launching `natmux host` detached in the background (`--background`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundSpawnSpec {
    /// Path to the `natmux` executable.
    pub program: PathBuf,
    /// Arguments passed to the detached process (e.g., `["host", "start"]`).
    pub args: Vec<String>,
    /// Optional environment variable overrides.
    pub env: Vec<(String, String)>,
    /// Optional working directory for the detached process.
    pub current_dir: Option<PathBuf>,
}

/// Spawns a background host process detached from the caller's console/terminal, returning its PID.
pub fn spawn_background(spec: &BackgroundSpawnSpec) -> Result<u32, HostError> {
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    if let Some(dir) = &spec.current_dir {
        cmd.current_dir(dir);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and detaches the child from the controlling tty.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let child = cmd
        .spawn()
        .map_err(|e| HostError::Autostart(format!("failed to spawn background host: {e}")))?;
    Ok(child.id())
}

/// Command specification registered for per-user autostart on login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartSpec {
    /// Entry identifier (registry value name or service name).
    pub entry_name: String,
    /// Path to the `natmux` executable.
    pub executable: PathBuf,
    /// Arguments passed at login (for example `["host", "start"]`).
    pub args: Vec<String>,
}

impl AutostartSpec {
    /// Builds a standard host autostart specification for the current executable.
    #[must_use]
    pub fn for_host(executable: PathBuf, config_dir: Option<&Path>) -> Self {
        let mut args = vec!["host".to_owned(), "start".to_owned()];
        if let Some(dir) = config_dir {
            args.push("--config-dir".to_owned());
            args.push(dir.display().to_string());
        }
        Self {
            entry_name: DEFAULT_AUTOSTART_NAME.to_owned(),
            executable,
            args,
        }
    }
}

/// Parameterized platform autostart target for both production defaults and isolated testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartTarget {
    /// Windows `HKCU\<subkey>` Run registry value.
    WindowsRegistry {
        /// Registry subkey under `HKEY_CURRENT_USER`.
        subkey: String,
        /// Value name inside `subkey`.
        value_name: String,
    },
    /// Linux `systemd --user` unit file.
    SystemdUser {
        /// Directory storing user unit files (typically `~/.config/systemd/user`).
        unit_dir: PathBuf,
        /// Unit file name (for example `natmux-host.service`).
        unit_name: String,
        /// Whether to invoke `systemctl --user enable/disable`.
        run_systemctl: bool,
    },
    /// macOS LaunchAgent `.plist` file.
    MacOsLaunchAgent {
        /// Directory storing user LaunchAgents (`~/Library/LaunchAgents`).
        agents_dir: PathBuf,
        /// Launchd job label (for example `io.natmux.host`).
        label: String,
        /// Whether to invoke `launchctl bootstrap/bootout`.
        run_launchctl: bool,
    },
}

impl AutostartTarget {
    /// Resolves the canonical per-user autostart target for the current operating system.
    pub fn default_for_os() -> Result<Self, HostError> {
        #[cfg(windows)]
        {
            Ok(Self::WindowsRegistry {
                subkey: r"Software\Microsoft\Windows\CurrentVersion\Run".to_owned(),
                value_name: DEFAULT_AUTOSTART_NAME.to_owned(),
            })
        }

        #[cfg(target_os = "linux")]
        {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .filter(|v| !v.is_empty())
                        .map(|h| PathBuf::from(h).join(".config"))
                })
                .ok_or_else(|| {
                    HostError::Autostart(
                        "unable to resolve XDG_CONFIG_HOME or HOME for systemd user unit"
                            .to_owned(),
                    )
                })?;
            Ok(Self::SystemdUser {
                unit_dir: base.join("systemd").join("user"),
                unit_name: format!("{DEFAULT_AUTOSTART_NAME}.service"),
                run_systemctl: true,
            })
        }

        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    HostError::Autostart("unable to resolve HOME for LaunchAgent".to_owned())
                })?;
            Ok(Self::MacOsLaunchAgent {
                agents_dir: home.join("Library").join("LaunchAgents"),
                label: DEFAULT_LAUNCHD_LABEL.to_owned(),
                run_launchctl: true,
            })
        }

        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            Err(HostError::Autostart(
                "autostart is not supported on this OS".to_owned(),
            ))
        }
    }
}

/// Enables per-user autostart at `target` for `spec`.
pub fn enable_autostart(spec: &AutostartSpec, target: &AutostartTarget) -> Result<(), HostError> {
    match target {
        AutostartTarget::WindowsRegistry { subkey, value_name } => {
            enable_windows_registry(spec, subkey, value_name)
        }
        AutostartTarget::SystemdUser {
            unit_dir,
            unit_name,
            run_systemctl,
        } => {
            std::fs::create_dir_all(unit_dir)
                .map_err(|e| HostError::io("create systemd user unit directory", e))?;
            let unit_path = unit_dir.join(unit_name);
            let contents = render_systemd_unit(spec);
            write_atomic(&unit_path, contents.as_bytes())?;
            if *run_systemctl {
                run_best_effort("systemctl", &["--user", "daemon-reload"])?;
                run_best_effort("systemctl", &["--user", "enable", "--now", unit_name])?;
            }
            Ok(())
        }
        AutostartTarget::MacOsLaunchAgent {
            agents_dir,
            label,
            run_launchctl,
        } => {
            std::fs::create_dir_all(agents_dir)
                .map_err(|e| HostError::io("create LaunchAgents directory", e))?;
            let plist_path = agents_dir.join(format!("{label}.plist"));
            let contents = render_launchd_plist(spec, label);
            write_atomic(&plist_path, contents.as_bytes())?;
            if *run_launchctl {
                let path_str = plist_path.display().to_string();
                run_best_effort("launchctl", &["load", "-w", &path_str])?;
            }
            Ok(())
        }
    }
}

/// Disables per-user autostart at `target`.
pub fn disable_autostart(target: &AutostartTarget) -> Result<(), HostError> {
    match target {
        AutostartTarget::WindowsRegistry { subkey, value_name } => {
            disable_windows_registry(subkey, value_name)
        }
        AutostartTarget::SystemdUser {
            unit_dir,
            unit_name,
            run_systemctl,
        } => {
            if *run_systemctl {
                let _ = Command::new("systemctl")
                    .args(["--user", "disable", "--now", unit_name])
                    .status();
            }
            let unit_path = unit_dir.join(unit_name);
            remove_if_exists(&unit_path)?;
            if *run_systemctl {
                let _ = Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .status();
            }
            Ok(())
        }
        AutostartTarget::MacOsLaunchAgent {
            agents_dir,
            label,
            run_launchctl,
        } => {
            let plist_path = agents_dir.join(format!("{label}.plist"));
            if *run_launchctl && plist_path.exists() {
                let path_str = plist_path.display().to_string();
                let _ = Command::new("launchctl")
                    .args(["unload", "-w", &path_str])
                    .status();
            }
            remove_if_exists(&plist_path)
        }
    }
}

/// Returns `true` if per-user autostart is currently registered at `target`.
pub fn is_autostart_enabled(target: &AutostartTarget) -> Result<bool, HostError> {
    match target {
        AutostartTarget::WindowsRegistry { subkey, value_name } => {
            query_windows_registry(subkey, value_name)
        }
        AutostartTarget::SystemdUser {
            unit_dir,
            unit_name,
            ..
        } => Ok(unit_dir.join(unit_name).is_file()),
        AutostartTarget::MacOsLaunchAgent {
            agents_dir, label, ..
        } => Ok(agents_dir.join(format!("{label}.plist")).is_file()),
    }
}

/// Formats the command-line string written to the Windows `Run` registry value.
#[must_use]
pub fn render_windows_run_command(spec: &AutostartSpec) -> String {
    let mut parts = Vec::with_capacity(1 + spec.args.len());
    parts.push(quote_windows_arg(&spec.executable.display().to_string()));
    for arg in &spec.args {
        parts.push(quote_windows_arg(arg));
    }
    parts.join(" ")
}

/// Renders a Linux `systemd --user` service unit file for `spec`.
#[must_use]
pub fn render_systemd_unit(spec: &AutostartSpec) -> String {
    let mut exec_parts = Vec::with_capacity(1 + spec.args.len());
    exec_parts.push(quote_systemd_arg(&spec.executable.display().to_string()));
    for arg in &spec.args {
        exec_parts.push(quote_systemd_arg(arg));
    }
    let exec_start = exec_parts.join(" ");

    format!(
        "[Unit]\n\
         Description=natmux P2P remote host ({name})\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        name = spec.entry_name
    )
}

/// Renders a macOS `LaunchAgent` XML property list for `spec`.
#[must_use]
pub fn render_launchd_plist(spec: &AutostartSpec, label: &str) -> String {
    let mut program_args = String::new();
    program_args.push_str(&format!(
        "        <string>{}</string>\n",
        escape_xml(&spec.executable.display().to_string())
    ));
    for arg in &spec.args {
        program_args.push_str(&format!("        <string>{}</string>\n", escape_xml(arg)));
    }

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>Label</key>\n\
             <string>{label_esc}</string>\n\
             <key>ProgramArguments</key>\n\
             <array>\n\
         {program_args}\
             </array>\n\
             <key>RunAtLoad</key>\n\
             <true/>\n\
             <key>KeepAlive</key>\n\
             <true/>\n\
         </dict>\n\
         </plist>\n",
        label_esc = escape_xml(label),
    )
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let escaped = arg.replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn quote_systemd_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"', '\\']) {
        return arg.to_owned();
    }
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn remove_if_exists(path: &Path) -> Result<(), HostError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(HostError::io(format!("remove `{}`", path.display()), e)),
    }
}

fn run_best_effort(program: &str, args: &[&str]) -> Result<(), HostError> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|e| HostError::Autostart(format!("failed to execute `{program}`: {e}")))?;
    if !status.success() {
        return Err(HostError::Autostart(format!(
            "`{program} {}` exited with status {status}",
            args.join(" ")
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn enable_windows_registry(
    spec: &AutostartSpec,
    subkey: &str,
    value_name: &str,
) -> Result<(), HostError> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegSetValueExW,
    };

    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let command_w = to_wide_null(&render_windows_run_command(spec));

    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(HostError::Autostart(format!(
            "RegCreateKeyExW failed for HKCU\\{subkey}: Win32 error {rc}"
        )));
    }

    let byte_len = u32::try_from(command_w.len() * 2)
        .map_err(|_| HostError::Autostart("registry value exceeds u32 length".to_owned()))?;
    let set_rc = unsafe {
        RegSetValueExW(
            key,
            value_w.as_ptr(),
            0,
            REG_SZ,
            command_w.as_ptr().cast(),
            byte_len,
        )
    };
    unsafe { RegCloseKey(key) };

    if set_rc != ERROR_SUCCESS {
        return Err(HostError::Autostart(format!(
            "RegSetValueExW failed for `{value_name}`: Win32 error {set_rc}"
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn disable_windows_registry(subkey: &str, value_name: &str) -> Result<(), HostError> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
    };

    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);

    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if rc != ERROR_SUCCESS {
        return Err(HostError::Autostart(format!(
            "RegOpenKeyExW failed for HKCU\\{subkey}: Win32 error {rc}"
        )));
    }

    let del_rc = unsafe { RegDeleteValueW(key, value_w.as_ptr()) };
    unsafe { RegCloseKey(key) };

    if del_rc != ERROR_SUCCESS && del_rc != ERROR_FILE_NOT_FOUND {
        return Err(HostError::Autostart(format!(
            "RegDeleteValueW failed for `{value_name}`: Win32 error {del_rc}"
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn query_windows_registry(subkey: &str, value_name: &str) -> Result<bool, HostError> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };

    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);

    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if rc != ERROR_SUCCESS {
        return Err(HostError::Autostart(format!(
            "RegOpenKeyExW failed for HKCU\\{subkey}: Win32 error {rc}"
        )));
    }

    let query_rc = unsafe {
        RegQueryValueExW(
            key,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    unsafe { RegCloseKey(key) };

    match query_rc {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        other => Err(HostError::Autostart(format!(
            "RegQueryValueExW failed for `{value_name}`: Win32 error {other}"
        ))),
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(not(windows))]
fn enable_windows_registry(
    _spec: &AutostartSpec,
    _subkey: &str,
    _value_name: &str,
) -> Result<(), HostError> {
    Err(HostError::Autostart(
        "Windows registry autostart is only available on Windows".to_owned(),
    ))
}

#[cfg(not(windows))]
fn disable_windows_registry(_subkey: &str, _value_name: &str) -> Result<(), HostError> {
    Err(HostError::Autostart(
        "Windows registry autostart is only available on Windows".to_owned(),
    ))
}

#[cfg(not(windows))]
fn query_windows_registry(_subkey: &str, _value_name: &str) -> Result<bool, HostError> {
    Err(HostError::Autostart(
        "Windows registry autostart is only available on Windows".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn renders_autostart_formats_for_windows_systemd_and_launchd() {
        let spec = AutostartSpec {
            entry_name: "natmux-host".to_owned(),
            executable: PathBuf::from(r"C:\Program Files\natmux\natmux.exe"),
            args: vec!["host".to_owned(), "start".to_owned()],
        };

        let win_cmd = render_windows_run_command(&spec);
        assert_eq!(
            win_cmd,
            r#""C:\Program Files\natmux\natmux.exe" host start"#
        );

        let unit = render_systemd_unit(&spec);
        assert!(
            unit.contains("ExecStart=\"C:\\\\Program Files\\\\natmux\\\\natmux.exe\" host start")
        );
        assert!(unit.contains("WantedBy=default.target"));

        let plist = render_launchd_plist(&spec, DEFAULT_LAUNCHD_LABEL);
        assert!(plist.contains("<string>io.natmux.host</string>"));
        assert!(plist.contains("<true/>"));
    }

    #[test]
    fn systemd_and_launchd_file_targets_enable_query_and_disable() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "natmux-autostart-test-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let spec = AutostartSpec::for_host(PathBuf::from("/usr/local/bin/natmux"), None);

        let systemd_target = AutostartTarget::SystemdUser {
            unit_dir: dir.join("systemd"),
            unit_name: "natmux-host.service".to_owned(),
            run_systemctl: false,
        };
        assert!(!is_autostart_enabled(&systemd_target).unwrap());
        enable_autostart(&spec, &systemd_target).unwrap();
        assert!(is_autostart_enabled(&systemd_target).unwrap());
        disable_autostart(&systemd_target).unwrap();
        assert!(!is_autostart_enabled(&systemd_target).unwrap());

        let launchd_target = AutostartTarget::MacOsLaunchAgent {
            agents_dir: dir.join("LaunchAgents"),
            label: DEFAULT_LAUNCHD_LABEL.to_owned(),
            run_launchctl: false,
        };
        assert!(!is_autostart_enabled(&launchd_target).unwrap());
        enable_autostart(&spec, &launchd_target).unwrap();
        assert!(is_autostart_enabled(&launchd_target).unwrap());
        disable_autostart(&launchd_target).unwrap();
        assert!(!is_autostart_enabled(&launchd_target).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_registry_autostart_roundtrip_in_isolated_test_key() {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteKeyW};

        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let subkey = format!(r"Software\natmux-test-{}-{seq}", std::process::id());
        let target = AutostartTarget::WindowsRegistry {
            subkey: subkey.clone(),
            value_name: "natmux-host-test".to_owned(),
        };
        let spec = AutostartSpec::for_host(PathBuf::from(r"C:\natmux\natmux.exe"), None);

        assert!(!is_autostart_enabled(&target).unwrap());
        enable_autostart(&spec, &target).unwrap();
        assert!(is_autostart_enabled(&target).unwrap());
        disable_autostart(&target).unwrap();
        assert!(!is_autostart_enabled(&target).unwrap());

        let subkey_w = to_wide_null(&subkey);
        unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, subkey_w.as_ptr()) };
    }
}
