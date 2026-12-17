//! Cross-platform process-tree containment and cleanup (Windows Job Objects / Unix process groups).

use std::io;
use std::time::{Duration, Instant};

/// Guard that binds spawned child processes into a single killable process tree.
///
/// Dropping this guard terminates any surviving processes in the tree so neither
/// `pty` nor `exec` can leave orphaned grandchildren behind.
#[derive(Debug)]
pub struct ProcessTreeGuard {
    #[cfg(windows)]
    job: Option<win::JobObject>,
    #[cfg(unix)]
    pgid: Option<u32>,
}

impl ProcessTreeGuard {
    /// Creates an empty guard configured for immediate process-tree cleanup on drop.
    pub fn new() -> io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                job: Some(win::JobObject::new_kill_on_close()?),
            })
        }
        #[cfg(unix)]
        {
            Ok(Self { pgid: None })
        }
    }

    /// Attaches a spawned child process handle on Windows.
    #[cfg(windows)]
    pub fn assign_raw_handle(&self, handle: std::os::windows::io::RawHandle) -> io::Result<()> {
        if let Some(job) = &self.job {
            job.assign_process(handle)?;
        }
        Ok(())
    }

    /// Records the Unix process group leader ID (`pgid = pid`) for `killpg` cleanup.
    #[cfg(unix)]
    pub fn set_pgid(&mut self, pgid: u32) {
        self.pgid = Some(pgid);
    }

    /// Terminates every process in the guarded tree immediately.
    pub fn kill_all(&mut self) {
        #[cfg(windows)]
        {
            if let Some(job) = self.job.take() {
                job.terminate_and_close(1);
            }
        }
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid.take()
                && let Ok(pid) = i32::try_from(pgid)
                && pid > 0
            {
                // SAFETY: `pid > 0` targets only the child's dedicated session/process group.
                unsafe {
                    libc::killpg(pid, libc::SIGKILL);
                }
            }
        }
    }
}

impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        self.kill_all();
    }
}

/// Returns `true` if the OS process identified by `pid` is still running.
#[must_use]
pub fn is_process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        win::is_process_alive(pid)
    }
    #[cfg(unix)]
    {
        unix::is_process_alive(pid)
    }
}

/// Polls until `pid` exits or `timeout` elapses, returning `true` if exited.
#[must_use]
pub fn wait_until_process_exits(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_process_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    !is_process_alive(pid)
}

#[cfg(windows)]
mod win {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::RawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        WaitForSingleObject,
    };

    #[derive(Debug)]
    pub struct JobObject {
        handle: HANDLE,
    }

    // Kernel Job Object handles are thread-safe to transfer or close across threads.
    unsafe impl Send for JobObject {}
    unsafe impl Sync for JobObject {}

    impl JobObject {
        pub fn new_kill_on_close() -> io::Result<Self> {
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(handle) };
                return Err(err);
            }

            Ok(Self { handle })
        }

        pub fn assign_process(&self, process_handle: RawHandle) -> io::Result<()> {
            let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle as HANDLE) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn terminate_and_close(mut self, exit_code: u32) {
            if !self.handle.is_null() {
                unsafe {
                    TerminateJobObject(self.handle, exit_code);
                    CloseHandle(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    CloseHandle(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }

    pub fn is_process_alive(pid: u32) -> bool {
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return false;
        }

        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &raw mut exit_code) };
        let wait = unsafe { WaitForSingleObject(handle, 0) };
        unsafe { CloseHandle(handle) };

        ok != 0 && exit_code == STILL_ACTIVE as u32 && wait != WAIT_OBJECT_0
    }
}

#[cfg(unix)]
mod unix {
    pub fn is_process_alive(pid: u32) -> bool {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        if raw_pid <= 0 {
            return false;
        }
        // Reap exited direct children so a zombie is not reported as alive by `kill(pid, 0)`.
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(raw_pid, &raw mut status, libc::WNOHANG) };
        if waited == raw_pid {
            return false;
        }
        if waited == 0 {
            return true;
        }
        // Signal 0 checks existence without sending an actual signal.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}
