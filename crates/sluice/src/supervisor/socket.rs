//! The per-sandbox socket, process liveness and detached spawning.
//!
//! The socket is `AF_UNIX` in the sandbox directory on both platforms
//! (Windows supports `AF_UNIX` on Windows 10+). The path is length-checked
//! before bind, because the kernel limit is around 108 bytes and the
//! error is otherwise cryptic.

use anyhow::{Context as _, Result, bail};
use std::fs;
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
pub use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
pub use uds_windows::{UnixListener, UnixStream};

/// The transport's path limit, with some headroom below `sun_path`'s 108.
const SOCKET_PATH_LIMIT: usize = 100;

/// Binds the supervisor socket, replacing a stale file first.
pub fn bind(path: &Path) -> Result<UnixListener> {
    bind_named(path, "supervisor")
}

/// Binds the unix socket libkrun dials when the guest opens the channel.
pub fn bind_guest(path: &Path) -> Result<UnixListener> {
    bind_named(path, "guest channel")
}

fn bind_named(path: &Path, purpose: &str) -> Result<UnixListener> {
    let length = path.as_os_str().to_string_lossy().len();
    if length > SOCKET_PATH_LIMIT {
        bail!(
            "socket path is {length} bytes, over the {SOCKET_PATH_LIMIT}-byte limit: {}; \
             set SLUICE_HOME to a shorter directory",
            path.display()
        );
    }
    // `Path::new("sock").parent()` is `Some("")`; creating or restricting
    // it fails, so treat a bare filename as having no parent.
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
        // Bind creates the socket inode with the process umask before the
        // chmod below; a 0700 parent keeps that instant unreachable to
        // other users instead of relying on the chmod window being short.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("cannot restrict {}", parent.display()))?;
        }
    }
    remove(path)?;
    let listener = UnixListener::bind(path)
        .with_context(|| format!("cannot bind the {purpose} socket at {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict {}", path.display()))?;
    }
    Ok(listener)
}

/// Connects with read and write timeouts, so a wedged supervisor cannot
/// hang the CLI forever.
pub fn connect(path: &Path, timeout: Duration) -> Result<UnixStream> {
    let stream = UnixStream::connect(path)
        .with_context(|| format!("cannot connect to {}", path.display()))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// Removes a socket file, ignoring a missing one.
pub fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot remove {}", path.display())),
    }
}

/// Whether `pid` names a live process. A recycled PID is possible; the
/// supervisor also checks the socket before deciding a sandbox is running.
#[must_use]
#[allow(unsafe_code)] // process queries, with safety arguments per block
pub fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        // SAFETY: kill(pid, 0) performs the permission/existence check only.
        let result = unsafe { libc::kill(pid, 0) };
        if result == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: OpenProcess borrows no Rust memory; the handle is closed
        // on every path before returning.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &raw mut code);
            CloseHandle(handle);
            ok != 0
                && i32::try_from(code)
                    .is_ok_and(|code| code == windows_sys::Win32::Foundation::STILL_ACTIVE)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// Kills a process outright (`SIGKILL` on Unix). Windows has no gentler
/// escalation to offer, so it repeats [`terminate`].
#[allow(unsafe_code)] // one process-control call, with its safety argument
pub fn kill(pid: u32) {
    #[cfg(unix)]
    {
        if let Ok(pid) = i32::try_from(pid) {
            // SAFETY: kill(2) with SIGKILL reads no Rust memory.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    #[cfg(not(unix))]
    {
        terminate(pid);
    }
}

/// Asks a process to terminate. Users and groups are not touched.
#[allow(unsafe_code)] // one process-control call, with its safety argument
pub fn terminate(pid: u32) {
    #[cfg(unix)]
    {
        if let Ok(pid) = i32::try_from(pid) {
            // SAFETY: kill(2) with SIGTERM reads no Rust memory.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        // SAFETY: as in process_alive; the handle is closed on every path.
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !handle.is_null() {
                TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
    }
}

/// Gives a console child spawned by the supervisor a headless console, so
/// Windows never opens a window for it; its output already goes to a log
/// file. The supervisor itself owns a headless console (see
/// [`spawn_detached`]), and this keeps the guarantee local to the spawn.
/// A no-op elsewhere.
pub fn hide_console_window(command: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}

/// Spawns a detached supervisor for `name`. When the caller used an
/// explicit single root (`--home`/`$SLUICE_HOME`), it is passed along so
/// the child resolves the same directories; otherwise the child inherits
/// the environment and discovers the XDG layout itself.
///
/// The caller's standard streams are never passed on: Unix gives the
/// child null streams, and Windows creates it with `bInheritHandles =
/// FALSE` (passing a file for stdout there would make the child inherit
/// every inheritable handle, and `sluice start | tee` would never see
/// EOF). On Windows the supervisor owns a headless console of its own,
/// separate from the caller's. The supervisor redirects its log in
/// [`redirect_stdio`].
pub fn spawn_detached(exe: &Path, name: &str, root: Option<&Path>) -> Result<u32> {
    #[cfg(windows)]
    {
        spawn_detached_windows(exe, name, root)
    }
    #[cfg(unix)]
    {
        spawn_detached_unix(exe, name, root)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)] // one setsid(2) in a pre-exec hook, argued inline
fn spawn_detached_unix(exe: &Path, name: &str, root: Option<&Path>) -> Result<u32> {
    use std::os::unix::process::CommandExt as _;
    let mut command = std::process::Command::new(exe);
    if let Some(root) = root {
        command.arg("--home").arg(root);
    }
    command
        .arg("__supervisor")
        .arg(name)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: the pre-exec closure only calls setsid(2), which is
    // async-signal-safe and touches no Rust state.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .with_context(|| format!("cannot start the supervisor for {name}"))?;
    Ok(child.id())
}

/// A NUL-terminated UTF-16 copy of `value`, for Win32.
#[cfg(windows)]
fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// Appends one argument using the MSVCRT/`CommandLineToArgvW` quoting
/// rules, so a trailing backslash (a `--home` like `C:\dir\`) does not
/// escape the closing quote.
#[cfg(windows)]
fn push_quoted(line: &mut Vec<u16>, value: &std::ffi::OsStr) {
    use std::os::windows::ffi::OsStrExt as _;
    line.push(u16::from(b'"'));
    let mut backslashes = 0;
    for unit in value.encode_wide() {
        if unit == u16::from(b'\\') {
            backslashes += 1;
            line.push(unit);
        } else if unit == u16::from(b'"') {
            line.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes + 1));
            line.push(unit);
            backslashes = 0;
        } else {
            backslashes = 0;
            line.push(unit);
        }
    }
    line.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
    line.push(u16::from(b'"'));
}

#[cfg(windows)]
fn push_literal(line: &mut Vec<u16>, value: &str) {
    line.extend(value.encode_utf16());
}

/// Windows has no stable API on `Command` to disable handle inheritance,
/// and `Command` always enables it. A detached supervisor spawned with
/// inheritance holds the caller's pipe open (`sluice start | tee` never
/// sees EOF), so this uses `CreateProcessW` with `bInheritHandles = FALSE`
/// and passes `--home` instead of an environment variable.
///
/// `CREATE_NO_WINDOW` gives the supervisor a headless console rather than
/// no console at all. A process without a console makes Windows allocate a
/// new, visible console for every console child it spawns; during a
/// snapshot that is a `git` process per repository and, on the clean
/// filter route, one `git hash-object` per file, which the user sees as
/// console windows flashing. Children of the supervisor inherit this
/// headless console instead, so no window is ever created.
///
/// `CREATE_NEW_CONSOLE` with `STARTF_USESHOWWINDOW`/`SW_HIDE` is not an
/// alternative: when Windows Terminal is the default terminal, the `DefTerm`
/// handoff ignores the startup show state and shows the window anyway
/// (microsoft/terminal#12464). `CREATE_NO_WINDOW` never asks for a window
/// at all.
#[cfg(windows)]
#[allow(unsafe_code)] // one CreateProcessW call, argued inline
fn spawn_detached_windows(exe: &Path, name: &str, root: Option<&Path>) -> Result<u32> {
    use std::ffi::OsStr;
    use std::ptr;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CreateProcessW, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    let application = wide(exe.as_os_str());
    let mut command_line = Vec::new();
    push_quoted(&mut command_line, exe.as_os_str());
    if let Some(root) = root {
        push_literal(&mut command_line, " --home ");
        push_quoted(&mut command_line, root.as_os_str());
    }
    push_literal(&mut command_line, " __supervisor ");
    push_quoted(&mut command_line, OsStr::new(name));
    command_line.push(0);
    // SAFETY: STARTUPINFOW/PROCESS_INFORMATION are plain C structs whose
    // all-zero state is valid; `cb` is required to be set.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>())
        .context("STARTUPINFOW is larger than u32")?;
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: both wide strings are NUL-terminated and live for the call;
    // no security attributes or environment block are passed;
    // `bInheritHandles` is FALSE so the child receives no handles. The
    // returned process/thread handles are closed immediately.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            ptr::null(),
            ptr::null(),
            &raw const startup,
            &raw mut process,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot start the supervisor for {name}"));
    }
    // SAFETY: both handles are owned by this function and are no longer
    // needed once the process id has been read.
    unsafe {
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
    }
    Ok(process.dwProcessId)
}

/// Starts `exe` with `args` in a new console window, titled `title`, and
/// returns its process id. The child inherits this process's environment,
/// so `SLUICE_HOME` (or a forwarded `--home`) resolves the same sandbox.
#[cfg(windows)]
#[allow(unsafe_code)] // one CreateProcessW call, argued inline
pub fn spawn_console(exe: &Path, args: &[std::ffi::OsString], title: &str) -> Result<u32> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt as _;
    use std::ptr;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_CONSOLE, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
    };

    let application = wide(exe.as_os_str());
    let mut command_line = Vec::new();
    push_quoted(&mut command_line, exe.as_os_str());
    for arg in args {
        command_line.push(u16::from(b' '));
        push_quoted(&mut command_line, arg);
    }
    command_line.push(0);
    let mut title: Vec<u16> = OsStr::new(title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: STARTUPINFOW/PROCESS_INFORMATION are plain C structs whose
    // all-zero state is valid; `cb` is required to be set.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>())
        .context("STARTUPINFOW is larger than u32")?;
    startup.lpTitle = title.as_mut_ptr();
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: both wide strings are NUL-terminated and live for the call;
    // no security attributes or environment block are passed, so the child
    // inherits the environment; `bInheritHandles` is FALSE. The returned
    // process/thread handles are closed immediately.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NEW_CONSOLE,
            ptr::null(),
            ptr::null(),
            &raw const startup,
            &raw mut process,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error()).context("cannot open a console window");
    }
    // SAFETY: both handles are owned by this function and are no longer
    // needed once the process id has been read.
    unsafe {
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
    }
    Ok(process.dwProcessId)
}

/// Points this process's stdout and stderr at `path`. Used by the hidden
/// supervisor, which was spawned with null streams.
#[allow(unsafe_code)] // fd/handle redirection, argued inline
pub fn redirect_stdio(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: dup2 duplicates an open fd onto the process's standard
        // descriptors; both targets are closed/replaced on success.
        unsafe {
            libc::dup2(file.as_raw_fd(), libc::STDOUT_FILENO);
            libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::System::Console::{
            STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
        };
        // Under `CREATE_NO_WINDOW` the process has a hidden console, so
        // stdin is `CONIN$` and a read would block forever waiting for
        // input that can never arrive. Point it at NUL instead, matching
        // the NULL stdin `DETACHED_PROCESS` used to give.
        let nul = fs::File::open(r"\\.\NUL").context("cannot open the NUL device")?;
        let nul_handle = nul.as_raw_handle().cast();
        let handle = file.as_raw_handle().cast();
        // SAFETY: the handles stay open because the Files are leaked below;
        // SetStdHandle just records them for the process.
        unsafe {
            SetStdHandle(STD_INPUT_HANDLE, nul_handle);
            SetStdHandle(STD_OUTPUT_HANDLE, handle);
            SetStdHandle(STD_ERROR_HANDLE, handle);
        }
        // Keep the NUL handle open for the life of the process.
        std::mem::forget(nul);
    }
    // Keep the handle open for the life of the process.
    std::mem::forget(file);
    Ok(())
}

/// Reads a PID file, ignoring an unreadable or malformed one.
#[must_use]
pub fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn a_long_socket_path_is_refused_with_a_hint() {
        let long = "a".repeat(SOCKET_PATH_LIMIT + 1);
        let error = bind(Path::new(&long)).unwrap_err().to_string();
        assert!(error.contains("SLUICE_HOME"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn binding_restricts_the_parent_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("sandbox");
        let path = dir.join("supervisor.sock");
        let _listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn the_socket_serves_one_connection_and_is_removed() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("supervisor.sock");
        let listener = bind(&path).unwrap();
        assert!(path.exists());
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        });
        let stream = connect(&path, Duration::from_secs(1)).unwrap();
        drop(stream);
        handle.join().unwrap();
        remove(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn the_current_process_is_alive_and_an_unused_pid_is_not() {
        assert!(process_alive(std::process::id()));
        // The maximum PID is extremely unlikely to exist and, on Unix,
        // kill(2) reports ESRCH for it.
        assert!(!process_alive(u32::MAX));
    }

    #[test]
    fn pid_files_round_trip() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("supervisor.pid");
        fs::write(&path, "12345\n").unwrap();
        assert_eq!(read_pid(&path), Some(12_345));
        fs::write(&path, "not a pid").unwrap();
        assert_eq!(read_pid(&path), None);
        assert_eq!(read_pid(&temp.path().join("missing")), None);
    }
}
