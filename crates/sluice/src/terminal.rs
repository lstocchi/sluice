//! Raw terminal mode and window size for `sluice attach`.
//!
//! An attached terminal must not be line-buffered or echo locally: the
//! guest PTY owns both, exactly like an SSH session. The guard restores the
//! original mode when the attach command returns, including on an error.

#[cfg(unix)]
mod platform {
    use anyhow::{Context as _, Result};
    use std::io::IsTerminal as _;
    use std::os::fd::AsRawFd as _;

    /// The saved terminal mode; restoring happens in `Drop`.
    pub struct RawMode {
        fd: i32,
        original: libc::termios,
    }

    /// Switches stdin to raw mode. A non-terminal stdin (a pipe, as in
    /// `echo … | sluice attach`, or `/dev/null`) is left alone, so the
    /// command also works from scripts. `isatty` is checked first because
    /// `tcgetattr` reports the failure differently across platforms
    /// (ENOTTY on Linux, ENODEV for `/dev/null` on macOS).
    #[allow(unsafe_code)] // tcgetattr/cfmakeraw/tcsetattr, argued inline
    pub fn enable() -> Result<Option<RawMode>> {
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        let fd = std::io::stdin().as_raw_fd();
        // SAFETY: tcgetattr fills the zeroed termios; the fd is the
        // process's stdin.
        let mut original = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &raw mut original) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOTTY) {
                return Ok(None);
            }
            return Err(error).context("cannot read the terminal mode");
        }
        let mut raw = original;
        // SAFETY: cfmakeraw only writes the termios it is given.
        unsafe { libc::cfmakeraw(&raw mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const raw) } < 0 {
            return Err(std::io::Error::last_os_error())
                .context("cannot set the terminal to raw mode");
        }
        Ok(Some(RawMode { fd, original }))
    }

    impl Drop for RawMode {
        #[allow(unsafe_code)] // one tcsetattr(3), argued inline
        fn drop(&mut self) {
            // SAFETY: the saved termios belongs to this fd.
            unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.original) };
        }
    }

    /// The terminal's current size, if stdout is a terminal.
    #[allow(unsafe_code)] // TIOCGWINSZ, argued inline
    pub fn size() -> Option<(u16, u16)> {
        let fd = std::io::stdout().as_raw_fd();
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: TIOCGWINSZ writes the winsize it is given.
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut size) } < 0 {
            return None;
        }
        if size.ws_col == 0 || size.ws_row == 0 {
            None
        } else {
            Some((size.ws_col, size.ws_row))
        }
    }
}

#[cfg(windows)]
mod platform {
    use anyhow::Result;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, DISABLE_NEWLINE_AUTO_RETURN, ENABLE_ECHO_INPUT,
        ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetConsoleScreenBufferInfo,
        GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
    };

    /// `GetStdHandle` reports "no console" as NULL or as the error sentinel;
    /// neither handle can be inspected.
    fn is_console_handle(handle: HANDLE) -> bool {
        !handle.is_null() && handle != INVALID_HANDLE_VALUE
    }

    /// The saved console modes; restoring happens in `Drop`.
    pub struct RawMode {
        input: Option<(HANDLE, u32)>,
        output: Option<(HANDLE, u32)>,
    }

    /// Disables line input, echo and Ctrl-C processing, and enables VT
    /// input/output so arrow keys arrive as ANSI sequences. Redirected
    /// streams are skipped, so scripting the command still works.
    // The `Result` mirrors the Unix backend, which can fail on a terminal
    // that rejects raw mode; Windows has no failure path beyond a skipped
    // console handle.
    #[allow(
        unsafe_code, // GetStdHandle/GetConsoleMode/SetConsoleMode, argued inline
        clippy::unnecessary_wraps
    )]
    pub fn enable() -> Result<Option<RawMode>> {
        // SAFETY: the console APIs only read/write the values passed in;
        // a non-console handle simply makes GetConsoleMode fail.
        let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let output = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        let mut input_mode = 0u32;
        let mut output_mode = 0u32;
        let input_ok =
            is_console_handle(input) && unsafe { GetConsoleMode(input, &raw mut input_mode) } != 0;
        let output_ok = is_console_handle(output)
            && unsafe { GetConsoleMode(output, &raw mut output_mode) } != 0;
        if !input_ok && !output_ok {
            return Ok(None);
        }

        let mut mode = RawMode {
            input: None,
            output: None,
        };
        if input_ok {
            let base =
                input_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
            // VT input is what turns special keys into the byte sequences a
            // terminal application expects; older consoles reject it, so
            // fall back to plain non-line input.
            let set = unsafe { SetConsoleMode(input, base | ENABLE_VIRTUAL_TERMINAL_INPUT) } != 0
                || unsafe { SetConsoleMode(input, base) } != 0;
            if set {
                mode.input = Some((input, input_mode));
            }
        }
        if output_ok {
            // VT output interprets the agent's escape sequences. Without
            // DISABLE_NEWLINE_AUTO_RETURN the console turns a bare LF into
            // CRLF, which breaks a TUI that uses LF to move straight down;
            // older builds reject the flag, so fall back without it.
            let set = unsafe {
                SetConsoleMode(
                    output,
                    output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN,
                )
            } != 0
                || unsafe {
                    SetConsoleMode(output, output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
                } != 0;
            if set {
                mode.output = Some((output, output_mode));
            }
        }
        Ok(Some(mode))
    }

    impl Drop for RawMode {
        #[allow(unsafe_code)] // SetConsoleMode with the saved handles, argued inline
        fn drop(&mut self) {
            // SAFETY: the handles and modes were saved from this console.
            unsafe {
                if let Some((handle, mode)) = self.input {
                    SetConsoleMode(handle, mode);
                }
                if let Some((handle, mode)) = self.output {
                    SetConsoleMode(handle, mode);
                }
            }
        }
    }

    /// The visible console window's size, if stdout is a console.
    #[allow(unsafe_code)] // GetConsoleScreenBufferInfo, argued inline
    pub fn size() -> Option<(u16, u16)> {
        let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if !is_console_handle(handle) {
            return None;
        }
        let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
        if unsafe { GetConsoleScreenBufferInfo(handle, &raw mut info) } == 0 {
            return None;
        }
        let cols = i32::from(info.srWindow.Right) - i32::from(info.srWindow.Left) + 1;
        let rows = i32::from(info.srWindow.Bottom) - i32::from(info.srWindow.Top) + 1;
        let cols = u16::try_from(cols).ok()?;
        let rows = u16::try_from(rows).ok()?;
        if cols == 0 || rows == 0 {
            None
        } else {
            Some((cols, rows))
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use anyhow::Result;

    pub struct RawMode;

    pub fn enable() -> Result<Option<RawMode>> {
        Ok(None)
    }

    pub fn size() -> Option<(u16, u16)> {
        None
    }
}

pub use platform::{RawMode, enable, size};

/// A sensible fallback for a terminal that does not report its size.
pub const DEFAULT_SIZE: (u16, u16) = (80, 24);
