//! Standard output, written past the standard library's buffer, and whether the standard streams
//! are terminals.
//!
//! The standard library puts a buffer of its own in front of both standard input and output:
//! `io::stdin()` reads up to 8 KiB ahead into one, and `io::stdout()` keeps what it last wrote in
//! another. Both are statics, never freed, wiped or locked, so they would keep a typed password, a
//! pasted phrase, the next answer of a script or a phrase shown for as long as the tool runs
//! (RUST-13). secret-protection-core reads standard input one character or byte at a time instead
//! (hidden_input.rs and terminal.rs), and a line written here goes straight to standard output
//! through its `write_secret`, on Windows to a console in UTF-16. clippy.toml refuses `io::stdin`
//! and `io::stdout` everywhere else.

#![allow(
    clippy::disallowed_methods,
    reason = "this module owns standard input and output; it asks the standard library only \
              whether they are terminals and which colours standard output takes"
)]

use std::fmt;
use std::io::{self, IsTerminal, Write};

use mhfe_core::protect::write_secret;

/// Whether standard input is a terminal.
pub(crate) fn input_is_terminal() -> bool {
    io::stdin().is_terminal()
}

/// Whether standard output is a terminal.
pub(crate) fn output_is_terminal() -> bool {
    io::stdout().is_terminal()
}

/// Standard output without a buffer.
struct Stdout;

impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // `write_line` formats text, and anstream cuts text only between characters.
        let text = std::str::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        write_secret(text)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes `arguments` and a line break to standard output, with or without colours as
/// `anstream::println!` writes them. A failure, a closed pipe included, is returned, so that a
/// result that cannot be written does not end the tool as a success.
pub(crate) fn write_line(arguments: fmt::Arguments) -> io::Result<()> {
    let choice = anstream::stdout().current_choice();
    let mut raw = Stdout;
    let mut output = anstream::AutoStream::new(&mut raw as &mut dyn Write, choice);
    writeln!(output, "{arguments}")
}

/// `println!` to standard output past the standard library's buffer, which returns the error of a
/// failed write; imported in place of `anstream::println`.
macro_rules! println {
    ($($argument:tt)*) => {
        $crate::raw_io::write_line(format_args!($($argument)*))
    };
}
pub(crate) use println;

#[cfg(test)]
pub(crate) mod child {
    /// Runs the test `name` of this program again in a process of its own with `variable` set,
    /// which makes it the child there, and requires that it passed.
    #[cfg(target_os = "linux")]
    pub(crate) fn passes(name: &str, variable: &str) {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(variable, "1")
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{report}");
        assert!(report.contains("1 passed"), "{report}");
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(
    unsafe_code,
    reason = "the test points standard output elsewhere with dup2, which Rust offers only through \
              an unsafe foreign function"
)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, RawFd};

    /// Set in the child that [`a_failed_write_is_returned`] starts.
    const CHILD: &str = "MHFE_TEST_WRITE_A_LINE";

    /// A line that cannot be written is an error for the caller, so that the tool does not end as
    /// a success, and no panic, also at a closed pipe. Standard output changes only in a child of
    /// its own, since the test harness writes its reports there. /dev/full is Linux's.
    #[test]
    fn a_failed_write_is_returned() {
        if std::env::var_os(CHILD).is_some() {
            let full = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap();
            let failed = write_a_line_to(full.as_raw_fd()).unwrap_err();
            assert_eq!(failed.kind(), io::ErrorKind::StorageFull);
            let (reader, closed) = io::pipe().unwrap();
            drop(reader);
            let failed = write_a_line_to(closed.as_raw_fd()).unwrap_err();
            assert_eq!(failed.kind(), io::ErrorKind::BrokenPipe);
            return;
        }
        super::child::passes("raw_io::tests::a_failed_write_is_returned", CHILD);
    }

    /// [`write_line`] with standard output on `target` for one line.
    fn write_a_line_to(target: RawFd) -> io::Result<()> {
        // SAFETY: a plain call on standard output, which stays open.
        let saved = unsafe { libc::dup(libc::STDOUT_FILENO) };
        assert!(saved >= 0);
        // SAFETY: both descriptors are open.
        assert!(unsafe { libc::dup2(target, libc::STDOUT_FILENO) } >= 0);
        let written = write_line(format_args!("a line"));
        // SAFETY: `saved` is open and closed only after it is standard output again.
        unsafe {
            libc::dup2(saved, libc::STDOUT_FILENO);
            libc::close(saved);
        }
        written
    }
}
