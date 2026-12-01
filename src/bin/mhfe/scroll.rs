//! A private screen that keeps what it shows, so that the person can scroll back to it: the
//! terminal's alternate screen keeps no line that scrolls off its top. `mhfe decrypt` shows the
//! phrase of each password on it as soon as it is recovered; once all are shown, the screen
//! scrolls with the arrow keys and Page Up and Page Down, and in most terminals with the mouse
//! wheel, which they turn into arrow keys on the alternate screen.

use std::cell::RefCell;

use anstream::eprintln;
use secret_protection_core::ClosedSecret;

use crate::exit::Failure;
use crate::hidden_input::{self, Key};
use crate::raw_io::println;
use crate::style::{self, paint, MUTED};
use crate::terminal;

thread_local! {
    /// The lines written while a [`ScrollScreen`] keeps them, each ended by a line break, in
    /// buffers of locked memory whose pages are closed between uses.
    static KEPT: RefCell<Option<Vec<ClosedSecret>>> = const { RefCell::new(None) };
}

/// The size of each buffer the lines are kept in. The system locks whole pages, so lines share
/// them: a few buffers hold several phrases, well within the memory a process may lock.
const BUFFER_BYTES: usize = 16 * 1024;

/// Keeps `line`, as written to the terminal, while a [`ScrollScreen`] is being filled, and does
/// nothing otherwise. Every line written through style.rs, and the lines of a phrase, pass here.
/// A buffer the system did not lock is said, as for a typed secret.
pub(crate) fn keep(line: &str) {
    let locked = KEPT.with_borrow_mut(|kept| {
        let buffers = kept.as_mut()?;
        let needed = line.len() + 1;
        let full = buffers
            .last()
            .is_none_or(|buffer| buffer.capacity() - buffer.len() < needed);
        if full {
            buffers.push(new_buffer(needed));
        }
        let buffer = buffers.last_mut()?;
        let pushed = buffer.push(line.as_bytes()).and(buffer.push(b"\n"));
        assert!(pushed.is_ok(), "a kept line outgrew its buffer");
        Some(buffer.is_locked())
    });
    // After the buffers are let go: the warning is a line kept too.
    if locked == Some(false) {
        terminal::note_unlocked(false);
    }
}

/// An empty buffer for lines of at least `bytes`, locked where the system allows, whose pages the
/// system closes to every access between uses: the phrases shown first wait there while the next
/// passwords are worked on and while the person reads. Windows unlocks a page it closes, so there
/// a locked buffer stays open; one it could not lock is closed.
fn new_buffer(bytes: usize) -> ClosedSecret {
    let bytes = bytes.max(BUFFER_BYTES);
    ClosedSecret::locked(bytes).unwrap_or_else(|_| ClosedSecret::with_capacity(bytes))
}

/// The rows of a terminal whose height cannot be read: a VT100's.
const USUAL_ROWS: usize = 24;
/// The rows around the lines besides the title and the warning to write them down: a blank one
/// above them; a blank one and the keys below; and the row the cursor ends on.
const OTHER_ROWS: usize = 4;

/// The lines a private screen showed, in locked memory closed between uses, wiped when it is
/// dropped.
pub(crate) struct ScrollScreen {
    keeps: bool,
    buffers: Vec<ClosedSecret>,
}

impl ScrollScreen {
    /// A screen that keeps what is shown on it where `keeps`, a private screen; elsewhere nothing
    /// is kept, as nothing can be scrolled back to. Its first buffer is reserved now, and said
    /// where the system does not lock it.
    pub(crate) fn new(keeps: bool) -> Self {
        let mut buffers = Vec::new();
        if keeps {
            let first = new_buffer(0);
            terminal::note_unlocked(first.is_locked());
            buffers.push(first);
        }
        Self { keeps, buffers }
    }

    /// Runs `show`, which writes on the screen, and keeps every line it writes.
    pub(crate) fn keep_shown<T>(&mut self, show: impl FnOnce() -> T) -> T {
        if !self.keeps {
            return show();
        }
        let buffers = std::mem::take(&mut self.buffers);
        KEPT.with_borrow_mut(|kept| *kept = Some(buffers));
        let shown = show();
        self.buffers = KEPT.with_borrow_mut(Option::take).unwrap_or_default();
        shown
    }

    /// Passes `use_lines` the lines kept, in order, read in place; their buffers are open only
    /// until it returns.
    fn with_lines<R>(&mut self, use_lines: impl FnOnce(&[&str]) -> R) -> R {
        with_open(&mut self.buffers, Vec::new(), use_lines)
    }

    /// Shows the lines kept under the command's `title`, from the top, and lets the person scroll
    /// through them until Enter or Escape, after which the caller clears the screen. Keys pressed
    /// before, such as during the work, are dropped when the terminal is switched, so that none
    /// ends the wait at once; the lines are drawn after the switch.
    pub(crate) fn scroll(&mut self, title: &str) -> Result<(), Failure> {
        let mut top = 0;
        hidden_input::with_keys(|next_key| loop {
            let page = self.draw(title, &mut top)?;
            match next_key()? {
                Key::Enter | Key::Quit => return Ok(()),
                Key::Up => top = top.saturating_sub(1),
                Key::Down => top += 1,
                Key::PageUp => top = top.saturating_sub(page),
                Key::PageDown => top += page,
                _ => {}
            }
        })
    }

    /// Draws the lines from `top`, which it moves back where fewer lines are left than fit, and
    /// returns how many it drew. Drawn again for every key, it follows a change of the size too.
    /// The lines, phrases and passwords among them, go to standard output past the standard
    /// library's buffers (raw_io.rs), the terminal of the private screen, all of them before
    /// Ctrl+C leaves it or none after it.
    fn draw(&mut self, title: &str, top: &mut usize) -> std::io::Result<usize> {
        let _drawing = hidden_input::drawing();
        // Under the lock already held: terminal::clear_screen would wait for it (AUD-053-SEC001).
        terminal::clear_screen_drawing();
        let title_rows = style::write_title(title);
        // The warning wraps on a narrow terminal: its rows are counted as it is written.
        let warning_rows = style::rows(&format!("! {}", terminal::WRITE_IT_DOWN));
        let room = hidden_input::rows()
            .unwrap_or(USUAL_ROWS)
            .saturating_sub(title_rows + warning_rows + OTHER_ROWS)
            .max(1);
        let (drawn, last) = self.with_lines(|lines| {
            let rows: Vec<usize> = lines.iter().map(|line| style::rows(line)).collect();
            let last = last_top(&rows, room);
            *top = (*top).min(last);
            let mut used = 0;
            let mut drawn = 0;
            eprintln!();
            for (line, rows) in lines[*top..].iter().zip(&rows[*top..]) {
                if drawn > 0 && used + rows > room {
                    break;
                }
                println!("{line}")?;
                used += rows;
                drawn += 1;
            }
            Ok::<_, std::io::Error>((drawn, last))
        })?;
        eprintln!();
        style::warn_here(terminal::WRITE_IT_DOWN, "");
        if last > 0 {
            eprintln!("{}", paint(MUTED, "↑ ↓ PgUp PgDn scroll"));
        }
        Ok(drawn)
    }
}

/// Opens `buffers` for reading one inside the other and passes `use_lines` the lines of `before`
/// and of every buffer, in order; each buffer is closed again as `use_lines` returns.
fn with_open<R>(
    buffers: &mut [ClosedSecret],
    before: Vec<&str>,
    use_lines: impl FnOnce(&[&str]) -> R,
) -> R {
    let Some((first, rest)) = buffers.split_first_mut() else {
        return use_lines(&before);
    };
    first.read(|bytes| {
        let mut lines = before;
        lines.extend(text(bytes).lines());
        with_open(rest, lines, use_lines)
    })
}

/// The text of a buffer, which only whole lines of text were pushed into.
#[expect(
    clippy::expect_used,
    reason = "keep pushes only the bytes of a str and a line break"
)]
fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("a kept line is UTF-8")
}

/// The first of the lines, `rows` tall each, from which the rest fill at most `room` rows: the
/// scrolling stops there, with the last line at the bottom. A last line taller than the room is
/// shown alone.
fn last_top(rows: &[usize], room: usize) -> usize {
    let mut used = 0;
    for (index, line_rows) in rows.iter().enumerate().rev() {
        used += line_rows;
        if used > room {
            return (index + 1).min(rows.len() - 1);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrolling_stops_with_the_last_line_at_the_bottom() {
        assert_eq!(last_top(&[1, 1, 1], 5), 0);
        assert_eq!(last_top(&[1, 1, 1, 1, 1, 1], 4), 2);
        // A wrapped line counts all its rows.
        assert_eq!(last_top(&[1, 1, 3, 1], 4), 2);
        assert_eq!(last_top(&[1, 9], 4), 1);
        assert_eq!(last_top(&[], 4), 0);
    }

    #[test]
    fn only_lines_shown_while_keeping_are_kept() {
        keep("before");
        let mut screen = ScrollScreen::new(true);
        screen.keep_shown(|| keep("shown"));
        keep("after");
        screen.keep_shown(|| {
            keep("");
            keep("next");
        });
        screen.with_lines(|lines| assert_eq!(lines, ["shown", "", "next"]));
        let mut elsewhere = ScrollScreen::new(false);
        elsewhere.keep_shown(|| keep("shown"));
        elsewhere.with_lines(|lines| assert!(lines.is_empty()));
    }

    /// The lines kept wait in pages that the system closes to every access, also after they are
    /// read, on Linux and macOS; Windows keeps a locked page open.
    #[test]
    fn kept_lines_wait_in_closed_pages() {
        let mut screen = ScrollScreen::new(true);
        screen.keep_shown(|| {
            keep("a phrase");
            keep(&"a long line ".repeat(BUFFER_BYTES / 8));
        });
        assert_eq!(screen.buffers.len(), 2);
        screen.with_lines(|lines| assert_eq!(lines.len(), 2));
        if cfg!(unix) {
            assert!(screen.buffers.iter().all(ClosedSecret::is_closed));
        }
    }

    /// Set in the child that [`a_drawing_does_not_wait_for_its_own_lock`] starts.
    #[cfg(target_os = "linux")]
    const CHILD: &str = "MHFE_TEST_DRAW_THE_SCROLL";

    /// The screen is cleared under the drawing lock that the drawing holds already, and does not
    /// wait for that lock again, which left `mhfe decrypt` hanging at its phrases (AUD-053-SEC001).
    /// In a child of its own, whose standard streams are pipes: the clear would clear the terminal
    /// of whoever runs the tests.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_drawing_does_not_wait_for_its_own_lock() {
        if std::env::var_os(CHILD).is_none() {
            crate::raw_io::child::passes(
                "scroll::tests::a_drawing_does_not_wait_for_its_own_lock",
                CHILD,
            );
            return;
        }
        let (drawn, draws) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut screen = ScrollScreen::new(true);
            screen.keep_shown(|| keep("a line"));
            let _ = drawn.send(screen.draw("Title", &mut 0).map_err(|error| error.kind()));
        });
        let drawn = draws.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(drawn, Ok(Ok(1)), "the drawing waited for its own lock");
    }
}
