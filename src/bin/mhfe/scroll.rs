//! A private screen that keeps what it shows, so that the person can scroll back to it: the
//! terminal's alternate screen keeps no line that scrolls off its top. `mhfe decrypt` shows the
//! phrase of each password on it as soon as it is recovered; once all are shown, the screen
//! scrolls with the arrow keys and Page Up and Page Down, and in most terminals with the mouse
//! wheel, which they turn into arrow keys on the alternate screen.

use std::cell::RefCell;
use std::ops::Range;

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
/// A buffer the system did not lock, or did not close again, is said, as for a typed secret.
pub(crate) fn keep(line: &str) {
    let held = KEPT.with_borrow_mut(|kept| {
        let buffers = kept.as_mut()?;
        // The screen writes a blank line under its title itself; a blank first line would double
        // it.
        if line.is_empty() && buffers.iter().all(ClosedSecret::is_empty) {
            return None;
        }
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
        Some((buffer.is_locked(), closed_as_asked(buffer)))
    });
    // After the buffers are let go: a warning is a line kept too.
    if let Some((locked, closed)) = held {
        terminal::note_unlocked(locked);
        terminal::note_open(closed);
    }
}

/// An empty buffer for lines of at least `bytes`, locked where the system allows, whose pages the
/// system is asked to close to every access between uses: the phrases shown first wait there while
/// the next passwords are worked on and while the person reads. Windows unlocks a page it closes,
/// so there a locked buffer stays open; one it could not lock is closed, in one allocation
/// (secret-protection-core's `ClosedSecret::preferring_lock`).
fn new_buffer(bytes: usize) -> ClosedSecret {
    ClosedSecret::preferring_lock(bytes.max(BUFFER_BYTES))
}

/// Whether `buffer`'s pages deny every access now, as the system last confirmed, or stay open on
/// Windows to keep their lock. A system may refuse to close them; the buffer then stays usable,
/// and the program says so.
fn closed_as_asked(buffer: &ClosedSecret) -> bool {
    buffer.is_closed() || (cfg!(windows) && buffer.is_locked())
}

/// The rows of a terminal whose height cannot be read: a VT100's.
const USUAL_ROWS: usize = 24;
/// The rows around the lines besides the title and the warning to write them down: a blank one
/// above them; a blank one and the keys below; and the row the cursor ends on.
const OTHER_ROWS: usize = 4;

/// The lines a private screen showed, in locked memory closed between uses, wiped when it is
/// dropped, as the command ends normally; a cancel ends the process without that wipe, and the
/// system reclaims the memory.
pub(crate) struct ScrollScreen {
    keeps: bool,
    buffers: Vec<ClosedSecret>,
}

impl ScrollScreen {
    /// A screen that keeps what is shown on it where `keeps`, a private screen; elsewhere nothing
    /// is kept, as nothing can be scrolled back to. Its first buffer is reserved now, and said
    /// where the system does not lock or close it.
    pub(crate) fn new(keeps: bool) -> Self {
        let mut buffers = Vec::new();
        if keeps {
            let first = new_buffer(0);
            terminal::note_unlocked(first.is_locked());
            terminal::note_open(closed_as_asked(&first));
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

    /// For each line kept, in order, the buffer that holds it and the rows it takes on the
    /// terminal now. Each buffer is open only while its own lines are measured.
    fn line_rows(&mut self) -> Vec<(usize, usize)> {
        let mut lines = Vec::new();
        for (index, buffer) in self.buffers.iter_mut().enumerate() {
            buffer.read(|bytes| {
                lines.extend(text(bytes).lines().map(|line| (index, style::rows(line))));
            });
        }
        lines
    }

    /// Passes `write` the kept lines whose places among `lines` (as [`Self::line_rows`] gives them)
    /// are in `shown`, opening only the buffers that hold them, one at a time.
    fn write_lines(
        &mut self,
        shown: Range<usize>,
        lines: &[(usize, usize)],
        mut write: impl FnMut(&str) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let (Some(&(first, _)), Some(&(last, _))) =
            (lines.get(shown.start), lines.get(shown.end.wrapping_sub(1)))
        else {
            return Ok(());
        };
        if shown.is_empty() {
            return Ok(());
        }
        let mut place = lines
            .iter()
            .take_while(|&&(buffer, _)| buffer < first)
            .count();
        for buffer in self.buffers.get_mut(first..=last).unwrap_or_default() {
            buffer.read(|bytes| {
                for line in text(bytes).lines() {
                    if shown.contains(&place) {
                        write(line)?;
                    }
                    place += 1;
                }
                Ok::<_, std::io::Error>(())
            })?;
        }
        Ok(())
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
        let lines = self.line_rows();
        let rows: Vec<usize> = lines.iter().map(|&(_, rows)| rows).collect();
        let last = last_top(&rows, room);
        *top = (*top).min(last);
        let end = shown_end(&rows, *top, room);
        eprintln!();
        self.write_lines(*top..end, &lines, |line| println!("{line}"))?;
        eprintln!();
        style::warn_here(terminal::WRITE_IT_DOWN, "");
        if last > 0 {
            eprintln!("{}", paint(MUTED, "↑ ↓ PgUp PgDn scroll"));
        }
        terminal::note_open(self.buffers.iter().all(closed_as_asked));
        Ok(end - *top)
    }
}

/// The text of a buffer, which only whole lines of text were pushed into.
#[expect(
    clippy::expect_used,
    reason = "keep pushes only the bytes of a str and a line break"
)]
fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("a kept line is UTF-8")
}

/// The end of the lines, `rows` tall each, that fill at most `room` rows from `top`; the line at
/// `top` is shown even where it is taller.
fn shown_end(rows: &[usize], top: usize, room: usize) -> usize {
    let mut used = 0;
    let mut end = top;
    while let Some(&line_rows) = rows.get(end) {
        if end > top && used + line_rows > room {
            break;
        }
        used += line_rows;
        end += 1;
    }
    end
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

    impl ScrollScreen {
        /// The lines kept, copied out for a test.
        fn kept(&mut self) -> Vec<String> {
            let lines = self.line_rows();
            let mut kept = Vec::new();
            let all = 0..lines.len();
            let written = self.write_lines(all, &lines, |line| {
                kept.push(line.to_owned());
                Ok(())
            });
            assert!(written.is_ok());
            kept
        }
    }

    #[test]
    fn the_lines_shown_fill_the_room_from_the_top() {
        assert_eq!(shown_end(&[1, 1, 1], 0, 5), 3);
        assert_eq!(shown_end(&[1, 1, 1, 1], 1, 2), 3);
        // A wrapped line counts all its rows; one taller than the room is shown alone.
        assert_eq!(shown_end(&[1, 3, 1], 0, 4), 2);
        assert_eq!(shown_end(&[9, 1], 0, 4), 1);
        assert_eq!(shown_end(&[], 0, 4), 0);
    }

    /// The lines of a page come from the buffers that hold them, across a buffer's end, and every
    /// buffer is closed again after it (AUD-057-ARC001, AUD-057-SEC001).
    #[test]
    fn a_page_reads_only_its_own_lines() {
        let mut screen = ScrollScreen::new(true);
        // Two lines fit a buffer, a third does not.
        let long = "word ".repeat(BUFFER_BYTES / 12);
        screen.keep_shown(|| {
            for number in 0..6 {
                keep(&format!("{number} {long}"));
            }
        });
        assert_eq!(screen.buffers.len(), 3);
        let lines = screen.line_rows();
        let mut written = Vec::new();
        let wrote = screen.write_lines(1..4, &lines, |line| {
            written.push(line.split(' ').next().unwrap_or_default().to_owned());
            Ok(())
        });
        assert!(wrote.is_ok());
        assert_eq!(written, ["1", "2", "3"]);
        if cfg!(unix) {
            assert!(screen.buffers.iter().all(ClosedSecret::is_closed));
        }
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
        assert_eq!(screen.kept(), ["shown", "", "next"]);
        let mut elsewhere = ScrollScreen::new(false);
        elsewhere.keep_shown(|| keep("shown"));
        assert!(elsewhere.kept().is_empty());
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
        assert_eq!(screen.line_rows().len(), 2);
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
