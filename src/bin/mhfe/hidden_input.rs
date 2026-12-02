// long: the line editor and the key reader with the Unix and Windows calls they share.
//! Reads one line from the terminal without changing it: hidden, or, on the private screen,
//! shown as it is typed.
//!
//! The specification requires a password with a control character, such as TAB, NUL or U+0085,
//! to be refused, never cleaned. A reader that swallowed such characters would encrypt with a
//! different password from the one that was typed or pasted. So every character is kept as
//! data, except these keys, which keep their usual meaning:
//!
//! - Backspace deletes the last character and Ctrl+U the whole line;
//! - Enter ends the line, and Ctrl+D on an empty line ends the input;
//! - Ctrl+C cancels the tool.
//!
//! A line of words, such as a seed phrase, is no password, so two more keys edit it there: Tab
//! completes the word being typed as far as the words of its list agree, and Ctrl+W deletes the
//! last word.
//!
//! A line that is shown is shown as the person types it, except its control characters: they are
//! kept for the password check to refuse, but never written to the terminal, which would act on
//! them. Below a shown line of words or a password, a hint lists the words of its list that begin
//! with the word being typed (typed_line.rs).
//!
//!
//! secret-protection-core switches the terminal ([`HiddenInput`]): on Unix and on Windows its echo
//! and its own line editing go off, as its read-back confirms before anything is read, and this
//! module edits the line itself, so both behave the same. A terminal's line mode would otherwise
//! act on further keys (Ctrl+S, Ctrl+Q, Ctrl+V, Ctrl+W, Ctrl+R, Ctrl+O, Ctrl+\\, Ctrl+Z) and, on
//! Linux, cut a line after 4095 bytes, although a valid password can take 4096 bytes before
//! normalization (1024 characters that NFKD turns into one byte each). Ctrl+C stays a signal, whose
//! handler puts the terminal back (terminal.rs). `cargo xtask terminal` checks this in a Unix
//! pseudo-terminal and in a Windows pseudo-console.
//!
//! The menu that `mhfe` shows when it starts without arguments reads single keys in the same
//! terminal mode: [`with_keys`].

use std::cell::Cell;
use std::io;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use mhfe::memory::LockedText;
use mhfe::self_check::{ComponentCheck, ComponentOutcome, Tier};
use mhfe::word_hints::WordList;
use mhfe_core::protect::Secret;
use secret_protection_core::{CtrlC, HiddenInput};
use zeroize::Zeroizing;

use crate::exit::Failure;
use crate::raw_io;
use crate::typed_line::{self, Hints, LineScreen};

// For the start menu, around a command that may die with the terminal switched (menu.rs).
pub(crate) use platform::{current as terminal_settings, restore as restore_terminal};

/// Held while a typed line or a secret is drawn, and by the Ctrl+C handler until the tool has
/// ended: nothing of either is drawn after the private screen is left.
static DRAWING: Mutex<()> = Mutex::new(());

/// Held while the terminal is switched for a prompt or list or put back after it, and by every end
/// of the tool from its restore until the tool has ended: a switch either comes before that
/// restore, which then puts it back, or not at all, so that no prompt hides the terminal again
/// after a cancel has restored it.
static SWITCHING: Mutex<()> = Mutex::new(());

thread_local! {
    /// Whether this thread holds [`DRAWING`]: the end of the tool after a panic in a drawing, such
    /// as a write to a terminal that has gone, goes on under that hold instead of waiting for
    /// itself for ever (AUD-052-SEC001).
    static HOLDS_DRAWING: Cell<bool> = const { Cell::new(false) };
    /// Whether this thread holds [`SWITCHING`], as in a panic while it switches the terminal.
    static HOLDS_SWITCHING: Cell<bool> = const { Cell::new(false) };
}

/// The lock of [`DRAWING`], held until it is dropped.
pub(crate) struct Drawing {
    _guard: MutexGuard<'static, ()>,
}

impl Drop for Drawing {
    fn drop(&mut self) {
        HOLDS_DRAWING.with(|holds| holds.set(false));
    }
}

/// The lock of [`DRAWING`]. Taken again on the thread that holds it, it would wait for itself for
/// ever: a test build panics there instead (AUD-053-SEC001).
pub(crate) fn drawing() -> Drawing {
    debug_assert!(
        !HOLDS_DRAWING.with(Cell::get),
        "the drawing lock is taken again on the thread that holds it"
    );
    let guard = DRAWING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    HOLDS_DRAWING.with(|holds| holds.set(true));
    Drawing { _guard: guard }
}

/// The lock of [`DRAWING`] for an end of the tool: none where this thread holds it already, as
/// after a panic in a drawing, which then ends under that hold.
pub(crate) fn drawing_at_end() -> Option<Drawing> {
    if HOLDS_DRAWING.with(Cell::get) {
        None
    } else {
        Some(drawing())
    }
}

/// What a line holds, which decides the keys that edit it and the hints below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    /// Free text, such as a BIP39 passphrase: no hints, and every other key is data.
    Text,
    /// A public answer, such as an address, shown as typed: no hints, and Ctrl+\ and Ctrl+Z end
    /// the tool as Ctrl+C does, as at the terminal's own line.
    Answer,
    /// A password: every other key is data, and where it is shown the words of the EFF list are
    /// hinted, but not a word the list lacks, as a password may hold any text.
    Password,
    /// Words of a list, such as a seed phrase: hinted where shown; Tab completes a word and Ctrl+W
    /// deletes one.
    Words(WordList),
}

impl Content {
    fn hints(self) -> Option<Hints> {
        match self {
            Self::Text | Self::Answer => None,
            Self::Password => Some(Hints {
                list: WordList::Eff,
                says_no_word: false,
            }),
            Self::Words(list) => Some(Hints {
                list,
                says_no_word: true,
            }),
        }
    }

    /// The list that Tab completes from, in a line of words only.
    fn completes_from(self) -> Option<WordList> {
        match self {
            Self::Words(list) => Some(list),
            Self::Text | Self::Answer | Self::Password => None,
        }
    }
}

/// Switches the terminal to reading single keys without its own echo, writes `prompt`, reads one
/// line of `content` as described above, shown as it is typed when `shown` is true, and restores
/// the terminal, also when reading fails. `None` means that the input was closed. The terminal is
/// switched before the prompt appears, so that a key typed or text pasted as soon as the prompt
/// shows is already read as data. Each character comes from secret-protection-core's hidden input
/// into the locked line, one UTF-8 byte at a time, through a buffer that is wiped.
pub(crate) fn read_line(
    prompt: &str,
    shown: bool,
    content: Content,
) -> Result<Option<LockedText>, Failure> {
    read_line_under(&[], prompt, shown, content)
}

/// [`read_line`] with `heading`, a question and its hints, written above the prompt once the
/// terminal is switched, as the prompt is: whoever sees the question can type at once.
pub(crate) fn read_line_under(
    heading: &[String],
    prompt: &str,
    shown: bool,
    content: Content,
) -> Result<Option<LockedText>, Failure> {
    let result = with_hidden_keys(|keys| {
        for line in heading {
            anstream::eprintln!("{line}");
        }
        crate::style::prompt(prompt);
        io::Write::flush(&mut io::stderr())?;
        if !shown {
            return edit_line(keys, None, content);
        }
        let (mut controls, mut text) = (io::stderr(), anstream::stderr());
        // The prompt's cells by the same rule as the characters typed after it.
        let width = typed_line::text_cells(prompt);
        let columns = columns_or_usual();
        let mut screen = LineScreen::new(&mut controls, &mut text, width, columns, content.hints());
        edit_line(keys, Some(&mut screen), content)
    });
    // The terminal did not show the Enter key either.
    anstream::eprintln!();
    result
}

/// A key that the menu acts on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Up,
    Down,
    /// Page Up and Page Down, which a screen that scrolls (scroll.rs) moves by.
    PageUp,
    PageDown,
    Enter,
    /// A digit key from 1 to 9.
    Digit(u8),
    /// ?, which asks for an explanation.
    Help,
    /// Escape alone, q, Ctrl+D or the end of the input. q is an alias: a keyboard layout may have
    /// no q key, where that key types another letter.
    Quit,
    /// Any other key, which the menu ignores.
    Other,
}

/// Switches the terminal to single keys without echo, as for a hidden line, runs `choose` with a
/// function that reads the next key, and restores the terminal, also when `choose` fails.
pub(crate) fn with_keys<T>(
    choose: impl FnOnce(&mut dyn FnMut() -> Result<Key, Failure>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    with_hidden_keys(|keys| choose(&mut || read_key(keys)))
}

/// Opens secret-protection-core's hidden input, runs `body` on its keys and puts the terminal back,
/// also when `body` fails; a terminal that cannot be put back is an error even after a good answer.
fn with_hidden_keys<T>(body: impl FnOnce(&mut Keys) -> Result<T, Failure>) -> Result<T, Failure> {
    let mut keys = Keys::open()?;
    let result = body(&mut keys);
    // Under the switch lock, as the switch was: an end of the tool waits until the terminal is
    // back, and does not end it between secret-protection-core's release of the hidden input and
    // its restore of the settings, which would leave the shell without echo (AUD-053-SEC004).
    let restored = {
        let _switching = switching();
        keys.input.restore()
    };
    let value = result?;
    restored.map_err(|error| terminal_error("restore", &error))?;
    Ok(value)
}

/// For every end after a cancel or a panic: puts back a terminal that a hidden prompt switched, and
/// keeps the drawing lock until `exit` has ended the tool, so that no secret or private screen can
/// be drawn or left in between. secret-protection-core's restore takes no lock and may come from
/// any thread; the reading it cuts short ends here too (Keys).
pub(crate) fn restore_and_exit(exit: fn() -> !) -> ! {
    let _drawing = drawing_at_end();
    // Kept until the end: no prompt switches the terminal after this restore.
    let _switching = switching_at_end();
    secret_protection_core::restore_terminal_on_signal();
    exit()
}

/// The lock of [`SWITCHING`], held until it is dropped. While it is, this thread is known to hold
/// it, so that an end of the tool on this thread, as after a panic in the end's own messages, goes
/// on under that hold instead of waiting for itself for ever (AUD-053-SEC002).
struct Switching {
    _guard: MutexGuard<'static, ()>,
}

impl Drop for Switching {
    fn drop(&mut self) {
        HOLDS_SWITCHING.with(|holds| holds.set(false));
    }
}

/// The lock of [`SWITCHING`].
fn switching() -> Switching {
    // Nothing is left half-done under it: a panic there leaves the terminal as spc left it.
    let guard = SWITCHING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    HOLDS_SWITCHING.with(|holds| holds.set(true));
    Switching { _guard: guard }
}

/// The lock of [`SWITCHING`] for an end of the tool: none where this thread holds it already.
fn switching_at_end() -> Option<Switching> {
    if HOLDS_SWITCHING.with(Cell::get) {
        None
    } else {
        Some(switching())
    }
}

fn terminal_error(action: &str, error: &io::Error) -> Failure {
    Failure::from(io::Error::new(
        error.kind(),
        format!("could not {action} the terminal: {error}"),
    ))
}

/// The refusal when the terminal cannot be switched to hidden input, as when it reads back with its
/// echo or its own line editing still on: a secret typed then would be shown, so none is read.
fn not_hidden(error: &io::Error) -> Failure {
    Failure::internal(format!(
        "The terminal could not hide what is typed ({error}); no secret was read."
    ))
}

/// The identifier of [`HiddenInputCheck`] in a self-check report.
pub(crate) const HIDDEN_INPUT_ID: &str = "hidden-input";

/// The `hidden-input` check of the full self-test: the terminal on standard input is switched as
/// for a hidden prompt, read back and restored. Every prompt for a secret reads the switch back as
/// well and refuses to read when the echo stays on.
pub(crate) struct HiddenInputCheck;

impl ComponentCheck for HiddenInputCheck {
    fn id(&self) -> &'static str {
        HIDDEN_INPUT_ID
    }

    fn label(&self) -> &'static str {
        "Hidden input"
    }

    /// Only on request: the check at start never touches the terminal, so that nothing typed
    /// ahead is changed before the first prompt.
    fn runs_at(&self, tier: Tier) -> bool {
        tier == Tier::Full
    }

    fn run(&mut self, _: Tier) -> ComponentOutcome {
        if !raw_io::input_is_terminal() {
            return ComponentOutcome::NotAvailable("no terminal".to_owned());
        }
        match with_hidden_keys(|_| Ok(())) {
            Ok(()) => ComponentOutcome::Passed,
            Err(_) => ComponentOutcome::Failed("the terminal did not turn its echo off".to_owned()),
        }
    }
}

/// The keys that edit a hidden line; every other byte is kept.
mod keys {
    pub(super) const BACKSPACE: u8 = 0x08;
    pub(super) const DELETE: u8 = 0x7f;
    pub(super) const CTRL_U: u8 = 0x15;
    /// In a line of words only: elsewhere it is data.
    pub(super) const CTRL_W: u8 = 0x17;
    /// In a line of words only: elsewhere it is data.
    pub(super) const TAB: u8 = b'\t';
    pub(super) const CTRL_D: u8 = 0x04;
    /// Normally the terminal turns Ctrl+C into a signal; should the byte arrive, it quits too.
    pub(super) const CTRL_C: u8 = 0x03;
    /// Ctrl+\ and Ctrl+Z, data in a secret and the end of the tool in a public answer.
    pub(super) const CTRL_BACKSLASH: u8 = 0x1c;
    pub(super) const CTRL_Z: u8 = 0x1a;
    pub(super) const ESCAPE: u8 = 0x1b;
}

/// The width of the terminal now; when it cannot be read, the usual 80 columns.
pub(crate) fn columns_or_usual() -> usize {
    columns().unwrap_or(80).max(1)
}

/// The width of the terminal on standard error, in columns, or `None` when it cannot be read.
pub(crate) fn columns() -> Option<usize> {
    platform::size()
        .map(|(columns, _)| columns)
        .filter(|&columns| columns > 0)
}

/// The height of the terminal on standard error, in rows, or `None` when it cannot be read. A
/// terminal may report its width and not its height, which then reads as 0.
pub(crate) fn rows() -> Option<usize> {
    platform::size()
        .map(|(_, rows)| rows)
        .filter(|&rows| rows > 0)
}

/// Whether the terminal on standard error carries out control sequences such as the switch to the
/// alternate screen; on Windows the console is asked to do so first.
pub(crate) fn control_sequences() -> bool {
    platform::control_sequences()
}

/// How long a lone Escape waits for the rest of an escape sequence. A terminal sends an arrow
/// key's sequence at once, so an Escape that nothing follows within this time is the Escape key;
/// MnemoCode waits as long (ESCAPE_DELAY_MS in its src/cli/terminal-input.ts).
const ESCAPE_DELAY: Duration = Duration::from_millis(100);

/// Where keys come from: their bytes, and whether more bytes follow at once, which tells the
/// Escape key from the start of an escape sequence.
trait KeySource {
    /// One byte, or `None` at the end of the input.
    fn next_byte(&mut self) -> Result<Option<u8>, Failure>;
    /// Whether another byte is there or arrives within `delay`.
    fn more_within(&mut self, delay: Duration) -> Result<bool, Failure>;
}

/// The keys typed at the terminal through secret-protection-core's hidden input, which takes one
/// character at a time: what follows may be typed-ahead text, which stays in the system's queue, so
/// that no copy of it lies here, and the restore discards it when an answer or a choice ends, so
/// that a key pressed once too often does not end up in the next answer, such as a password. Each
/// character is given out one UTF-8 byte at a time, from a buffer that is wiped.
struct Keys {
    input: HiddenInput,
    character: Zeroizing<[u8; 4]>,
    /// The bytes of `character` still to give out: from `next` to `end`.
    next: usize,
    end: usize,
}

impl Keys {
    /// Switches the terminal; Ctrl+C stays a signal, whose handler ends the tool (terminal.rs).
    fn open() -> Result<Self, Failure> {
        let switching = switching();
        let opened = HiddenInput::open(CtrlC::Signal);
        drop(switching);
        let input = opened.map_err(|error| not_hidden(&error))?;
        Ok(Self {
            input,
            character: Zeroizing::new([0; 4]),
            next: 0,
            end: 0,
        })
    }

    /// A reading cut short by a signal: the stop handler has put the terminal back or is about to,
    /// and ends the tool; this thread takes part in that end (terminal.rs).
    fn interrupted() -> ! {
        crate::terminal::exit_cancelled()
    }
}

impl io::Read for Keys {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(first) = buffer.first_mut() else {
            return Ok(0);
        };
        if self.next == self.end {
            let character = match self.input.next_char() {
                Ok(Some(character)) => character,
                Ok(None) => return Ok(0),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => Self::interrupted(),
                // Bytes that are not UTF-8: the answer is refused and asked again.
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    return Err(io::Error::new(error.kind(), "not valid UTF-8 text"))
                }
                Err(error) => return Err(error),
            };
            self.end = character.encode_utf8(&mut self.character[..]).len();
            self.next = 0;
        }
        *first = self.character[self.next];
        self.next += 1;
        Ok(1)
    }
}

impl KeySource for Keys {
    fn next_byte(&mut self) -> Result<Option<u8>, Failure> {
        let mut byte = Zeroizing::new([0u8; 1]);
        Ok((io::Read::read(self, &mut byte[..])? == 1).then_some(byte[0]))
    }

    /// The rest of a character waits here; otherwise the terminal is asked.
    fn more_within(&mut self, delay: Duration) -> Result<bool, Failure> {
        if self.next < self.end {
            return Ok(true);
        }
        match self.input.key_within(delay) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Self::interrupted(),
            waiting => waiting.map_err(|error| terminal_error("wait for a key from", &error)),
        }
    }
}

/// Reads one key from raw terminal bytes. The arrow keys send the VT escape sequences ESC [ A and
/// ESC [ B, or ESC O A and ESC O B in a terminal's application mode, and Page Up and Page Down
/// ESC [ 5 ~ and ESC [ 6 ~. Every other escape sequence is read to its end and ignored, so that no
/// byte of it, such as the 5 of Ctrl+Up (ESC [ 1 ; 5 A), is taken for a key of its own. An ESC
/// that nothing follows at once is the Escape key.
fn read_key(keys: &mut impl KeySource) -> Result<Key, Failure> {
    use keys::{CTRL_C, CTRL_D, ESCAPE};

    let Some(byte) = keys.next_byte()? else {
        return Ok(Key::Quit);
    };
    let key = match byte {
        b'\r' | b'\n' => Key::Enter,
        b'1'..=b'9' => Key::Digit(byte - b'0'),
        b'?' => Key::Help,
        b'q' | b'Q' | CTRL_D | CTRL_C => Key::Quit,
        ESCAPE if !keys.more_within(ESCAPE_DELAY)? => Key::Quit,
        ESCAPE => match keys.next_byte()? {
            Some(b'[') => read_control_sequence(keys)?,
            Some(b'O') => arrow(keys.next_byte()?),
            _ => Key::Other,
        },
        _ => Key::Other,
    };
    Ok(key)
}

/// The rest of a control sequence after ESC [: parameter and intermediate bytes, then one final
/// byte from @ to ~ (ECMA-48). Only an arrow key without parameters counts, and Page Up and Page
/// Down, whose one parameter is 5 or 6 before ~.
fn read_control_sequence(keys: &mut impl KeySource) -> Result<Key, Failure> {
    const FINAL_BYTES: std::ops::RangeInclusive<u8> = 0x40..=0x7e;
    // The first parameter byte and whether more followed it.
    let mut first: Option<u8> = None;
    let mut more = false;
    loop {
        match keys.next_byte()? {
            None => return Ok(Key::Quit),
            Some(byte) if FINAL_BYTES.contains(&byte) => {
                return Ok(match (first, more, byte) {
                    (None, _, _) => arrow(Some(byte)),
                    (Some(b'5'), false, b'~') => Key::PageUp,
                    (Some(b'6'), false, b'~') => Key::PageDown,
                    _ => Key::Other,
                })
            }
            Some(byte) if first.is_none() => first = Some(byte),
            Some(_) => more = true,
        }
    }
}

fn arrow(final_byte: Option<u8>) -> Key {
    match final_byte {
        Some(b'A') => Key::Up,
        Some(b'B') => Key::Down,
        _ => Key::Other,
    }
}

/// Edits a line of `content` from raw terminal bytes: Backspace or Delete removes the last
/// character, Ctrl+U the whole line, Enter (CR or LF) ends it, and Ctrl+D on an empty line or the
/// end of the input gives `None`; in a line of words, Tab completes the last word and Ctrl+W
/// deletes it. Every other byte is kept. The buffer is reserved at its largest size and never
/// grows, so it leaves no unwiped copy; a longer line is refused. On `screen`, every complete
/// character that is not a control character is shown as it arrives, the editing keys take off
/// what they remove, and the hint follows each change. The line keeps the lock of its buffer, and
/// a line that ends in any other way, refused or closed, is wiped before its pages are unlocked
/// (AUD-010).
fn edit_line(
    reader: &mut impl io::Read,
    screen: Option<&mut LineScreen>,
    content: Content,
) -> Result<Option<LockedText>, Failure> {
    // Locked before anything is typed into it: the line may be a password or a phrase.
    let mut line = Secret::with_capacity(crate::terminal::LINE_CAPACITY);
    let closed = LineEditor::new(screen, content, &mut line).edit(reader)?;
    crate::terminal::note_unlocked(line.is_locked());
    if closed {
        return Ok(None);
    }
    // In the same buffer, under the same lock.
    LockedText::from_secret(line).map(Some).ok_or_else(not_utf8)
}

/// The refusal of an answer that is not UTF-8 text, which is asked again.
fn not_utf8() -> Failure {
    Failure::invalid_input("The answer is not valid UTF-8 text.")
}

/// The editing of [`edit_line`], into `line`, whose capacity it never exceeds.
struct LineEditor<'e, 's> {
    screen: Option<&'e mut LineScreen<'s>>,
    content: Content,
    line: &'e mut Secret,
    /// Every character of the line as it was taken: its bytes, so that a removal takes off exactly
    /// those, also of bytes that are not UTF-8, and whether it was shown, as only those are taken
    /// off the screen.
    entries: Zeroizing<Vec<Entry>>,
    /// Where the character still arriving begins: a UTF-8 character comes one byte at a time.
    complete: usize,
}

impl<'e, 's> LineEditor<'e, 's> {
    fn new(screen: Option<&'e mut LineScreen<'s>>, content: Content, line: &'e mut Secret) -> Self {
        Self {
            screen,
            content,
            line,
            entries: Zeroizing::new(Vec::with_capacity(crate::terminal::LINE_CAPACITY)),
            complete: 0,
        }
    }

    /// Edits until the line ends; returns whether the person closed the input instead.
    fn edit(&mut self, reader: &mut impl io::Read) -> Result<bool, Failure> {
        use keys::{BACKSPACE, CTRL_BACKSLASH, CTRL_D, CTRL_U, CTRL_W, CTRL_Z, DELETE, TAB};

        let mut byte = Zeroizing::new([0u8; 1]);
        loop {
            match reader.read(&mut byte[..]) {
                Ok(0) if self.line.as_bytes().is_empty() => return Ok(true),
                Ok(0) => return self.end(),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    return Err(not_utf8());
                }
                Err(error) => return Err(error.into()),
            }
            if matches!(byte[0], CTRL_BACKSLASH | CTRL_Z) && self.content == Content::Answer {
                crate::terminal::exit_cancelled();
            }
            let words = self.content.completes_from();
            match (byte[0], words) {
                (b'\r' | b'\n', _) => return self.end(),
                // The first bytes of a character that has not arrived whole go without a trace.
                (BACKSPACE | DELETE, _) if self.complete < self.line.as_bytes().len() => {
                    self.line.truncate(self.complete)
                }
                (BACKSPACE | DELETE, _) => self.remove(1)?,
                (CTRL_U, _) => self.remove(self.entries.len())?,
                (CTRL_W, Some(_)) => self.remove(self.last_word())?,
                (TAB, Some(list)) => self.complete_word(list)?,
                (CTRL_D, _) if self.line.as_bytes().is_empty() => return Ok(true),
                // Longer than any answer, as a paste can be: the rest of the line is read and
                // dropped up to its Enter, so that it does not become the next answer.
                (_, _) if self.line.as_bytes().len() == crate::terminal::LINE_CAPACITY => {
                    drop_rest_of_line(reader);
                    return Err(too_long());
                }
                (other, _) => self.push(other)?,
            }
        }
    }

    /// Ends the line, and the hint below it goes. Returns that the input was not closed.
    fn end(&mut self) -> Result<bool, Failure> {
        if let Some(screen) = self.screen.as_mut() {
            screen.finish()?;
        }
        Ok(false)
    }

    /// Adds a byte of a character. A complete character is shown unless it is a control
    /// character, and the hint follows.
    fn push(&mut self, byte: u8) -> Result<(), Failure> {
        if self.line.push(&[byte]).is_err() {
            return Err(too_long());
        }
        match std::str::from_utf8(&self.line.as_bytes()[self.complete..]) {
            Ok(character) => {
                let shown = !character.chars().any(not_shown);
                if let (true, Some(screen)) = (shown, self.screen.as_mut()) {
                    screen.add(character)?;
                }
                self.take(shown);
                self.show_hint()?;
            }
            // The rest of the character is still to come.
            Err(error) if error.error_len().is_none() => {}
            // Not UTF-8: kept, so that the whole answer is refused, and not shown.
            Err(_) => self.take(false),
        }
        Ok(())
    }

    /// Records the bytes since the last whole character as one character, `shown` or not.
    fn take(&mut self, shown: bool) {
        // A character has at most four bytes, and an invalid sequence is taken at its first
        // invalid byte, so the count fits.
        let bytes = (self.line.as_bytes().len() - self.complete) as u8;
        self.entries.push(Entry { bytes, shown });
        self.complete = self.line.as_bytes().len();
    }

    /// Removes the last `characters` whole characters, and from the screen those it showed. A
    /// combining mark taken off changes the cell of the character before it, which a terminal
    /// does not redraw by itself, so that cell is drawn again (AUD-018).
    fn remove(&mut self, characters: usize) -> Result<(), Failure> {
        // The first bytes of a character that has not arrived whole go first, without a trace.
        self.line.truncate(self.complete);
        let mut taken_off = 0;
        let mut mark_taken_off = false;
        for _ in 0..characters.min(self.entries.len()) {
            let Some(entry) = self.entries.pop() else {
                break;
            };
            let start = self.line.as_bytes().len() - usize::from(entry.bytes);
            if entry.shown {
                taken_off += 1;
                mark_taken_off |= std::str::from_utf8(&self.line.as_bytes()[start..])
                    .is_ok_and(|character| typed_line::text_cells(character) == 0);
            }
            self.line.truncate(start);
        }
        self.complete = self.line.as_bytes().len();
        if let (Some(screen), true) = (self.screen.as_mut(), taken_off > 0) {
            if mark_taken_off {
                let line = self.line.as_bytes();
                let cell = last_cell(line, &self.entries);
                screen.remove(taken_off + cell.len())?;
                for &(start, end) in cell.iter().rev() {
                    if let Ok(character) = std::str::from_utf8(&line[start..end]) {
                        screen.add(character)?;
                    }
                }
            } else {
                screen.remove(taken_off)?;
            }
        }
        self.show_hint()
    }

    /// How many characters Ctrl+W deletes: the spaces at the end and the word before them.
    fn last_word(&self) -> usize {
        let Ok(text) = std::str::from_utf8(&self.line.as_bytes()[..self.complete]) else {
            return 0;
        };
        let without_spaces = text.trim_end();
        let word = without_spaces
            .rsplit(char::is_whitespace)
            .next()
            .unwrap_or_default();
        text[without_spaces.len() - word.len()..].chars().count()
    }

    /// Adds what Tab completes of the last word from `list`, and a space once the word is whole.
    fn complete_word(&mut self, list: WordList) -> Result<(), Failure> {
        if self.complete < self.line.as_bytes().len() {
            return Ok(());
        }
        let Ok(text) = std::str::from_utf8(&self.line.as_bytes()[..self.complete]) else {
            return Ok(());
        };
        let completion = list.completion(text);
        let space: &[u8] = if completion.word_ends { b" " } else { b"" };
        for &byte in completion.letters.as_bytes().iter().chain(space) {
            self.push(byte)?;
        }
        Ok(())
    }

    fn show_hint(&mut self) -> Result<(), Failure> {
        if let Some(screen) = self.screen.as_mut() {
            // A line that is not UTF-8 gets no hint.
            let text =
                std::str::from_utf8(&self.line.as_bytes()[..self.complete]).unwrap_or_default();
            screen.hint(text)?;
        }
        Ok(())
    }
}

/// The refusal of a line longer than any answer.
fn too_long() -> Failure {
    crate::terminal::answer_too_long(crate::terminal::LINE_CAPACITY)
}

/// Reads and drops what `reader` holds of the line being typed, up to and with its Enter.
fn drop_rest_of_line(reader: &mut impl io::Read) {
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut byte[..]) {
            Ok(1) if !matches!(byte[0], b'\r' | b'\n') => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            _ => return,
        }
    }
}

/// One character of a line as the editor took it. The lengths tell those of a password's
/// characters, so the editor's list of them is wiped as the line is.
#[derive(Clone, Copy, Default)]
struct Entry {
    /// Its bytes in the line: one to four, or the invalid bytes taken together.
    bytes: u8,
    /// Whether it is on the screen.
    shown: bool,
}

impl zeroize::DefaultIsZeroes for Entry {}

/// The byte ranges of the shown characters that make up the last cell of `line`, the last first:
/// its combining marks and the character they combine with.
fn last_cell(line: &[u8], entries: &[Entry]) -> Vec<(usize, usize)> {
    let mut cell = Vec::new();
    let mut end = line.len();
    for entry in entries.iter().rev() {
        let start = end - usize::from(entry.bytes);
        if entry.shown {
            cell.push((start, end));
            let takes_a_cell = std::str::from_utf8(&line[start..end])
                .is_ok_and(|character| typed_line::text_cells(character) > 0);
            if takes_a_cell {
                break;
            }
        }
        end = start;
    }
    cell
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "reading and setting the terminal's settings and size needs the operating system's \
              terminal calls, which Rust offers only through unsafe foreign functions"
)]
mod platform {
    use std::io;
    use std::mem::MaybeUninit;

    use super::terminal_error;
    use crate::exit::Failure;

    pub(crate) type Settings = libc::termios;

    /// The settings of the terminal on standard input, which the start menu keeps around a
    /// command that may end with the terminal switched.
    pub(crate) fn current() -> Result<Settings, Failure> {
        current_on(libc::STDIN_FILENO)
    }

    /// The settings of the terminal on `descriptor`.
    pub(super) fn current_on(descriptor: libc::c_int) -> Result<Settings, Failure> {
        let mut settings = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr fills the whole structure when it returns 0.
        if unsafe { libc::tcgetattr(descriptor, settings.as_mut_ptr()) } != 0 {
            return Err(terminal_error(
                "read the settings of",
                &io::Error::last_os_error(),
            ));
        }
        // SAFETY: initialised by the successful tcgetattr above.
        Ok(unsafe { settings.assume_init() })
    }

    /// A Unix terminal carries out control sequences as they come.
    pub(super) fn control_sequences() -> bool {
        true
    }

    /// The columns and rows of the terminal on standard error, 0 for one it does not report.
    pub(super) fn size() -> Option<(usize, usize)> {
        let mut size = MaybeUninit::<libc::winsize>::zeroed();
        // SAFETY: TIOCGWINSZ fills the winsize when it returns 0; it was zeroed before.
        let read = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) };
        // SAFETY: all zero bytes are a valid winsize, and a successful call filled it.
        let size = unsafe { size.assume_init() };
        (read == 0).then_some((usize::from(size.ws_col), usize::from(size.ws_row)))
    }

    /// Puts back `original` after a command of the start menu that ended without doing so, and
    /// discards what was typed and not read: the rest of a paste must not reach the next answer or,
    /// once the tool ends, the shell. A key that arrives after the input is dropped goes to the
    /// next reader (see [`restore_on`]).
    pub(crate) fn restore(original: &Settings) {
        restore_on(libc::STDIN_FILENO, original);
    }

    /// [`restore`] for the terminal on `descriptor`, as secret-protection-core restores its own:
    /// the input waiting is dropped, then the settings are set at once, each again when a signal
    /// cut it short. TCSAFLUSH would do both, but it first waits until all output is sent, which a
    /// terminal whose output is stopped never does, and Ctrl+C would wait with it
    /// (AUD-051-SEC002). A key typed between the two calls goes to the next reader. A failure
    /// cannot be reported usefully here; the shell restores the terminal when the tool ends.
    pub(super) fn restore_on(descriptor: libc::c_int, original: &Settings) {
        loop {
            // SAFETY: tcflush takes a descriptor and a constant, and touches no memory of this
            // process.
            let flushed = unsafe { libc::tcflush(descriptor, libc::TCIFLUSH) };
            if flushed == 0 || !interrupted() {
                break;
            }
        }
        loop {
            // SAFETY: the settings read from this terminal before, which live for the call.
            let set = unsafe { libc::tcsetattr(descriptor, libc::TCSANOW, original) };
            if set == 0 || !interrupted() {
                break;
            }
        }
    }

    /// Whether the call that just failed was cut short by a signal.
    fn interrupted() -> bool {
        io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
    }
}
#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "reading and setting the console's modes and size needs the operating system's \
              console calls, which Rust offers only through unsafe foreign functions"
)]
mod platform {
    use std::io;

    use windows_sys::Win32::System::Console::{
        FlushConsoleInputBuffer, GetConsoleMode, GetConsoleScreenBufferInfo, GetStdHandle,
        SetConsoleMode, CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
    };

    use super::terminal_error;
    use crate::exit::Failure;

    pub(crate) type Settings = CONSOLE_MODE;

    /// The mode of the console's input, which the start menu keeps around a command that may end
    /// with the console switched.
    pub(crate) fn current() -> Result<Settings, Failure> {
        let mut mode: CONSOLE_MODE = 0;
        // SAFETY: a plain console call on the standard input handle.
        if unsafe { GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mut mode) } == 0 {
            return Err(terminal_error(
                "read the settings of",
                &io::Error::last_os_error(),
            ));
        }
        Ok(mode)
    }

    /// Asks the console to carry out the VT control sequences written to standard error, such as
    /// switching to the alternate screen and the menu's cursor moves; whether it agreed. The mode
    /// stays on, as for any program that writes colours.
    pub(super) fn control_sequences() -> bool {
        // SAFETY: plain console calls on the standard error handle.
        unsafe {
            let output = GetStdHandle(STD_ERROR_HANDLE);
            let mut mode: CONSOLE_MODE = 0;
            GetConsoleMode(output, &mut mode) != 0
                && SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
        }
    }

    /// The columns and rows of the console window that standard error writes to, 0 for a side
    /// it gives no size.
    pub(super) fn size() -> Option<(usize, usize)> {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: a plain console call that fills `info`.
        let read = unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_ERROR_HANDLE), &mut info) };
        let side = |from: i16, to: i16| usize::try_from(i32::from(to) - i32::from(from) + 1);
        (read != 0).then(|| {
            (
                side(info.srWindow.Left, info.srWindow.Right).unwrap_or(0),
                side(info.srWindow.Top, info.srWindow.Bottom).unwrap_or(0),
            )
        })
    }

    /// Restores `original` and discards what was typed and not read, as on Unix.
    pub(crate) fn restore(original: &Settings) {
        // SAFETY: the mode read from this console before, and plain console calls.
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            SetConsoleMode(input, *original);
            FlushConsoleInputBuffer(input);
        }
    }
}

/// Whether a typed character stays off the screen: a control character, which a terminal would
/// carry out, and an invisible formatting character, such as U+202E, which turns the text after it
/// around (bidirectional controls, zero-width characters, the byte order mark, the soft hyphen,
/// the Mongolian vowel separator, the interlinear annotation marks and the tag characters).
pub(crate) fn not_shown(character: char) -> bool {
    character.is_control()
        || matches!(u32::from(character),
            0x00AD | 0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064
                | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB | 0xE0001 | 0xE0020..=0xE007F)
}

#[cfg(test)]
#[allow(
    unsafe_code,
    reason = "the tests set up terminals through the same calls"
)]
mod tests {
    use super::*;

    /// Control and invisible formatting characters stay off the screen; letters of any script and
    /// a wide character are shown.
    #[test]
    fn invisible_characters_are_not_shown() {
        for hidden in [
            '\u{1b}',
            '\u{7f}',
            '\u{9b}',
            '\u{202E}',
            '\u{200B}',
            '\u{2066}',
            '\u{FEFF}',
            '\u{AD}',
            '\u{FFF9}',
            '\u{E0041}',
        ] {
            assert!(not_shown(hidden), "{:x}", u32::from(hidden));
        }
        for shown in ['a', '\u{e9}', '\u{416}', '\u{754C}', ' '] {
            assert!(!not_shown(shown));
        }
    }

    /// A pseudo-terminal, both ends, closed when dropped.
    #[cfg(unix)]
    struct Pty {
        leader: libc::c_int,
        follower: libc::c_int,
    }

    #[cfg(unix)]
    impl Pty {
        fn open() -> Self {
            let (mut leader, mut follower) = (0, 0);
            // SAFETY: openpty fills the two descriptors; the name and settings are not asked for.
            // Null pointers of the mutable kind, which macOS's declaration takes and Linux's
            // accepts as well.
            let opened = unsafe {
                libc::openpty(
                    &mut leader,
                    &mut follower,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            assert_eq!(opened, 0, "no pseudo-terminal");
            Self { leader, follower }
        }
    }

    #[cfg(unix)]
    impl Drop for Pty {
        fn drop(&mut self) {
            // SAFETY: both were opened by openpty and are closed once.
            unsafe {
                libc::close(self.leader);
                libc::close(self.follower);
            }
        }
    }

    /// Makes [`secrets_are_read_past_the_standard_library_buffer`] the child that reads, and says
    /// from what.
    #[cfg(unix)]
    const CHILD: &str = "MHFE_TEST_READ_ONE_ANSWER";

    /// RUST-13: a secret is read from standard input past the standard library's buffer, which
    /// would read ahead of it and keep what follows, such as the rest of a paste or a script's next
    /// answer, for as long as the tool runs. A child process of this test reads as the tool does: a
    /// password and then a key typed at a terminal, or a script's line; what follows must still
    /// wait unread on the terminal or the pipe. At the terminal it is then discarded when the
    /// terminal is restored, so that it never reaches the shell.
    #[cfg(unix)]
    #[test]
    fn secrets_are_read_past_the_standard_library_buffer() {
        use std::io::{Read, Write};
        use std::os::fd::BorrowedFd;
        use std::process::Stdio;

        if let Ok(case) = std::env::var(CHILD) {
            if case == "terminal" {
                // As read_line reads a hidden line and a list a key; then, before the terminal is
                // restored, the rest must still wait on standard input.
                let waiting = with_hidden_keys(|keys| {
                    // The keys waiting when the input opens are dropped: the test types only now.
                    io::stderr().write_all(READY)?;
                    let answer = edit_line(keys, None, Content::Password)?;
                    assert_eq!(answer.unwrap().to_string(), "secret");
                    assert_eq!(read_key(keys)?, Key::Enter);
                    keys.more_within(Duration::ZERO)
                });
                assert!(waiting.unwrap(), "what follows the answer was read ahead");
            } else {
                let answer = crate::terminal::Input::new(true).secret("Password");
                assert_eq!(answer.unwrap().to_string(), "first secret");
            }
            return;
        }
        let pty = Pty::open();
        // Without echo, which nobody here reads: a restore waits for the terminal's output to be
        // read on macOS.
        let mut quiet = platform::current_on(pty.follower).unwrap();
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
        // SAFETY: a valid termios for this terminal.
        let set = unsafe { libc::tcsetattr(pty.follower, libc::TCSANOW, &quiet) };
        assert_eq!(set, 0);
        // SAFETY: the follower stays open while it is borrowed.
        let follower = unsafe { BorrowedFd::borrow_raw(pty.follower) };
        let mut child = child_of("terminal", follower.try_clone_to_owned().unwrap().into());
        let mut ready = [0u8; READY.len()];
        child.stderr.take().unwrap().read_exact(&mut ready).unwrap();
        assert_eq!(&ready, READY);
        let typed = b"secret\r\rnext";
        // SAFETY: the bytes are valid for reads of their length.
        let written = unsafe { libc::write(pty.leader, typed.as_ptr().cast(), typed.len()) };
        assert_eq!(usize::try_from(written).unwrap(), typed.len());
        passed("terminal", child);
        assert_eq!(
            left_on_terminal(pty.follower),
            b"",
            "the rest reached the shell"
        );

        let (mut pipe, mut lines) = io::pipe().unwrap();
        lines.write_all(b"first secret\nsecond\n").unwrap();
        drop(lines);
        read_one_answer_in_a_child("script", Stdio::from(pipe.try_clone().unwrap()));
        let mut left = Vec::new();
        pipe.read_to_end(&mut left).unwrap();
        assert_eq!(left, b"second\n");
    }

    /// What the child of the terminal case writes to standard error once its input is open.
    #[cfg(unix)]
    const READY: &[u8] = b"input open\n";

    /// Runs [`secrets_are_read_past_the_standard_library_buffer`] in a child process that reads one
    /// answer of `case` from `input`.
    #[cfg(unix)]
    fn read_one_answer_in_a_child(case: &str, input: std::process::Stdio) {
        passed(case, child_of(case, input));
    }

    /// Starts the child that reads one answer of `case` from `input`.
    #[cfg(unix)]
    fn child_of(case: &str, input: std::process::Stdio) -> std::process::Child {
        let name = "hidden_input::tests::secrets_are_read_past_the_standard_library_buffer";
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, case)
            .stdin(input)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Waits for `child`, which must pass its one test.
    #[cfg(unix)]
    fn passed(case: &str, child: std::process::Child) {
        let child = child.wait_with_output().unwrap();
        let report = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{case}: {report}");
        assert!(report.contains("1 passed"), "{case}: {report}");
    }

    /// What waits unread on the terminal of `follower`, taken without waiting.
    #[cfg(unix)]
    fn left_on_terminal(follower: libc::c_int) -> Vec<u8> {
        let mut settings = platform::current_on(follower).unwrap();
        settings.c_lflag &= !libc::ICANON;
        settings.c_cc[libc::VMIN] = 0;
        settings.c_cc[libc::VTIME] = 0;
        // SAFETY: a valid termios for this terminal.
        let set = unsafe { libc::tcsetattr(follower, libc::TCSANOW, &settings) };
        assert_eq!(set, 0);
        let mut left = [0u8; 64];
        // SAFETY: room for the bytes asked for.
        let read = unsafe { libc::read(follower, left.as_mut_ptr().cast(), left.len()) };
        left[..usize::try_from(read).unwrap()].to_vec()
    }

    /// An end of the tool on the thread that holds a lock, `lock`, gets none from `at_end` and goes
    /// on; another thread waits for the lock as ever.
    fn an_end_on_the_holding_thread_goes_on<T: 'static>(
        lock: fn() -> T,
        at_end: fn() -> Option<T>,
    ) {
        let held = lock();
        assert!(at_end().is_none());
        let other = std::thread::spawn(move || at_end().is_some());
        std::thread::sleep(Duration::from_millis(200));
        assert!(!other.is_finished(), "another thread did not wait");
        drop(held);
        assert!(other.join().unwrap());
        assert!(at_end().is_some());
    }

    /// The end of the tool after a panic in a drawing does not wait for the lock its own thread
    /// holds (AUD-052-SEC001).
    #[test]
    fn an_end_on_the_drawing_thread_does_not_wait_for_its_own_lock() {
        an_end_on_the_holding_thread_goes_on(drawing, drawing_at_end);
    }

    /// An end of the tool on the thread that holds the switch, as after a panic in the summary of a
    /// cancel, does not wait for its own lock (AUD-053-SEC002).
    #[test]
    fn an_end_on_the_switching_thread_does_not_wait_for_its_own_lock() {
        an_end_on_the_holding_thread_goes_on(switching, switching_at_end);
    }

    /// A prompt that switches the terminal waits while an end of the tool holds the switch, as it
    /// does from its restore until the tool has ended, so that no prompt hides the terminal again
    /// after a cancel has put it back.
    #[test]
    fn a_switch_waits_for_an_end_that_has_restored_the_terminal() {
        let held = switching();
        let opening = std::thread::spawn(|| Keys::open().is_ok());
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !opening.is_finished(),
            "the terminal was switched after the restore"
        );
        drop(held);
        // Without a terminal under the tests the switch is refused, once it may run.
        opening.join().unwrap();
    }

    /// A restore drops what was typed and not read and sets the settings at once, without waiting
    /// for output that nobody reads, as TCSAFLUSH waits on macOS: Ctrl+C would wait with it
    /// (AUD-051-SEC002).
    #[cfg(unix)]
    #[test]
    fn a_restore_does_not_wait_for_output_nobody_reads() {
        let pty = Pty::open();
        let original = platform::current_on(pty.follower).unwrap();
        let mut hidden = original;
        hidden.c_lflag &= !(libc::ECHO | libc::ICANON | libc::IEXTEN);
        // SAFETY: a valid termios for this terminal.
        let set = unsafe { libc::tcsetattr(pty.follower, libc::TCSANOW, &hidden) };
        assert_eq!(set, 0);
        for (descriptor, bytes) in [
            (pty.follower, &[b'x'; 64][..]),
            (pty.leader, b"rest of a paste"),
        ] {
            // SAFETY: the bytes are valid for reads of their length.
            let written = unsafe { libc::write(descriptor, bytes.as_ptr().cast(), bytes.len()) };
            assert_eq!(usize::try_from(written).unwrap(), bytes.len());
        }
        let follower = pty.follower;
        let (restored, restores) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            platform::restore_on(follower, &original);
            let _ = restored.send(());
        });
        let waited = restores.recv_timeout(Duration::from_secs(10)).is_err();
        assert!(!waited, "the restore waited for the output");
        // PENDIN is the terminal's own state, which macOS sets when line editing comes back on.
        let settings =
            |settings: &platform::Settings| (settings.c_lflag & !libc::PENDIN, settings.c_iflag);
        let now = platform::current_on(pty.follower).unwrap();
        assert_eq!(settings(&now), settings(&original));
        assert_eq!(left_on_terminal(pty.follower), b"", "the typed rest stayed");
    }

    #[test]
    fn hidden_input_refuses_when_the_terminal_stays_as_it_was() {
        let refusal = not_hidden(&io::Error::other("echo on"));
        assert_eq!(refusal.exit_code, crate::exit::INTERNAL_ERROR);
        assert_eq!(
            refusal.message,
            "The terminal could not hide what is typed (echo on); no secret was read."
        );
    }

    /// The check of the terminal belongs to the full self-test only, and without a terminal on
    /// standard input, as under `cargo test`, it says so instead of failing.
    #[test]
    fn the_hidden_input_check_runs_on_request_only() {
        let mut check = HiddenInputCheck;
        assert!(!check.runs_at(Tier::Startup));
        assert!(check.runs_at(Tier::Full));
        if !raw_io::input_is_terminal() {
            assert_eq!(check.run(Tier::Full).name(), "notAvailable");
        }
    }

    fn edited(bytes: &[u8]) -> Option<String> {
        edited_as(bytes, Content::Password)
    }

    fn edited_as(bytes: &[u8], content: Content) -> Option<String> {
        edit_line(&mut io::Cursor::new(bytes.to_vec()), None, content)
            .unwrap()
            .map(|line| line.to_string())
    }

    #[test]
    fn control_characters_other_than_the_editing_keys_are_kept() {
        for key in [b'\t', 0x00, 0x11, 0x13, 0x16, 0x17, 0x1a, 0x1c, 0x1b] {
            assert_eq!(
                edited(&[b'a', key, b'b', b'\r']).unwrap().as_bytes(),
                [b'a', key, b'b']
            );
        }
        // Ctrl+D inside a line is kept too; the password check refuses it.
        assert_eq!(edited(b"a\x04b\n").unwrap(), "a\u{4}b");
        // Tab and Ctrl+W are data in a password and in free text as well.
        assert_eq!(
            edited_as(b"ab\t\x17\r", Content::Text).unwrap(),
            "ab\t\u{17}"
        );
    }

    /// The line of `content` read and what the screen showed of it, after a prompt 2 columns wide
    /// on a terminal 80 wide, hints left out.
    fn echoed(bytes: &[u8], content: Content) -> (String, String) {
        let mut controls = Vec::new();
        let mut text = Vec::new();
        let mut screen = LineScreen::new(&mut controls, &mut text, 2, 80, None);
        let line = edit_line(
            &mut io::Cursor::new(bytes.to_vec()),
            Some(&mut screen),
            content,
        )
        .unwrap()
        .unwrap();
        (line.to_string(), String::from_utf8(controls).unwrap())
    }

    #[test]
    fn a_shown_line_shows_what_is_typed_but_no_control_character() {
        assert_eq!(
            echoed(b"ab\r", Content::Password),
            ("ab".into(), "ab".into())
        );
        // Backspace takes a whole character off the screen: back to column 4, and clear from there.
        let (line, screen) = echoed("a\u{448}\x7fb\r".as_bytes(), Content::Password);
        assert_eq!(line, "ab");
        assert_eq!(screen, "a\u{448}\x1b[4G\x1b[Jb");
        // A TAB and U+0085 stay in the line, for the password check to refuse, but are not shown,
        // and Backspace over one of them takes nothing off the screen.
        let (line, screen) = echoed("a\tb\u{85}\x7f\r".as_bytes(), Content::Password);
        assert_eq!(line, "a\tb");
        assert_eq!(screen, "ab");
        // Ctrl+U takes off every character that was shown.
        let (line, screen) = echoed(b"ab\tc\x15d\r", Content::Password);
        assert_eq!(line, "d");
        assert_eq!(screen, "abc\x1b[3G\x1b[Jd");
    }

    /// Backspace over a combining mark draws its cell again, so that the screen shows the line as
    /// it is (AUD-018): back to the cell of "e", clear, and "e" again, without the mark.
    #[test]
    fn removing_a_combining_mark_draws_its_cell_again() {
        let (line, screen) = echoed("e\u{301}\x7f\r".as_bytes(), Content::Password);
        assert_eq!(line, "e");
        assert_eq!(screen, "e\u{301}\x1b[3G\x1b[Je");
        // A Thai tone mark on its consonant, typed as a key of its own and taken off again.
        let (line, screen) = echoed("\u{E01}\u{E48}\x7f\r".as_bytes(), Content::Password);
        assert_eq!(line, "\u{E01}");
        assert_eq!(screen, "\u{E01}\u{E48}\x1b[3G\x1b[J\u{E01}");
    }

    /// A byte that is not UTF-8 is a character of its own: Backspace takes off that byte alone,
    /// never the character before it (AUD-018).
    #[test]
    fn backspace_over_a_stray_byte_takes_off_that_byte_alone() {
        assert_eq!(edited(b"a\x80\x7fb\r").unwrap(), "ab");
        let (line, screen) = echoed(b"a\x80\x7fb\r", Content::Password);
        assert_eq!((line.as_str(), screen.as_str()), ("ab", "ab"));
    }

    /// A line of words: Tab completes the last word as far as the list's words agree, with a space
    /// once it is whole, and Ctrl+W deletes the last word with the spaces after it.
    #[test]
    fn tab_and_ctrl_w_edit_a_line_of_words() {
        let words = Content::Words(mhfe::word_hints::WordList::Bip39);
        assert_eq!(edited_as(b"abou\tzo\t\r", words).unwrap(), "about zo");
        assert_eq!(edited_as(b"abandon abou\x17\r", words).unwrap(), "abandon ");
        assert_eq!(
            edited_as(b"abandon about  \x17\x17zoo\r", words).unwrap(),
            "zoo"
        );
        // The completed letters are shown as if typed.
        let (line, screen) = echoed(b"artw\t\r", words);
        assert_eq!((line.as_str(), screen.as_str()), ("artwork ", "artwork "));
    }

    #[test]
    fn backspace_and_ctrl_u_edit_the_line() {
        assert_eq!(edited(b"abx\x7f\r").unwrap(), "ab");
        assert_eq!(edited(b"abx\x08\r").unwrap(), "ab");
        assert_eq!(edited("a\u{1D400}\x7f\r".as_bytes()).unwrap(), "a");
        assert_eq!(edited(b"wrong\x15right\r").unwrap(), "right");
        assert_eq!(edited(b"\x7f\x7fa\r").unwrap(), "a");
    }

    #[test]
    fn ctrl_d_on_an_empty_line_or_the_end_of_input_closes_it() {
        assert_eq!(edited(b"\x04"), None);
        assert_eq!(edited(b""), None);
        assert_eq!(edited(b"abc").unwrap(), "abc");
    }

    /// 1024 characters U+1D400 take 4096 bytes and normalize to 1024 bytes: a valid password.
    #[test]
    fn the_longest_valid_password_fits() {
        let text = "\u{1D400}".repeat(1024);
        assert_eq!(edited(format!("{text}\r").as_bytes()).unwrap(), text);
        assert!(mhfe_core::Password::new(&text).is_ok());
    }

    /// The keys in `bytes` up to the first Quit, which the end of the input gives too.
    /// Test input that arrives all at once: more follows exactly while bytes are left.
    impl KeySource for io::Cursor<Vec<u8>> {
        fn next_byte(&mut self) -> Result<Option<u8>, Failure> {
            let mut byte = [0u8; 1];
            Ok((io::Read::read(self, &mut byte)? == 1).then_some(byte[0]))
        }

        fn more_within(&mut self, _delay: Duration) -> Result<bool, Failure> {
            Ok((self.position() as usize) < self.get_ref().len())
        }
    }

    fn keys_in(bytes: &[u8]) -> Vec<Key> {
        let mut reader = io::Cursor::new(bytes.to_vec());
        let mut keys = Vec::new();
        loop {
            let key = read_key(&mut reader).unwrap();
            let quit = key == Key::Quit;
            keys.push(key);
            if quit {
                return keys;
            }
        }
    }

    #[test]
    fn arrow_keys_digits_and_enter_are_read() {
        use Key::*;
        assert_eq!(
            keys_in(b"\x1b[A\x1b[B\x1bOA\x1bOB\r\n"),
            [Up, Down, Up, Down, Enter, Enter, Quit]
        );
        assert_eq!(keys_in(b"19q"), [Digit(1), Digit(9), Quit]);
        assert_eq!(keys_in(b"?q"), [Help, Quit]);
        assert_eq!(keys_in(b"0x\x04"), [Other, Other, Quit]);
        assert_eq!(keys_in(b"\x03"), [Quit]);
    }

    #[test]
    fn page_up_and_page_down_are_read_without_a_modifier() {
        use Key::*;
        // Ctrl+Page Up and Ctrl+Page Down carry a second parameter, ;5.
        assert_eq!(
            keys_in(b"\x1b[5~\x1b[6~\x1b[5;5~\x1b[6;5~\r"),
            [PageUp, PageDown, Other, Other, Enter, Quit]
        );
    }

    #[test]
    fn other_escape_sequences_are_read_to_their_end() {
        use Key::*;
        // Ctrl+Up, Delete and F5: none of their digits may count as a digit key.
        assert_eq!(
            keys_in(b"\x1b[1;5A\x1b[3~\x1b[15~\r"),
            [Other, Other, Other, Enter, Quit]
        );
        // Right and left arrows are ignored.
        assert_eq!(keys_in(b"\x1b[C\x1b[D2"), [Other, Other, Digit(2), Quit]);
    }

    #[test]
    fn the_end_of_the_input_quits() {
        assert_eq!(keys_in(b""), [Key::Quit]);
        assert_eq!(keys_in(b"\x1b["), [Key::Quit]);
    }

    #[test]
    fn escape_alone_quits() {
        use Key::*;
        assert_eq!(keys_in(b"\x1b[B2\x1b"), [Down, Digit(2), Quit]);
        // Escape followed at once by another key, as Alt+x sends it, is no Escape.
        assert_eq!(keys_in(b"\x1bx\r\x1b"), [Other, Enter, Quit]);
    }

    #[test]
    fn a_line_over_the_capacity_or_invalid_utf8_is_refused() {
        use crate::terminal::LINE_CAPACITY;
        let longest = "a".repeat(LINE_CAPACITY);
        assert_eq!(edited(format!("{longest}\r").as_bytes()).unwrap(), longest);
        let too_long = format!("{longest}a\r");
        let refused = |bytes: Vec<u8>| {
            edit_line(&mut io::Cursor::new(bytes), None, Content::Password).is_err()
        };
        assert!(refused(too_long.into_bytes()));
        assert!(refused(b"\xff\r".to_vec()));
    }

    /// The rest of a line too long for any answer, as a paste can be, is dropped up to its Enter:
    /// the next answer is what follows it (AUD-046-UI004).
    #[test]
    fn the_rest_of_a_line_too_long_does_not_become_the_next_answer() {
        let mut reader = io::Cursor::new(
            format!(
                "{}rest of the paste\rnext\r",
                "a".repeat(crate::terminal::LINE_CAPACITY)
            )
            .into_bytes(),
        );
        assert!(edit_line(&mut reader, None, Content::Password).is_err());
        let next = edit_line(&mut reader, None, Content::Password)
            .unwrap()
            .unwrap();
        assert_eq!(&*next, "next");
    }

    /// The lock of the buffer goes with the line to the caller (AUD-007-SEC003).
    #[test]
    fn a_line_stays_locked_after_it_is_returned() {
        let line = edit_line(
            &mut io::Cursor::new(b"pass word\r".to_vec()),
            None,
            Content::Password,
        )
        .unwrap()
        .unwrap();
        assert_eq!(&*line, "pass word");
        assert_eq!(line.is_locked(), cfg!(any(unix, windows)));
    }
}
