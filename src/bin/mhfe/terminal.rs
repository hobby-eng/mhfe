//! Everything the tool reads from and shows to the person at the terminal.
//!
//! Secrets are typed on a private screen of their own, where they are shown as they are typed and
//! which is cleared once the person is done; anywhere else they are read without echo. Either way
//! they go into buffers that are locked and wiped when dropped. Results go to standard output;
//! prompts, progress and advice go to standard error, so a result can be piped on without the
//! messages.

use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use anstream::{eprint, eprintln};
use mhfe::memory::LockedText;
use mhfe::word_hints::WordList;
use mhfe::{ContainerFacts, MhfeError, ENCRYPTION_ROUNDS, ROUNDS};
use mhfe_core::{Password, Suite};

use crate::check_word::{self, Reviewed};
use crate::choice::{self, Answer, Question};
use crate::container_repair::{self, CardAsked};
use crate::exit::{self, Failure};
use crate::flow::{self, Kind};
use crate::hidden_input::{self, Content};
use crate::menu;
use crate::protect;
use crate::raw_io::{self, println};
use crate::scroll;
use crate::settings::Operation;
use crate::style::{self, paint, ACCENT, MUTED, STRONG};

/// Longest line accepted, line break included: the library's typed-line buffer, which its
/// memory-locking check probes. The buffer holds this much and reading stops there.
pub(crate) const LINE_CAPACITY: usize = mhfe::memory::TYPED_LINE_BYTES;

/// Says once, when the buffer of a typed line or of lines a screen keeps (scroll.rs) could not be
/// locked, that the secret in it may reach swap: the startup summary told what its probe found,
/// and memory locked by later buffers counts against the same limit (AUD-016-SEC002).
pub(crate) fn note_unlocked(locked: bool) {
    static SAID: AtomicBool = AtomicBool::new(false);
    note_once(
        &SAID,
        locked,
        "This secret's memory could not be locked, so it may reach swap.",
    );
}

/// Says once, when the system did not close the pages of lines a screen keeps (scroll.rs) between
/// uses, that it did not: the closing is asked for, and a system may refuse it (AUD-057-SEC001).
pub(crate) fn note_open(closed: bool) {
    static SAID: AtomicBool = AtomicBool::new(false);
    note_once(
        &SAID,
        closed,
        "This secret's memory could not be closed between uses.",
    );
}

/// Warns with `warning` where `held` is false, the first time `said` hears of it.
fn note_once(said: &AtomicBool, held: bool, warning: &str) {
    if !held && !said.swap(true, Ordering::Relaxed) {
        style::warn_now(warning, "");
    }
}

/// Where answers come from.
pub(crate) enum Input {
    /// A person at a terminal: secrets are hidden and a mistake can be corrected.
    /// `command_reads_stdin` tells whether the command has --stdin, so that a refusal for a
    /// missing terminal names it only where it exists (AUD-010).
    Terminal { command_reads_stdin: bool },
    /// A script: one answer per line on standard input, in the order the command documents.
    Script,
}

/// What a refusal of an answer typed at a terminal asks for.
pub(crate) const TYPE_AGAIN: &str = "Please type it again.";

/// What to do with a container shown before a check that did not finish.
pub(crate) const NOT_VERIFIED_ADVICE: &str = "Do NOT rely on it; encrypt again.";

impl Input {
    /// The input of a command that has --stdin: a script's lines on standard input when
    /// `from_standard_input`, a person at the terminal otherwise. With --stdin at a terminal it is
    /// a person too: a script's lines are echoed and no private screen hides them.
    pub(crate) fn new(from_standard_input: bool) -> Self {
        if from_standard_input && !raw_io::input_is_terminal() {
            Self::Script
        } else {
            Self::Terminal {
                command_reads_stdin: true,
            }
        }
    }

    /// The input of a command without --stdin, which only a person at a terminal answers.
    pub(crate) fn terminal_only() -> Self {
        Self::Terminal {
            command_reads_stdin: false,
        }
    }

    /// Whether a wrong answer can be asked again.
    pub(crate) fn can_ask_again(&self) -> bool {
        matches!(self, Self::Terminal { .. })
    }

    /// An answer as `read` took it: `Some` when it was accepted. A refusal is shown at a terminal,
    /// which asks again (`None`), with `then` saying what to do, and ends a script, which cannot.
    pub(crate) fn accepted<T, E: Into<MhfeError>>(
        &self,
        read: Result<T, E>,
        then: &str,
    ) -> Result<Option<T>, Failure> {
        match read.map_err(Into::into) {
            Ok(value) => Ok(Some(value)),
            Err(error) if self.can_ask_again() => {
                style::retry(exit::refused(&error, then));
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn is_script(&self) -> bool {
        matches!(self, Self::Script)
    }

    /// Reads a secret of free text, such as a BIP39 passphrase: at a terminal, shown as it is
    /// typed on the private screen and hidden anywhere else; from a script, the next line.
    /// `question` has no colon: "Password" is asked as "Password: ", or as "Password (hidden): ".
    pub(crate) fn secret(&mut self, question: &str) -> Result<LockedText, Failure> {
        self.secret_of(question, Content::Text)
    }

    /// Reads a password as [`Input::secret`] does; where it is shown, the words of the EFF list
    /// that begin with the word being typed are hinted below it.
    pub(crate) fn password(&mut self, question: &str) -> Result<LockedText, Failure> {
        self.secret_of(question, Content::Password)
    }

    /// Reads secret words of `list`, such as a seed phrase, as [`Input::secret`] does; where they
    /// are shown, the words of the list are hinted below them, Tab completes one and Ctrl+W deletes
    /// one.
    pub(crate) fn secret_words(
        &mut self,
        question: &str,
        list: WordList,
    ) -> Result<LockedText, Failure> {
        self.secret_of(question, Content::Words(list))
    }

    fn secret_of(&mut self, question: &str, content: Content) -> Result<LockedText, Failure> {
        match self {
            Self::Terminal {
                command_reads_stdin,
            } => read_secret(question, *command_reads_stdin, content),
            Self::Script => read_script_line(question),
        }
    }

    /// Reads a public answer, such as an address, shown while typed.
    pub(crate) fn visible(&mut self, prompt: &str) -> Result<LockedText, Failure> {
        self.visible_noting(prompt, &mut false)
    }

    /// [`Input::visible`], setting `asked_again_here` when a line was refused and the prompt
    /// asked again, which leaves lines a step cannot count.
    fn visible_noting(
        &mut self,
        prompt: &str,
        asked_again_here: &mut bool,
    ) -> Result<LockedText, Failure> {
        match self {
            Self::Terminal {
                command_reads_stdin,
            } => {
                if !raw_io::input_is_terminal() {
                    return Err(Failure::invalid_input(no_terminal_advice(
                        *command_reads_stdin,
                    )));
                }
                // Through the line editor, shown as typed: the terminal's own line mode would keep
                // the line in its buffer and on Linux cut it after 4095 bytes. A terminal that
                // carries out no control sequences, which redraw the line, shows it once Enter is
                // pressed instead (AUD-053-UI002).
                let shown = choice::can_run();
                loop {
                    match asked_again(hidden_input::read_line(prompt, shown, Content::Answer))? {
                        Some(Some(line)) => {
                            if !shown {
                                eprintln!("{}", style::escaped(&line));
                            }
                            return Ok(line);
                        }
                        // Ctrl+D on an empty line: the person closed the input.
                        Some(None) => exit_cancelled(),
                        None => *asked_again_here = true,
                    }
                }
            }
            Self::Script => read_script_line(prompt),
        }
    }

    /// Reads public words of `list`, such as a container phrase, shown while typed. At a terminal
    /// that carries out control sequences the words of the list are hinted below them, Tab
    /// completes one and Ctrl+W deletes one; elsewhere as [`Input::visible`].
    pub(crate) fn visible_words(
        &mut self,
        prompt: &str,
        list: WordList,
    ) -> Result<LockedText, Failure> {
        let hinted = matches!(self, Self::Terminal { .. })
            && choice::can_run()
            && hidden_input::control_sequences();
        if !hinted {
            return self.visible(prompt);
        }
        loop {
            match asked_again(hidden_input::read_line(prompt, true, Content::Words(list)))? {
                Some(Some(line)) => return Ok(line),
                // Ctrl+D on an empty line: the person closed the input.
                Some(None) => exit_cancelled(),
                None => {}
            }
        }
    }

    /// Asks a question with a few fixed answers and returns the index of the chosen one; the first
    /// is the default. A person at a terminal chooses from a list with the arrow keys. A script,
    /// or a terminal that cannot redraw lines, gets the answers numbered and types the number on a
    /// line of its own, or nothing for the first.
    pub(crate) fn choose(
        &mut self,
        question: &Question,
        answers: &[Answer],
    ) -> Result<usize, Failure> {
        flow::step();
        self.choose_here(question, answers)
    }

    /// [`Input::choose`] below what the screen shows already (choice::choose_here).
    pub(crate) fn choose_here(
        &mut self,
        question: &Question,
        answers: &[Answer],
    ) -> Result<usize, Failure> {
        if !self.is_script() && choice::can_run() {
            return match choice::choose_here(question, answers, None)? {
                Some(index) => Ok(index),
                None => exit_cancelled(),
            };
        }
        self.choose_numbered(question, answers, true)
    }

    /// [`Input::choose`] with no default, for an answer that must be the person's own: no answer
    /// is highlighted in the list, and the numbered form takes no empty line for the first.
    pub(crate) fn choose_without_default(
        &mut self,
        question: &Question,
        answers: &[Answer],
    ) -> Result<usize, Failure> {
        flow::step();
        self.choose_here_without_default(question, answers)
    }

    /// [`Input::choose_without_default`] below what the screen shows already
    /// (choice::choose_here_without_default).
    pub(crate) fn choose_here_without_default(
        &mut self,
        question: &Question,
        answers: &[Answer],
    ) -> Result<usize, Failure> {
        if !self.is_script() && choice::can_run() {
            return match choice::choose_here_without_default(question, answers, None)? {
                Some(index) => Ok(index),
                None => exit_cancelled(),
            };
        }
        self.choose_numbered(question, answers, false)
    }

    /// The answers numbered, for a script or a terminal that cannot redraw; with `first_default`
    /// an empty line chooses the first.
    fn choose_numbered(
        &mut self,
        question: &Question,
        answers: &[Answer],
        first_default: bool,
    ) -> Result<usize, Failure> {
        choice::draw_question(question);
        for (number, answer) in answers.iter().enumerate() {
            let note = if answer.note.is_empty() {
                String::new()
            } else {
                format!(" {}", paint(MUTED, format!("({})", answer.note)))
            };
            eprintln!(
                "  {} {}{note}",
                paint(ACCENT, format!("{}.", number + 1)),
                *answer.label
            );
        }
        let prompt = if first_default {
            "Choice [1]: "
        } else {
            "Choice: "
        };
        loop {
            let typed = self.visible(prompt)?;
            let number = match typed.trim() {
                "" if first_default => Some(1),
                text => text.parse().ok(),
            };
            if let Some(number @ 1..) = number.filter(|number| *number <= answers.len()) {
                return Ok(number - 1);
            }
            let message = format!("Type a number from 1 to {}.", answers.len());
            if !self.can_ask_again() {
                return Err(Failure::invalid_input(message));
            }
            style::retry(message);
        }
    }
}

/// One step of a command at a terminal: a blank line, then its hint, prompts and the messages
/// about mistyped answers. Once the step is answered, `finish` erases all of it, so that the line
/// of the summary written next takes its place (as choice.rs does for a question with a list):
/// the answers then read as a short summary, and the next question always appears at the bottom,
/// after its blank line. A script gets neither the blank line nor the erasing.
pub(crate) struct Step {
    /// Lines drawn since the step began, its blank line included.
    lines: usize,
    erasable: bool,
}

impl Step {
    pub(crate) fn start(input: &Input) -> Self {
        if input.is_script() {
            return Self {
                lines: 0,
                erasable: false,
            };
        }
        if flow::is_active() {
            // On a screen of its own, the step needs no erasing.
            flow::step();
            return Self {
                lines: 0,
                erasable: false,
            };
        }
        eprintln!();
        Self {
            lines: 1,
            erasable: choice::can_run(),
        }
    }

    pub(crate) fn retry(&mut self, text: impl std::fmt::Display) {
        self.lines += style::retry(text);
    }

    /// Reads a public answer, which the terminal shows after the prompt and may wrap.
    pub(crate) fn visible(
        &mut self,
        input: &mut Input,
        prompt: &str,
    ) -> Result<LockedText, Failure> {
        let mut asked_again_here = false;
        let answer = input.visible_noting(prompt, &mut asked_again_here)?;
        if !input.is_script() {
            self.lines += rows(prompt.chars().count() + answer.chars().count());
        }
        // A refused line took rows that cannot be counted: the step is then left as it is, rather
        // than erased in part.
        self.erasable &= !asked_again_here;
        Ok(answer)
    }

    /// Erases the step; the caller then writes its line of the summary.
    pub(crate) fn finish(self) -> Result<(), Failure> {
        if self.erasable {
            choice::write_control(&choice::redraw_from(self.lines))?;
        }
        Ok(())
    }
}

/// The lines that `characters` take on the terminal, the Enter after them included: a full line
/// moves on only with the next character, so text that fills its last line exactly takes no more.
fn rows(characters: usize) -> usize {
    let columns = hidden_input::columns_or_usual();
    characters.div_ceil(columns).max(1)
}

/// Set while a container is on the screen whose check has not finished, so that Ctrl+C can say so.
static UNVERIFIED_CONTAINER_SHOWN: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_unverified_container_shown(shown: bool) {
    UNVERIFIED_CONTAINER_SHOWN.store(shown, Ordering::SeqCst);
}

/// Ctrl+C ends the tool, also in the middle of an Argon2 round that may take hours at a high PIM,
/// once the lines it writes on the way have reached the terminal. The operating system then
/// discards all of the tool's memory, including the Argon2 work area and every secret. If a hidden
/// prompt has switched the echo off, the terminal is restored first, and a private screen is left.
/// Ctrl+\, Ctrl+Z, a closed terminal (SIGHUP) and SIGTERM end it the same way, so that none leaves
/// a secret on the screen (AUD-015-SEC004). While a command of the start menu runs, that command
/// stops in this way and says so, not the menu.
pub(crate) fn stop_on_ctrl_c() {
    let handler = || {
        if !menu::pass_on_stop() {
            exit_cancelled();
        }
    };
    #[cfg(unix)]
    let handled = protect::on_stop_signals(handler);
    #[cfg(not(unix))]
    let handled = ctrlc::set_handler(handler).is_ok();
    if !handled {
        // Without the handler the default Ctrl+C behaviour still ends the tool at once.
        style::hint("Note: Ctrl+C will end the tool without a message.");
        return;
    }
    if !protect::interrupt_on_quit_and_suspend() {
        style::hint("Note: Ctrl+\\ or Ctrl+Z may leave a secret on the screen; use Ctrl+C.");
    }
}

/// Ends the tool after a cancel: Ctrl+C and the others above, Ctrl+D or q at a question, or a
/// stop of the library. Under the drawing lock, with the terminal restored, so that a private
/// screen is either left whole before the end or by it (AUD-051-SEC001).
pub(crate) fn exit_cancelled() -> ! {
    hidden_input::restore_and_exit(end_cancelled)
}

fn end_cancelled() -> ! {
    // A terminal that has gone, as after SIGHUP, is told nothing more: the summary's and the
    // messages' own writes would panic there (AUD-052-SEC001, AUD-053-SEC002). On the alternate
    // screen, under which a summary waits, a carriage return, which adds nothing to a line, tells
    // first whether the terminal is still there; a terminal that has gone no longer reads back as
    // one.
    if on_alternate_screen() && io::stderr().write_all(b"\r").is_err() {
        leave_private_screen();
        std::process::exit(exit::CANCELLED);
    }
    // The summary so far comes first, as when a command ends.
    flow::end_at_exit();
    leave_private_screen();
    // Standard error that has gone otherwise, as a closed pipe.
    if writeln!(anstream::stderr()).is_err() {
        std::process::exit(exit::CANCELLED);
    }
    if UNVERIFIED_CONTAINER_SHOWN.load(Ordering::SeqCst) {
        style::alarm(
            "Cancelled before the check passed: the container shown is NOT verified.",
            NOT_VERIFIED_ADVICE,
        );
    } else {
        show_cancelled();
    }
    std::process::exit(exit::CANCELLED);
}

/// What a cancelled command says, after Ctrl+C or q in a list.
pub(crate) fn show_cancelled() {
    style::warn("Cancelled. Nothing was saved.", "");
}

/// Reads a secret of `content` at the terminal; without one, says how to run the command, naming
/// --stdin only for a command that has it (`command_reads_stdin`).
fn read_secret(
    question: &str,
    command_reads_stdin: bool,
    content: Content,
) -> Result<LockedText, Failure> {
    if !raw_io::input_is_terminal() {
        return Err(Failure::invalid_input(no_terminal_advice(
            command_reads_stdin,
        )));
    }
    // Shown only where the screen is cleared once the person is done; hidden anywhere else.
    let shown = PRIVATE_SCREEN_ACTIVE.load(Ordering::SeqCst);
    let prompt = if shown {
        format!("{question}: ")
    } else {
        format!("{question} (hidden): ")
    };
    // The line is read exactly as typed; Password::new refuses what a password may not contain.
    loop {
        match asked_again(hidden_input::read_line(&prompt, shown, content))? {
            Some(Some(text)) => return Ok(text),
            // Ctrl+D on an empty line: the person closed the input.
            Some(None) => exit_cancelled(),
            None => {}
        }
    }
}

/// A line read at a terminal, or `None` when the line itself was refused, longer than any answer
/// or not UTF-8: the refusal is shown, and the caller asks the same prompt again.
fn asked_again<T>(read: Result<T, Failure>) -> Result<Option<T>, Failure> {
    match read {
        Err(failure) if failure.exit_code == exit::INVALID_INPUT => {
            style::retry(format!("{} {TYPE_AGAIN}", failure.message));
            Ok(None)
        }
        read => read.map(Some),
    }
}

/// What a command says when it has no terminal to read a secret from.
fn no_terminal_advice(command_reads_stdin: bool) -> &'static str {
    if command_reads_stdin {
        "There is no terminal to type secrets into. Run the command in a terminal, or pass \
         --stdin and give one answer per line on standard input."
    } else {
        "There is no terminal to type secrets into. Run the command in a terminal: it has no \
         form for scripts."
    }
}

/// Reads a script's next line, the answer to `prompt`, through secret-protection-core: one byte at
/// a time straight from the system, so that nothing after it is taken from the input and kept
/// elsewhere, into a buffer of LINE_CAPACITY bytes reserved and locked before anything is read,
/// without its line break. A longer line is refused, what was read of it wiped and its rest up to
/// its line break dropped, so that it does not become the next answer.
fn read_script_line(prompt: &str) -> Result<LockedText, Failure> {
    let line = match secret_protection_core::read_secret_line(LINE_CAPACITY) {
        Ok(Some(line)) => line,
        Ok(None) => {
            return Err(Failure::invalid_input(format!(
                "Standard input ended before this answer: {}",
                prompt.trim_end_matches([' ', ':'])
            )))
        }
        // The line break counts towards LINE_CAPACITY, so the answer itself may have one byte
        // less.
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            return Err(answer_too_long(LINE_CAPACITY - 1))
        }
        Err(error) => return Err(Failure::from(error)),
    };
    note_unlocked(line.is_locked());
    // In the same buffer, under the same lock.
    LockedText::from_secret(line)
        .ok_or_else(|| Failure::invalid_input("The answer is not valid UTF-8 text."))
}

/// The refusal of an answer longer than `bytes`, no valid answer being that long.
pub(crate) fn answer_too_long(bytes: usize) -> Failure {
    Failure::invalid_input(format!(
        "An answer is longer than {bytes} bytes; no valid answer is that long."
    ))
}

/// Prints a phrase to standard output. For a person: in a frame, numbered, for comparing with
/// what was written down, and below it on one plain line, for copying. For a script: the plain
/// line only.
pub(crate) fn print_phrase(phrase: &str, wallet: Wallet, input: &Input) -> io::Result<()> {
    if input.is_script() {
        return println!("{phrase}");
    }
    let _drawing = hidden_input::drawing();
    for line in style::boxed_words(phrase).lines() {
        println!("{line}")?;
        scroll::keep(line);
    }
    style::write_line(&paint(MUTED, "On one line, for copying:"));
    println!("{phrase}")?;
    scroll::keep(phrase);
    print_fingerprint(phrase, wallet);
    Ok(())
}

/// The wallet a phrase shown opens, whose master key fingerprint is shown under it.
pub(crate) enum Wallet {
    /// A seed phrase whose BIP39 passphrase the command does not know: the wallet without one.
    NoPassphrase,
    /// A container, a valid phrase itself: the wallet its own words open, without a passphrase,
    /// which is not the owner's wallet.
    Container,
}

/// The BIP32 master key fingerprint under a phrase, the eight hex digits that wallet apps show
/// (Sparrow: "Master fingerprint"), to tell which wallet it is. A BIP39 passphrase changes it, so
/// the note says which wallet it belongs to. It goes where the words go, to the terminal; when
/// they go to a file, it would be left alone on the screen and its history, so it is not shown.
/// Scripts get the phrase alone.
#[expect(
    clippy::expect_used,
    reason = "every phrase shown is a valid BIP39 phrase, which has a fingerprint"
)]
fn print_fingerprint(phrase: &str, wallet: Wallet) {
    if !output_on_screen() {
        return;
    }
    let (passphrase, which) = match wallet {
        Wallet::NoPassphrase => ("", "if the wallet has no BIP39 passphrase"),
        Wallet::Container => ("", "of the container itself, not your wallet"),
    };
    let fingerprint = mhfe::wallet::master_fingerprint_text(phrase, passphrase)
        .expect("every phrase shown is a valid BIP39 phrase, which has a fingerprint");
    style::write_line(&format!(
        "{} {}  {}",
        paint(MUTED, FINGERPRINT_LABEL),
        paint(STRONG, fingerprint),
        paint(MUTED, format!("({which})"))
    ));
}

/// The name `mhfe check --fingerprint` asks for, so that the same number is recognised there.
const FINGERPRINT_LABEL: &str = "Master key fingerprint";

/// Clears the screen and puts the cursor at its top left (VT100 "erase in display" and "home").
const CLEAR_SCREEN: &str = "\x1b[2J\x1b[H";
/// Clears the alternate screen, then returns to the main screen with its earlier content, for a
/// command of the start menu that ended without leaving it. The clear comes first so that the words
/// also vanish where the alternate screen is not supported, such as GNU screen without
/// `altscreen on`.
const LEAVE_ALTERNATE_SCREEN: &str = "\x1b[2J\x1b[H\x1b[?1049l";

/// Set while secret words are on the alternate screen, so that Ctrl+C can leave it first.
static PRIVATE_SCREEN_ACTIVE: AtomicBool = AtomicBool::new(false);

/// secret-protection-core's private screen while it is up, a private screen of this module or the
/// steps of a command (flow.rs): it is entered, cleared and left under the drawing lock, so that a
/// cancel, which holds that lock until the tool has ended, finds it whole and leaves it itself.
static SCREEN: Mutex<Option<secret_protection_core::PrivateScreen>> = Mutex::new(None);

fn screen() -> MutexGuard<'static, Option<secret_protection_core::PrivateScreen>> {
    // A panic while it was held leaves the screen as it was, up or left.
    SCREEN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Enters secret-protection-core's private screen, under the drawing lock the caller holds, which
/// switches standard error's terminal to its alternate screen and clears it there. False where it
/// refuses, as where standard error is no terminal, `TERM` is `dumb`, a Windows console carries out
/// no control sequences, or, after isolation, the terminal was not prepared before it (protect.rs).
fn enter_screen() -> bool {
    match secret_protection_core::PrivateScreen::enter() {
        Ok(entered) => {
            *screen() = Some(entered);
            PRIVATE_SCREEN_ACTIVE.store(true, Ordering::SeqCst);
            true
        }
        Err(_) => false,
    }
}

/// Whether the tool writes on the alternate screen now, a private screen or the steps of a command.
pub(crate) fn on_alternate_screen() -> bool {
    PRIVATE_SCREEN_ACTIVE.load(Ordering::SeqCst)
}

/// Secrets on the terminal's alternate screen, as `less` shows a file: they never reach the main
/// screen or its scrollback, and dropping this clears them and returns to where the tool was. A
/// script, a pipe or a file gets none of this.
pub(crate) struct PrivateScreen {
    active: bool,
    /// A step of a command shown one step at a time (flow.rs), on the alternate screen it is
    /// already on: dropping it only clears the screen.
    step: bool,
}

impl PrivateScreen {
    /// A screen for typing secrets, which are shown there as they are typed. It needs the
    /// terminal on standard input and standard error only: the result may go to a file.
    pub(crate) fn enter(input: &Input, title: &str) -> Self {
        let screen = Self::enter_if(input, true);
        if screen.active {
            style::title(title);
            style::hint("Cleared when you are done; until then anyone who sees it can read it.");
        }
        screen
    }

    /// A screen for showing a secret result, such as a recovered phrase, which goes to standard
    /// output: it is used only when standard output is the terminal too.
    pub(crate) fn enter_to_show(input: &Input) -> Self {
        Self::enter_if(input, output_on_screen())
    }

    fn enter_if(input: &Input, output_allows: bool) -> Self {
        // A command shown one step at a time is on the alternate screen throughout: a private
        // screen is a step of its own there, cleared again when it ends.
        if flow::is_active() {
            flow::step();
            return Self {
                active: true,
                step: true,
            };
        }
        // Within a private screen, another one adds nothing: the outer one stays, and is left
        // and cleared only when it ends, so that nothing reaches the main screen in between.
        if PRIVATE_SCREEN_ACTIVE.load(Ordering::SeqCst) {
            return Self {
                active: false,
                step: false,
            };
        }
        let active =
            output_allows && terminal_screen_possible(input) && hidden_input::control_sequences();
        // Under the lock that a cancel holds until the tool has ended (AUD-051-SEC001).
        let active = active && enter_screen_drawing();
        Self {
            active,
            step: false,
        }
    }

    /// Whether the secrets are on the alternate screen, which then waits for the person.
    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    /// Whether what is printed now stays private: this screen is active, or it lies within one
    /// that is.
    pub(crate) fn shows_privately(&self) -> bool {
        self.active || PRIVATE_SCREEN_ACTIVE.load(Ordering::SeqCst)
    }

    /// Clears the screen for what comes next, such as another password in its place.
    pub(crate) fn clear(&self) {
        if self.active {
            clear_screen();
        }
    }
}

/// Whether a person at a terminal can be shown a secret on a private screen: standard input,
/// output and error are the terminal, output and error the same one, it can switch screens, and
/// the isolation lets it be entered (protect.rs). A command that must show a phrase only privately
/// refuses otherwise, before anything secret is asked (AUD-007-SEC001).
pub(crate) fn can_show_privately(input: &Input) -> bool {
    output_on_screen()
        && terminal_screen_possible(input)
        && hidden_input::control_sequences()
        && protect::private_screen_possible()
}

/// Whether what goes to standard output appears on the terminal of standard error, on which the
/// private screen is switched and cleared: both are terminals, and the same one. Output sent to
/// another terminal counts as redirected (AUD-008-SEC004).
pub(crate) fn output_on_screen() -> bool {
    raw_io::output_is_terminal()
        && io::stderr().is_terminal()
        && secret_protection_core::PrivateScreen::shows_output()
}

fn terminal_screen_possible(input: &Input) -> bool {
    !input.is_script() && choice::can_run()
}

/// What a private screen with a result says at its end, before Enter or Escape clears it.
pub(crate) const WRITE_IT_DOWN: &str = "Write it down now: Enter or Escape clears this screen.";

/// Asks the person to write down what the private screen shows, and waits for Enter or Escape,
/// after which the screen is cleared: what it showed then leaves the terminal and its scrollback.
/// Every other key is ignored, and so is any key pressed before the wait, such as during a long
/// draw or recovery, so that a stray one cannot clear the screen too early.
pub(crate) fn wait_to_leave() -> Result<(), Failure> {
    // Keys pressed during the work before this screen wait in the terminal, and one of them would
    // end the wait at once: switching the terminal drops them. The request comes after the switch,
    // so that a key pressed as soon as it shows is read.
    hidden_input::with_keys(|next_key| {
        eprintln!();
        style::warn_here(WRITE_IT_DOWN, "");
        loop {
            match next_key()? {
                hidden_input::Key::Enter | hidden_input::Key::Quit => return Ok(()),
                _ => continue,
            }
        }
    })
}

/// Reads a password on a private screen headed `title`, again until it is one that the
/// specification allows, and records it in the summary.
pub(crate) fn read_password(input: &mut Input, operation: Operation) -> Result<Password, Failure> {
    // A command may ask for a BIP39 passphrase or a new password too: say which secret this is.
    let (prompt, what) = match operation {
        Operation::Rekey => (
            "Old container password",
            "The password the container has now; the new one comes later.",
        ),
        // Any password recovers a phrase, and a recovery may take several (decrypt.rs).
        Operation::Decrypt => (
            "Container password",
            "The container's password, or another one for another seed phrase; it is NOT a \
             BIP39 passphrase.",
        ),
        _ => (
            "Container password",
            "The password the container was encrypted with; it is NOT a BIP39 passphrase.",
        ),
    };
    let screen = PrivateScreen::enter(input, operation.title());
    let (password, check) = loop {
        if !input.is_script() {
            eprintln!();
            style::hint(what);
            style::hint(check_word::FORGOTTEN_WORD_HINT);
        }
        let typed = input.password(prompt)?;
        // A mistyped word of a password with a check word is repaired here, before any Argon2 work.
        let (text, check) = match check_word::review(input, typed, &screen)? {
            Reviewed::Use(text, check) => (text, check),
            Reviewed::TypeAgain => {
                screen.clear();
                continue;
            }
        };
        let read = Password::new(&text).map_err(MhfeError::from);
        if let Some(password) = input.accepted(read, TYPE_AGAIN)? {
            break (password, check);
        }
    };
    drop(screen);
    choice::record("Password", &check.record("typed"));
    Ok(password)
}

impl Drop for PrivateScreen {
    fn drop(&mut self) {
        // Under the lock that a cancel holds until the tool has ended: the screen is seen as left
        // only once it is (AUD-051-SEC001).
        let _drawing = hidden_input::drawing();
        if self.step {
            clear_screen_drawing();
        } else if self.active {
            leave_private_screen();
        }
    }
}

/// Switches to the alternate screen for the steps of a command (flow.rs). False where they cannot
/// be shown privately, or within a screen that is already private.
pub(crate) fn enter_steps(input: &Input) -> bool {
    if PRIVATE_SCREEN_ACTIVE.load(Ordering::SeqCst) || !can_show_privately(input) {
        return false;
    }
    enter_screen_drawing()
}

/// [`enter_screen`] under the drawing lock.
fn enter_screen_drawing() -> bool {
    let _drawing = hidden_input::drawing();
    enter_screen()
}

/// Returns from the steps of a command to the main screen, clearing what they showed, under the
/// lock that a cancel holds, as [`PrivateScreen`] does.
pub(crate) fn leave_steps() {
    let _drawing = hidden_input::drawing();
    leave_private_screen();
}

/// [`leave_steps`] at an end of the tool, by a cancel or a panic, whose caller holds the drawing
/// lock already, or none at a panic in a check at start.
pub(crate) fn leave_steps_at_end() {
    leave_private_screen();
}

/// Leaves the alternate screen after a command of the start menu was killed: this process never
/// entered it, so [`PRIVATE_SCREEN_ACTIVE`] does not know whether the command was on it. The clear
/// comes first, as ever, so a command killed on the main screen costs what that screen shows.
pub(crate) fn leave_screen_of_killed_command() {
    write_control(LEAVE_ALTERNATE_SCREEN);
}

/// Clears the screen for the next step of a command, under the drawing lock.
pub(crate) fn clear_screen() {
    let _drawing = hidden_input::drawing();
    clear_screen_drawing();
}

/// Clears secret-protection-core's screen where one is up, else the terminal's own; the caller
/// holds the drawing lock.
pub(crate) fn clear_screen_drawing() {
    // A screen that cannot be cleared leaves the command nothing to do about it.
    match screen().as_ref() {
        Some(up) => {
            let _ = up.clear();
        }
        None => write_control(CLEAR_SCREEN),
    }
}

/// Leaves the private screen; the caller holds the drawing lock. secret-protection-core clears it
/// before it returns to the main screen and waits until the terminal has taken the clearing; after
/// a stop by `restore_terminal_on_signal`, which takes no more writes, this is what clears it.
fn leave_private_screen() {
    if PRIVATE_SCREEN_ACTIVE.swap(false, Ordering::SeqCst) {
        if let Some(up) = screen().take() {
            let _ = up.leave();
        }
    }
}

fn write_control(sequence: &str) {
    // A screen that cannot be switched or cleared leaves the command nothing to do about it.
    let _ = choice::write_control(sequence);
}

/// The question for a container: 24 words, or 12 to 21 for a same-length container.
pub(crate) const CONTAINER_PROMPT: &str =
    "Container, 24 words or as long as the original seed phrase: ";

/// Reads a container on a private screen headed `title`, as the phrase is read for an encryption:
/// it is a valid seed phrase too, so it is shown as it is typed, taken at once when it is valid,
/// and leaves no copy in the terminal's history. The summary records its length and its format,
/// the suite identifier, which the specification asks to show.
///
/// Where `card` says so, words typed as `?`, or words that are not a container, are repaired with
/// the container's repair words before it is read (`container_repair::review`).
///
/// A search for missing words asks for the container password; it comes back with the container,
/// so that the command does not ask for it again. A container that `fits` refuses, such as one
/// of another length than the one stated, is asked again as one that is not valid is.
pub(crate) fn read_container(
    input: &mut Input,
    title: &str,
    card: CardAsked,
    fits: impl Fn(&ContainerFacts) -> Result<(), MhfeError>,
) -> Result<ReadContainer, Failure> {
    let screen = PrivateScreen::enter(input, title);
    let (container, reviewed) = loop {
        if screen.is_active() {
            eprintln!();
            // Where a word typed as ? can be repaired, the person is told so before typing.
            if !matches!(card, CardAsked::Never) {
                style::hint(container_repair::UNREADABLE_HINT);
            }
        }
        let typed = input.visible_words(CONTAINER_PROMPT, WordList::Bip39)?;
        let Some(reviewed) = container_repair::review(input, typed, card)? else {
            continue;
        };
        let read = ContainerFacts::read(&reviewed.words)
            .and_then(|container| fits(&container).map(|()| container));
        if let Some(container) = input.accepted(read, TYPE_AGAIN)? {
            break (container, reviewed);
        }
    };
    drop(screen);
    let words = container.word_count();
    choice::record("Container", &format!("{words} words, valid"));
    if let Some(repaired) = &reviewed.repaired {
        choice::record("Repaired", repaired);
    }
    // A same-length container gives another valid phrase for a wrong password instead of an
    // error; the result says so again where it matters.
    let suite = container.suite();
    let note = match suite {
        Suite::TwentyFourWords => "",
        // Suite 4.
        _ => " (no built-in check)",
    };
    style::fact("Format", paint(MUTED, format!("{}{note}", suite.id())));
    Ok(ReadContainer {
        facts: container,
        password: reviewed.password,
        found_by: reviewed.found_by,
        repaired: reviewed.repaired,
    })
}

/// A container read, with what a search for its missing words brought: the password it asked for,
/// so that the command does not ask again, and what it matched.
pub(crate) struct ReadContainer {
    pub facts: ContainerFacts,
    pub password: Option<Password>,
    pub found_by: Option<String>,
    /// What was repaired, by the repair words or a search, as the summary records it.
    pub repaired: Option<String>,
}

/// Shows a progress bar for each stage of an operation: "Encrypting" and "Checking" for an
/// encryption, "Recovering" otherwise. Each stage has its own bar of 12 rounds, the time left for
/// it and, at its end, the time it took. At a terminal the bar is redrawn on one line; otherwise
/// a line is written per round.
pub(crate) struct Progress {
    started: Instant,
    stage_started: Instant,
    same_line: bool,
    /// The widest line drawn so far; shorter lines are padded to wipe its end.
    widest: usize,
    /// The stage on screen; empty once it has been finished.
    stage: &'static str,
    /// The name of a 12-round operation: "Recovering", or "Searching" for a search.
    single: &'static str,
}

impl Progress {
    pub(crate) fn start() -> Self {
        // A stage of work is a step of its own in a command shown one step at a time.
        flow::step();
        Self::here()
    }

    /// [`Progress::start`] on the screen shown already, such as the private screen that a
    /// recovery shows its phrases on as they come.
    pub(crate) fn here() -> Self {
        eprintln!();
        style::hint("Press Ctrl+C to cancel at any time.");
        eprintln!();
        Self {
            started: Instant::now(),
            stage_started: Instant::now(),
            same_line: io::stderr().is_terminal(),
            widest: 0,
            stage: "",
            single: "Recovering",
        }
    }

    /// [`Progress::start`] for a 12-round operation shown under another name, such as "Searching"
    /// for each candidate of a search for missing words.
    pub(crate) fn start_as(single: &'static str) -> Self {
        Self {
            single,
            ..Self::start()
        }
    }

    /// Called before each round of an operation: `rounds` is 24 for an encryption, whose rounds
    /// 13 to 24 are the check, and 12 otherwise.
    pub(crate) fn round_starts(&mut self, round: u32, rounds: u32) {
        let stage = stage(round, rounds, self.single);
        if stage != self.stage {
            self.finish();
            self.stage = stage;
            self.stage_started = Instant::now();
        }
        // The round within its stage, 1 to 12.
        let stage_round = (round - 1) % ROUNDS + 1;
        // From the second round on, the average time of the finished rounds of the whole
        // operation gives the time left for this stage.
        let finished_rounds = u64::from(round - 1);
        let rounds_left = u64::from(ROUNDS - stage_round + 1);
        let elapsed = self.started.elapsed().as_secs();
        let note = match (elapsed * rounds_left).checked_div(finished_rounds) {
            Some(seconds) => format!("about {} left", duration(seconds)),
            None => String::new(),
        };
        self.draw(stage_round - 1, &note);
    }

    /// Finishes the stage on screen and starts the time estimate again, for a second operation
    /// shown under the first.
    pub(crate) fn next_operation(&mut self) {
        self.finish();
        self.started = Instant::now();
    }

    /// Shows the stage on screen as complete, with the time it took, and ends its line so that
    /// other text can follow. Does nothing when no stage is on screen.
    pub(crate) fn finish(&mut self) {
        if self.stage.is_empty() {
            return;
        }
        let note = format!(
            "done in {}",
            duration(self.stage_started.elapsed().as_secs())
        );
        let line = self.draw(ROUNDS, &note);
        if self.same_line {
            eprintln!();
        }
        // The finished stage belongs to the summary of a command shown one step at a time.
        flow::keep(Kind::Result, &[line]);
        self.stage = "";
        self.widest = 0;
    }

    /// One line: the stage, a bar with `completed` of 12 rounds filled, the round and a note.
    /// Returns the line as drawn.
    fn draw(&mut self, completed: u32, note: &str) -> String {
        let stage = format!("{:<10}", self.stage);
        let count = format!("{:>2}/{ROUNDS}", (completed + 1).min(ROUNDS));
        let bar = style::bar(completed, ROUNDS);
        // The visible width: stage, space, bar, two spaces, count, two spaces, note.
        let width = stage.len() + 1 + style::BAR_CELLS as usize + 2 + count.len() + 2 + note.len();
        let line = format!(
            "{} {bar}  {count}  {}",
            paint(ACCENT, stage),
            paint(MUTED, note)
        );
        if self.same_line {
            self.widest = self.widest.max(width);
            let padding = " ".repeat(self.widest - width);
            eprint!("\r{line}{padding}");
        } else {
            eprintln!("{line}");
        }
        line
    }
}

/// What the rounds of an operation do: an encryption encrypts in rounds 1 to 12 and checks in
/// rounds 13 to 24.
fn stage(round: u32, rounds: u32, single: &'static str) -> &'static str {
    match (rounds, round) {
        (ENCRYPTION_ROUNDS, round) if round <= ROUNDS => "Encrypting",
        (ENCRYPTION_ROUNDS, _) => "Checking",
        _ => single,
    }
}

/// Seconds in a minute, an hour and a day, for the times the tool states.
pub(crate) const MINUTE: u64 = 60;
pub(crate) const HOUR: u64 = 60 * MINUTE;
pub(crate) const DAY: u64 = 24 * HOUR;

/// "45 s", "3 min 20 s", "2 h 5 min", "1 day 3 h".
pub(crate) fn duration(seconds: u64) -> String {
    match seconds {
        s if s < MINUTE => format!("{s} s"),
        s if s < HOUR => format!("{} min {} s", s / MINUTE, s % MINUTE),
        s if s < DAY => format!("{} h {} min", s / HOUR, (s % HOUR) / MINUTE),
        s => {
            let days = s / DAY;
            let unit = if days == 1 { "day" } else { "days" };
            format!("{days} {unit} {} h", (s % DAY) / HOUR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Leaving a private screen waits while the drawing lock is held, as a cancel holds it from
    /// its start until the tool has ended: a cancel then sees the screen left only once it is
    /// (AUD-051-SEC001).
    #[test]
    fn leaving_a_private_screen_waits_for_the_drawing_lock() {
        let held = hidden_input::drawing();
        let (started, starts) = std::sync::mpsc::channel();
        let leaving = std::thread::spawn(move || {
            let screen = PrivateScreen::enter_to_show(&Input::terminal_only());
            started.send(()).unwrap();
            drop(screen);
        });
        starts.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            !leaving.is_finished(),
            "the screen was left under the held lock"
        );
        drop(held);
        leaving.join().unwrap();
    }

    /// Only a command with --stdin is told to use it when there is no terminal (AUD-010).
    #[test]
    fn the_advice_without_a_terminal_names_only_what_the_command_has() {
        assert!(no_terminal_advice(true).contains("--stdin"));
        let without = no_terminal_advice(false);
        assert!(!without.contains("--stdin"), "{without}");
        assert!(without.contains("Run the command in a terminal"));
        assert!(Input::new(false).can_ask_again() && Input::terminal_only().can_ask_again());
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(200), "3 min 20 s");
        assert_eq!(duration(7_500), "2 h 5 min");
        assert_eq!(duration(97_200), "1 day 3 h");
        assert_eq!(duration(3 * 86_400), "3 days 0 h");
    }
}
