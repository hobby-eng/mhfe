//! The menu that `mhfe` shows when it starts without arguments in a terminal, as from a
//! double-click or a launcher script next to it.
//!
//! Each entry runs a command exactly as if it had been typed after `mhfe` and shows that command
//! in grey, so that the person can type it later; the command asks for its settings itself. An
//! entry is chosen with the arrow keys and Enter or at once with its number; Escape, or q, quits.
//! After a command the menu waits for Enter, so that a window opened by a double-click stays until
//! its result has been read. Password generation instead repeats on Enter and returns to the menu
//! on Escape, with each password shown on the private screen. The self-test asks first whether to
//! run the published vectors too, which take minutes.
//!
//! A command runs as a process of its own on the same terminal, so that it is isolated as a typed
//! one is, with its own empty network, which only a process of one thread can enter. Isolation
//! cannot be undone, and the menu must stay free to start the fast mode later. The menu itself
//! reads only keys and the kind of a password.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use anstream::eprintln;
use clap::CommandFactory;

use crate::choice::{self, draw_entries, redraw_from, write_control, Answer, Question};
use crate::container_repair;
use crate::exit::{self, Failure, SUCCESS};
use crate::hidden_input::{self, Key};
use crate::made_password::PasswordKind;
use crate::readme;
use crate::settings::Operation;
use crate::style;
use crate::{self_test, serve, show_failure, startup, terminal, Cli};

/// What an entry does when it is chosen.
enum Action {
    /// Runs `mhfe` with these arguments.
    Run(Vec<OsString>),
    /// Shows `mhfe --help`.
    Help,
    /// Makes passwords until the person returns to the menu.
    Password,
    /// Repairs a container phrase, or makes repair words for one, as the person chooses.
    Repair,
    /// Tests every part, with the published vectors or without, as the person chooses.
    SelfTest,
    Quit,
}

struct Entry {
    label: String,
    /// The typed command that does the same, shown in grey; empty for Quit.
    command: String,
    action: Action,
}

impl Entry {
    /// An entry for a command without options, labelled with the summary that `mhfe --help`
    /// gives for it.
    fn command(name: &str) -> Self {
        let label = Cli::command()
            .find_subcommand(name)
            .and_then(|command| command.get_about())
            .map(|about| about.to_string())
            .unwrap_or_else(|| name.to_owned());
        Self {
            label,
            command: format!("mhfe {name}"),
            action: Action::Run(vec![name.into()]),
        }
    }
}

/// The checks at start, then the menu; each of its commands runs them again in its own process,
/// with those of isolation, which the menu does not enter. When a check fails, the window that a
/// double-click opened stays until Enter, so that the failure can be read.
pub(crate) fn start() -> Result<i32, Failure> {
    if let Err(failure) = startup::check(startup::Checks::Menu) {
        // Ctrl+C at the wait restores the terminal, which the wait switches to single keys.
        terminal::stop_on_ctrl_c();
        eprintln!();
        wait_for_enter("Press Enter to quit.")?;
        return Err(failure);
    }
    terminal::stop_on_ctrl_c();
    run()
}

fn run() -> Result<i32, Failure> {
    let header_lines = draw_header();
    let entries = entries();
    let mut selected = 0;
    // The lines the menu takes on the screen: the first time its title, blank lines and hint too,
    // later the wait to return to it.
    let mut menu_lines = header_lines;
    loop {
        eprintln!();
        menu_lines += 1;
        let chosen = choose(&entries, &mut selected, &mut menu_lines)?;
        // The menu leaves the screen once an entry is chosen, so that nothing of it stands above
        // what the entry shows: a command's steps, and then its summary in the menu's place.
        write_control(&redraw_from(menu_lines))?;
        let Some(chosen) = chosen else {
            return Ok(SUCCESS);
        };
        menu_lines = 0;
        match &entries[chosen].action {
            Action::Quit => return Ok(SUCCESS),
            Action::Help => Cli::command().print_long_help()?,
            Action::Password => match make_passwords() {
                Ok(()) => continue,
                Err(failure) => show_failure(&failure),
            },
            // Escape at the question of either returns to the menu.
            Action::Repair => {
                if !run_asked(repair_or_make_words()) {
                    continue;
                }
            }
            Action::SelfTest => {
                if !run_asked(which_self_test()) {
                    continue;
                }
            }
            Action::Run(arguments) => run_shown(arguments),
        }
        eprintln!();
        let wait = "Press Enter to return to the menu (Esc quits).";
        if !wait_for_enter(wait)? {
            return Ok(SUCCESS);
        }
        // The blank line and the rows of the wait.
        menu_lines = 1 + style::rows(wait);
    }
}

/// The menu heading, also redrawn after a width change discards the old layout.
fn draw_header() -> usize {
    let title_lines = style::title("Memory-Hard Feistel Encryption for BIP39 Mnemonics");
    eprintln!();
    title_lines
        + 1
        + style::hint("Encrypts a seed phrase into a password-protected container and recovers it.")
}

/// The entries: the fast mode first when a browser tool and its checksum file lie next to the
/// program, as a double-click served it at once before there was a menu.
fn entries() -> Vec<Entry> {
    let mut entries = Vec::new();
    match serve::page_next_to_program() {
        Ok(Some(page)) => {
            let mut entry = Entry::command("serve");
            entry.command = format!("mhfe serve {}", serve::file_name(&page));
            entry.action = Action::Run(vec!["serve".into(), page.into_os_string()]);
            entries.push(entry);
        }
        Ok(None) => {}
        Err(failure) => {
            eprintln!();
            style::warn("The fast mode is not offered.", &failure.message);
        }
    }
    for name in ["encrypt", "decrypt", "check", "rekey"] {
        entries.push(Entry::command(name));
    }
    // Both repair commands under one entry, which asks which (repair_or_make_words).
    entries.push(Entry {
        label: "Repair a container phrase, or make its repair words".to_owned(),
        command: "mhfe repair".to_owned(),
        action: Action::Repair,
    });
    // Passwords are made again on Enter until one suits (make_passwords).
    entries.push(Entry {
        action: Action::Password,
        ..Entry::command("password")
    });
    // With the published vectors or without, which the entry asks (which_self_test).
    entries.push(Entry {
        action: Action::SelfTest,
        ..Entry::command("self-test")
    });
    entries.push(Entry {
        label: "Show every command and option".to_owned(),
        command: "mhfe --help".to_owned(),
        action: Action::Help,
    });
    entries.push(Entry {
        label: "Quit".to_owned(),
        command: String::new(),
        action: Action::Quit,
    });
    entries
}

/// Draws the entries and reads keys until one is chosen; `None` means quit. `selected` keeps the
/// highlighted entry for the next time the menu is shown.
fn choose(
    entries: &[Entry],
    selected: &mut usize,
    menu_lines: &mut usize,
) -> Result<Option<usize>, Failure> {
    // The terminal reads single keys before the menu appears, as a hidden prompt does, so that a
    // key pressed as soon as the menu shows is read as a key and never echoed.
    hidden_input::with_keys(|next_key| {
        let mut columns = hidden_input::columns();
        let mut drawn_lines = draw(entries, *selected);
        *menu_lines += drawn_lines;
        loop {
            let key = next_key()?;
            let current_columns = hidden_input::columns();
            if current_columns != columns {
                // Terminals differ in whether a resize reflows existing rows. Discard that
                // layout before any key, including Enter or Escape, uses its old row count.
                write_control("\x1b[2J\x1b[H")?;
                *menu_lines = draw_header();
                eprintln!();
                drawn_lines = draw(entries, *selected);
                *menu_lines += 1 + drawn_lines;
                columns = current_columns;
            }
            match key {
                Key::Up => *selected = (*selected + entries.len() - 1) % entries.len(),
                Key::Down => *selected = (*selected + 1) % entries.len(),
                Key::Enter => return Ok(Some(*selected)),
                Key::Digit(number) if usize::from(number) <= entries.len() => {
                    *selected = usize::from(number) - 1;
                    return Ok(Some(*selected));
                }
                Key::Quit => return Ok(None),
                Key::Digit(_) | Key::Help | Key::PageUp | Key::PageDown | Key::Other => continue,
            }
            write_control(&redraw_from(drawn_lines))?;
            *menu_lines = menu_lines.saturating_sub(drawn_lines);
            drawn_lines = draw(entries, *selected);
            *menu_lines += drawn_lines;
        }
    })
}

/// Draws the menu and returns how many lines it took: the entries with their commands in grey,
/// then the hint line.
fn draw(entries: &[Entry], selected: usize) -> usize {
    let lines: Vec<(&str, &str)> = entries
        .iter()
        .map(|entry| (entry.label.as_str(), entry.command.as_str()))
        .collect();
    let entry_lines = draw_entries(&lines, selected);
    eprintln!();
    // Only the first nine entries have a number key.
    let last = entries.len().min(choice::DIGIT_KEYS);
    let hint_lines = style::hint(&format!(
        "↑ ↓ choose · Enter runs · 1 to {last} run at once · Esc quits"
    ));
    entry_lines + 1 + hint_lines
}

/// Runs the command a question of the menu chose, or shows why it could not ask; false when the
/// person went back with Escape and no command runs.
fn run_asked(asked: Result<Option<Vec<OsString>>, Failure>) -> bool {
    match asked {
        Ok(Some(arguments)) => run_shown(&arguments),
        Ok(None) => return false,
        Err(failure) => show_failure(&failure),
    }
    true
}

/// Runs a command of the menu and shows its failure, after which the menu comes back.
fn run_shown(arguments: &[OsString]) {
    if let Err(failure) = run_command(arguments) {
        show_failure(&failure);
    }
}

/// Whether the menu runs a command, from its start until [`run_command`] has decided what follows.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Runs `mhfe` with `arguments` as a process of its own on this terminal and returns its exit code,
/// once it has shown what it had to show ([`run_waited`]). A command that crashed or was killed
/// could not put the terminal back or leave its screen, so that is done here. A stop of the whole
/// tool ends it here, silently, as the command has said so: exit codes cannot tell it from q in a
/// list, which ends the command alone.
fn run_command(arguments: &[OsString]) -> Result<i32, Failure> {
    let settings = secret_protection_core::TerminalState::save()
        .map_err(|error| hidden_input::terminal_error("read the settings of", &error))?;
    let mut command = this_program()?;
    command.args(arguments);
    RUNNING.store(true, Ordering::SeqCst);
    let ended = run_waited(&mut command);
    let code = ended
        .as_ref()
        .ok()
        .and_then(|code| *code)
        .filter(|code| exit::is_own(*code));
    // Put back unless the command ended by itself, also after an error, which can come after the
    // command ran. A failure cannot be reported usefully here; the shell restores the terminal
    // when the tool ends.
    if code.is_none() {
        let _ = settings.restore();
        terminal::leave_screen_of_killed_command();
    }
    // A stop from here on is the menu's own, which the handler ends, saying so. One that came
    // before, which went on to the command and which it said, ends the menu silently: looked at
    // after the handover, so that none is lost between the two.
    RUNNING.store(false, Ordering::SeqCst);
    if secret_protection_core::stop_signal().is_some() {
        // An error is still shown: a command that could not be ended may run on.
        if let Err(error) = ended {
            show_failure(&error.into());
        }
        std::process::exit(exit::CANCELLED);
    }
    ended?;
    code.ok_or_else(|| Failure::internal("The command crashed or was killed."))
}

/// Starts the command and waits for it: its exit code, or `None` where the system ended it, so that
/// it cleaned up nothing. secret-protection-core's `run_passing_stop_signals` passes on to it the
/// stop signals that reach the menu alone, and reaps it only once they stop going to it, so that
/// its number reaches no other process.
#[cfg(not(windows))]
fn run_waited(command: &mut Command) -> io::Result<Option<i32>> {
    secret_protection_core::run_passing_stop_signals(command)
        .map(|ended| (!ended.killed()).then_some(ended.code()))
}

/// On Windows Ctrl+C reaches the command by itself only once it runs on the console; one that came
/// before reached the menu alone, which leaves it to the command. So no command starts after a
/// stop, which ends the menu as its own. One still running [`STOP_GRACE`] after a stop, or once
/// waiting for it fails, is not left on the console: the system is asked to end it and it is
/// waited for, `None` then, as for a crash, and an error of either says that it may run on. The
/// event is not sent to the console again, which would reach every program on it.
#[cfg(windows)]
fn run_waited(command: &mut Command) -> io::Result<Option<i32>> {
    use std::time::{Duration, Instant};
    if secret_protection_core::stop_signal().is_some() {
        // Nothing started, and the screen is the menu's: ended as the handler ends it.
        RUNNING.store(false, Ordering::SeqCst);
        terminal::exit_cancelled();
    }
    let mut child = command.spawn()?;
    let mut stopped = None;
    loop {
        let waited = child.try_wait();
        let too_late = secret_protection_core::stop_signal()
            .is_some_and(|_| stopped.get_or_insert_with(Instant::now).elapsed() >= STOP_GRACE);
        match waited {
            // A crash's status, an NTSTATUS, is negative.
            Ok(Some(status)) => return Ok(status.code().filter(|code| *code >= 0)),
            Ok(None) if !too_late => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let ended = child.kill().and_then(|()| child.wait()).map_err(|error| {
                    io::Error::other(format!("the command could not be ended: {error}"))
                });
                return waited.and(ended).map(|_| None);
            }
        }
    }
}

/// How long a command of the menu has to end by itself after a stop before the system is asked to
/// end it, as one that Ctrl+C reached does at once.
#[cfg(windows)]
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// This program, to start a command of the menu: secret-protection-core's `own_program`, on Linux
/// the file this process runs, so that a file renamed, moved or replaced at its path meanwhile
/// does not run in its place.
fn this_program() -> io::Result<Command> {
    #[allow(unused_mut, reason = "only Unix names the program as it was started")]
    let mut command = Command::new(secret_protection_core::own_program()?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // The name it was started by, as in its help.
        command.arg0(std::env::args_os().next().unwrap_or_else(|| "mhfe".into()));
    }
    Ok(command)
}

/// For the handler of Ctrl+C and of the signals that end the tool like it: whether a command runs,
/// to which secret-protection-core passes them on and which then stops by itself; [`run_command`]
/// ends the tool after it.
pub(crate) fn runs_a_command() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

/// Asks which kind of password to make and runs `mhfe password --repeat`, which makes it again on
/// every Enter until Escape returns to the menu.
fn make_passwords() -> Result<(), Failure> {
    let question = Question {
        text: "What kind of password?",
        explanation: &[],
        more: Some(readme::PASSWORD),
        record: None,
    };
    let mut answers: Vec<Answer> = PasswordKind::MADE
        .into_iter()
        .map(PasswordKind::answer)
        .collect();
    answers.push(Answer::new(
        "Words from real dice",
        "you roll five dice for each word",
    ));
    // Escape here returns to the menu too.
    let Some(chosen) = choice::choose(&question, &answers, None)? else {
        return Ok(());
    };
    let mut arguments = vec![OsString::from("password"), OsString::from("--repeat")];
    match PasswordKind::MADE.get(chosen) {
        Some(kind) => arguments.extend(kind.password_option().map(OsString::from)),
        None => arguments.push(OsString::from("--dice")),
    }
    match run_command(&arguments)? {
        // A command that was cancelled alone has said so itself.
        SUCCESS | exit::CANCELLED => Ok(()),
        code => Err(Failure::shown(code)),
    }
}

/// Asks whether to repair a container phrase or to make repair words for one; the arguments of the
/// command, or `None` on Escape.
fn repair_or_make_words() -> Result<Option<Vec<OsString>>, Failure> {
    let question = Question {
        text: "Repair a container phrase, or make repair words for one?",
        explanation: &[],
        more: Some(readme::REPAIR),
        record: None,
    };
    let answers = [
        Answer::new(
            Operation::Repair.title(),
            "with its repair words, without the password",
        ),
        Answer::new(container_repair::WORDS_TITLE, "for a container you have"),
    ];
    let command = match choice::choose(&question, &answers, None)? {
        Some(0) => "repair",
        Some(_) => "repair-words",
        None => return Ok(None),
    };
    Ok(Some(vec![OsString::from(command)]))
}

/// The commands of the answers of [`which_self_test`], in their order.
const SELF_TESTS: [&[&str]; 2] = [&["self-test"], &["self-test", "--vectors"]];

/// Asks whether to test every part alone, in seconds, or with the published vectors, in minutes;
/// the arguments of the command, or `None` on Escape.
fn which_self_test() -> Result<Option<Vec<OsString>>, Failure> {
    let question = Question {
        text: "Which test?",
        explanation: &[],
        more: Some(readme::SELF_TEST),
        record: None,
    };
    let answers = [
        Answer::new("Every part", "a few seconds"),
        Answer::new(
            "Every part and the published vectors",
            self_test::vectors_cost(),
        ),
    ];
    let Some(answer) = choice::choose(&question, &answers, None)? else {
        return Ok(None);
    };
    Ok(Some(
        SELF_TESTS[answer].iter().map(OsString::from).collect(),
    ))
}

/// Waits for Enter; false on Escape or its aliases. The caller decides where those keys lead.
pub(crate) fn wait_for_enter(prompt: &str) -> Result<bool, Failure> {
    // Switched before the question appears, as in choose().
    let back = hidden_input::with_keys(|next_key| {
        style::prompt(prompt);
        io::stderr().flush()?;
        loop {
            match next_key()? {
                Key::Enter => return Ok(true),
                Key::Quit => return Ok(false),
                _ => continue,
            }
        }
    });
    // The key itself was not shown.
    eprintln!();
    back
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::LINE_WIDTH;
    use clap::Parser;

    #[test]
    fn every_entry_is_a_valid_command() {
        for entry in entries() {
            match entry.action {
                Action::Run(arguments) => {
                    let typed = std::iter::once(OsString::from("mhfe")).chain(arguments);
                    assert!(Cli::try_parse_from(typed).is_ok(), "{}", entry.command);
                }
                Action::Password => {
                    assert!(Cli::try_parse_from(["mhfe", "password", "--repeat"]).is_ok());
                }
                Action::Repair => {
                    assert!(Cli::try_parse_from(["mhfe", "repair"]).is_ok());
                    assert!(Cli::try_parse_from(["mhfe", "repair-words"]).is_ok());
                }
                // The answers of which_self_test: every part, then with the published vectors.
                Action::SelfTest => {
                    for arguments in SELF_TESTS {
                        let typed = std::iter::once("mhfe").chain(arguments.iter().copied());
                        assert!(Cli::try_parse_from(typed).is_ok(), "{arguments:?}");
                    }
                    assert_eq!(SELF_TESTS[1].last(), Some(&"--vectors"));
                    assert!(!SELF_TESTS[0].contains(&"--vectors"));
                }
                Action::Help | Action::Quit => {}
            }
        }
    }

    #[test]
    fn entries_are_labelled_with_the_command_summaries() {
        let labels: Vec<String> = entries().into_iter().map(|entry| entry.label).collect();
        assert!(labels.contains(&"Encrypt a seed phrase into a container".to_owned()));
        assert_eq!(labels.last().map(String::as_str), Some("Quit"));
    }

    #[test]
    fn every_menu_line_fits_the_width() {
        let entries = entries();
        let label_width = entries.iter().map(|entry| entry.label.len()).max().unwrap();
        // The fast mode's entry, shown when a browser tool lies next to the program, with the
        // name of the package's tool page.
        let fast_mode = "mhfe serve tool.html".len();
        let longest_command = entries
            .iter()
            .map(|entry| entry.command.len())
            .chain([fast_mode])
            .max()
            .unwrap();
        assert!(5 + label_width + 2 + longest_command <= LINE_WIDTH);
    }
}
