//! What the tool does around mhfe-core's isolation, which keeps secrets inside this process and the
//! process offline:
//!
//! - [`enter`] closes the descriptors the process was started with, opens the terminal of the
//!   private screen, applies that isolation and keeps what it read back, which [`CoreDumpCheck`]
//!   and [`IsolationCheck`] report as parts of the checks at start (startup.rs) and of
//!   `mhfe self-test`;
//! - on Unix, Ctrl+C, SIGTERM and a closed terminal (SIGHUP) run the tool's stop handler on a
//!   thread of its own, and Ctrl+\ and Ctrl+Z end the tool as Ctrl+C does, so that no key leaves a
//!   secret on the screen;
//! - a scope without swap, or a question when swap could write memory to a disk without
//!   encryption, as secret-protection-core tells it. Argon2's work area is kept out of swap only
//!   where the limit on locked memory holds all of it (src/memory.rs), and from its blocks a
//!   password guess can be tested cheaply, so unencrypted swap matters.

#![allow(
    unsafe_code,
    reason = "sigaction, sigemptyset, raise, kill, waitid, pipe, read, write, fcntl, fstat, \
              getrlimit, getsid, getpid and _exit are operating-system calls that Rust offers only \
              through unsafe foreign functions, and secret-protection-core's close_inherited is \
              unsafe"
)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use mhfe::self_check::{ComponentCheck, ComponentOutcome, Tier};
use mhfe_core::protect::Isolation;
use secret_protection_core::{NoSwap, Options, SwapError};

use crate::exit::Failure;

/// What [`enter`] read back; unset in a process that did not call it, such as the start menu.
static REPORT: OnceLock<Isolation> = OnceLock::new();
/// Whether [`enter`] closed every descriptor that the program starting this one left open.
static INHERITED_CLOSED: AtomicBool = AtomicBool::new(false);
/// Whether [`enter`] opened the terminal of the private screen before the isolation, which refuses
/// that open later (terminal.rs).
static SCREEN_PREPARED: AtomicBool = AtomicBool::new(false);

/// The protections a command adds to those every isolation applies, none of which it needs: on
/// Linux no file locks, no `sendmsg` and signals only to itself; on Linux and Windows a limit on
/// its memory; on Unix but Android and iOS no controlling terminal, so that no code in the process
/// can type commands into it, while the terminal stays on the standard streams and its Ctrl+C still
/// reaches the tool; on Windows no new executable code and only DLLs that Microsoft signed. Each
/// system ignores the others' options.
fn options() -> Options {
    Options::new()
        .refuse_file_locks()
        .refuse_sendmsg()
        .signals_to_self_only()
        .leave_terminal()
        .refuse_dynamic_code()
        .microsoft_signed_only()
        .limit_memory(memory_limit_mebibytes())
}

/// The most memory a command may use for its data, in MiB: what the computer had free at its start
/// and 256 MiB for the program around Argon2's work area, which the command holds to that free
/// memory (mhfe::engine::check_can_run). A runaway allocation then ends the command rather than
/// pushing memory that holds secrets out to swap. 0, no limit, where free memory is not known or
/// is above what secret-protection-core takes, 65,535 MiB, as a high memory level needs.
fn memory_limit_mebibytes() -> u16 {
    /// Room for the program beside the work area: its threads' stacks, buffers and the rest.
    const PROGRAM_MIB: u64 = 256;
    // A test build under AddressSanitizer, whose shadow memory of terabytes counts as data, could
    // map nothing more under the limit (AUD-054-BLD001). No release build has this switch.
    if cfg!(test) && std::env::var_os(SANITIZER).is_some() {
        return 0;
    }
    mhfe::engine::available_memory_bytes()
        .map(|bytes| bytes / (1 << 20) + PROGRAM_MIB)
        .and_then(|mebibytes| u16::try_from(mebibytes).ok())
        .unwrap_or(0)
}

/// Set by the documented AddressSanitizer run of the tests (docs/audits/TARGETS.md).
const SANITIZER: &str = "MHFE_TEST_SANITIZER";

/// Applies what this system offers against a secret leaving the process, for good, and keeps what
/// reads back as holding. All of it takes a process of one thread (main.rs). Isolation leaves
/// open descriptors usable, so those the process was started with are closed first; then the
/// terminal of the private screen is opened, which the isolation would refuse later (terminal.rs).
pub(crate) fn enter() {
    REPORT.get_or_init(|| {
        let kept = close_inherited();
        // Where standard error is no terminal there is no private screen to prepare.
        let screen = secret_protection_core::PrivateScreen::prepare()
            .ok()
            .flatten();
        SCREEN_PREPARED.store(screen.is_some(), Ordering::Relaxed);
        let report = Isolation::enter_with(options());
        let expected: Vec<i32> = [0, 1, 2].into_iter().chain(kept).chain(screen).collect();
        INHERITED_CLOSED.store(only(&expected), Ordering::Relaxed);
        report
    });
}

/// Whether secret-protection-core's census of the process finds no descriptor open but `expected`
/// and no shared memory it can write: the check to make after isolation, as no new channel can open
/// then. The check at start relies on it on Unix only: on Windows the census also lists the
/// handles a process opens for itself.
fn only(expected: &[i32]) -> bool {
    secret_protection_core::open_channels().is_ok_and(|channels| channels.only(expected).is_ok())
}

/// Closes every descriptor above standard input, output and error through secret-protection-core:
/// one the starting program left open, such as a socket, a pipe or a file open for writing, would
/// stay a way out of isolation. None is kept: the tool needs none of them. On Windows the handles
/// the process inherited but the standard ones are closed, the table read back. Returns the
/// descriptors that stayed, which [`only`] then expects.
fn close_inherited() -> Vec<i32> {
    // SAFETY: called first in a command's preparation (main.rs), while the process has one thread
    // and nothing in it owns a descriptor from 3 on: the tool opens its files later.
    unsafe { secret_protection_core::close_inherited(secret_protection_core::Keep::Nothing) }
        .unwrap_or_default()
}

/// Whether a private screen can be entered as far as the isolation goes: on Unix, after [`enter`],
/// only on the terminal it prepared, which it could not where standard error is reached through a
/// name such as `/dev/tty`, or by a user who may not open it, as after `su` (AUD-053-SEC003).
pub(crate) fn private_screen_possible() -> bool {
    !cfg!(unix) || REPORT.get().is_none() || SCREEN_PREPARED.load(Ordering::Relaxed)
}

/// What holds against a secret leaving the process, as [`enter`] read it back; before it, nothing.
pub(crate) fn report() -> Isolation {
    REPORT.get().copied().unwrap_or_default()
}

/// Stands in for [`enter`] in a test, where the real one would limit every other test of the
/// process for good: it reports what the checks ask for, so that a whole set of them can pass.
#[cfg(test)]
pub(crate) fn inject_report() {
    let mut report = Isolation::default();
    report.no_core_dumps = true;
    report.no_memory_reading = true;
    report.no_new_sockets = true;
    report.whole_process = true;
    report.file_locks_refused = true;
    report.sendmsg_refused = true;
    report.signals_to_self_only = true;
    report.memory_limited = true;
    report.no_controlling_terminal = true;
    report.dynamic_code_refused = true;
    report.microsoft_signed_only = true;
    INHERITED_CLOSED.store(true, Ordering::Relaxed);
    SCREEN_PREPARED.store(true, Ordering::Relaxed);
    REPORT.get_or_init(|| report);
}

/// Ctrl+\ (SIGQUIT) and Ctrl+Z (SIGTSTP) interrupt the tool as Ctrl+C does, so that its handler
/// (terminal::stop_on_ctrl_c) restores the terminal and leaves a private screen: by default the
/// first would end the tool and the second stop it with a secret still on the screen
/// (AUD-015-SEC004). A handler, unlike an ignored signal, is reset for a program the tool starts,
/// such as the browser of `mhfe serve`. Returns whether both handlers read back as set, as every
/// protection is read back before it is relied on.
pub(crate) fn interrupt_on_quit_and_suspend() -> bool {
    #[cfg(not(unix))]
    {
        true
    }
    #[cfg(unix)]
    {
        extern "C" fn interrupt(_signal: libc::c_int) {
            // SAFETY: raise is async-signal-safe (POSIX.1-2008, 2.4.3); the handler of SIGINT
            // (on_stop_signals) only writes to the pipe its thread waits on.
            unsafe { libc::raise(libc::SIGINT) };
        }
        handle(&[libc::SIGQUIT, libc::SIGTSTP], interrupt)
    }
}

/// The write end of the pipe of [`on_stop_signals`], -1 before it is made.
#[cfg(unix)]
static STOP_PIPE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Runs `stop` on a thread of its own each time SIGINT (Ctrl+C), SIGTERM or SIGHUP (a closed
/// terminal) arrives, also inside an Argon2 round. The signal handler only writes one byte to a
/// pipe, which is async-signal-safe (POSIX.1-2008, 2.4.3); the thread that reads it may do what
/// `stop` needs, such as restoring the terminal and ending the tool. The thread is started after
/// [`enter`], so it inherits the isolation. Returns whether the pipe, the thread and every handler
/// are in place.
#[cfg(unix)]
pub(crate) fn on_stop_signals(stop: impl Fn() + Send + 'static) -> bool {
    use std::sync::atomic::Ordering;
    extern "C" fn write_byte(_signal: libc::c_int) {
        let byte = 0u8;
        // SAFETY: write is async-signal-safe and reads one byte of this frame; a full pipe or a
        // closed one refuses it without blocking, and a stop is then on its way already.
        unsafe {
            libc::write(
                STOP_PIPE.load(Ordering::Relaxed),
                (&raw const byte).cast(),
                1,
            )
        };
    }
    let mut ends = [0 as libc::c_int; 2];
    // SAFETY: pipe writes two descriptors into the array, which lives for the call.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
        return false;
    }
    let [read_end, write_end] = ends;
    // SAFETY: fcntl takes integers, and both descriptors are this process's own. A program the
    // tool starts, such as the browser of `mhfe serve`, gets neither, and a write never blocks.
    let flags_set = unsafe {
        libc::fcntl(read_end, libc::F_SETFD, libc::FD_CLOEXEC) == 0
            && libc::fcntl(write_end, libc::F_SETFD, libc::FD_CLOEXEC) == 0
            && libc::fcntl(write_end, libc::F_SETFL, libc::O_NONBLOCK) == 0
    };
    STOP_PIPE.store(write_end, Ordering::Relaxed);
    let reader = std::thread::Builder::new()
        .name("stop".to_owned())
        .spawn(move || {
            let mut byte = 0u8;
            loop {
                // SAFETY: read writes at most one byte into `byte`, which lives for the call.
                match unsafe { libc::read(read_end, (&raw mut byte).cast(), 1) } {
                    1 => stop(),
                    -1 if std::io::Error::last_os_error().kind()
                        == std::io::ErrorKind::Interrupted => {}
                    _ => return,
                }
            }
        });
    flags_set && reader.is_ok() && handle(&[libc::SIGINT, libc::SIGTERM, libc::SIGHUP], write_byte)
}

/// Sets `handler` for each of `signals`, restarting the calls it interrupts, and returns whether
/// every one reads back as set, as every protection is read back before it is relied on.
#[cfg(unix)]
fn handle(signals: &[libc::c_int], handler: extern "C" fn(libc::c_int)) -> bool {
    let handler = handler as libc::sighandler_t;
    let mut set = true;
    for &signal in signals {
        // SAFETY: a zeroed sigaction is a valid empty one; every field set below is a plain value,
        // and sigaction reads the first structure and writes the second only during the call.
        let in_force = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            let mut current: libc::sigaction = std::mem::zeroed();
            libc::sigaction(signal, &action, std::ptr::null_mut()) == 0
                && libc::sigaction(signal, std::ptr::null(), &mut current) == 0
                && current.sa_sigaction == handler
        };
        set &= in_force;
    }
    set
}

/// Waits until `process`, a child of this one, has ended, and leaves it to be reaped by
/// [`std::process::Child::wait`]: until then its number stays its own, so that
/// [`pass_on_termination`] cannot reach another process that took that number. Windows passes
/// nothing on.
pub(crate) fn wait_unreaped(process: u32) {
    #[cfg(unix)]
    loop {
        // SAFETY: a zeroed siginfo_t is a valid one to write into; waitid takes integers and writes
        // that struct, which lives for the call. WNOWAIT leaves the child to be reaped.
        let waited = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                libc::id_t::from(process),
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if waited == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
        {
            break;
        }
    }
    #[cfg(not(unix))]
    let _ = process;
}

/// Passes on to `process`, a command of the start menu, a request to end that reached the menu
/// alone, as SIGTERM does. A console's events reach every process on it, so Windows needs nothing.
pub(crate) fn pass_on_termination(process: u32) {
    #[cfg(unix)]
    // SAFETY: kill takes integers and touches no memory of this process.
    unsafe {
        libc::kill(process as libc::pid_t, libc::SIGTERM);
        // A command that Ctrl+Z stopped before it set its handlers takes the signal only once it
        // runs, and the menu would wait for it for ever: a wait does not see a stop.
        libc::kill(process as libc::pid_t, libc::SIGCONT);
    }
    #[cfg(not(unix))]
    let _ = process;
}

/// The identifier of [`CoreDumpCheck`] in a self-check report.
pub(crate) const CORE_DUMPS_ID: &str = "core-dumps";

/// The `core-dumps` check: a crash writes no core dump of this process, as [`enter`] read it back.
pub(crate) struct CoreDumpCheck;

impl CoreDumpCheck {
    /// Failed when a crash could write memory, secrets included, to a disk. Windows has no such
    /// setting: its error reports hold the threads' stacks and registers in any case, and isolation
    /// asks them to leave out the heap, which Windows does not let it read back, so the check says
    /// so and never stops a command there.
    fn outcome(no_core_dumps: bool) -> ComponentOutcome {
        match (cfg!(windows), no_core_dumps) {
            (true, _) => ComponentOutcome::NotAvailable(
                "error reports hold the stacks, and the heap unless Windows leaves it out"
                    .to_owned(),
            ),
            (false, true) => ComponentOutcome::Passed,
            (false, false) => ComponentOutcome::Failed("the kernel still allows them".to_owned()),
        }
    }
}

impl ComponentCheck for CoreDumpCheck {
    fn id(&self) -> &'static str {
        CORE_DUMPS_ID
    }

    fn label(&self) -> &'static str {
        "Core dumps"
    }

    fn run(&mut self, _: Tier) -> ComponentOutcome {
        Self::outcome(report().no_core_dumps)
    }
}

/// The identifier of [`IsolationCheck`] in a self-check report.
pub(crate) const ISOLATION_ID: &str = "isolation";

/// The `isolation` check: whether [`enter`] kept other programs out of the memory of this process,
/// closed the network, refused file writes, covered every thread, on Unix closed the descriptors
/// the process was started with, and refused what [`options`] asks for on this system. Memory that
/// other programs could read fails it, and
/// the command stops before it reads a secret: every secret would be theirs. The rest is not a
/// failure: the summary of a command warns of what stays open, and the command goes on, as it must
/// on Windows, whose network only an administrator can close for a program.
pub(crate) struct IsolationCheck;

/// The detail of an [`IsolationCheck`] that failed.
pub(crate) const MEMORY_OPEN: &str = "other programs could read the memory";

impl IsolationCheck {
    /// `leads_session`: the process is the first program of its terminal's session, which keeps
    /// the terminal, as giving it up would hang the session up; no shell reads it after that
    /// program ends, so the terminal kept is no gap there.
    fn outcome(
        isolation: Isolation,
        inherited_closed: bool,
        leads_session: bool,
    ) -> ComponentOutcome {
        if !isolation.no_memory_reading {
            return ComponentOutcome::Failed(MEMORY_OPEN.to_owned());
        }
        let gaps: Vec<&str> = [
            (
                isolation.no_new_sockets || isolation.empty_network,
                "the network stays open",
            ),
            (isolation.no_file_changes, "file writes stay open"),
            (
                isolation.whole_process,
                "threads started before it are left out",
            ),
            (
                !cfg!(unix) || inherited_closed,
                "files and connections it was started with stay open",
            ),
            // What `options` asks for on this system and did not get.
            (
                !cfg!(target_os = "linux") || isolation.file_locks_refused,
                "file locks stay open",
            ),
            (
                !cfg!(target_os = "linux") || isolation.sendmsg_refused,
                "sendmsg stays open",
            ),
            (
                !cfg!(target_os = "linux") || isolation.signals_to_self_only,
                "signals to other programs stay open",
            ),
            (
                !cfg!(any(target_os = "linux", windows))
                    || isolation.memory_limited
                    || memory_limit_mebibytes() == 0,
                "memory is not limited",
            ),
            (
                !cfg!(any(target_os = "linux", target_os = "macos"))
                    || isolation.no_controlling_terminal
                    || leads_session,
                "code in the tool could type into the terminal",
            ),
            (
                !cfg!(windows) || isolation.dynamic_code_refused,
                "new executable code stays allowed",
            ),
            (
                !cfg!(windows) || isolation.microsoft_signed_only,
                "DLLs that Microsoft did not sign may still load",
            ),
        ]
        .into_iter()
        .filter_map(|(holds, gap)| (!holds).then_some(gap))
        .collect();
        if gaps.is_empty() {
            ComponentOutcome::Passed
        } else {
            ComponentOutcome::Warning(format!("weaker than needed: {}", gaps.join(", ")))
        }
    }
}

impl ComponentCheck for IsolationCheck {
    fn id(&self) -> &'static str {
        ISOLATION_ID
    }

    fn label(&self) -> &'static str {
        "Isolation"
    }

    fn run(&mut self, _: Tier) -> ComponentOutcome {
        Self::outcome(
            report(),
            INHERITED_CLOSED.load(Ordering::Relaxed),
            leads_session(),
        )
    }
}

/// Whether this process leads its session, as the first program of a terminal does.
fn leads_session() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: getsid and getpid take and return integers and touch no memory.
        unsafe { libc::getsid(0) == libc::getpid() }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// A swap area through which memory could reach a disk unencrypted.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SwapArea {
    /// The device or file, as /proc/swaps names it, shown as secret-protection-core's
    /// `displayable_os` writes it: every character a terminal would act on, and every byte that is
    /// not UTF-8, escaped.
    pub name: String,
    /// True where nothing can tell whether swap is encrypted, as when /proc/swaps cannot be read.
    pub unknown: bool,
}

/// How a secret command stands towards swap, as its summary says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Swap {
    /// There is none.
    NotOnDisk,
    /// This process may use none, whatever swap the computer has.
    Forbidden,
    /// It could not be forbidden, but what reaches swap is encrypted or stays in memory.
    Encrypted,
    /// The person chose to go on with swap that is not encrypted, or that nothing can tell of.
    Allowed,
}

static SWAP: OnceLock<Swap> = OnceLock::new();

/// [`keep_off_swap`]'s result; `None` where swap cannot be told, as outside Linux.
pub(crate) fn swap() -> Option<Swap> {
    SWAP.get().copied()
}

/// Set for the program started again in a scope without swap, so that a limit that did not hold
/// does not start it again and again.
const IN_SCOPE: &str = "MHFE_IN_NO_SWAP_SCOPE";

/// Keeps a secret command's memory off the disk, on Linux, before it reads anything. Locking cannot
/// do it: the limit on locked memory is far below Argon2's work area, and a stack or a heap is not
/// locked. Where there is swap the program starts itself again in a scope of the user's systemd
/// without swap (secret-protection-core's `restart_without_swap`, with a scope of its own name),
/// as a page written before such a limit could still leave, unless its group or one above it may
/// limit its memory, which the new scope would not ([`scope_limits_memory`]). Where that is not
/// done, swap that secret-protection-core finds encrypted or in memory is accepted, and any other
/// is for the person to decide, which [`ask_about_swap`] asks after the checks at start.
pub(crate) fn keep_off_swap() -> Result<(), Failure> {
    if cfg!(target_os = "linux") {
        let swap = if !any_swap() {
            Swap::NotOnDisk
        } else if secret_protection_core::swap_forbidden()
            || !scope_limits_memory()
                && secret_protection_core::restart_without_swap(IN_SCOPE) == NoSwap::Forbidden
        {
            Swap::Forbidden
        } else {
            let areas = match secret_protection_core::unencrypted_swap() {
                Ok(areas) => areas
                    .iter()
                    .map(|path| SwapArea {
                        name: secret_protection_core::displayable_os(path.as_os_str()).into_owned(),
                        unknown: false,
                    })
                    .collect(),
                Err(SwapError::Unsupported) => return Ok(()),
                Err(_) => vec![SwapArea {
                    name: "/proc/swaps".to_owned(),
                    unknown: true,
                }],
            };
            if areas.is_empty() {
                Swap::Encrypted
            } else {
                // Asked after the checks at start, which may stop the command anyway.
                let _ = SWAP_TO_ASK.set(areas);
                return Ok(());
            }
        };
        // Set once: a process prepares one command.
        let _ = SWAP.set(swap);
    }
    Ok(())
}

/// Whether the control group this process runs in, or one above it, may limit its memory: a cgroup
/// v2 `memory.max` or `memory.high` other than "max", as a scope or a slice started with a memory
/// limit has. The scope of its own that [`keep_off_swap`] would start lies under the root slice of
/// the user's systemd, outside those groups, so it starts none where one has a limit, nor where
/// that cannot be read: the group under the last cgroup2 mount of the hierarchy's root in
/// mountinfo, which must list this process, and each group above it, the whole hierarchy only in
/// the first cgroup namespace, whose number the kernel fixes; v1's memory controller counts as a
/// limit. A group without the files has no limit.
fn scope_limits_memory() -> bool {
    let read = |path: &std::path::Path| std::fs::read_to_string(path);
    let (Ok(membership), Ok(mounts)) = (
        read("/proc/self/cgroup".as_ref()),
        read("/proc/self/mountinfo".as_ref()),
    ) else {
        return true;
    };
    let v1_memory = membership.lines().any(|line| {
        (line.split(':').nth(1)).is_some_and(|names| names.split(',').any(|name| name == "memory"))
    });
    // PROC_CGROUP_INIT_INO: a namespace of its own shows a part of the hierarchy as all of it.
    let first_namespace = std::fs::read_link("/proc/self/ns/cgroup")
        .is_ok_and(|link| link.as_os_str() == "cgroup:[4026531835]");
    let group = membership.lines().find_map(|line| line.strip_prefix("0::"));
    let below = group
        .filter(|group| first_namespace && !v1_memory && !group.contains("/.."))
        .and_then(|group| std::path::Path::new(group).strip_prefix("/").ok());
    // A line of mountinfo: ID, parent, device, root, mount point and options, " - ", then the type.
    let point = mounts.lines().rev().find_map(|line| {
        let (fields, kind) = line.split_once(" - ")?;
        let mut fields = fields.split(' ').skip(3);
        let (root, point) = (fields.next()?, fields.next()?);
        (root == "/" && kind.starts_with("cgroup2 ")).then_some(point)
    });
    let (Some(below), Some(point)) = (below, point) else {
        return true;
    };
    let folder = std::path::Path::new(point).join(below);
    let own = std::process::id().to_string();
    if !read(&folder.join("cgroup.procs")).is_ok_and(|procs| procs.lines().any(|pid| pid == own)) {
        return true;
    }
    folder
        .ancestors()
        .take(below.components().count() + 1)
        .any(|level| {
            ["memory.max", "memory.high"]
                .iter()
                .any(|file| match read(&level.join(file)) {
                    Ok(limit) => limit.trim() != "max",
                    Err(error) => error.kind() != std::io::ErrorKind::NotFound,
                })
        })
}

/// Whether any swap is in use, on a disk or in memory, as /proc/swaps lists it after its heading;
/// a list that cannot be read counts as swap.
fn any_swap() -> bool {
    std::fs::read_to_string("/proc/swaps").map_or(true, |swaps| {
        swaps.lines().skip(1).any(|line| !line.trim().is_empty())
    })
}

/// Swap on a disk without encryption that [`keep_off_swap`] could not keep this process out of,
/// which [`ask_about_swap`] asks about.
static SWAP_TO_ASK: OnceLock<Vec<SwapArea>> = OnceLock::new();

/// Asks whether to go on with swap that could write memory to a disk without encryption, after
/// the checks at start have passed; nothing where [`keep_off_swap`] found none.
pub(crate) fn ask_about_swap() -> Result<(), Failure> {
    if let Some(areas) = SWAP_TO_ASK.get() {
        crate::settings::ask_about_swap(areas)?;
        let _ = SWAP.set(Swap::Allowed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where core dumps can be turned off, a setting that reads back otherwise stops a command;
    /// Windows only says what its error reports hold.
    #[test]
    fn core_dumps_stop_a_command_only_where_they_can_be_turned_off() {
        let (off, on) = (CoreDumpCheck::outcome(true), CoreDumpCheck::outcome(false));
        if cfg!(windows) {
            assert_eq!(off.name(), "notAvailable");
            assert_eq!(on.name(), "notAvailable");
        } else {
            assert_eq!(off, ComponentOutcome::Passed);
            assert!(on.is_failure());
        }
    }

    /// A command of the menu that has ended keeps its number until it is reaped, so a stop passed
    /// on meanwhile cannot reach another process that took the number.
    #[cfg(unix)]
    #[test]
    fn an_ended_command_keeps_its_number_until_it_is_reaped() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        wait_unreaped(child.id());
        // SAFETY: as in wait_unreaped; WNOHANG returns at once, and si_pid reads the struct
        // waitid wrote, 0 for a child that has not ended.
        let ended_unreaped = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                libc::id_t::from(child.id()),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) == 0
                && info.si_pid() == child.id() as libc::pid_t
        };
        assert!(ended_unreaped, "the command has ended and is not reaped");
        assert_eq!(child.wait().unwrap().code(), Some(7));
    }

    /// What the system refused is named in a warning, and the command goes on.
    #[test]
    fn the_isolation_check_warns_of_what_stays_open() {
        let warning = |gaps: &str| ComponentOutcome::Warning(format!("weaker than needed: {gaps}"));
        let outcome = |isolation| IsolationCheck::outcome(isolation, true, false);
        let mut isolation = Isolation::default();
        isolation.no_file_changes = true;
        isolation.whole_process = true;
        isolation.file_locks_refused = true;
        isolation.sendmsg_refused = true;
        isolation.signals_to_self_only = true;
        isolation.memory_limited = true;
        isolation.no_controlling_terminal = true;
        isolation.dynamic_code_refused = true;
        isolation.microsoft_signed_only = true;
        // Memory that other programs could read stops the command, whatever else holds.
        assert_eq!(
            outcome(isolation),
            ComponentOutcome::Failed(MEMORY_OPEN.to_owned())
        );
        isolation.no_memory_reading = true;
        assert_eq!(outcome(isolation), warning("the network stays open"));
        isolation.no_new_sockets = true;
        assert_eq!(outcome(isolation), ComponentOutcome::Passed);
        isolation.no_new_sockets = false;
        isolation.empty_network = true;
        assert_eq!(outcome(isolation), ComponentOutcome::Passed);
        isolation.no_file_changes = false;
        assert_eq!(outcome(isolation), warning("file writes stay open"));
        isolation.no_file_changes = true;
        // Protections of the calling thread alone leave out the threads that ran before it.
        isolation.whole_process = false;
        assert_eq!(
            outcome(isolation),
            warning("threads started before it are left out")
        );
        isolation.whole_process = true;
        assert_eq!(
            IsolationCheck::outcome(isolation, false, false),
            if cfg!(unix) {
                warning("files and connections it was started with stay open")
            } else {
                ComponentOutcome::Passed
            }
        );
        // An option asked for on this system that did not take effect is named.
        isolation.file_locks_refused = false;
        isolation.dynamic_code_refused = false;
        let expected = if cfg!(target_os = "linux") {
            warning("file locks stay open")
        } else if cfg!(windows) {
            warning("new executable code stays allowed")
        } else {
            ComponentOutcome::Passed
        };
        assert_eq!(outcome(isolation), expected);
        isolation.file_locks_refused = true;
        isolation.dynamic_code_refused = true;
        // A terminal kept, as by the first program of a session, is named where it can be given up.
        isolation.no_controlling_terminal = false;
        let expected = if cfg!(any(target_os = "linux", target_os = "macos")) {
            warning("code in the tool could type into the terminal")
        } else {
            ComponentOutcome::Passed
        };
        assert_eq!(outcome(isolation), expected);
        // The first program of a session keeps its terminal, and no shell reads it after it ends.
        assert_eq!(
            IsolationCheck::outcome(isolation, true, true),
            ComponentOutcome::Passed
        );
        isolation.no_controlling_terminal = true;
        isolation.no_memory_reading = false;
        assert_eq!(
            IsolationCheck::outcome(isolation, false, false),
            ComponentOutcome::Failed(MEMORY_OPEN.to_owned())
        );
    }

    /// Exit codes of the process that [`isolated_command`] ends, which the test passes on as the
    /// outcome. They are not 0 or 101, the codes of a test process that ran no isolated command.
    #[cfg(target_os = "linux")]
    mod isolated_child {
        pub(super) const ISOLATED: i32 = 40;
        pub(super) const NO_NAMESPACE: i32 = 41;
        pub(super) const CHECKS_FAILED: i32 = 42;
        pub(super) const LATE: i32 = 43;
        pub(super) const INHERITED_OPEN: i32 = 45;
        pub(super) const MEMORY_OPEN: i32 = 46;
        /// Set for the test process in which [`super::isolated_command`] runs.
        pub(super) const VARIABLE: &str = "MHFE_TEST_ISOLATED_CHILD";
    }

    /// A command started directly enters its empty network before the checks at start, whose Argon2
    /// check starts the engine's threads; a process with more than one thread could not enter it.
    /// The order of main is followed for `mhfe encrypt` in a process of a single thread, as a
    /// command has at that point: a new test process, in which [`isolated_command`] runs before the
    /// test harness has started a thread, so that nothing of another thread is copied
    /// (AUD-051-ARC002). A file the process holds open is closed before isolation. On a system that
    /// allows no user namespace only the order and the checks are verified.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_empty_network_is_entered_before_the_startup_checks_start_threads() {
        /// Longest wait: the checks at start take about a second in a debug build.
        const LIMIT: std::time::Duration = std::time::Duration::from_secs(120);
        // A test name that none has: should isolated_command not end the process, it runs no test
        // and ends with 0.
        let mut process = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "protect::tests::no_test_has_this_name"])
            .env(isolated_child::VARIABLE, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = process.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > LIMIT {
                let _ = process.kill();
                panic!("the isolated command did not end within {LIMIT:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        match status.code() {
            Some(isolated_child::ISOLATED) => {}
            Some(isolated_child::NO_NAMESPACE) => {
                eprintln!("This system allows no user namespace: order and checks only.")
            }
            // In a container, as the reproducible build runs its tests, secret-protection-core
            // cannot confirm that other programs are kept out of the memory: the command stopped
            // before its first question, as it must, its inherited descriptor closed and its
            // isolation entered with one thread, as the process checks first.
            Some(isolated_child::MEMORY_OPEN) => {
                eprintln!(
                    "Other programs may read the memory here: the command stopped, as it must."
                )
            }
            Some(isolated_child::CHECKS_FAILED) => {
                panic!("the checks at start failed after isolation")
            }
            Some(isolated_child::LATE) => {
                panic!("the command entered isolation with more than one thread")
            }
            Some(isolated_child::INHERITED_OPEN) => {
                panic!("a descriptor the command was started with stayed open")
            }
            other => panic!("the test process ran no isolated command: {other:?}"),
        }
    }

    /// Runs [`isolated_command`] in every test process, before main: before the test harness has
    /// started a thread.
    #[cfg(target_os = "linux")]
    #[used]
    #[link_section = ".init_array"]
    static ISOLATED_COMMAND: extern "C" fn() = isolated_command;

    /// Only in the test process that
    /// [`the_empty_network_is_entered_before_the_startup_checks_start_threads`] starts: follows
    /// main for `mhfe encrypt` up to its first question, in a process of a single thread, and ends
    /// the process with an exit code of [`isolated_child`]. Every other test process goes on at
    /// once.
    #[cfg(target_os = "linux")]
    extern "C" fn isolated_command() {
        use clap::Parser;
        use std::os::fd::IntoRawFd;
        if std::env::var_os(isolated_child::VARIABLE).is_none() {
            return;
        }
        let command = crate::Cli::try_parse_from(["mhfe", "encrypt"])
            .unwrap()
            .command;
        // Open as a descriptor from the starting program would be: a file nothing else opens, so
        // that a descriptor that later takes the same number is told apart. Only its number is
        // kept, owned by nothing, as the start closes it (AUD-051-ARC002).
        let inherited = std::fs::File::open(std::env::current_exe().unwrap())
            .unwrap()
            .into_raw_fd();
        let identity = |descriptor: libc::c_int| {
            // SAFETY: fstat writes into the zeroed stat it is given, which lives for the call.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: fstat takes an integer and that stat.
            (unsafe { libc::fstat(descriptor, &mut stat) } == 0)
                .then_some((stat.st_dev, stat.st_ino))
        };
        let opened = identity(inherited);
        let prepared = crate::prepare(&command);
        let left_open = identity(inherited) == opened || !INHERITED_CLOSED.load(Ordering::Relaxed);
        // Isolation came before the checks at start, so the descriptors and the single thread
        // are checked whatever those decided, open memory included (AUD-050-ARC002).
        let code = if left_open {
            isolated_child::INHERITED_OPEN
        } else if !report().whole_process {
            isolated_child::LATE
        } else if prepared.is_err() && !report().no_memory_reading {
            isolated_child::MEMORY_OPEN
        } else if prepared.is_err() {
            isolated_child::CHECKS_FAILED
        } else if report().empty_network {
            isolated_child::ISOLATED
        } else {
            isolated_child::NO_NAMESPACE
        };
        // SAFETY: ends the process at once, before the test harness has run anything.
        unsafe { libc::_exit(code) };
    }
}
