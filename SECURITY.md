# Security

MHFE is experimental research software and has not been reviewed by independent cryptographers.
Passing tests and matching vectors do not establish that the construction is secure. The
[specification](https://github.com/hobby-eng/mhfe-spec) states its protocol assumptions and limits.

Report bugs and suspected vulnerabilities through [GitHub
Issues](https://github.com/hobby-eng/mhfe/issues). Reports are visible to everyone who can access
the repository. Use public test vectors or synthetic data and include the affected version,
reproduction steps, expected result and actual result. Never include a real seed phrase, password,
private key or wallet file.

## Secrets

### Terminal input and output

The tool accepts secrets through terminal prompts or standard input (`--stdin`), never as command
arguments. It does not write secret files or logs, and its error messages contain no part of a
phrase or password. Redirecting output, supplying input through another program, terminal logging
and screen recording can still retain secrets outside MHFE.

An interactive prompt uses the terminal's alternate screen when available. It shows typed text so
mistakes can be seen, then clears the screen and returns to the main screen. New containers and
recovered phrases use the same private screen until Enter or Escape. It keeps those lines out of
the main scrollback; anyone watching or recording the screen can read them meanwhile.

Without an alternate screen, such as with `TERM=dumb`, secret input has no echo, container input
remains visible and requested output stays on the main screen. Features that would expose an extra
phrase require a private screen on the output terminal: `decrypt` offers one password, and `rekey`
omits the owner's visual confirmation when that screen is unavailable.
Redirected output or output to another terminal does not qualify.

secret-protection-core switches the terminal for every prompt and list: echo and the terminal's
own line editing go off, and the settings are read back before anything is read. MHFE edits the
line itself. Its `PrivateScreen` session switches to, clears and leaves the alternate screen, and
a command opens that terminal before isolation, which would refuse it afterwards; where it cannot,
as after `su` to another user, a command acts as on a terminal without a private screen.

Password input preserves characters for validation rather than silently removing controls.
Backspace, Ctrl+U, Enter, Ctrl+D on an empty line and Ctrl+C have their editing or cancellation
meaning. Word input also supports Tab completion and Ctrl+W; in a password those keys reach
validation and are refused as controls. Control bytes are never echoed as terminal commands.
Keys typed before a prompt or list appears are dropped. Unread input left by a paste is discarded
when the prompt or list ends, so it cannot answer the next question or reach the shell; a key that
arrives after that goes to whatever reads next.

Terminal settings and the private screen are restored on handled cancellation. SIGTERM and a closed
terminal stop the tool like Ctrl+C; Ctrl+\\ and Ctrl+Z do so too, except at a prompt for a secret or
words, where they are characters for validation, and in a list, where they are ignored. On Windows,
whose console sends no signal for these keys, they do nothing during work. The terminal suite covers
input and restoration in a pseudo-terminal on Linux and macOS and a pseudo-console on Windows. The
menu also restores the terminal after a command crashes or is killed; a standalone process killed
without cleanup cannot do that itself. See
[terminal controls](docs/CLI.md#terminal-input-and-cancellation).

### Memory ownership and wiping

Owned secret buffers are wiped when dropped: phrases, passwords, passphrases, the data bytes behind
the phrase's words, encryption blocks, keys, masks and private scalars. Secret text bypasses the
standard library's input and output buffers, which would retain it. secret-protection-core reads a
typed key one character at a time and a script's answer one byte at a time, at most 8,192 bytes,
into a fixed-size locked buffer, so nothing is read ahead and the answer is never reallocated.
Output goes through its `write_secret`. The program's allocator, secret-protection-core's
`ZeroingAllocator`, also in the browser package, wipes every heap block before freeing it. Copies
that libraries make in ordinary memory are therefore wiped once freed.

Longer-lived secret buffers use mhfe-core's `Secret`, reserved at a fixed size, locked before data
is written and unlocked after wiping. This covers typed and generated passwords, passphrases and
their normalized forms, phrase text, recovered readings, terminal frames and scrollable results,
BIP39 seeds, BIP32 keys, random phrase bytes, and the data blocks and keys used at each encryption
step. The word numbers of a phrase and the candidates of a search for missing words lie in
secret-protection-core's `SecretVec`, pages of their own as a `Secret`'s are. Each buffer owns its
pages. Locking is best effort, and a warning reports a `Secret` that the system did not lock; a
`SecretVec`, under the same lock limit, is not checked.

On Linux x86-64 and AArch64, `memfd_secret` is used where available. Its pages cannot be read
directly through `/proc/PID/mem`, `process_vm_readv` or `PTRACE_PEEKDATA`, including by root.
Fallback storage uses `mlock` on Linux and macOS or `VirtualLock` on Windows; Windows also keeps
secret buffers out of error reports where it agrees. No memory is locked in a browser.

Short-lived copies are wiped but not locked: words being parsed or expanded, phrase data bytes and
seeds first returned by BIP39, temporary hashes, curve scalars, random bytes and word indexes.
Buffers inside dependencies and copies made by the compiler in registers or on the stack are outside
the buffer owners' control. After secret computations mhfe-core overwrites 128 KiB of the stack
below the call, in WebAssembly too, on the main stack, and each of its four Argon2 threads
overwrites its own after a call. Those four threads run on protected stacks of 512 KiB: on Unix
locked where the lock limit holds them, out of child processes, out of core dumps on Linux, where
macOS relies on the process's own core limit, and wiped when the engine ends; on Windows committed,
locked and kept out of error reports where Windows agrees, as the engine reads back, and
overwritten when they end. A thread of its own starts each of them and waits for it, so the engine
has eight threads. The native engine wipes its work area on success and failure. The browser's Argon2,
reference C code, clears the stack it used, and the rest stays in the worker's memory until the
worker ends. These measures cannot guarantee removal of every copy made by a dependency, compiler,
operating system or terminal.

Ctrl+C ends work immediately, including during a long round. The operating system reclaims process
memory; the handler does not first wipe every buffer. A high PIM can make a round take hours, so
cancellation does not wait for it to finish.

### Swap and hibernation

The Argon2 work area is locked only when the system's locked-memory limit can hold it. Linux's
usual 8 MiB limit cannot hold the default 2 GiB. Stored Argon2 blocks can make password guesses
cheap to test, so protecting just the typed password is insufficient.

On Linux, a command handling secrets tries to forbid swap before reading them. With any swap, zram
included, secret-protection-core's `restart_without_swap` starts it again in a systemd user scope
of its own name with `MemorySwapMax=0`, which systemd removes when it ends, and reads that limit
back, also where snap's mounts sit in the process's cgroup paths. This requires a systemd user
session and covers the process's stack, heap and work area. A command whose control group, or one
above it, limits its memory, as one started with `systemd-run -p MemoryMax=…` or in a slice with
such a limit, is not started again, as the new scope would leave that limit behind; nor is one
that cannot read all its groups, as in a cgroup namespace of its own. The check below decides
there. If it cannot forbid swap,
secret-protection-core's `unencrypted_swap` decides: swap on dm-crypt, also under LVM or RAID, and
zram without disk writeback are accepted. Any other swap, or swap it cannot identify, requires
confirmation, and a command without a terminal stops. With swap forbidden, insufficient RAM can
cause the system to kill the process. The limit is read once, before the first secret; the user's
other programs can lift it in the user's systemd afterwards.

A command that handles secrets keeps the system from sleeping after a time without use until it
ends, where the system grants that hold, so that hibernation writes no image of its memory to a
disk and no computer is left asleep with a secret: secret-protection-core's `KeepAwake`, a block
inhibitor of logind on Linux, taken before isolation and named "MHFE handles a secret", a power
assertion on macOS and a power request on Windows. On Linux its pipe to the program that holds it
is, besides the standard streams and the terminal of the private screen, the one descriptor the
check after isolation allows. Where the system grants no hold, as over SSH without a login session,
the command goes on without one; a sleep the person starts goes ahead in any case.

On Linux and Windows a command also limits the memory it may use for its data to what the computer
had free at its start plus 256 MiB: a runaway allocation then ends it rather than pushing memory
that holds secrets out to swap. No limit is set where free memory is unknown or above 64 GiB, as
a high memory level needs.

macOS encrypts swap. Windows offers no per-process way to forbid its page file. MHFE locks the work
area and the stacks of the Argon2 threads, and keeps them out of error reports, where Windows
agrees; a command that reserves Argon2's memory for a secret warns, where the engine does not read
both back, that it can reach the page file or an error report. BitLocker, or no page file and no
Windows Error Reporting, is needed to cover it. A browser page
cannot enforce any of these controls.

Hibernation can write locked memory and the work area to disk. Linux refuses hibernation while
kernel secret memory exists; elsewhere an encrypted disk is needed. Avoiding disk copies matters
because TRIM and overwriting do not guarantee that an SSD forgets them.

### Random passwords

MHFE makes no seed phrases. It makes no randomness of its own either: every generated password comes
straight from the operating system's cryptographic generator, through the `getrandom` crate, and a
source that gives nothing or repeats itself is refused before it is used. At every start MHFE checks
its word lists, keys and addresses against values computed with independent implementations, among
them [@scure/bip39](https://github.com/paulmillr/scure-bip39), audited by Cure53, and the other
audited @scure and @noble libraries that the multi-chain wallet tools use. No test can show that a
generator is unpredictable; these checks find one that is stuck or plainly broken.

### Output and confirmation rules

The [README](README.md#menu) describes the commands. Their shared security rules are:

- A new container is returned to another program only after its creation check passes. An
  interactive preview is marked unchecked until then; failure or cancellation invalidates that
  preview. This checks the operation performed, not every possible hardware fault.
- A rekey keeps the decrypted phrase data in locked memory and encrypts it again only after
  `Rekey::confirm` accepts the confirmation. A unique built-in check at the stated shorter length
  can suffice; detection, conflicting lengths and unchecked formats need a wallet reference or,
  where permitted, the owner's comparison with an independent backup. The 16-bit wallet check alone
  never confirms it.
- Multi-password decryption keeps extra passwords, settings, progress and results on one private
  screen and out of the summary, including on handled cancellation, for at most 16 passwords.
  Scrollable lines are held in buffers that MHFE attempts to lock and asks Linux and macOS to close
  to every access between redraws; it warns when the system refuses either, and Windows keeps a
  locked buffer open, as it unlocks a page it closes. Only the buffers whose lines are drawn are
  opened, for the drawing. The buffers are wiped when the screen closes; a cancel ends the process
  without that wipe, as for other buffers above. The largest requested Argon2 allocation is
  attempted before results appear; on failure it may use the first password's level and privately
  skip recoveries needing more memory. No option records the extra-password count. The process
  keeps temporary session material, but writes no record of it.
- Password check-word repairs show password words only on a private terminal screen and require
  a person's choice. A fitting check word neither identifies the container's password nor adds
  password strength. Its word indexes are wiped.

## Process isolation

Every command except `serve` enters the isolation of secret-protection-core 0.4.0, which mhfe-core
uses too, before reading input, including `self-test` and `test-benchmark`. It cannot be undone,
applies to threads the command starts, and reads back each protection. A command also refuses what
it never needs: on Linux file locks and `sendmsg`, and signals to any process but itself; on Unix
but Android and iOS its controlling terminal, so code in it cannot type into the terminal, while
the terminal stays on its standard streams and Ctrl+C still reaches it; on Linux and Windows memory
beyond its limit (see swap above); on Windows new executable code and DLLs that Microsoft did not
sign. It stops before its first question when other programs could read its memory, and a warning
names any other protection that did not take effect. The menu holds no secret and stays outside
isolation so it can launch commands and the browser server separately.

### Linux

Core dumps are disabled with `RLIMIT_CORE=0`; `PR_SET_DUMPABLE=0` prevents ordinary same-user
programs attaching or reading process memory. That holds only for a program started in the system's
own user namespace and PID namespace with no tracer: in a sandbox such as Flatpak or bubblewrap, a
container or a user namespace its user owns, another process may read the memory, and a command
stops before its first question. It also stops if core dumps remain enabled.

On x86-64 and little-endian AArch64, seccomp refuses socket creation, io_uring, filesystem-changing
calls, `ptrace`, `process_vm_writev`, `pidfd_getfd` and non-terminal `ioctl`s. Landlock refuses
file writes, creation, removal and renaming from Linux 5.13, and TCP bind/connect from Linux 6.7;
on other architectures it is the available filesystem restriction. A private network namespace
with inactive loopback is used where user namespaces are allowed.

### macOS

Core dumps are disabled with `RLIMIT_CORE=0`. `PT_DENY_ATTACH` refuses debuggers unless the process
is already traced. A sandbox refuses network access and file writes except to the terminal and
`/dev/null`.

`PT_DENY_ATTACH` stops `ptrace` alone: a process of root, or of the same user on a Mac with the
developer tools turned on, could still take the program's task port and with it its memory. The
released programs are therefore signed ad hoc with the hardened runtime and without the
`get-task-allow` entitlement, and macOS then gives that port to no other process while System
Integrity Protection is on. On a Mac with it on, `cargo xtask hardened` checks that root gets no
task port of the signed program but does get that of a copy signed without the hardened runtime;
GitHub's hosted Macs have it off, so CI and the release check the signature there. A program built
from source carries only the linker's signature, with which a command stops before its first
question; `cargo xtask macos-binary <program>` signs it the same way.

### Windows

Process and thread access lists restrict same-user memory access. Low integrity refuses writes to
the user's normal files and registry, but leaves low-integrity folders and filesystems without
access control, such as FAT and exFAT, writable, so isolation does not confirm file writes refused.
Network access stays open because closing it requires administrator rights; the command warns of
both.

Secret buffers and the Argon2 work area are kept out of Windows error reports where Windows
agrees, as described above, and isolation asks Windows to leave out the heap, which it cannot read
back. Reports may still contain thread stacks and registers; the self-test reports this limit. A
same-user program may also duplicate a handle held by the parent shell or menu and use it to reach
the command.

### Limits

These restrictions do not contain an administrator, root, `CAP_SYS_PTRACE` or a debugger the tool
was started under, apart from the direct secret-memory reads described above. A command closes
every descriptor above standard input, output and error before isolation, on Windows every handle
it inherited but the standard ones, through secret-protection-core's `close_inherited`, which reads
the table back, and then opens only the terminal of its private screen and, on Linux, the pipe to
the program that keeps the system awake ([swap and hibernation](#swap-and-hibernation)). The
check at start warns where the table did not read back closed, and on Linux and macOS also if any
other descriptor stays open after isolation. Redirected input or output stays usable.

The terminal stays a way out. Terminals that support OSC 52 copy text written to them to the
clipboard. A command gives up its controlling terminal on Linux and macOS, so it cannot type text
that the shell would run after it ends (`TIOCSTI`). The first program of a terminal session keeps
it, as giving it up would hang the session up; no shell reads that terminal after such a program
ends. On Linux the seccomp filter refuses `TIOCSTI` as well. On
Windows the console accepts written input, so a command could still type such text there.

Anyone who can replace the `mhfe` file can run code in the next command. On Linux the menu starts
its commands from the file it runs; the swap restart, and the menu on other systems, start the
program by its path again.

Start MHFE from a trusted terminal in an offline environment.

The browser package loads no remote resources and contains no network loaders; the build removes
unused loaders emitted by Emscripten and wasm-bindgen. The two fast-mode launchers below are the
exceptions to the tool's lack of network use. They listen locally and receive no secrets.

## The Argon2 engines and unsafe code

Native builds use RustCrypto's `argon2` through mhfe-core, which takes memory protection and
process isolation from secret-protection-core and the repair words' code from reed-solomon-core.
Its [security
notes](https://github.com/hobby-eng/mhfe_core/blob/v0.5.0/SECURITY.md)
describe the engine's cleanup and platform limits. Browser builds use the unchanged [reference C
implementation](vendor/phc-winner-argon2.md), compiled with Emscripten. MHFE's separate
`src/engine/argon2_browser.c` clears the stack used by that reference code.

The library forbids unsafe Rust: secret-protection-core makes its operating-system calls, the free
memory among them. The command-line tool allows it in two operating-system adapters; the terminal's
size, settings and switching, the private screen, standard input, the stop signals, the menu's
commands, closing inherited descriptors and the swap checks are secret-protection-core's:

| Module                    | Calls it owns                                                                     |
| ------------------------- | --------------------------------------------------------------------------------- |
| `src/bin/mhfe/protect.rs` | The call that closes inherited descriptors, whether the process leads its session |
| `src/bin/mhfe/serve.rs`   | Starting the browser opener in a session of its own (`setsid`)                    |

## Containers of the same length

The same-length format is offered only as an explicit choice after its consequences are shown. It
has no built-in check, exposes the original word count and catches fewer copying errors than a
24-word container. Its smaller block of encrypted data is outside the specification's attack-cost
estimates for 24-word containers. Every recovered phrase is marked unverified and needs a wallet
comparison. Both the original seed phrase and container are valid BIP39 phrases of the same length;
only the owner's records distinguish them. See the [format
table](README.md#24-words-or-the-same-length) and [protocol
explanation](docs/HOW-IT-WORKS.md#the-container).

## The fast-mode launcher

`mhfe serve` and the browser package's `core/mhfe-fast-mode.py` serve one HTML file with the headers
needed for threaded Argon2. The Python launcher needs Python 3.8 or later and its standard library.
Their threat model includes other local programs and web pages trying to contact them.

- They listen on a random port at `127.0.0.1` and accept only `GET` and `HEAD` for `/`.
- An exact `Host: 127.0.0.1:<port>` is required; another site's DNS-rebinding request is refused
  with 403.
- Responses set Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy,
  `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- At most 16 connections run at once, each with a total 10-second request deadline and a separate
  10-second response deadline.
- They read no request body, keep no log, list no directory and serve no other file. The page
  performs the secret operations in the browser; neither launcher receives them.
- The adjacent `mhfe-fast-mode.sha256` must name the page and match its SHA-256. This detects
  accidental damage or replacement, not tampering by someone able to change both files. Verify
  the release's checksums and signature too.
- `mhfe serve` opens the browser with `/usr/bin/open` on macOS, `%SystemRoot%\System32\cmd.exe`
  on Windows and `xdg-open` from `PATH` elsewhere. The opener and the browser it starts get no
  terminal input or output and, on Unix, do not receive Ctrl+C.
- After a launcher stops, another local program may listen on the same port. Reloading the old
  tab then loads that program's page, so close the tab together with the launcher.

`cargo xtask fast-mode` tests both launchers on the same cases and compares their headers and
limits. A secret entered in a standard-mode tab is not passed to the fast-mode tab.

## The browser

The [browser package](docs/BROWSER-PACKAGE.md) shares the Rust library and provides independent
classes for core operations, repair, passwords and wallet tools. It cannot provide native memory
locking, swap controls, private terminal screens, crash-report controls or process isolation.

### Workers and lifetime

A worker handles each operation and is terminated when it ends, releasing Argon2 memory. It keeps
the page responsive and supports cancellation; it is not a trust boundary because it shares the
page's origin and browser process. Cancellation, failed callbacks, package mismatches, failed
worker-message delivery and failed Argon2 rounds can free memory without overwriting it.

Longer-lived workers retain more material. A hidden-wallet session keeps its Argon2 area, main
passphrase and used passwords until `close()`; an idle close wipes them, while a close during work
terminates the worker. Rekey confirmations and a check's `onNoLength` answer retain decrypted phrase
data until the page answers.

### Copies in the page

After startup checks and argument validation, the class copies secret input to UTF-8 bytes and
transfers that copy to its worker. A caller's `Uint8Array` is copied, not emptied. Unpaired
surrogates are refused. Worker-owned input, keys and encryption blocks are wiped where the Rust and
Argon2 code can reach them; secret result buffers are wiped after conversion to JavaScript strings.

JavaScript strings cannot be wiped by the page. This includes typed passwords and phrases,
generated passwords, recovered phrases, check-word repairs and owner-confirmation text. Prefer
`Uint8Array` for input passwords and passphrases, remove displayed secrets when done and close the
tab. The [host requirements](docs/BROWSER-PACKAGE.md#what-the-page-should-do) describe concealment,
confirmation and session cleanup.

### Checks and package identity

Each class checks known answers before use and offers slower checks on request. Argon2 operations
also check their build before and after their rounds. A failed component closes the class. These
checks can detect wrong computation, but cannot establish unpredictable randomness or the native
protections absent from a page. Only the requested full-size `selfTest()` covers Argon2 at 2 GiB.

Every package file carries a build identifier. `PACKAGE_MISMATCH` refuses files mixed from
different builds. An attacker able to edit a file can edit its identifier too; release checksums,
their OpenPGP signature and build attestations serve a different purpose and must be verified.
