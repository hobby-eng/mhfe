//! `mhfe serve`: the launcher for the fast browser mode.
//!
//! A browser runs the four Argon2 lanes in parallel only on a cross-origin isolated page, and a
//! page opened as a file is never isolated. This command serves one HTML file from 127.0.0.1 with
//! the headers that make it isolated. It never receives or processes a secret: the page does all
//! the work in the browser.
//!
//! It serves a page only when the checksum file `mhfe-fast-mode.sha256` lies next to it and names
//! it with a matching SHA-256; otherwise it refuses with a message and serves nothing.
//!
//! The server is deliberately small: it answers GET and HEAD for "/" only, checks the Host
//! header against DNS rebinding, ignores request bodies and logs nothing. Each connection has
//! its own thread and a fixed time for its request, so a slow client cannot hold up the page.

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anstream::eprintln;
use clap::Args;
use sha2::{Digest, Sha256};

use crate::exit::{Failure, SUCCESS};
use crate::serve_http::{read_request_head, respond, split_checksum_line, Response};
use crate::style::{self, paint, ACCENT, MUTED};

/// The checksum file that must lie next to the page. Its name never changes, so a tool can ship
/// it beside its HTML file and the launcher finds it without being told. It holds one line in the
/// format `sha256sum` writes: the SHA-256 of the page, a space, a mode marker (a second space in
/// text mode, `*` in binary mode) and the page's file name.
pub(crate) const CHECKSUM_FILE: &str = "mhfe-fast-mode.sha256";

// packaging/mhfe-fast-mode.py, the launcher for a computer without mhfe, keeps deliberate copies of
// the checksum file's name, the limits below and those of serve_http.rs with SECURITY_HEADERS;
// `cargo xtask fast-mode` compares them with these files.

/// The most a checksum file may hold, far above its one line.
const MAX_CHECKSUM_FILE: u64 = 4 * 1024;
/// The most a page may hold, far above the largest tool.
const MAX_PAGE: u64 = 256 * 1024 * 1024;
/// Time a client has for its whole request head. A limit on each read alone would let a client
/// that sends one byte at a time keep its connection open for ever.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Time for sending the whole answer. A limit on each write alone would let a client that reads
/// slowly, or not at all, keep its connection and thread for ever.
const RESPONSE_DEADLINE: Duration = Duration::from_secs(10);
/// Connections answered at the same time; any further one is closed at once. A browser opens
/// only a few, and the cap keeps a flood of connections from starting a thread each.
const MAX_CONNECTIONS: usize = 16;

#[derive(Args)]
pub(crate) struct Options {
    /// The HTML file of the browser tool, with mhfe-fast-mode.sha256
    #[arg(long_help = file_help())]
    file: PathBuf,

    /// Print the address instead of opening the browser
    #[arg(long, long_help = no_browser_help())]
    no_browser: bool,
}

fn file_help() -> String {
    style::option_help(&[
        "The HTML file of the browser tool; mhfe-fast-mode.sha256 must lie next to it.",
        &format!(
            "{CHECKSUM_FILE} holds the SHA-256 of the page in the form sha256sum writes. The \
             page is served only when it matches, which catches a damaged, mistaken or partly \
             updated page, but not one changed together with its checksum file."
        ),
    ])
}

fn no_browser_help() -> String {
    style::option_help(&[
        "Print the address instead of opening the browser.",
        "Open the printed address yourself, in a browser on this computer. The server stops \
         when you press Ctrl+C.",
    ])
}

/// The top of `mhfe serve --help`.
pub(crate) fn about() -> String {
    style::command_about(&[
        "Serve a browser tool on this computer in fast mode",
        "A browser runs the faster, multi-threaded Argon2 only on a page served with special \
         headers. mhfe serve serves one page from this computer (127.0.0.1) with those \
         headers and opens it in the browser.",
    ])
}

/// The page named in the checksum file next to the program, if that file is there. `run` then
/// checks the page against it.
pub(crate) fn page_next_to_program() -> Result<Option<PathBuf>, Failure> {
    let program = std::env::current_exe()?;
    let Some(directory) = program.parent() else {
        return Ok(None);
    };
    if !directory.join(CHECKSUM_FILE).is_file() {
        return Ok(None);
    }
    let (_, name) = read_checksum_file(directory)?;
    Ok(Some(directory.join(name)))
}

/// The bytes of `path`, refused beyond `limit`.
fn read_limited(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is too large",
        ));
    }
    Ok(bytes)
}

/// The SHA-256 and the page name from the checksum file in `directory`.
fn read_checksum_file(directory: &Path) -> Result<(String, String), Failure> {
    let path = directory.join(CHECKSUM_FILE);
    let text = read_limited(&path, MAX_CHECKSUM_FILE).and_then(|bytes| {
        String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    });
    let text = text.map_err(|error| {
        Failure::invalid_input(format!(
            "There is no readable {CHECKSUM_FILE} in {}: {error}. The fast mode serves a page \
             only when its checksum file lies next to it; nothing was served.",
            style::shown_path(directory)
        ))
    })?;
    let malformed = || {
        Failure::invalid_input(format!(
            "{} must hold exactly one line: the SHA-256, two spaces and the page's name, or \
             the SHA-256, a space and * before the name; nothing was served.",
            style::shown_path(&path)
        ))
    };
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err(malformed());
    };
    let (digest, name) = split_checksum_line(line).ok_or_else(malformed)?;
    let name = name.trim_end();
    // The name is a plain file name next to the checksum file, never a path, and holds no control
    // character, which a terminal would carry out where the name is shown (AUD-015-SEC002).
    let is_plain_name = !name.contains(['/', '\\'])
        && name != ".."
        && name != "."
        && !name.chars().any(char::is_control);
    if !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !name.ends_with(".html")
        || !is_plain_name
    {
        return Err(malformed());
    }
    Ok((digest.to_ascii_lowercase(), name.to_owned()))
}

/// The page, read once, after its checksum file next to it has named it with a matching SHA-256.
fn load_checked_page(file: &Path) -> Result<(Vec<u8>, String), Failure> {
    let directory = match file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let (expected, listed_name) = read_checksum_file(&directory)?;
    if listed_name != file_name(file) {
        return Err(Failure::invalid_input(format!(
            "{CHECKSUM_FILE} names {listed_name}, not {}; nothing was served.",
            file_name(file)
        )));
    }
    let page = read_limited(file, MAX_PAGE).map_err(|error| {
        Failure::invalid_input(format!(
            "Cannot read {}: {error}; nothing was served.",
            style::shown_path(file)
        ))
    })?;
    let digest = hex::encode(Sha256::digest(&page));
    if digest != expected {
        return Err(Failure::invalid_input(format!(
            "The SHA-256 of {} is {digest}, but {CHECKSUM_FILE} expects {expected}. The page has \
             changed or is not the one released; nothing was served.",
            file_name(file)
        )));
    }
    Ok((page, digest))
}

/// The end of `mhfe serve -h` and `--help`.
pub(crate) fn help() -> String {
    style::examples_with_note(
        &[
            (
                "mhfe serve tool.html",
                "Serve the page and open it in the browser",
            ),
            (
                "mhfe serve --no-browser tool.html",
                "Serve the page and print its address to open by hand",
            ),
        ],
        &format!(
            "The page is served only when {CHECKSUM_FILE} lies next to it and holds its SHA-256, \
             and only to this computer (127.0.0.1). It sees none of your secrets: all the work \
             happens in the page."
        ),
    )
}

pub(crate) fn run(options: Options) -> Result<i32, Failure> {
    let (page, digest) = load_checked_page(&options.file)?;
    style::write_title("Fast mode");
    style::ok(format!("SHA-256 of {} verified.", file_name(&options.file)));
    style::fact_wrapped("SHA-256", &paint(MUTED, &digest));

    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let address = format!("http://127.0.0.1:{port}/");
    let host = format!("127.0.0.1:{port}");
    // Always said: an opener that starts can still fail.
    eprintln!("Open {} in your browser.", paint(ACCENT, &address));
    if !options.no_browser {
        // The address is on the screen.
        let _ = browser_opener(&address).and_then(|mut opener| opener.spawn());
    }
    style::ok(format!(
        "{} {}",
        paint(style::GOOD, "Fast mode is running."),
        paint(MUTED, "Close this window or press Ctrl+C to stop.")
    ));

    serve(listener, host, page, REQUEST_DEADLINE);
    Ok(SUCCESS)
}

/// Answers every connection in its own thread, at most MAX_CONNECTIONS at a time. A failed
/// connection or a broken request is dropped; the server goes on serving the page.
fn serve(listener: TcpListener, host: String, page: Vec<u8>, deadline: Duration) {
    let host: Arc<str> = host.into();
    let page: Arc<[u8]> = page.into();
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue; // Dropping the stream closes the connection.
        }
        let (host, page, finished) = (Arc::clone(&host), Arc::clone(&page), Arc::clone(&active));
        let spawned = thread::Builder::new().spawn(move || {
            let _ = answer(stream, &host, &page, deadline);
            finished.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            // The thread never ran, so its connection was closed and nothing is counted down.
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// The file name of `path` as a message or the menu shows it, control characters escaped.
pub(crate) fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| secret_protection_core::displayable_os(name).into_owned())
        .unwrap_or_else(|| style::shown_path(path))
}

/// The program that opens `address` in the default browser; the address holds no secret. It is
/// named by its full path where the system fixes one, as Windows would look for cmd.exe next to
/// mhfe.exe first. It and the browser it may start get no terminal: neither its input and output
/// nor, on Unix, the keys that stop the server or the terminal itself, in a session of their own
/// that has no controlling terminal.
fn browser_opener(address: &str) -> io::Result<Command> {
    let mut command = if cfg!(target_os = "macos") {
        Command::new("/usr/bin/open")
    } else if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?;
        let mut command = Command::new(Path::new(&root).join("System32").join("cmd.exe"));
        command.args(["/C", "start", ""]);
        command
    } else {
        Command::new("xdg-open")
    };
    command
        .arg(address)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    in_a_session_of_its_own(&mut command);
    Ok(command)
}

/// Starts `command` in a new session, without a controlling terminal, so that it can neither read
/// nor type into the terminal of the server.
#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "pre_exec runs setsid, an operating-system call, between fork and exec"
)]
fn in_a_session_of_its_own(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure calls setsid alone, which is async-signal-safe, as code between fork and
    // exec must be, and touches no memory of this program.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Reads one request and writes one response, then closes the connection.
fn answer(stream: TcpStream, host: &str, page: &[u8], deadline: Duration) -> io::Result<()> {
    let mut reader = BufReader::new(UntilDeadline {
        stream: stream.try_clone()?,
        deadline: Instant::now() + deadline,
    });
    let response = match read_request_head(&mut reader) {
        Ok(head) => respond(&head, host, page),
        Err(_) => Response::status(400, "Bad Request"),
    };
    let deadline = Instant::now() + RESPONSE_DEADLINE;
    write_until(&stream, &response.head(), deadline)?;
    write_until(&stream, response.body(), deadline)
}

/// Writes all of `bytes`, but gives up at `deadline`; the connection is then closed.
fn write_until(mut stream: &TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        // A zero timeout would mean "wait for ever" to the operating system; it is refused.
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A connection that can be read until a fixed moment and then reports a timeout.
struct UntilDeadline {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for UntilDeadline {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        // A zero timeout would mean "wait for ever" to the operating system; it is refused.
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve_http::SECURITY_HEADERS;

    /// The opener runs from a fixed path on macOS and Windows; Linux leaves xdg-open to the PATH,
    /// as distributions put it in different places.
    /// The browser opener leads a session of its own, which has no controlling terminal. The fork
    /// that starts it runs in a process of its own: a fork beside the other tests, whose Argon2
    /// engines run on stacks that a child of fork does not get, would end its child at once, as
    /// mhfe-core says. `mhfe serve` makes no engine.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_browser_opener_runs_in_a_session_of_its_own() {
        const CHILD: &str = "MHFE_TEST_SESSION_OF_ITS_OWN";
        if std::env::var_os(CHILD).is_some() {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", r#"[ "$(ps -o sid= -p $$ | tr -d ' ')" = "$$" ]"#]);
            in_a_session_of_its_own(&mut command);
            assert!(command.status().unwrap().success());
            return;
        }
        crate::raw_io::child::passes(
            "serve::tests::the_browser_opener_runs_in_a_session_of_its_own",
            CHILD,
        );
    }

    #[test]
    fn the_browser_opener_has_a_fixed_path_where_the_system_gives_one() {
        let opener = browser_opener("http://127.0.0.1:1/").unwrap();
        let program = Path::new(opener.get_program());
        assert_eq!(
            program.is_absolute(),
            cfg!(any(target_os = "macos", windows)),
            "{program:?}"
        );
        assert_eq!(
            opener.get_args().last(),
            Some("http://127.0.0.1:1/".as_ref())
        );
    }

    const HOST: &str = "127.0.0.1:43210";
    const PAGE: &[u8] = b"<!doctype html><title>tool</title>";

    fn request(method: &str, target: &str, host: &str) -> String {
        format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test\r\n\r\n")
    }

    fn text(response: Response) -> String {
        String::from_utf8([response.head(), response.body().to_vec()].concat()).unwrap()
    }

    #[test]
    fn serves_the_page_with_every_security_header() {
        let response = text(respond(&request("GET", "/", HOST), HOST, PAGE));
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("Content-Type: text/html; charset=utf-8\r\n"));
        for (name, value) in SECURITY_HEADERS {
            assert!(response.contains(&format!("{name}: {value}\r\n")), "{name}");
        }
        assert!(response.ends_with("<!doctype html><title>tool</title>"));
    }

    #[test]
    fn head_sends_the_headers_without_the_body() {
        let response = text(respond(&request("HEAD", "/", HOST), HOST, PAGE));
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains(&format!("Content-Length: {}\r\n", PAGE.len())));
        assert!(response.ends_with("\r\n\r\n"));
        // An error too, with the length a GET would get (AUD-051-FUN002).
        let error = text(respond(&request("HEAD", "/x", HOST), HOST, PAGE));
        assert!(error.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(error.contains("Content-Length: 14\r\n"));
        assert!(error.ends_with("\r\n\r\n"));
    }

    #[test]
    fn refuses_other_hosts_against_dns_rebinding() {
        for host in [
            "localhost:43210",
            "127.0.0.1",
            "127.0.0.1:1",
            "evil.example:43210",
            "",
        ] {
            let response = text(respond(&request("GET", "/", host), HOST, PAGE));
            assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{host:?}");
        }
        let without_host = "GET / HTTP/1.1\r\n\r\n";
        assert!(text(respond(without_host, HOST, PAGE)).starts_with("HTTP/1.1 403"));
        let two_hosts = format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nHost: {HOST}\r\n\r\n");
        assert!(text(respond(&two_hosts, HOST, PAGE)).starts_with("HTTP/1.1 403"));
    }

    #[test]
    fn refuses_other_paths_and_methods() {
        for target in ["/index.html", "/../", "//", "/?x=1", "*"] {
            let response = text(respond(&request("GET", target, HOST), HOST, PAGE));
            assert!(response.starts_with("HTTP/1.1 404"), "{target}");
        }
        for method in ["POST", "PUT", "DELETE", "OPTIONS", "get"] {
            let response = text(respond(&request(method, "/", HOST), HOST, PAGE));
            assert!(response.starts_with("HTTP/1.1 405"), "{method}");
        }
        for malformed in [
            "GET /\r\n\r\n",
            "GET / HTTP/2\r\nHost: x\r\n\r\n",
            "GET  / HTTP/1.1\r\n\r\n",
        ] {
            assert!(
                text(respond(malformed, HOST, PAGE)).starts_with("HTTP/1.1 400"),
                "{malformed:?}"
            );
        }
        // An empty method or target, as the Python launcher reads it (AUD-051-API002).
        for line in [" / HTTP/1.1", "GET  HTTP/1.1"] {
            let malformed = format!("{line}\r\nHost: {HOST}\r\n\r\n");
            assert!(
                text(respond(&malformed, HOST, PAGE)).starts_with("HTTP/1.1 400"),
                "{line:?}"
            );
        }
    }

    #[test]
    fn stops_reading_an_endless_request_head() {
        let endless = "GET / HTTP/1.1\r\n".to_owned() + &"X-Filler: a\r\n".repeat(5000);
        let mut reader = BufReader::new(endless.as_bytes());
        assert!(read_request_head(&mut reader).is_err());
    }

    /// Starts the server loop on a free port with a short request deadline; returns the port.
    fn start_server(deadline: Duration) -> u16 {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = format!("127.0.0.1:{port}");
        thread::spawn(move || serve(listener, host, PAGE.to_vec(), deadline));
        port
    }

    fn get(port: u16) -> String {
        let mut connection = TcpStream::connect(("127.0.0.1", port)).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let host = format!("127.0.0.1:{port}");
        connection
            .write_all(request("GET", "/", &host).as_bytes())
            .unwrap();
        let mut response = String::new();
        connection.read_to_string(&mut response).unwrap();
        response
    }

    /// A client that never reads a large answer loses its connection at the deadline, although
    /// every single write makes some progress until the buffers are full.
    #[test]
    fn a_client_that_does_not_read_is_dropped_at_the_response_deadline() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let _idle = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_side, _) = listener.accept().unwrap();
        let answer = vec![b'x'; 64 * 1024 * 1024];
        let started = Instant::now();
        let result = write_until(&server_side, &answer, started + Duration::from_millis(500));
        // Windows takes a whole answer of this size into its loopback buffers, so there the write
        // can finish in time; what every system must show is that it never outlasts the deadline.
        if cfg!(not(windows)) {
            assert!(
                result.is_err(),
                "the answer cannot fit into the socket buffers"
            );
        }
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "stopped near the deadline"
        );
    }

    #[test]
    fn a_slow_client_neither_holds_up_others_nor_outlives_the_deadline() {
        let port = start_server(Duration::from_millis(500));
        // This client sends one byte of its request head every 100 ms and never finishes it.
        let mut slow = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut dripping = slow.try_clone().unwrap();
        thread::spawn(move || {
            for byte in b"GET / HTTP/1.1\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaa".iter() {
                if dripping.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let started = Instant::now();
        assert!(get(port).starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "the page came at once"
        );
        slow.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut answer = Vec::new();
        let _ = slow.read_to_end(&mut answer);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "dropped at its deadline"
        );
    }

    /// A fresh folder with the page in it, removed when the test ends.
    struct TestFolder(PathBuf);

    impl TestFolder {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("mhfe-serve-{name}-{}", std::process::id()));
            // A new folder: one that another program made in its place is refused.
            fs::create_dir(&path).unwrap();
            fs::write(path.join("tool.html"), PAGE).unwrap();
            Self(path)
        }

        fn page(&self) -> PathBuf {
            self.0.join("tool.html")
        }

        fn write_checksum_file(&self, text: &str) {
            fs::write(self.0.join(CHECKSUM_FILE), text).unwrap();
        }
    }

    impl Drop for TestFolder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn refusal(folder: &TestFolder) -> String {
        load_checked_page(&folder.page()).unwrap_err().message
    }

    #[test]
    fn serves_only_a_page_named_with_its_sha256_in_the_checksum_file() {
        let digest = hex::encode(Sha256::digest(PAGE));
        let folder = TestFolder::new("valid");
        folder.write_checksum_file(&format!("{digest}  tool.html\n"));
        let (page, checked) = load_checked_page(&folder.page()).unwrap();
        assert_eq!((page.as_slice(), checked.as_str()), (PAGE, digest.as_str()));
        // Upper-case digits are accepted too.
        folder.write_checksum_file(&format!("{}  tool.html\n", digest.to_uppercase()));
        assert!(load_checked_page(&folder.page()).is_ok());
    }

    /// AUD-004-FUN002: the literal output of `sha256sum --text tool.html` and
    /// `sha256sum --binary tool.html` (GNU coreutils) for PAGE. Both are accepted.
    #[test]
    fn accepts_the_text_and_binary_output_of_sha256sum() {
        const DIGEST: &str = "a760013b4e475f909edfdcb6e7f228ecd5536cca669741ce43972ecffd5b6f6c";
        assert_eq!(hex::encode(Sha256::digest(PAGE)), DIGEST);
        let folder = TestFolder::new("modes");
        for line in [
            "a760013b4e475f909edfdcb6e7f228ecd5536cca669741ce43972ecffd5b6f6c  tool.html\n",
            "a760013b4e475f909edfdcb6e7f228ecd5536cca669741ce43972ecffd5b6f6c *tool.html\n",
        ] {
            folder.write_checksum_file(line);
            let (_, checked) = load_checked_page(&folder.page()).unwrap();
            assert_eq!(checked, DIGEST, "{line:?}");
        }
        // Only one marker is removed: a further "*" belongs to the name, which then differs.
        for line in [
            format!("{DIGEST}  *tool.html\n"),
            format!("{DIGEST} **tool.html\n"),
        ] {
            folder.write_checksum_file(&line);
            assert!(
                refusal(&folder).contains("names *tool.html, not tool.html"),
                "{line:?}"
            );
        }
    }

    /// A folder or file name in a message carries no control sequence a terminal would carry out
    /// (AUD-015-SEC002, through the parent folder's name: AUD-016).
    #[test]
    fn a_shown_path_holds_no_control_character() {
        let path = std::path::Path::new("/tmp/x\u{1b}]0;TITLE\u{7}y/tool.html");
        for shown in [style::shown_path(path), file_name(path)] {
            assert!(!shown.chars().any(char::is_control), "{shown}");
        }
        assert_eq!(
            style::shown_path(path),
            "/tmp/x\\u{1b}]0;TITLE\\u{7}y/tool.html"
        );
        // Nor an invisible formatting character, which would turn the name after it around.
        let turned = std::path::Path::new("/tmp/lmth.\u{202e}tool\u{200b}.html");
        assert_eq!(
            style::shown_path(turned),
            "/tmp/lmth.\\u{202e}tool\\u{200b}.html"
        );
    }

    #[test]
    fn refuses_without_a_matching_checksum_file() {
        let digest = hex::encode(Sha256::digest(PAGE));
        let folder = TestFolder::new("refused");
        assert!(refusal(&folder).contains("There is no readable mhfe-fast-mode.sha256"));

        folder.write_checksum_file(&format!("{}  tool.html\n", "00".repeat(32)));
        assert!(refusal(&folder).contains("but mhfe-fast-mode.sha256 expects"));

        folder.write_checksum_file(&format!("{digest}  other.html\n"));
        assert!(refusal(&folder).contains("names other.html, not tool.html"));

        for malformed in [
            String::new(),
            format!("{digest} tool.html\n"),
            format!("{digest}*tool.html\n"),
            format!("{digest}\ttool.html\n"),
            format!("{digest}  tool.html\n{digest}  tool.html\n"),
            format!("{digest}  tool.html\n{digest} *tool.html\n"),
            format!("{digest}  tool.txt\n"),
            format!("{digest}  ../tool.html\n"),
            format!("{digest} *../tool.html\n"),
            // A name a terminal would carry out where it is shown (AUD-015-SEC002).
            format!("{digest}  x\u{1b}]0;TITLE\u{7}\u{1b}[2Jy.html\n"),
            format!("{digest}  x\u{9b}2Jy.html\n"),
            format!("{digest}  x\u{7f}y.html\n"),
            // A control character at the end is not white space, so it stays in the name.
            format!("{digest}  tool.html\u{1f}\n"),
            format!("{}  tool.html\n", &digest[..63]),
            format!("{}g *tool.html\n", &digest[..63]),
        ] {
            folder.write_checksum_file(&malformed);
            assert!(
                refusal(&folder).contains("must hold exactly one line"),
                "{malformed:?}"
            );
        }
        // Every refusal says that nothing was served.
        assert!(refusal(&folder).contains("nothing was served"));
    }
}
