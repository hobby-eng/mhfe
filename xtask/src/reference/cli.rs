//! The command reference: `mhfe --help`, then `mhfe <command> --help` for every command that the
//! first lists but `help`, as the program built from this checkout prints them with no terminal,
//! each in a section of its own.

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use crate::Failure;

const TITLE: &str = "mhfe command reference";
const PREFACE: &str = "Every command of `mhfe` with its options, as `mhfe --help` and \
`mhfe <command> --help` print them on Linux. `cargo xtask reference` writes this file from the \
program built from the sources, and `cargo xtask reference --check` refuses it when it differs \
from what the program prints, so it is never edited by hand. The [command guide](CLI.md) shows \
how the commands are used.";

/// The reference, from the help that the program built from the checkout at `root` prints.
pub(super) fn reference(root: &Path) -> Result<String, Failure> {
    let main = help(root, &["--help"])?;
    let mut text = format!("# {TITLE}\n\n{PREFACE}\n");
    push_help(&mut text, "mhfe", &main);
    for command in commands(&main) {
        let help = help(root, &[command, "--help"])?;
        push_help(&mut text, &format!("mhfe {command}"), &help);
    }
    Ok(text)
}

/// What `mhfe` prints with `arguments`, built first where it is out of date.
fn help(root: &Path, arguments: &[&str]) -> Result<String, Failure> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["run", "--quiet", "--locked", "--bin", "mhfe", "--"])
        .args(arguments)
        .current_dir(root)
        .env("NO_COLOR", "1")
        .output()
        .map_err(|error| Failure(format!("cargo did not start: {error}")))?;
    if !output.status.success() {
        return Err(Failure(format!(
            "mhfe {} failed:\n{}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    String::from_utf8(output.stdout).map_err(|_| {
        Failure(format!(
            "mhfe {} printed text that is not UTF-8",
            arguments.join(" ")
        ))
    })
}

/// The commands that the main help lists, in its order, but `help`.
fn commands(help: &str) -> Vec<&str> {
    help.lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .filter(|command| *command != "help")
        .collect()
}

/// A section of the help of `title`: its lines without trailing spaces, in a text block.
fn push_help(text: &mut String, title: &str, help: &str) {
    let lines: Vec<&str> = help.lines().map(str::trim_end).collect();
    let _ = write!(
        text,
        "\n## `{title}`\n\n```text\n{}\n```\n",
        lines.join("\n").trim_end()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_commands_are_those_the_main_help_lists_but_help() {
        let help = "Usage: mhfe <COMMAND>\n\nCommands:\n  encrypt   Encrypt\n  repair-words  \
                    Make\n  help      Print\n\nOptions:\n  -h, --help  Print help\n";
        assert_eq!(commands(help), ["encrypt", "repair-words"]);
    }
}
