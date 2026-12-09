//! The hand-written guides against the references. A name that the API guide writes in code as a
//! path, `Type::name`, `module::name` or `Class.name`, with `()` or without, whose first part is
//! a module, an item or a declaration of the API reference, must be one it lists: an item of a
//! module, an associated item, a variant, a field, or a member of a class or an interface. A
//! command or an option of `mhfe` that the command guide writes in code must be one the command
//! reference lists, an option of the command it follows where one is named.

use std::collections::{BTreeMap, BTreeSet};

/// Options of other programs that the command guide names: systemd-ask-password's, which a
/// password agent must not be given, and sha256sum's.
const OTHER_OPTIONS: &[&str] = &["--keyname", "--accept-cached", "--ignore-missing"];

/// The names in `api_guide` that `api_reference` does not list, and the commands and options in
/// `cli_guide` that `cli_reference` does not list, each as a line naming its guide.
pub(super) fn problems(
    api_guide: &str,
    api_reference: &str,
    cli_guide: &str,
    cli_reference: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let names = Names::of(api_reference);
    for token in inline_code(api_guide) {
        let path = token.strip_suffix("()").unwrap_or(token);
        let parts: Vec<&str> = path
            .split(['.', ':'])
            .filter(|part| !part.is_empty())
            .collect();
        let is_path = parts.len() > 1 && parts.iter().all(|part| is_identifier(part));
        if !is_path || !names.first.contains(parts[0]) {
            continue;
        }
        let pair = (parts[parts.len() - 2], parts[parts.len() - 1]);
        let listed = names
            .pairs
            .contains(&(pair.0.to_owned(), pair.1.to_owned()));
        if !listed && !names.aliases.contains(pair.0) {
            problems.push(format!(
                "docs/API.md names `{token}`, which docs/API-REFERENCE.md does not list"
            ));
        }
    }
    let commands = command_options(cli_reference);
    let every_option: BTreeSet<&str> = commands.values().flatten().copied().collect();
    for token in inline_code(cli_guide) {
        let words: Vec<&str> = token.split_whitespace().collect();
        let (options, known): (Vec<&str>, Option<&BTreeSet<&str>>) = match words.as_slice() {
            ["mhfe", command, ..] if !command.starts_with(['-', '<']) => {
                let Some(options) = commands.get(command) else {
                    problems.push(format!("docs/CLI.md names `{token}`, which is no command"));
                    continue;
                };
                (words[2..].to_vec(), Some(options))
            }
            ["mhfe", ..] => (words[1..].to_vec(), commands.get("")),
            [first, ..] if first.starts_with("--") && !OTHER_OPTIONS.contains(first) => {
                (vec![*first], Some(&every_option))
            }
            _ => continue,
        };
        for option in options.iter().filter(|word| word.starts_with("--")) {
            let option = option.split('=').next().unwrap_or(option);
            if !known.is_some_and(|known| known.contains(option)) {
                problems.push(format!(
                    "docs/CLI.md names `{token}`, whose {option} docs/CLI-REFERENCE.md does not list"
                ));
            }
        }
    }
    problems
}

/// What the API reference lists: the first part a checked path may have, and every pair of an
/// owner and a name in it.
struct Names {
    first: BTreeSet<String>,
    pairs: BTreeSet<(String, String)>,
    /// Type aliases, whose items are those of the type they name, which the reference does not
    /// show with them: any name after one passes.
    aliases: BTreeSet<String>,
}

impl Names {
    /// The names of the API reference, from its headings and from the bodies its code shows.
    fn of(reference: &str) -> Self {
        let mut names = Self {
            first: BTreeSet::new(),
            pairs: BTreeSet::new(),
            aliases: BTreeSet::new(),
        };
        let mut module = String::new();
        let mut owner = String::new();
        let mut code = false;
        for line in reference.lines() {
            if line.starts_with("```") {
                code = !code;
                continue;
            }
            if code {
                if let Some(member) = body_member(line) {
                    names.pairs.insert((owner.clone(), member.to_owned()));
                }
                if line.starts_with("#[derive(") && line.contains("Default") {
                    names.pairs.insert((owner.clone(), "default".to_owned()));
                }
                continue;
            }
            if line.starts_with("Implements ") && line.contains("`Default`") {
                names.pairs.insert((owner.clone(), "default".to_owned()));
            }
            if let Some(path) = heading_name(line, "## Module ") {
                let parts: Vec<&str> = path.split("::").collect();
                for pair in parts.windows(2) {
                    names.pairs.insert((pair[0].to_owned(), pair[1].to_owned()));
                }
                names
                    .first
                    .extend(parts.iter().map(|part| (*part).to_owned()));
                module = parts.last().copied().unwrap_or(path).to_owned();
            } else if line.starts_with("## ") {
                module.clear();
            } else if line.starts_with("### ") {
                let name = heading_name(line, "### ").unwrap_or_default();
                owner = name.to_owned();
                if line.starts_with("### Type alias ") {
                    names.aliases.insert(owner.clone());
                }
                names.first.insert(owner.clone());
                names.pairs.insert((module.clone(), owner.clone()));
            } else if let Some(member) = heading_name(line, "#### ")
                && let Some((owner, name)) =
                    member.split_once("::").or_else(|| member.split_once('.'))
            {
                names.pairs.insert((owner.to_owned(), name.to_owned()));
            }
        }
        names
    }
}

/// The name in code in a heading that starts with `prefix`, after the heading's kind.
fn heading_name<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(prefix)?;
    let (_, after) = rest.split_once('`')?;
    after.split('`').next()
}

/// The name of a variant, a field or an item that a line of a shown body declares, one
/// indentation in: four spaces in Rust, two in TypeScript.
fn body_member(line: &str) -> Option<&str> {
    let inner = line
        .strip_prefix("    ")
        .or_else(|| line.strip_prefix("  "))?;
    if inner.starts_with([' ', '/', '*', '#', '}']) {
        return None;
    }
    let mut rest = inner;
    for word in ["pub ", "fn ", "const ", "type ", "readonly ", "static "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    let name = rest
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .next()?;
    is_identifier(name).then_some(name)
}

/// The text of each piece of inline code of a Markdown document, outside its code blocks.
fn inline_code(markdown: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut block = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            block = !block;
            continue;
        }
        if block {
            continue;
        }
        pieces.extend(line.split('`').skip(1).step_by(2));
    }
    pieces
}

/// The options of each command of the command reference, by its name; those of `mhfe` itself by
/// the empty name.
fn command_options(reference: &str) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut commands: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut command = None;
    for line in reference.lines() {
        if let Some(name) = heading_name(line, "## ") {
            command = Some(name.strip_prefix("mhfe").unwrap_or(name).trim());
            commands.entry(command.unwrap_or_default()).or_default();
            continue;
        }
        let Some(command) = command else { continue };
        let options = line
            .split(|character: char| {
                !(character.is_ascii_alphanumeric() || "-".contains(character))
            })
            .filter(|word| word.starts_with("--") && word.len() > 2);
        commands.entry(command).or_default().extend(options);
    }
    commands
}

/// Whether `word` is an identifier as the references write them.
fn is_identifier(word: &str) -> bool {
    word.chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && word
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const API_REFERENCE: &str = "## Module `mhfe::engine`\n\n### Function `reserve`\n\n\
        ### Enum `Hint`\n\n```rust\npub enum Hint {\n    /// None.\n    Nothing,\n}\n```\n\n\
        #### `Hint::of`\n\n## Browser package: `web/client.d.ts`\n\n### Class `MhfeClient`\n\n\
        #### `MhfeClient.encrypt`\n";
    const CLI_REFERENCE: &str = "## `mhfe`\n\n```text\n  -h, --help\n```\n\n\
        ## `mhfe encrypt`\n\n```text\n      --pim <N>\n```\n";

    #[test]
    fn the_names_the_guides_write_must_be_in_the_references() {
        let api = "`engine::reserve`, `Hint::Nothing`, `Hint::of()`, `MhfeClient.encrypt()`, \
                   `mhfe_core::Phrase` and `client.mode()`; `Hint::Gone` and `engine::lost`.";
        let cli = "`mhfe encrypt --pim 1`, `--pim`, `mhfe --help`, `--keyname`, `sha256sum -c`; \
                   `mhfe encrypt --mem 1`, `mhfe quit`.";
        assert_eq!(
            problems(api, API_REFERENCE, cli, CLI_REFERENCE),
            [
                "docs/API.md names `Hint::Gone`, which docs/API-REFERENCE.md does not list",
                "docs/API.md names `engine::lost`, which docs/API-REFERENCE.md does not list",
                "docs/CLI.md names `mhfe encrypt --mem 1`, whose --mem docs/CLI-REFERENCE.md \
                 does not list",
                "docs/CLI.md names `mhfe quit`, which is no command",
            ]
        );
    }
}
