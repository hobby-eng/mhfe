//! A module file as rustfmt writes it, read for the public API: its documentation, each item at
//! the start of a line with its attributes and documentation just above it, its declaration as
//! written and, for a struct, an enum, a trait or an `impl` block, the lines of its body up to the
//! `}` at its own indentation that closes it.

/// The kinds of a public item at the start of a line, `pub <kind> <rest>`, in the order they are
/// tried: `const fn` before `const`.
const KINDS: &[&str] = &[
    "const fn",
    "unsafe fn",
    "fn",
    "struct",
    "enum",
    "trait",
    "static",
    "const",
    "type",
    "union",
    "mod",
    "use",
];
/// The kinds of a public associated item, `pub <kind> …`, in the order they are tried.
const MEMBER_KINDS: &[&str] = &["const fn", "unsafe fn", "fn", "const", "type"];
/// The kinds that have a body between braces, which the reference shows.
const BODIED: &[&str] = &["struct", "enum", "trait", "union"];
/// The indentation of a member of a body, as rustfmt writes it.
const INDENT: &str = "    ";

/// A module file: its documentation, its items at the start of a line and its `impl` blocks.
#[derive(Default)]
pub(super) struct Module {
    pub(super) docs: Vec<String>,
    pub(super) items: Vec<Item>,
    pub(super) impls: Vec<Impl>,
}

/// A public item of a module, with what lies just above it.
#[derive(Clone)]
pub(super) struct Item {
    pub(super) kind: &'static str,
    /// What follows the kind: the item's name and the rest of its first line, or a `use`'s whole
    /// tree.
    pub(super) rest: String,
    pub(super) attributes: Vec<String>,
    /// The text of its `///` lines.
    pub(super) docs: Vec<String>,
    /// Its declaration as written, without a function's body or the brace that opens a body.
    pub(super) declaration: Vec<String>,
    /// For a struct, an enum, a trait or a union, the lines between its braces.
    pub(super) body: Vec<String>,
}

/// An `impl` block at the start of a line.
pub(super) struct Impl {
    pub(super) attributes: Vec<String>,
    /// Its header without the brace: `impl<E: Engine> Name<E>` or `impl Trait for Name`.
    pub(super) header: String,
    pub(super) body: Vec<String>,
}

impl Impl {
    /// The trait it implements, `None` for an inherent block.
    pub(super) fn trait_name(&self) -> Option<&str> {
        let (implemented, _) = without_generics(&self.header).split_once(" for ")?;
        Some(implemented.trim())
    }

    /// The name of the type it is for: the last segment of its self type's path.
    pub(super) fn type_name(&self) -> &str {
        let header = without_generics(&self.header);
        let self_type = header
            .split_once(" for ")
            .map_or(header, |(_, self_type)| self_type);
        let self_type = self_type.split(" where").next().unwrap_or_default().trim();
        let path = self_type.split('<').next().unwrap_or_default();
        path.rsplit("::").next().unwrap_or_default()
    }
}

/// The header of an `impl` after `impl` and its generic parameters.
fn without_generics(header: &str) -> &str {
    let rest = header.strip_prefix("impl").unwrap_or(header);
    let Some(generics) = rest.strip_prefix('<') else {
        return rest.trim_start();
    };
    let mut depth = 1;
    for (at, character) in generics.char_indices() {
        match character {
            '<' => depth += 1,
            '>' if !generics[..at].ends_with('-') => {
                depth -= 1;
                if depth == 0 {
                    return generics[at + 1..].trim_start();
                }
            }
            _ => {}
        }
    }
    rest
}

/// A member of a body: a field or an associated or trait item, with what lies just above it.
pub(super) struct Member {
    pub(super) attributes: Vec<String>,
    pub(super) docs: Vec<String>,
    /// Its declaration as written, without a function's body, one indentation taken off.
    pub(super) declaration: Vec<String>,
}

/// The kind and the rest of a line that starts a public item, `pub <kind> <rest>`.
pub(super) fn public_item(line: &str) -> Option<(&'static str, &str)> {
    let item = line.strip_prefix("pub ")?;
    KINDS
        .iter()
        .find_map(|kind| Some((*kind, item.strip_prefix(kind)?.strip_prefix(' ')?)))
}

/// The kind of a line that starts a public associated item, `pub <kind> …`.
pub(super) fn member_kind(line: &str) -> Option<&'static str> {
    let item = line.strip_prefix("pub ")?;
    MEMBER_KINDS.iter().copied().find(|kind| {
        item.strip_prefix(kind)
            .is_some_and(|rest| rest.starts_with(' '))
    })
}

/// The module that `text`, a module file, holds.
pub(super) fn module(text: &str) -> Module {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut module = Module::default();
    let mut above = Above::default();
    let mut at = 0;
    while let Some(line) = lines.get(at).copied() {
        at += 1;
        if let Some(doc) = line.strip_prefix("//!") {
            module.docs.push(doc_text(doc));
            continue;
        }
        if let Some(next) = above.read(&lines, at - 1) {
            at = next;
            continue;
        }
        let starts_item = !line.is_empty() && !line.starts_with([' ', '}', ')', ']']);
        if starts_item {
            let ending = match public_item(line) {
                Some(("use" | "mod" | "const" | "static" | "type", _)) => Ending::Semicolon,
                _ => Ending::BraceOrSemicolon,
            };
            let (declaration, next) = declaration(&lines, at - 1, ending);
            let opened = declaration.last().is_some_and(|line| line.ends_with('{'));
            let (body, next) = if opened {
                body(&lines, next)
            } else {
                (Vec::new(), next)
            };
            at = next;
            let (attributes, docs) = above.take();
            if line.starts_with("impl ") || line.starts_with("impl<") {
                let header = without_brace(declaration).join(" ");
                module.impls.push(Impl {
                    attributes,
                    header,
                    body,
                });
            } else if let Some((kind, rest)) = public_item(line) {
                let kind = kind.strip_prefix("const ").unwrap_or(kind);
                let rest = if kind == "use" {
                    declaration
                        .join(" ")
                        .trim_start_matches("pub use ")
                        .to_owned()
                } else {
                    rest.to_owned()
                };
                let body = if BODIED.contains(&kind) {
                    body
                } else {
                    Vec::new()
                };
                module.items.push(Item {
                    kind,
                    rest,
                    attributes,
                    docs,
                    declaration: without_brace(declaration),
                    body,
                });
            }
        } else {
            above.take();
        }
    }
    module
}

/// The attributes and documentation read above the next item.
#[derive(Default)]
struct Above {
    attributes: Vec<String>,
    docs: Vec<String>,
}

impl Above {
    /// Reads line `at` when it is a doc comment, a comment or an attribute, and gives the line
    /// after what it read; `None` for any other line. A comment keeps what lies above it.
    fn read(&mut self, lines: &[&str], at: usize) -> Option<usize> {
        let line = lines.get(at)?;
        if let Some(doc) = line.strip_prefix("///") {
            self.docs.push(doc_text(doc));
        } else if line.starts_with("#[") {
            let (attribute, next) = attribute(lines, at);
            self.attributes.push(attribute);
            return Some(next);
        } else if !line.starts_with("//") {
            return None;
        }
        Some(at + 1)
    }

    /// What was read, which is then cleared.
    fn take(&mut self) -> (Vec<String>, Vec<String>) {
        (
            std::mem::take(&mut self.attributes),
            std::mem::take(&mut self.docs),
        )
    }
}

/// How a declaration ends.
#[derive(Clone, Copy, PartialEq)]
enum Ending {
    /// At a `;` that ends a line outside brackets.
    Semicolon,
    /// At a `{` that ends a line one bracket deep, or at a `;` as above.
    BraceOrSemicolon,
    /// At a `,` that ends a line outside brackets, or at the end of the body: a field's.
    Comma,
}

/// The lines of the declaration that starts at line `at`, its last line with its `{` or `;`, and
/// the line after it.
fn declaration(lines: &[&str], at: usize, ending: Ending) -> (Vec<String>, usize) {
    let mut declaration = Vec::new();
    let mut depth = 0_i64;
    let mut at = at;
    while let Some(line) = lines.get(at) {
        at += 1;
        declaration.push((*line).to_owned());
        depth += bracket_depth(line);
        let line = line.trim_end();
        let ended = match ending {
            Ending::Semicolon => line.ends_with(';') && depth == 0,
            Ending::BraceOrSemicolon => {
                (line.ends_with('{') && depth == 1)
                    || (line.ends_with(';') || line.ends_with("{}")) && depth == 0
            }
            Ending::Comma => line.ends_with(',') && depth == 0,
        };
        if ended {
            break;
        }
    }
    (declaration, at)
}

/// The lines of a body that opened on the line before `at`, up to the line at the same
/// indentation that closes it, and the line after that one.
fn body(lines: &[&str], at: usize) -> (Vec<String>, usize) {
    let indentation = lines
        .get(at.saturating_sub(1))
        .map_or(0, |line| indentation_of(line));
    let mut body = Vec::new();
    let mut at = at;
    while let Some(line) = lines.get(at) {
        at += 1;
        if indentation_of(line) == indentation && line.trim_start().starts_with('}') {
            break;
        }
        body.push((*line).to_owned());
    }
    (body, at)
}

/// The number of spaces that `line` starts with.
fn indentation_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// The declaration without the `{` that opens its body, or the `{}` of an empty one: taken off
/// its last line, or that line dropped where it holds the brace alone.
fn without_brace(mut declaration: Vec<String>) -> Vec<String> {
    if let Some(last) = declaration.pop() {
        let trimmed = last.trim_end();
        let kept = trimmed
            .strip_suffix("{}")
            .or_else(|| trimmed.strip_suffix('{'))
            .map_or(trimmed, str::trim_end);
        if !kept.trim().is_empty() {
            declaration.push(kept.to_owned());
        }
    }
    declaration
}

/// How much deeper in brackets the end of `line` is than its start, leaving out what lies in
/// double quotes.
fn bracket_depth(line: &str) -> i64 {
    let mut depth = 0;
    let mut quoted = false;
    let mut escaped = false;
    for character in line.chars() {
        match character {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if quoted => {}
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// The attribute that starts at line `at`, with its continuation lines, and the line after it.
fn attribute(lines: &[&str], at: usize) -> (String, usize) {
    let mut attribute = String::new();
    let mut at = at;
    while let Some(line) = lines.get(at) {
        at += 1;
        if !attribute.is_empty() {
            attribute.push('\n');
        }
        attribute.push_str(line);
        if attribute.matches('[').count() <= attribute.matches(']').count() {
            break;
        }
    }
    (attribute, at)
}

/// The text of a doc comment line after its `///` or `//!`.
fn doc_text(line: &str) -> String {
    line.strip_prefix(' ').unwrap_or(line).to_owned()
}

/// The associated or trait items of a body one indentation in, those that `kept` accepts by
/// their first line, without that indentation or a function's body.
pub(super) fn items_of_body(body: &[String], kept: impl Fn(&str) -> bool) -> Vec<Member> {
    members(body, Ending::BraceOrSemicolon, kept)
}

/// The fields of a struct's body one indentation in, those that `kept` accepts by their first
/// line, without that indentation.
pub(super) fn fields(body: &[String], kept: impl Fn(&str) -> bool) -> Vec<Member> {
    members(body, Ending::Comma, kept)
}

/// The members of a body one indentation in that `kept` accepts by their first line.
fn members(body: &[String], ending: Ending, kept: impl Fn(&str) -> bool) -> Vec<Member> {
    let lines: Vec<&str> = body
        .iter()
        .map(|line| line.strip_prefix(INDENT).unwrap_or(line))
        .collect();
    let mut members = Vec::new();
    let mut above = Above::default();
    let mut at = 0;
    while let Some(line) = lines.get(at).copied() {
        at += 1;
        if let Some(next) = above.read(&lines, at - 1) {
            at = next;
            continue;
        }
        if line.is_empty() || line.starts_with([' ', '}', ')', ']']) {
            above.take();
            continue;
        }
        let (declaration, next) = declaration(&lines, at - 1, ending);
        let opened =
            ending != Ending::Comma && declaration.last().is_some_and(|line| line.ends_with('{'));
        at = if opened { body_end(&lines, next) } else { next };
        let (attributes, docs) = above.take();
        if kept(line) {
            members.push(Member {
                attributes,
                docs,
                declaration: without_brace(declaration),
            });
        }
    }
    members
}

/// The line after the body that opened on the line before `at`.
fn body_end(lines: &[&str], at: usize) -> usize {
    body(lines, at).1
}

/// The first line of each member of an `impl` body that starts with `pub ` but is of no kind the
/// reference reads.
pub(super) fn unreadable_members(body: &[String]) -> Vec<String> {
    body.iter()
        .filter_map(|line| line.strip_prefix(INDENT))
        .filter(|line| line.starts_with("pub ") && member_kind(line).is_none())
        .map(|line| line.trim().to_owned())
        .collect()
}
