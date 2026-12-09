//! The reference in Markdown: a section for each public module, and in it each public item with
//! its documentation, its declaration and attributes in a code block, the items of its inherent
//! `impl` blocks and the traits it implements.

use std::fmt::Write as _;

use super::source::Member;

/// The attributes the reference shows: where an item exists and what a user may rely on.
const SHOWN_ATTRIBUTES: &[&str] = &[
    "#[wasm_bindgen",
    "#[cfg(",
    "#[derive(",
    "#[non_exhaustive]",
    "#[must_use",
    "#[repr(",
];

/// A public module: its path, the attributes it inherits, its documentation and its items.
pub(super) struct Section {
    pub(super) path: String,
    pub(super) docs: Vec<String>,
    pub(super) items: Vec<Public>,
}

/// A public item of a module.
pub(super) struct Public {
    pub(super) kind: &'static str,
    pub(super) name: String,
    pub(super) attributes: Vec<String>,
    pub(super) docs: Vec<String>,
    pub(super) declaration: Vec<String>,
    /// A struct's public fields with how many fields are private, an enum's body or a trait's
    /// items, as code lines.
    pub(super) body: Vec<String>,
    /// The items of its inherent `impl` blocks, each with the block's header and attributes.
    pub(super) associated: Vec<Associated>,
    /// The traits its `impl` blocks implement.
    pub(super) traits: Vec<String>,
    /// For an item that a crate whose sources are not read passes on, that crate.
    pub(super) external: Option<String>,
}

/// An item of an inherent `impl` block.
pub(super) struct Associated {
    pub(super) header: String,
    pub(super) member: Member,
    /// The name its heading gives, where it is not `Type::item`, as for a JavaScript export.
    pub(super) name: Option<String>,
}

/// The reference of `sections`, opened by `title` and `preface`.
pub(super) fn reference(title: &str, preface: &str, sections: &[Section]) -> String {
    let mut text = format!("# {title}\n\n{preface}\n");
    for section in sections {
        let _ = write!(text, "\n## Module `{}`\n", section.path);
        push_docs(&mut text, &section.docs);
        for item in &section.items {
            push_item(&mut text, item);
        }
    }
    text
}

/// One item of a section.
pub(super) fn push_item(text: &mut String, item: &Public) {
    let _ = write!(text, "\n### {} `{}`\n", kind_name(item), item.name);
    push_docs(text, &item.docs);
    let mut code = shown(&item.attributes);
    match &item.external {
        Some(krate) => {
            code.push(format!("pub use {krate}::{};", item.name));
            push_code(text, &code);
            let _ = write!(
                text,
                "\n{} defines it; its own documentation describes it.\n",
                krate.replace('_', "-")
            );
            return;
        }
        None => code.extend(declaration(item)),
    }
    push_code(text, &code);
    if !item.traits.is_empty() {
        let traits: Vec<String> = item.traits.iter().map(|name| format!("`{name}`")).collect();
        let _ = write!(text, "\nImplements {}.\n", traits.join(", "));
    }
    for associated in &item.associated {
        let first = associated
            .member
            .declaration
            .first()
            .map_or("", String::as_str);
        let name = associated
            .name
            .clone()
            .unwrap_or_else(|| format!("{}::{}", item.name, member_name(first)));
        let _ = write!(text, "\n#### `{name}`\n");
        let mut code = vec![format!("// {}", associated.header)];
        code.extend(shown(&associated.member.attributes));
        code.extend(associated.member.declaration.iter().cloned());
        push_code(text, &code);
        push_docs(text, &associated.member.docs);
    }
}

/// The declaration of an item as the code block shows it: a struct's, an enum's or a trait's with
/// its body, a static's or a long constant's without its value.
fn declaration(item: &Public) -> Vec<String> {
    let mut lines = item.declaration.clone();
    match item.kind {
        "struct" | "enum" | "trait" | "union" if !item.body.is_empty() => {
            if let Some(last) = lines.last_mut() {
                last.push_str(" {");
            }
            lines.extend(item.body.iter().cloned());
            lines.push("}".to_owned());
        }
        "static" | "const" if item.kind == "static" || lines.len() > 1 => {
            let whole = lines.join("\n");
            let typed = whole.split(" = ").next().unwrap_or_default();
            lines = vec![format!("{typed} = …;")];
        }
        _ => {}
    }
    lines
}

/// The name a member's first line declares: the identifier after its kind.
fn member_name(line: &str) -> &str {
    let after = ["fn ", "const ", "type "]
        .iter()
        .filter_map(|kind| line.split_once(kind).map(|(_, rest)| rest))
        .next()
        .unwrap_or(line);
    after
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .next()
        .unwrap_or_default()
}

/// The heading word for an item's kind.
fn kind_name(item: &Public) -> &'static str {
    if item.external.is_some() {
        return "Re-export";
    }
    match item.kind {
        "struct" => "Struct",
        "enum" => "Enum",
        "trait" => "Trait",
        "union" => "Union",
        "static" => "Static",
        "const" => "Constant",
        "type" => "Type alias",
        _ => "Function",
    }
}

/// The attributes of `attributes` that the reference shows, each once, in their order.
fn shown(attributes: &[String]) -> Vec<String> {
    let mut shown: Vec<String> = Vec::new();
    for attribute in attributes {
        let kept = SHOWN_ATTRIBUTES
            .iter()
            .any(|start| attribute.trim_start().starts_with(start));
        if kept && !shown.contains(attribute) {
            shown.push(attribute.clone());
        }
    }
    shown
}

/// A Rust code block of `lines`.
fn push_code(text: &mut String, lines: &[String]) {
    let _ = write!(text, "\n```rust\n{}\n```\n", lines.join("\n"));
}

/// Documentation as Markdown: rustdoc's hidden lines left out of Rust code blocks, an untagged
/// block tagged as Rust, and a heading of its own made bold, below the reference's headings.
pub(super) fn push_docs(text: &mut String, docs: &[String]) {
    if docs.iter().all(|line| line.trim().is_empty()) {
        return;
    }
    text.push('\n');
    let mut fence: Option<bool> = None;
    for line in docs {
        let trimmed = line.trim_start();
        if let Some(info) = trimmed.strip_prefix("```") {
            match fence {
                Some(_) => {
                    fence = None;
                    text.push_str("```\n");
                }
                None => {
                    let rust = info.is_empty() || rust_block(info);
                    fence = Some(rust);
                    text.push_str(if rust { "```rust\n" } else { trimmed });
                    if !rust {
                        text.push('\n');
                    }
                }
            }
            continue;
        }
        match fence {
            Some(true) if trimmed == "#" || trimmed.starts_with("# ") => {}
            None if trimmed.starts_with('#') => {
                let heading = trimmed.trim_start_matches('#').trim();
                let _ = writeln!(text, "**{heading}**");
            }
            _ => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
}

/// Whether a code block's info string makes it Rust code for rustdoc.
fn rust_block(info: &str) -> bool {
    info.split(',').map(str::trim).all(|word| {
        matches!(
            word,
            "rust" | "no_run" | "ignore" | "should_panic" | "compile_fail" | "edition2021"
        ) || word.starts_with("edition")
    })
}
