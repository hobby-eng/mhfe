//! The browser package's part of the reference: the declarations that `web/*.d.ts` export, read
//! as dprint writes them, each with its JSDoc comment; a class's members one by one, and an
//! interface whole, its members' comments included. Every exported declaration and every member
//! of a class or an interface must have a JSDoc comment.

use std::fmt::Write as _;

use super::render::push_docs;

/// The indentation of a member of a class or an interface, as dprint writes it.
const INDENT: &str = "  ";

/// An exported declaration of a declaration file.
struct Declaration {
    kind: &'static str,
    name: String,
    docs: Vec<String>,
    /// The declaration as written; for a class, its first line alone.
    code: Vec<String>,
    members: Vec<Member>,
}

/// A member of a class or an interface.
struct Member {
    name: String,
    docs: Vec<String>,
    code: Vec<String>,
}

/// The reference of the declaration files, each a path from the root and its text, in their
/// order; or every declaration or member without a JSDoc comment.
pub(super) fn reference(files: &[(String, String)]) -> Result<String, Vec<String>> {
    let mut text = String::new();
    let mut problems = Vec::new();
    for (path, file) in files {
        let declarations = declarations(file);
        let _ = write!(text, "\n## Browser package: `{path}`\n");
        for declaration in &declarations {
            if declaration.docs.is_empty() {
                problems.push(format!("{path}: {} has no JSDoc comment", declaration.name));
            }
            for member in &declaration.members {
                if member.docs.is_empty() {
                    let name = format!("{}.{}", declaration.name, member.name);
                    problems.push(format!("{path}: {name} has no JSDoc comment"));
                }
            }
            push_declaration(&mut text, declaration);
        }
    }
    if problems.is_empty() {
        Ok(text)
    } else {
        Err(problems)
    }
}

/// One declaration: its comment and code, and a class's members after it.
fn push_declaration(text: &mut String, declaration: &Declaration) {
    let _ = write!(text, "\n### {} `{}`\n", declaration.kind, declaration.name);
    push_docs(text, &declaration.docs);
    push_code(text, &declaration.code);
    if declaration.kind != "Class" {
        return;
    }
    for member in &declaration.members {
        let _ = write!(text, "\n#### `{}.{}`\n", declaration.name, member.name);
        push_code(text, &member.code);
        push_docs(text, &member.docs);
    }
}

/// A TypeScript code block of `lines`.
fn push_code(text: &mut String, lines: &[String]) {
    let _ = write!(text, "\n```ts\n{}\n```\n", lines.join("\n"));
}

/// The exported declarations of a declaration file's text.
fn declarations(text: &str) -> Vec<Declaration> {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut declarations = Vec::new();
    walk(&lines, |at, docs| {
        let line = lines[at];
        let Some((kind, name)) = exported(line) else {
            let statement = line.starts_with("import ") || line.starts_with("export ");
            return if statement {
                statement_end(&lines, at, false)
            } else {
                at + 1
            };
        };
        let bodied = matches!(kind, "Class" | "Interface");
        let next = statement_end(&lines, at, bodied);
        let members = if bodied {
            members(&lines[at + 1..next.saturating_sub(1)])
        } else {
            Vec::new()
        };
        // A class's members follow it one by one: its code is its first line.
        let shown = if kind == "Class" { at + 1 } else { next };
        declarations.push(Declaration {
            kind,
            name,
            docs,
            code: owned(&lines[at..shown]),
            members,
        });
        next
    });
    declarations
}

/// Walks `lines`: a JSDoc comment is read, and every other line `at` goes to `statement` with the
/// comment just above it, empty where there is none; `statement` gives the line after what it
/// read.
fn walk(lines: &[&str], mut statement: impl FnMut(usize, Vec<String>) -> usize) {
    let mut docs = Vec::new();
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        if line.starts_with("/**") {
            (docs, at) = comment(lines, at);
        } else {
            at = statement(at, std::mem::take(&mut docs));
        }
    }
}

/// `lines` as owned strings.
fn owned(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| (*line).to_owned()).collect()
}

/// The kind and name of a line that starts an exported declaration.
fn exported(line: &str) -> Option<(&'static str, String)> {
    let rest = line.strip_prefix("export ")?;
    let rest = rest.strip_prefix("declare ").unwrap_or(rest);
    let kinds = [
        ("class ", "Class"),
        ("interface ", "Interface"),
        ("type ", "Type"),
        ("const ", "Constant"),
        ("function ", "Function"),
    ];
    kinds.into_iter().find_map(|(word, kind)| {
        let name = rest.strip_prefix(word)?;
        let name: String = name
            .chars()
            .take_while(|character| is_name(*character))
            .collect();
        (!name.is_empty()).then_some((kind, name))
    })
}

/// Whether `character` may be part of a TypeScript name as the declaration files write them.
fn is_name(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_' || character == '$'
}

/// The line after the statement that starts at line `at`: after the `}` at the start of a line
/// that closes a body, or else after the line that a `;` ends outside brackets.
fn statement_end(lines: &[&str], at: usize, bodied: bool) -> usize {
    let mut depth = 0_i64;
    let mut at = at;
    while let Some(line) = lines.get(at) {
        at += 1;
        depth += bracket_depth(line);
        let closed = if bodied {
            line.starts_with('}')
        } else {
            depth <= 0 && line.trim_end().ends_with(';')
        };
        if closed {
            break;
        }
    }
    at
}

/// How much deeper in brackets the end of `line` is than its start, leaving out what lies in
/// quotes.
fn bracket_depth(line: &str) -> i64 {
    let mut depth = 0;
    let mut quote: Option<char> = None;
    for character in line.chars() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(character),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// The text of the JSDoc comment that starts at line `at`, and the line after it.
fn comment(lines: &[&str], at: usize) -> (Vec<String>, usize) {
    let mut text = Vec::new();
    let mut at = at;
    while let Some(line) = lines.get(at) {
        at += 1;
        let trimmed = line.trim();
        let closed = trimmed.ends_with("*/");
        let inner = trimmed.trim_start_matches("/**").trim_end_matches("*/");
        let inner = inner.strip_prefix('*').unwrap_or(inner);
        let inner = inner.strip_prefix(' ').unwrap_or(inner).trim_end();
        if !(inner.is_empty() && (trimmed.starts_with("/**") || closed && text.is_empty())) {
            text.push(inner.to_owned());
        }
        if closed {
            break;
        }
    }
    while text.last().is_some_and(String::is_empty) {
        text.pop();
    }
    (text, at)
}

/// The members of a class's or an interface's body, one indentation in.
fn members(body: &[&str]) -> Vec<Member> {
    let inner: Vec<&str> = body
        .iter()
        .map(|line| line.strip_prefix(INDENT).unwrap_or(line))
        .collect();
    let mut members = Vec::new();
    walk(&inner, |at, docs| {
        let line = inner[at];
        if line.is_empty() || line.starts_with([' ', '/', '}']) {
            return at + 1;
        }
        let next = statement_end(&inner, at, false);
        let name = member_name(line);
        members.push(Member {
            name,
            docs,
            code: owned(&inner[at..next]),
        });
        next
    });
    members
}

/// The name a member's first line declares, after `static`, `readonly`, `get` or `set`.
fn member_name(line: &str) -> String {
    let mut rest = line;
    for word in ["static ", "readonly ", "get ", "set "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    rest.chars()
        .take_while(|character| is_name(*character))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "import type { A } from \"./a.js\";\nexport {\n  B,\n} from \"./b.js\";\n\n\
        /** The modes. */\nexport type Mode =\n  | \"fast\"\n  | \"standard\";\n\n\
        /** A box. */\nexport interface Box {\n  /** Its width. */\n  width: number;\n  /** Its height. */\n  height: {\n    \
        inner: number;\n  }[];\n}\n\n/** The client. */\nexport class Client {\n  /** Makes one. */\n  \
        constructor(sources: A);\n  /**\n   * Runs it.\n   */\n  run(\n    options: { a: string },\n  \
        ): Promise<void>;\n}\n";

    #[test]
    fn each_declaration_comes_with_its_comment_and_a_class_with_its_members() {
        let declarations = declarations(FILE);
        let names: Vec<(&str, &str)> = declarations
            .iter()
            .map(|declaration| (declaration.kind, declaration.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [("Type", "Mode"), ("Interface", "Box"), ("Class", "Client")]
        );
        assert_eq!(
            declarations[0].code,
            ["export type Mode =", "  | \"fast\"", "  | \"standard\";"]
        );
        let members: Vec<&str> = declarations[1]
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect();
        assert_eq!(members, ["width", "height"]);
        let client = &declarations[2];
        assert_eq!(client.code, ["export class Client {"]);
        assert_eq!(client.members[1].docs, ["Runs it."]);
        assert_eq!(client.members[1].code.len(), 3);
    }

    #[test]
    fn a_declaration_or_member_without_a_comment_is_refused() {
        let files = [(
            "web/a.d.ts".to_owned(),
            FILE.replace("  /** Its width. */\n", ""),
        )];
        assert_eq!(
            reference(&files),
            Err(vec![
                "web/a.d.ts: Box.width has no JSDoc comment".to_owned()
            ])
        );
        assert!(reference(&[("web/a.d.ts".to_owned(), FILE.to_owned())]).is_ok());
    }
}
