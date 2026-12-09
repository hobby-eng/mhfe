//! `cargo xtask reference [--check]`: the references that the code gives, written, or with
//! `--check` compared with the files. `docs/API-REFERENCE.md` holds the Rust library's public
//! items (`rust`), the items the WebAssembly bindings export, and the declarations of the browser
//! package's `web/*.d.ts` (`typescript`), each with its documentation; an export, a declaration or
//! a member of a class or an interface without it is refused. `docs/CLI-REFERENCE.md` holds the
//! help of every command (`cli`). The names that the hand-written guides, `docs/API.md` and
//! `docs/CLI.md`, write in code must be ones the references list (`manuals`).

mod cli;
mod manuals;
mod render;
mod rust;
mod source;
mod typescript;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::{Failure, generated};

const API_REFERENCE: &str = "docs/API-REFERENCE.md";
const CLI_REFERENCE: &str = "docs/CLI-REFERENCE.md";
/// The hand-written guides, whose names the references must list (`manuals`).
const API_GUIDE: &str = "docs/API.md";
const CLI_GUIDE: &str = "docs/CLI.md";
/// The folder of the library's sources; the program's own, in BINARIES, are not part of it.
const SOURCES: &str = "src";
const BINARIES: &str = "src/bin/";
/// The folder of the browser package's declaration files.
const DECLARATIONS: &str = "web";
const TITLE: &str = "MHFE API reference";
const PREFACE: &str = "Every public item of the `mhfe` library, every item its WebAssembly \
bindings export, and every declaration of the browser package, each with its documentation and its \
declaration as the source writes it. `cargo xtask reference` writes this file from the sources, \
and `cargo xtask reference --check` refuses it when it differs from them, so it is never edited by \
hand. The [API guide](API.md) explains how the parts are used. Links in the Rust documentation are \
rustdoc's.";
const EXPORTS: &str = "The items that `src/wasm_api.rs` and its modules export to JavaScript, \
by their JavaScript names, each with its Rust declaration and its `wasm_bindgen` attributes. The \
browser package's classes call them; a page uses the classes below.";

/// Writes both references, or with `check` refuses one that differs from what the code gives.
pub(crate) fn run(root: &Path, check: bool) -> Result<(), Failure> {
    let mut sources = BTreeMap::new();
    read_sources(root, SOURCES, &mut sources)?;
    let mut problems = Vec::new();
    let sections = rust::sections(&sources).unwrap_or_else(|found| {
        problems.extend(found);
        Vec::new()
    });
    let exports = rust::exports(&sources).unwrap_or_else(|found| {
        problems.extend(found);
        Vec::new()
    });
    let package = typescript::reference(&declaration_files(root)?).unwrap_or_else(|found| {
        problems.extend(found);
        String::new()
    });
    if !problems.is_empty() {
        return Err(Failure(format!(
            "{}\n{} problems with the API reference.",
            problems.join("\n"),
            problems.len()
        )));
    }
    let mut api = render::reference(TITLE, PREFACE, &sections);
    let _ = write!(api, "\n## WebAssembly exports\n\n{EXPORTS}\n");
    for export in &exports {
        render::push_item(&mut api, export);
    }
    api.push_str(&package);
    generated(root, API_REFERENCE, &api, check, "reference")?;
    let cli = cli::reference(root)?;
    generated(root, CLI_REFERENCE, &cli, check, "reference")?;
    let guide = |file: &str| {
        let path = root.join(file);
        fs::read_to_string(&path).map_err(|error| crate::at(&path, error))
    };
    let problems = manuals::problems(&guide(API_GUIDE)?, &api, &guide(CLI_GUIDE)?, &cli);
    if !problems.is_empty() {
        return Err(Failure(format!(
            "{}\n{} names of the guides that the references do not list.",
            problems.join("\n"),
            problems.len()
        )));
    }
    let count: usize = sections.iter().map(|section| section.items.len()).sum();
    println!(
        "{API_REFERENCE} holds {count} public items and {} exports, and {CLI_REFERENCE} the help \
         of every command, as the code gives them.",
        exports.len()
    );
    Ok(())
}

/// The declaration files of the browser package, each by its path from the root with its text,
/// in the order of their names.
fn declaration_files(root: &Path) -> Result<Vec<(String, String)>, Failure> {
    let folder = root.join(DECLARATIONS);
    let mut names = Vec::new();
    for entry in fs::read_dir(&folder).map_err(|error| crate::at(&folder, error))? {
        let name = entry
            .map_err(|error| crate::at(&folder, error))?
            .file_name();
        let name = name.to_string_lossy().into_owned();
        if name.ends_with(".d.ts") {
            names.push(name);
        }
    }
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let path = folder.join(&name);
            let text = fs::read_to_string(&path).map_err(|error| crate::at(&path, error))?;
            Ok((format!("{DECLARATIONS}/{name}"), text))
        })
        .collect()
}

/// Every Rust file under `directory` but the program's own, by its path from the root, with its
/// text.
fn read_sources(
    root: &Path,
    directory: &str,
    sources: &mut BTreeMap<String, String>,
) -> Result<(), Failure> {
    let folder = root.join(directory);
    for entry in fs::read_dir(&folder).map_err(|error| crate::at(&folder, error))? {
        let entry = entry.map_err(|error| crate::at(&folder, error))?;
        let path = format!("{directory}/{}", entry.file_name().to_string_lossy());
        if format!("{path}/").starts_with(BINARIES) {
            continue;
        }
        let kind = entry
            .file_type()
            .map_err(|error| crate::at(&entry.path(), error))?;
        if kind.is_dir() {
            read_sources(root, &path, sources)?;
        } else if path.ends_with(".rs") {
            let text = fs::read_to_string(entry.path())
                .map_err(|error| crate::at(&entry.path(), error))?;
            sources.insert(path, text);
        }
    }
    Ok(())
}
