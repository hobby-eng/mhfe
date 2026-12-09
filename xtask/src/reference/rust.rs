//! The Rust library's part of the reference: every item that src/lib.rs and its public modules
//! make public, read from the sources as rustfmt writes them (`source`), with its documentation,
//! its declaration, its fields, variants or trait items, the public items of its inherent `impl`
//! blocks and the traits it implements, in its module's file and the files of the modules below
//! it; and the items that the WebAssembly bindings export to the browser package. The reading
//! refuses `macro_export` and `doc(hidden)` in any attribute in src/, `cfg_attr` included, and a
//! public item or associated item of a form it cannot read.

use std::collections::BTreeMap;

use super::render::{Associated, Public, Section};
use super::source::{self, Impl, Item, Module};

const CRATE: &str = "mhfe";
/// The folder of the library's sources, which holds LIBRARY.
const SOURCES: &str = "src";
const LIBRARY: &str = "src/lib.rs";
/// The attributes that make public items without listing them, or hide public items, refused in
/// any attribute, its continuation lines included, so also under `cfg_attr`.
const REFUSED_ATTRIBUTES: &[&str] = &["macro_export", "doc(hidden)"];
/// The modules a `pub use` may not start from: the reading follows a path down from its file only.
const UNREAD_MODULES: &[&str] = &["crate", "self", "super"];
/// The crates whose items a `pub use` may pass on as they are, whose sources are not read.
const EXTERNAL: &[&str] = &[];

/// The sections of the library's public modules, from the Rust files of src/ by their paths
/// from the root; or the problems found.
pub(super) fn sections(sources: &BTreeMap<String, String>) -> Result<Vec<Section>, Vec<String>> {
    let mut problems = Vec::new();
    for (file, text) in sources {
        for whole in attributes_of(text) {
            for attribute in REFUSED_ATTRIBUTES {
                if whole.contains(attribute) {
                    problems.push(format!("{file}: {attribute} is refused"));
                }
            }
        }
    }
    let mut api = Api { sources, problems };
    let sections = api.sections(LIBRARY, CRATE, &[], Vec::new());
    // The same problem is found again each time a `pub use` is followed through its module.
    let problems = unique(api.problems);
    if problems.is_empty() {
        Ok(sections)
    } else {
        Err(problems)
    }
}

/// The attributes of `text`, each with its continuation lines: from a line that starts with `#`
/// to the line that closes its brackets.
fn attributes_of(text: &str) -> Vec<String> {
    let mut attributes = Vec::new();
    let mut open: Option<(String, usize)> = None;
    for line in text.split('\n').map(str::trim_start) {
        let (mut attribute, depth) = match open.take() {
            Some(pending) => pending,
            None if line.starts_with('#') => (String::new(), 0),
            None => continue,
        };
        attribute.push_str(line);
        let opened = line.matches('[').count();
        let closed = line.matches(']').count();
        match (depth + opened).checked_sub(closed) {
            Some(left) if left > 0 => open = Some((attribute, left)),
            _ => attributes.push(attribute),
        }
    }
    attributes.extend(open.map(|(attribute, _)| attribute));
    attributes
}

/// The reader of the public items: the sources it reads them from, and what it found wrong.
struct Api<'a> {
    sources: &'a BTreeMap<String, String>,
    problems: Vec<String>,
}

impl Api<'_> {
    /// The section of `file`, the module at `path`, then those of its public modules in their
    /// order; `inherited` are the attributes of the modules above, `docs` the documentation above
    /// its declaration.
    fn sections(
        &mut self,
        file: &str,
        path: &str,
        inherited: &[String],
        docs: Vec<String>,
    ) -> Vec<Section> {
        let module = self.module(file);
        let mut section = Section {
            path: path.to_owned(),
            docs: [docs, module.docs].concat(),
            items: Vec::new(),
        };
        let mut below = Vec::new();
        for item in module.items {
            let attributes = [inherited, &item.attributes].concat();
            match item.kind {
                "mod" => {
                    let name = declared_name(&item.rest).to_owned();
                    below.push((module_file(file, &name), name, attributes, item.docs));
                }
                "use" => {
                    for mut public in self.reexported(&item, file) {
                        public.attributes = [inherited, &public.attributes].concat();
                        section.items.push(public);
                    }
                }
                _ => {
                    let name = declared_name(&item.rest).to_owned();
                    let item = Item { attributes, ..item };
                    section.items.push(self.public(item, &name, file));
                }
            }
        }
        let mut sections = vec![section];
        for (file, name, attributes, docs) in below {
            let path = format!("{path}::{name}");
            sections.extend(self.sections(&file, &path, &attributes, docs));
        }
        sections
    }

    /// `item`, defined in `file`, as the module that makes it public names it: with its public
    /// fields, variants or trait items, the items of its inherent `impl` blocks and its traits.
    fn public(&mut self, item: Item, name: &str, file: &str) -> Public {
        let (associated, traits) = self.impls_of(name, file);
        let body = match item.kind {
            "struct" | "union" => struct_body(&item.body),
            "trait" => trait_body(&item.body),
            _ => item.body.clone(),
        };
        Public {
            kind: item.kind,
            name: name.to_owned(),
            attributes: item.attributes,
            docs: item.docs,
            declaration: item.declaration,
            body,
            associated,
            traits,
            external: None,
        }
    }

    /// The public items of the inherent `impl` blocks of the type `name` and the traits of its
    /// other blocks, in `file` and the files of the modules below it.
    fn impls_of(&mut self, name: &str, file: &str) -> (Vec<Associated>, Vec<String>) {
        let folder = format!("{}/", file.strip_suffix(".rs").unwrap_or(file));
        let in_scope = |path: &str| {
            path == file
                || (file == LIBRARY && path.starts_with("src/"))
                || path.starts_with(&folder)
        };
        let files: Vec<String> = self
            .sources
            .keys()
            .filter(|path| in_scope(path))
            .cloned()
            .collect();
        let mut associated = Vec::new();
        let mut traits = Vec::new();
        for path in files {
            for block in self.module(&path).impls {
                if block.type_name() != name {
                    continue;
                }
                if let Some(implemented) = block.trait_name() {
                    traits.push(implemented.to_owned());
                    continue;
                }
                for line in source::unreadable_members(&block.body) {
                    self.problems.push(format!(
                        "{path}: an associated item the check cannot read: {line}"
                    ));
                }
                associated.extend(inherent_items(&block));
            }
        }
        (associated, unique(traits))
    }

    /// The items a `pub use` of `file` re-exports, each with its public name and with the `use`'s
    /// attributes before its own.
    fn reexported(&mut self, item: &Item, file: &str) -> Vec<Public> {
        if let Some((krate, names)) = external(&item.rest) {
            return names
                .into_iter()
                .map(|name| Public {
                    kind: "use",
                    name: name.to_owned(),
                    attributes: item.attributes.clone(),
                    docs: item.docs.clone(),
                    declaration: Vec::new(),
                    body: Vec::new(),
                    associated: Vec::new(),
                    traits: Vec::new(),
                    external: Some(krate.to_owned()),
                })
                .collect();
        }
        let Some((source_file, names)) = exports_of(&item.rest, file) else {
            let problem = format!(
                "{file}: pub use {} is not a form this check reads",
                item.rest
            );
            self.problems.push(problem);
            return Vec::new();
        };
        let mut exported = Vec::new();
        for (source, alias) in names {
            let Some((defined, defined_file)) = self.definition(&source_file, source) else {
                self.problems.push(format!("{file}: {source} is not found"));
                continue;
            };
            let attributes = [item.attributes.as_slice(), &defined.attributes].concat();
            let defined = Item {
                attributes,
                ..defined
            };
            let defined_file = defined_file.unwrap_or_else(|| source_file.clone());
            let mut public = self.public(defined, source, &defined_file);
            alias.clone_into(&mut public.name);
            exported.push(public);
        }
        exported
    }

    /// The item `name` that `file` defines or re-exports, with the file that defines it; a file
    /// of `None` is `file` itself.
    fn definition(&mut self, file: &str, name: &str) -> Option<(Item, Option<String>)> {
        for item in self.module(file).items {
            if item.kind == "use" {
                let Some((source_file, names)) = exports_of(&item.rest, file) else {
                    continue;
                };
                let Some((source, _)) = names.into_iter().find(|(_, alias)| *alias == name) else {
                    continue;
                };
                let (defined, defined_file) = self.definition(&source_file, source)?;
                let attributes = [item.attributes, defined.attributes].concat();
                let found = defined_file.unwrap_or(source_file);
                return Some((
                    Item {
                        attributes,
                        ..defined
                    },
                    Some(found),
                ));
            } else if declared_name(&item.rest) == name {
                return Some((item, None));
            }
        }
        None
    }

    /// The module that `file` holds; a module declared without its file, and a public item of a
    /// form the reader does not know, are reported, never passed over.
    fn module(&mut self, file: &str) -> Module {
        let Some(text) = self.sources.get(file) else {
            self.problems.push(format!("{file}: no such file"));
            return Module::default();
        };
        for line in text.split('\n') {
            if line.starts_with("pub ") && source::public_item(line).is_none() {
                self.problems.push(format!(
                    "{file}: a public item the check cannot read: {line}"
                ));
            }
        }
        source::module(text)
    }
}

/// The public items of an inherent `impl` block, each with the block's header and attributes.
fn inherent_items(block: &Impl) -> Vec<Associated> {
    source::items_of_body(&block.body, |line| source::member_kind(line).is_some())
        .into_iter()
        .map(|mut member| {
            member.attributes = [block.attributes.clone(), member.attributes].concat();
            Associated {
                header: block.header.clone(),
                member,
                name: None,
            }
        })
        .collect()
}

/// A struct's body as the reference shows it: its public fields with their documentation and
/// attributes, and a note where it has private ones.
fn struct_body(body: &[String]) -> Vec<String> {
    let public = source::fields(body, |line| line.starts_with("pub "));
    let all = source::fields(body, |_| true).len();
    let mut lines = Vec::new();
    for field in &public {
        lines.extend(
            field
                .docs
                .iter()
                .map(|doc| format!("    /// {doc}").trim_end().to_owned()),
        );
        lines.extend(
            field
                .attributes
                .iter()
                .map(|attribute| format!("    {attribute}")),
        );
        lines.extend(field.declaration.iter().map(|line| format!("    {line}")));
    }
    if all > public.len() {
        lines.push("    /* private fields */".to_owned());
    }
    lines
}

/// A trait's body as the reference shows it: each item with its documentation and attributes,
/// a provided function's body as `{ … }`.
fn trait_body(body: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    for item in source::items_of_body(body, |_| true) {
        lines.extend(
            item.docs
                .iter()
                .map(|doc| format!("    /// {doc}").trim_end().to_owned()),
        );
        lines.extend(
            item.attributes
                .iter()
                .map(|attribute| format!("    {attribute}")),
        );
        let count = item.declaration.len();
        for (index, line) in item.declaration.iter().enumerate() {
            let provided = index + 1 == count && !line.trim_end().ends_with(';');
            let ending = if provided { " { … }" } else { "" };
            lines.push(format!("    {line}{ending}"));
        }
    }
    lines
}

/// The file of the module `name` that `file` declares (RUST-03: `a.rs` beside `a/`).
fn module_file(file: &str, name: &str) -> String {
    let folder = if file == LIBRARY {
        SOURCES
    } else {
        file.strip_suffix(".rs").unwrap_or(file)
    };
    format!("{folder}/{name}.rs")
}

/// The name an item's line declares: the first identifier after its kind.
fn declared_name(rest: &str) -> &str {
    rest.split(|character: char| !is_word(character))
        .next()
        .unwrap_or_default()
}

/// What a `use` of `file` exports, `a::B;` or `a::{B, C as D};`: the file of its module, then
/// each name with its public name; `None` for another form.
fn exports_of<'a>(rest: &'a str, file: &str) -> Option<(String, Vec<(&'a str, &'a str)>)> {
    let (prefix, names) = use_tree(rest)?;
    let modules: Vec<&str> = prefix.split("::").collect();
    if modules.iter().any(|module| UNREAD_MODULES.contains(module)) {
        return None;
    }
    let source_file = modules
        .iter()
        .fold(file.to_owned(), |file, name| module_file(&file, name));
    Some((source_file, names))
}

/// The crate and the public names of a `pub use` of items of a crate of EXTERNAL,
/// `krate::{A, B as C}` or `krate::A`; `None` for any other `use`.
fn external(rest: &str) -> Option<(&str, Vec<&str>)> {
    let (prefix, names) = use_tree(rest)?;
    let krate = prefix.split("::").next()?;
    let names = names.into_iter().map(|(_, alias)| alias).collect();
    EXTERNAL.contains(&krate).then_some((krate, names))
}

/// The module path of a `use` tree, `a::B;` or `a::{B, C as D};`, and each name it takes with
/// its public name; `None` for another form.
fn use_tree(rest: &str) -> Option<(&str, Vec<(&str, &str)>)> {
    let tree = rest.split(';').next().unwrap_or_default().trim();
    let (prefix, names) = braced(tree).or_else(|| plain(tree))?;
    let names = names
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.split_once(" as ").unwrap_or((name, name)))
        .collect();
    Some((prefix, names))
}

/// The module path and the names of `a::b::{C, D as E}`.
fn braced(tree: &str) -> Option<(&str, &str)> {
    let (prefix, names) = tree.strip_suffix('}')?.split_once("::{")?;
    (is_path(prefix) && !names.contains(['{', '}'])).then_some((prefix, names))
}

/// The module path and the name of `a::b::C` or `a::b::C as D`.
fn plain(tree: &str) -> Option<(&str, &str)> {
    let (prefix, name) = tree.rsplit_once("::")?;
    let words: Vec<&str> = name.split(" as ").collect();
    let named = words.len() <= 2
        && words
            .iter()
            .all(|word| !word.is_empty() && word.chars().all(is_word));
    (is_path(prefix) && named).then_some((prefix, name))
}

/// Whether `prefix` is made of identifiers and colons only, as a module path is.
fn is_path(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix
            .chars()
            .all(|character| is_word(character) || character == ':')
}

/// Whether `character` may be part of an identifier as this check reads one, ASCII only.
fn is_word(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// `values` without repeats, in the order they first come.
fn unique<T: PartialEq>(values: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut unique = Vec::new();
    for value in values {
        if !unique.contains(&value) {
            unique.push(value);
        }
    }
    unique
}

/// The folder of the WebAssembly bindings, beside their module file.
const BINDINGS: &str = "src/wasm_api";
const BINDINGS_FILE: &str = "src/wasm_api.rs";
/// The attribute that exports an item, an `impl` block or a method to JavaScript.
const BINDGEN: &str = "#[wasm_bindgen";

/// The items the WebAssembly bindings export, each by its JavaScript name, with the exported
/// methods of a struct; every one must say what it does. Or the problems found.
pub(super) fn exports(sources: &BTreeMap<String, String>) -> Result<Vec<Public>, Vec<String>> {
    let mut problems = Vec::new();
    let mut exports = Vec::new();
    let files = sources
        .iter()
        .filter(|(path, _)| *path == BINDINGS_FILE || path.starts_with(&format!("{BINDINGS}/")));
    for (file, text) in files {
        let module = source::module(text);
        for item in module
            .items
            .iter()
            .filter(|item| exported(&item.attributes))
        {
            let rust_name = declared_name(&item.rest);
            let name = js_name(&item.attributes).unwrap_or(rust_name).to_owned();
            if item.docs.is_empty() {
                problems.push(format!("{file}: the export {name} has no documentation"));
            }
            let mut associated = Vec::new();
            let blocks = module
                .impls
                .iter()
                .filter(|block| block.type_name() == rust_name && exported(&block.attributes));
            for block in blocks {
                for mut method in inherent_items(block) {
                    let method_name = method_js_name(&method.member.attributes, &method.member);
                    if method.member.docs.is_empty() {
                        problems.push(format!(
                            "{file}: the export {name}.{method_name} has no documentation"
                        ));
                    }
                    method.name = Some(format!("{name}.{method_name}"));
                    associated.push(method);
                }
            }
            exports.push(Public {
                kind: item.kind,
                name,
                attributes: item.attributes.clone(),
                docs: item.docs.clone(),
                declaration: item.declaration.clone(),
                body: Vec::new(),
                associated,
                traits: Vec::new(),
                external: None,
            });
        }
    }
    if problems.is_empty() {
        Ok(exports)
    } else {
        Err(problems)
    }
}

/// Whether `attributes` export their item to JavaScript.
fn exported(attributes: &[String]) -> bool {
    attributes
        .iter()
        .any(|attribute| attribute.trim_start().starts_with(BINDGEN))
}

/// The JavaScript name that `js_name = …` in a `wasm_bindgen` attribute gives.
fn js_name(attributes: &[String]) -> Option<&str> {
    attributes.iter().find_map(|attribute| {
        let (_, after) = attribute.split_once("js_name = ")?;
        after.split(|character: char| !is_word(character)).next()
    })
}

/// A method's JavaScript name: `new` for a constructor, its `js_name`, else its Rust name.
fn method_js_name(attributes: &[String], member: &source::Member) -> String {
    if attributes
        .iter()
        .any(|attribute| attribute.contains("constructor"))
    {
        return "new".to_owned();
    }
    let first = member.declaration.first().map_or("", String::as_str);
    let rust_name = first
        .split_once("fn ")
        .map_or("", |(_, rest)| declared_name(rest));
    js_name(attributes).unwrap_or(rust_name).to_owned()
}
