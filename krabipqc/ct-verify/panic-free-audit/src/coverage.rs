//! Fails when a public krabipqc function has no audit entry. The audit only
//! examines the entries it is given, so without this a new public function
//! would go unaudited and nothing would fail.
//!
//! The check is textual. An entry is the body of one `#[no_mangle]` item
//! with comments removed. A facade function is covered by a call to
//! `module::name` for each parameter set; an associated function by a call
//! to `Type::<Marker>::name`. A method taking `self` is covered by an entry
//! that names `Type::<Marker>` or `Type<Marker>` and calls `.name(`; the
//! receiver's type is not checked.

use std::fs;
use std::path::{Path, PathBuf};

/// Which parameter-set markers an audited type's entries must name.
#[derive(Clone, Copy)]
enum Sets {
    Kem,
    Dsa,
    Unparameterized,
}

/// Exported types whose functions need audit entries. An exported type
/// with an impl that is neither here, a parameter-set marker, nor in
/// [`UNAUDITED_TYPES`] fails the test until it is classified.
const AUDITED_TYPES: &[(&str, Sets)] = &[
    ("Ek", Sets::Kem),
    ("Dk", Sets::Kem),
    ("MlDsaSigner", Sets::Dsa),
    ("MlDsaVerifier", Sets::Dsa),
    ("MlDsaSignature", Sets::Dsa),
    ("PreHash", Sets::Unparameterized),
];

const NEWTYPE: &str = "newtype over [u8; 32] with From, Zeroize and Drop";
const ERROR: &str = "error enum; its impls are Display, Error or From<EncodeError>";
const SEALED: &str = "sealed marker; its hidden methods run inside the key-type entries";

/// The sealed traits' hidden methods, which the parameter-set markers
/// implement. Each runs inside the RustCrypto key-type entries.
const KEM_HIDDEN: &[&str] = &[
    "MlKemParams::kem_keygen",
    "MlKemParams::kem_encaps",
    "MlKemParams::kem_decaps",
    "MlKemParams::kem_ek_validate",
    "MlKemParams::kem_dk_validate",
    "MlKemParams::kem_ek_of_dk",
];
const DSA_HIDDEN: &[&str] = &[
    "MlDsaParams::dsa_keygen",
    "MlDsaParams::dsa_sign_random",
    "MlDsaParams::dsa_verify",
];

/// Exported types whose impls need no entry of their own: the only
/// functions they may have, as `Trait::name` (or `name` for an inherent
/// impl), and why. Any other function on them fails the test.
const UNAUDITED_TYPES: &[(&str, &[&str], &str)] = &[
    (
        "KeyGenSeed",
        &["From::from", "Zeroize::zeroize", "Drop::drop"],
        NEWTYPE,
    ),
    (
        "SigningRandomness",
        &["From::from", "Zeroize::zeroize", "Drop::drop"],
        NEWTYPE,
    ),
    ("EncodeError", &["Display::fmt"], ERROR),
    ("MessageError", &["From::from"], ERROR),
    ("RandError", &["From::from"], ERROR),
    ("MlKem", &[], "its Kem impl has associated types only"),
];

/// Trait methods that need no entry on any exported type, and why.
const UNAUDITED_METHODS: &[(&str, &str)] =
    &[("Debug::fmt", "Debug impls print fixed placeholders")];

/// Other exported names, and why they need no entry: traits whose
/// required methods are checked through their impls, and types with no
/// impl beyond allowlisted derives.
const OTHER_EXPORTS: &[(&str, &str)] = &[
    (
        "MlKemParams",
        "sealed trait; its methods are checked on the markers",
    ),
    (
        "MlDsaParams",
        "sealed trait; its methods are checked on the markers",
    ),
    ("SignError", "error enum with derives only"),
];

/// Traits exported types may derive: the derived impls compare, copy or
/// format byte arrays, slices, field-less enums and `PhantomData`, none of
/// which panic.
const ALLOWED_DERIVES: &[&str] = &[
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "PartialEq",
    "Eq",
    "PartialOrd",
    "Ord",
];

/// Provided trait methods that call the named method.
const ALIASES: &[(&str, &str)] = &[("new", "new_from_slice")];

fn crate_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// krabipqc's non-test sources.
fn krabipqc_sources() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_files(&crate_dir().join("../../src"), &mut files);
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let src = without_tests(&read(&p));
            (p, src)
        })
        .collect()
}

fn krabipqc_file(name: &str) -> String {
    without_tests(&read(&crate_dir().join("../../src").join(name)))
}

/// `src` without its top-level `mod tests { .. }` block.
fn without_tests(src: &str) -> String {
    let mut out = String::new();
    let mut in_tests = false;
    for line in src.lines() {
        if line == "mod tests {" {
            in_tests = true;
        } else if in_tests {
            in_tests = line != "}";
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn strip_comment(line: &str) -> &str {
    line.find("//").map_or(line, |i| &line[..i])
}

/// Bodies of the `#[no_mangle]` items in the audit sources, comments
/// removed. Each runs from the attribute to the item's closing brace.
fn entries() -> Vec<String> {
    let skip = ["coverage.rs", "neg_controls.rs"];
    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    let mut entries = Vec::new();
    for path in files {
        if skip.iter().any(|s| path.ends_with(s)) {
            continue;
        }
        let src = read(&path);
        let mut current: Option<String> = None;
        for line in src.lines() {
            if line.trim() == "#[no_mangle]" {
                assert!(
                    current.is_none(),
                    "unterminated entry in {}",
                    path.display()
                );
                current = Some(String::new());
            } else if let Some(body) = current.as_mut() {
                body.push_str(strip_comment(line));
                body.push('\n');
                if line == "}" {
                    entries.push(current.take().unwrap());
                }
            }
        }
        assert!(
            current.is_none(),
            "unterminated entry in {}",
            path.display()
        );
    }
    entries
}

fn ident(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    &s[..end]
}

/// Name of a `fn` item declared on `line`, after any visibility and
/// qualifiers.
fn fn_name(line: &str) -> Option<&str> {
    let mut t = line.trim_start();
    loop {
        let before = t;
        for prefix in ["pub ", "const ", "async ", "unsafe ", "extern \"C\" "] {
            t = t.strip_prefix(prefix).unwrap_or(t);
        }
        if t == before {
            break;
        }
    }
    t.strip_prefix("fn ").map(ident)
}

/// Whether the parameter list starting in `sig` takes `self`.
fn takes_self(sig: &str) -> bool {
    let Some(open) = sig.find('(') else {
        return false;
    };
    let first = sig[open + 1..].split([',', ')']).next().unwrap_or("");
    let mut p = first.trim().trim_start_matches('&');
    if p.starts_with('\'') {
        p = p.split_once(' ').map_or("", |(_, rest)| rest);
    }
    let p = p
        .trim_start()
        .strip_prefix("mut ")
        .unwrap_or(p)
        .trim_start();
    ident(p) == "self"
}

/// Self type of an `impl` header, which may span several lines, and the
/// implemented trait's name for a trait impl.
fn self_type(header: &str) -> (String, Option<String>) {
    let mut rest = &header["impl".len()..];
    if rest.starts_with('<') {
        let mut depth = 0;
        for (i, c) in rest.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                rest = &rest[i + 1..];
                break;
            }
        }
    }
    let mut trait_name = None;
    if let Some(i) = rest.rfind(" for ") {
        let path = rest[..i].split('<').next().unwrap_or("");
        trait_name = Some(ident(path.rsplit("::").next().unwrap_or("").trim()).to_string());
        rest = &rest[i + " for ".len()..];
    }
    (ident(rest.trim_start()).to_string(), trait_name)
}

/// Exported names with `prefix` followed by a digit: the per-set facade
/// modules (`ml_kem_`, `ml_dsa_`) and parameter-set markers (`MlKem`,
/// `MlDsa`), so a newly exported set is covered without editing this file.
fn exported_sets(prefix: &str) -> Vec<String> {
    exported_names()
        .into_iter()
        .filter(|n| {
            n.strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .collect()
}

fn markers(sets: Sets) -> Vec<String> {
    match sets {
        Sets::Kem => exported_sets("MlKem"),
        Sets::Dsa => exported_sets("MlDsa"),
        Sets::Unparameterized => vec![String::new()],
    }
}

/// The functions an unaudited type may have, and why.
fn exemption(ty: &str) -> Option<(&'static [&'static str], &'static str)> {
    if exported_sets("MlKem").iter().any(|m| m == ty) {
        return Some((KEM_HIDDEN, SEALED));
    }
    if exported_sets("MlDsa").iter().any(|m| m == ty) {
        return Some((DSA_HIDDEN, SEALED));
    }
    UNAUDITED_TYPES
        .iter()
        .find(|(t, _, _)| *t == ty)
        .map(|(_, fns, why)| (*fns, *why))
}

/// Names `lib.rs` exports: its `pub use` lists and top-level `pub` items.
fn exported_names() -> Vec<String> {
    let lib = krabipqc_file("lib.rs");
    let mut names = Vec::new();
    let mut in_use = false;
    for line in lib.lines() {
        let line = strip_comment(line);
        if line.starts_with("pub use ") {
            in_use = !line.trim_end().ends_with(';');
            let list = line.rsplit(['{', ':']).next().unwrap_or("");
            names.extend(list.split(',').map(|n| ident(n.trim()).to_string()));
        } else if in_use {
            in_use = !line.trim_end().ends_with(';');
            names.extend(line.split(',').map(|n| ident(n.trim()).to_string()));
        } else {
            for kw in ["pub struct ", "pub enum ", "pub trait ", "pub mod "] {
                if let Some(rest) = line.strip_prefix(kw) {
                    names.push(ident(rest).to_string());
                }
            }
        }
    }
    names.retain(|n| !n.is_empty());
    names
}

/// Free `pub fn`s at the top level of `lib.rs`, which nothing classifies.
fn free_functions() -> Vec<String> {
    krabipqc_file("lib.rs")
        .lines()
        .filter(|l| l.starts_with("pub "))
        .filter_map(|l| fn_name(l).map(str::to_string))
        .collect()
}

/// Public facade functions, as `module::name` for each parameter set.
fn facade_items() -> Vec<(String, String)> {
    let mut items = Vec::new();
    for (file, prefix) in [("ml_kem.rs", "ml_kem_"), ("ml_dsa.rs", "ml_dsa_")] {
        let sets = exported_sets(prefix);
        for line in krabipqc_file(file).lines() {
            if !line.trim_start().starts_with("pub ") {
                continue;
            }
            if let Some(name) = fn_name(line) {
                for set in &sets {
                    items.push((set.clone(), name.to_string()));
                }
            }
        }
    }
    items
}

struct ImplFn {
    ty: String,
    /// The implemented trait, for a trait impl.
    tr: Option<String>,
    name: String,
    takes_self: bool,
}

impl ImplFn {
    /// `Trait::name` for a trait impl, `name` for an inherent one.
    fn key(&self) -> String {
        match &self.tr {
            Some(tr) => format!("{tr}::{}", self.name),
            None => self.name.clone(),
        }
    }
}

/// Public functions of every impl block on an exported type: all functions
/// of a trait impl, the `pub` ones of an inherent impl. Also returns the
/// exported types that have any impl at all.
fn impl_items() -> (Vec<ImplFn>, Vec<String>) {
    let exported = exported_names();
    let mut fns = Vec::new();
    let mut types = Vec::new();
    for (_, src) in krabipqc_sources() {
        let mut header: Option<String> = None;
        let mut current: Option<(String, Option<String>)> = None;
        let mut sig: Option<(String, String)> = None;
        for line in src.lines() {
            let line = strip_comment(line);
            if let Some(h) = header.as_mut() {
                h.push(' ');
                h.push_str(line.trim());
            } else if line == "impl" || line.starts_with("impl ") || line.starts_with("impl<") {
                header = Some(line.to_string());
            }
            if let Some(h) = header.take_if(|h| h.contains('{')) {
                let (ty, trait_impl) = self_type(&h);
                if !exported.contains(&ty) {
                    continue;
                }
                if !types.contains(&ty) {
                    types.push(ty.clone());
                }
                if !h.trim_end().ends_with('}') {
                    current = Some((ty, trait_impl));
                }
                continue;
            }
            if line == "}" {
                current = None;
                continue;
            }
            let Some((ty, trait_impl)) = &current else {
                continue;
            };
            if let Some((name, s)) = sig.as_mut() {
                s.push_str(line.trim());
                if line.contains('{') || line.trim_end().ends_with(';') {
                    fns.push(ImplFn {
                        ty: ty.clone(),
                        tr: trait_impl.clone(),
                        name: std::mem::take(name),
                        takes_self: takes_self(s),
                    });
                    sig = None;
                }
                continue;
            }
            let depth = line.len() - line.trim_start().len();
            let public = trait_impl.is_some() || line.trim_start().starts_with("pub ");
            if let (4, true, Some(name)) = (depth, public, fn_name(line)) {
                if line.contains('{') || line.trim_end().ends_with(';') {
                    fns.push(ImplFn {
                        ty: ty.clone(),
                        tr: trait_impl.clone(),
                        name: name.to_string(),
                        takes_self: takes_self(line),
                    });
                } else {
                    sig = Some((name.to_string(), line.to_string()));
                }
            }
        }
    }
    (fns, types)
}

/// Provided (default-bodied) methods of exported traits, as
/// `(trait, method)`. Required methods show up in the impls instead.
fn provided_methods() -> Vec<(String, String)> {
    let exported = exported_names();
    let mut out = Vec::new();
    for (_, src) in krabipqc_sources() {
        let mut header: Option<String> = None;
        let mut current: Option<String> = None;
        let mut sig: Option<(String, String)> = None;
        for line in src.lines() {
            let line = strip_comment(line);
            if let Some(h) = header.as_mut() {
                h.push(' ');
                h.push_str(line.trim());
            } else if let Some(rest) = line.strip_prefix("pub trait ") {
                header = Some(ident(rest).to_string());
            }
            if header.is_some() && line.contains('{') {
                let h = header.take().unwrap();
                let name = ident(&h).to_string();
                current = exported.contains(&name).then_some(name);
                continue;
            }
            if line == "}" {
                current = None;
                continue;
            }
            let Some(tr) = &current else { continue };
            let done = line.contains('{') || line.trim_end().ends_with(';');
            if let Some((name, s)) = sig.as_mut() {
                s.push_str(line.trim());
                if done {
                    if line.contains('{') {
                        out.push((tr.clone(), std::mem::take(name)));
                    }
                    sig = None;
                }
                continue;
            }
            let depth = line.len() - line.trim_start().len();
            if let (4, Some(name)) = (depth, fn_name(line)) {
                if line.contains('{') {
                    out.push((tr.clone(), name.to_string()));
                } else if !done {
                    sig = Some((name.to_string(), line.to_string()));
                }
            }
        }
    }
    out
}

/// Derived traits on exported types, as `(type, trait)`.
fn derives() -> Vec<(String, String)> {
    let exported = exported_names();
    let mut out = Vec::new();
    for (_, src) in krabipqc_sources() {
        let mut attrs = String::new();
        let mut open = 0i32;
        for line in src.lines() {
            let t = strip_comment(line).trim();
            if open > 0 || t.starts_with("#[") || line.trim_start().starts_with("///") {
                open += t.matches('[').count() as i32 - t.matches(']').count() as i32;
                attrs.push_str(t);
                continue;
            }
            let item = ["pub struct ", "pub enum "]
                .iter()
                .find_map(|kw| t.strip_prefix(kw))
                .map(ident);
            if let Some(ty) = item.filter(|ty| exported.iter().any(|e| e == ty)) {
                for list in attrs.split("derive(").skip(1) {
                    let list = list.split(')').next().unwrap_or("");
                    for d in list.split(',').map(str::trim).filter(|d| !d.is_empty()) {
                        out.push((ty.to_string(), d.to_string()));
                    }
                }
            }
            attrs.clear();
        }
    }
    out
}

fn names(f: &ImplFn) -> Vec<&str> {
    let mut names = vec![f.name.as_str()];
    names.extend(
        ALIASES
            .iter()
            .filter(|(t, _)| *t == f.name)
            .map(|(_, via)| *via),
    );
    names
}

fn covered(entries: &[String], f: &ImplFn, marker: &str) -> bool {
    let owners = if marker.is_empty() {
        vec![f.ty.clone()]
    } else {
        vec![
            format!("{}::<{marker}>", f.ty),
            format!("{}<{marker}>", f.ty),
        ]
    };
    let calls: Vec<String> = names(f)
        .into_iter()
        .flat_map(|n| {
            if f.takes_self {
                vec![format!(".{n}(")]
            } else {
                owners
                    .iter()
                    .flat_map(|o| [format!("{o}::{n}("), format!("{o}::{n}::<")])
                    .collect()
            }
        })
        .collect();
    entries.iter().any(|e| {
        (!f.takes_self || owners.iter().any(|o| e.contains(o.as_str())))
            && calls.iter().any(|c| e.contains(c.as_str()))
    })
}

#[test]
fn parser_sees_the_api() {
    let facade = facade_items();
    for want in [("ml_kem_768", "decaps"), ("ml_dsa_87", "sign_msg_repr")] {
        assert!(
            facade.iter().any(|(m, f)| (m.as_str(), f.as_str()) == want),
            "facade scan missed {want:?}"
        );
    }
    let (fns, types) = impl_items();
    for (ty, name, takes_self) in [
        ("Dk", "decapsulate", true),
        ("Ek", "new", false),
        ("PreHash", "sha3_512", false),
        ("PreHash", "digest", true),
        ("MlDsaSigner", "from_keypair", false),
    ] {
        assert!(
            fns.iter()
                .any(|f| (f.ty.as_str(), f.name.as_str(), f.takes_self) == (ty, name, takes_self)),
            "impl scan missed {ty}::{name} (takes self: {takes_self})"
        );
    }
    assert!(types.iter().any(|t| t == "EncodeError"));
    assert_eq!(exported_sets("ml_kem_").len(), 3);
    assert_eq!(exported_sets("MlDsa").len(), 3);
    assert!(derives().contains(&("PreHash".into(), "Copy".into())));
    let entries = entries();
    assert!(entries.iter().all(|e| e.contains("extern \"C\" fn")));
    assert!(entries.iter().any(|e| e.contains("audit__prehash")));
}

#[test]
fn every_public_function_has_an_audit_entry() {
    let entries = entries();
    let mut missing = Vec::new();

    for name in free_functions() {
        missing.push(format!("{name} (free function in lib.rs not classified)"));
    }

    for (module, name) in facade_items() {
        let calls = [format!("{module}::{name}("), format!("{module}::{name}::<")];
        if !entries
            .iter()
            .any(|e| calls.iter().any(|c| e.contains(c.as_str())))
        {
            missing.push(format!("{module}::{name}"));
        }
    }

    let (fns, types) = impl_items();
    for ty in &types {
        let known = AUDITED_TYPES.iter().any(|(t, _)| t == ty) || exemption(ty).is_some();
        if !known {
            missing.push(format!("{ty} (type not classified)"));
        }
    }
    for (ty, _, _) in UNAUDITED_TYPES {
        assert!(
            types.iter().any(|t| t == ty),
            "stale exemption: {ty} has no impl"
        );
    }

    for f in &fns {
        let key = f.key();
        if UNAUDITED_METHODS.iter().any(|(m, _)| *m == key) {
            continue;
        }
        if let Some((allowed, _)) = exemption(&f.ty) {
            if !allowed.contains(&key.as_str()) {
                missing.push(format!("{}: {key} (not in its exemption)", f.ty));
            }
            continue;
        }
        let Some((_, sets)) = AUDITED_TYPES.iter().find(|(t, _)| *t == f.ty) else {
            continue;
        };
        for marker in markers(*sets) {
            if !covered(&entries, f, &marker) {
                missing.push(format!("{}<{marker}>::{}", f.ty, f.name));
            }
        }
    }

    for name in exported_names() {
        let known = ["ml_kem_", "ml_dsa_"]
            .iter()
            .any(|p| exported_sets(p).contains(&name))
            || AUDITED_TYPES.iter().any(|(t, _)| *t == name)
            || exemption(&name).is_some()
            || OTHER_EXPORTS.iter().any(|(t, _)| *t == name);
        if !known {
            missing.push(format!("{name} (export not classified)"));
        }
    }

    for (tr, name) in provided_methods() {
        missing.push(format!(
            "{tr}::{name} (provided trait method not classified)"
        ));
    }

    for (ty, d) in derives() {
        if !ALLOWED_DERIVES.contains(&d.as_str()) {
            missing.push(format!("{ty} derives {d} (not classified)"));
        }
    }

    assert!(
        missing.is_empty(),
        "public functions with no panic-audit entry:\n  {}",
        missing.join("\n  ")
    );
}
