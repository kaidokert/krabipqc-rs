//! Fails when a public krabipqc function has no audit entry. The audit only
//! examines the entries it is given, so without this a new public function
//! would go unaudited and nothing would fail.
//!
//! The check is textual: a function counts as covered when a single
//! `#[no_mangle]` entry both names its owner (the per-set facade module, or
//! the type with its parameter marker) and calls it by name.

const AUDIT: [&str; 3] = [
    include_str!("lib.rs"),
    include_str!("facade.rs"),
    include_str!("rustcrypto.rs"),
];

const ML_KEM: &str = include_str!("../../../src/ml_kem.rs");
const ML_DSA: &str = include_str!("../../../src/ml_dsa.rs");
const RUSTCRYPTO: &str = include_str!("../../../src/rustcrypto.rs");
const LIB: &str = include_str!("../../../src/lib.rs");

const KEM_SETS: &[&str] = &["ml_kem_512", "ml_kem_768", "ml_kem_1024"];
const DSA_SETS: &[&str] = &["ml_dsa_44", "ml_dsa_65", "ml_dsa_87"];
const KEM_MARKERS: &[&str] = &["MlKem512", "MlKem768", "MlKem1024"];
const DSA_MARKERS: &[&str] = &["MlDsa44", "MlDsa65", "MlDsa87"];

/// Types whose methods need audit entries, with the parameter markers an
/// entry must name. An impl on a type in neither this list nor
/// [`UNAUDITED_TYPES`] fails the test until it is classified.
const AUDITED_TYPES: &[(&str, &[&str])] = &[
    ("Ek", KEM_MARKERS),
    ("Dk", KEM_MARKERS),
    ("MlDsaSigner", DSA_MARKERS),
    ("MlDsaVerifier", DSA_MARKERS),
    ("MlDsaSignature", DSA_MARKERS),
    ("PreHash", &[""]),
];

const NEWTYPE: &str = "newtype over [u8; 32] with From, Zeroize and Drop";
const SEALED: &str = "sealed marker; its hidden methods run inside the key-type entries";
const ERROR: &str = "error type; From<EncodeError> wraps the variant";

/// Types whose impls need no entry of their own, and why.
const UNAUDITED_TYPES: &[(&str, &str)] = &[
    ("KeyGenSeed", NEWTYPE),
    ("SigningRandomness", NEWTYPE),
    (
        "DomainSeparator",
        "crate-private; runs inside the sign and verify entries",
    ),
    ("MessageError", ERROR),
    ("RandError", ERROR),
    ("MlKem", "its Kem impl has associated types only"),
    ("MlKem512", SEALED),
    ("MlKem768", SEALED),
    ("MlKem1024", SEALED),
    ("MlDsa44", SEALED),
    ("MlDsa65", SEALED),
    ("MlDsa87", SEALED),
];

/// Methods that need no entry on any type, and why.
const UNAUDITED_METHODS: &[(&str, &str)] = &[("fmt", "Debug impls print fixed placeholders")];

/// Provided trait methods that call the named method.
const ALIASES: &[(&str, &str)] = &[("new", "new_from_slice")];

fn entries() -> Vec<&'static str> {
    AUDIT
        .iter()
        .flat_map(|src| src.split("#[no_mangle]").skip(1))
        .collect()
}

fn without_tests(src: &str) -> &str {
    src.find("mod tests {").map_or(src, |i| &src[..i])
}

fn ident(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    &s[..end]
}

/// Name of a `fn` item declared on `line`, with any `pub` / `const` prefix.
fn fn_name(line: &str) -> Option<&str> {
    let mut t = line.trim_start();
    for prefix in ["pub ", "const "] {
        t = t.strip_prefix(prefix).unwrap_or(t);
    }
    t.strip_prefix("fn ").map(ident)
}

/// Self type of an `impl` header line.
fn self_type(line: &str) -> &str {
    let mut rest = &line["impl".len()..];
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
    if let Some(i) = rest.rfind(" for ") {
        rest = &rest[i + " for ".len()..];
    }
    ident(rest.trim_start())
}

/// Public facade functions, as `module::name` for each parameter set.
fn facade_items() -> Vec<(String, String)> {
    let mut items = Vec::new();
    for (src, sets) in [(ML_KEM, KEM_SETS), (ML_DSA, DSA_SETS)] {
        for line in without_tests(src).lines() {
            if !line.trim_start().starts_with("pub ") {
                continue;
            }
            if let Some(name) = fn_name(line) {
                for set in sets {
                    items.push((set.to_string(), name.to_string()));
                }
            }
        }
    }
    items
}

/// Methods of every impl block in the crate root and the RustCrypto module,
/// as `(self type, method)`.
fn impl_items() -> Vec<(String, String)> {
    let mut items = Vec::new();
    for src in [LIB, RUSTCRYPTO] {
        let mut current = None;
        for line in without_tests(src).lines() {
            if line.starts_with("impl") {
                current = Some(self_type(line));
            } else if line == "}" {
                current = None;
            } else if let Some(ty) = current {
                let depth = line.len() - line.trim_start().len();
                if let (4, Some(name)) = (depth, fn_name(line)) {
                    items.push((ty.to_string(), name.to_string()));
                }
            }
        }
    }
    items
}

fn covered(owners: &[String], method: &str) -> bool {
    let mut calls = vec![format!(".{method}("), format!("::{method}(")];
    for (target, via) in ALIASES {
        if *target == method {
            calls.push(format!(".{via}("));
            calls.push(format!("::{via}("));
        }
    }
    entries().iter().any(|entry| {
        owners.iter().any(|o| entry.contains(o.as_str()))
            && calls.iter().any(|c| entry.contains(c.as_str()))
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
    let impls = impl_items();
    for want in [("Dk", "decapsulate"), ("PreHash", "sha3_512")] {
        assert!(
            impls.iter().any(|(t, f)| (t.as_str(), f.as_str()) == want),
            "impl scan missed {want:?}"
        );
    }
}

#[test]
fn every_public_function_has_an_audit_entry() {
    let mut missing = Vec::new();

    for (module, name) in facade_items() {
        let calls = [format!("{module}::{name}("), format!("{module}::{name}::<")];
        if !entries()
            .iter()
            .any(|e| calls.iter().any(|c| e.contains(c.as_str())))
        {
            missing.push(format!("{module}::{name}"));
        }
    }

    for (ty, method) in impl_items() {
        if UNAUDITED_METHODS.iter().any(|(m, _)| *m == method)
            || UNAUDITED_TYPES.iter().any(|(t, _)| *t == ty)
        {
            continue;
        }
        let Some((_, markers)) = AUDITED_TYPES.iter().find(|(t, _)| *t == ty) else {
            missing.push(format!("{ty}::{method} (type not classified)"));
            continue;
        };
        for marker in *markers {
            let owners = if marker.is_empty() {
                vec![ty.clone()]
            } else {
                vec![format!("{ty}::<{marker}>"), format!("{ty}<{marker}>")]
            };
            if !covered(&owners, &method) {
                missing.push(format!("{ty}<{marker}>::{method}"));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "public functions with no panic-audit entry:\n  {}",
        missing.join("\n  ")
    );
}
