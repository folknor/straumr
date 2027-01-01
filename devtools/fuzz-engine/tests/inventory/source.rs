//! The readers of the published crates, found in their parsed source.
//!
//! A reader is told by its signature: it takes bytes, text or something to read them from, and
//! it can say that they are not what it wants. A method does that when it sends too, so of those
//! only the ones count whose name says that they read ([`VERBS`]), and a function with such a
//! name counts whatever it returns.
//!
//! What is there for tests alone is left out. What is for one system alone is not, since the
//! source says all of it on every system.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use syn::{
    Attribute, FnArg, GenericParam, Generics, ImplItem, Item, ItemMod, ReturnType, Signature,
    TraitItem, Type, TypeParamBound, Visibility, WherePredicate,
    visit::{self, Visit},
};

/// How a name begins, behind `try_`, that says that something is read.
const VERBS: &[&str] = &[
    "accept", "add", "check", "decode", "decrypt", "feed", "open", "parse", "read", "receive",
    "received", "respond", "verify",
];

/// Types and traits that hold bytes or text of others, or give them. Beside `[u8]`.
const HOLDERS: &[&str] = &[
    "AsyncRead",
    "BufRead",
    "Bytes",
    "BytesMut",
    "ForeignText",
    "HeaderMap",
    "HeaderValue",
    "OsStr",
    "OsString",
    "Password",
    "Plaintext",
    "Read",
    "Salt",
    "SecretText",
    "String",
    "str",
];

/// Whose own source says that they are not published.
const UNPUBLISHED: &str = "publish = false";

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reader {
    /// The path of the source file, from the directory of the crates.
    pub file: String,
    /// `Type::name` or `name`. None for one that is not declared `pub`.
    pub name: Option<String>,
}
impl Reader {
    pub fn package(&self) -> &str {
        self.file.split('/').next().unwrap_or_default()
    }
}

/// Every reader of the published crates in `crates`.
pub fn readers(crates: &Path) -> BTreeSet<Reader> {
    let mut found = BTreeSet::new();
    let mut packages = 0;
    for entry in fs::read_dir(crates).unwrap() {
        let package = entry.unwrap().path();
        let Ok(manifest) = fs::read_to_string(package.join("Cargo.toml")) else {
            continue;
        };
        if manifest.lines().any(|line| line == UNPUBLISHED) {
            continue;
        }
        packages += 1;
        let src = package.join("src");
        let mut walk = Walk { crates, found };
        walk.file(&src.join("lib.rs"), &src);
        found = walk.found;
    }
    assert!(packages > 0, "no published crates in {}", crates.display());
    found
}

/// Every Rust file below `directory`, whether a module has it or not.
pub fn each(directory: &Path, found: &mut impl FnMut(&Path)) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            each(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found(&path);
        }
    }
}

struct Walk<'a> {
    crates: &'a Path,
    found: BTreeSet<Reader>,
}

impl Walk<'_> {
    /// One source file, whose modules are in `below`.
    fn file(&mut self, path: &Path, below: &Path) {
        let text =
            fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let file =
            syn::parse_file(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        // Windows writes it another way.
        let name = path.strip_prefix(self.crates).unwrap().to_str().unwrap();
        let name = name.replace('\\', "/");
        for (own, public) in functions(&file.items) {
            self.found.insert(Reader {
                file: name.clone(),
                name: public.then_some(own),
            });
        }
        self.modules(&file.items, path.parent().unwrap(), below);
    }

    fn modules(&mut self, items: &[Item], beside: &Path, below: &Path) {
        for item in items {
            let Item::Mod(module) = item else { continue };
            if for_tests(&module.attrs) {
                continue;
            }
            let name = module.ident.to_string();
            let inner = below.join(&name);
            match &module.content {
                Some((_, items)) => self.modules(items, &inner, &inner),
                None => {
                    let (path, below) = located(module, beside, below, inner);
                    self.file(&path, &below);
                }
            }
        }
    }
}

/// The file of a module, and the directory of its own modules.
fn located(module: &ItemMod, beside: &Path, below: &Path, inner: PathBuf) -> (PathBuf, PathBuf) {
    for attr in &module.attrs {
        if attr.path().is_ident("path")
            && let syn::Meta::NameValue(value) = &attr.meta
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(path),
                ..
            }) = &value.value
        {
            let path = beside.join(path.value());
            let below = path.parent().unwrap().to_owned();
            return (path, below);
        }
    }
    let flat = below.join(format!("{}.rs", module.ident));
    if flat.exists() {
        (flat, inner)
    } else {
        (inner.join("mod.rs"), inner)
    }
}

/// `#[test]`, `#[cfg(test)]` or `#[cfg(all(test, ..))]`.
fn for_tests(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || attr.path().is_ident("cfg")
                && attr.meta.require_list().is_ok_and(|list| {
                    let when = list.tokens.to_string().replace(' ', "");
                    when == "test" || when.starts_with("all(test,")
                })
    })
}

/// The readers among `items` and in the modules that are written there, by `Type::name` or
/// `name`, and whether each is declared `pub`.
pub fn functions(items: &[Item]) -> Vec<(String, bool)> {
    let public = |vis: &Visibility| matches!(vis, Visibility::Public(_));
    let mut found = Vec::new();
    for item in items {
        match item {
            Item::Fn(f) if !for_tests(&f.attrs) && reads(&[], &f.sig) => {
                found.push((f.sig.ident.to_string(), public(&f.vis)));
            }
            Item::Impl(block) if !for_tests(&block.attrs) => {
                let owner = named(&block.self_ty);
                for item in &block.items {
                    if let ImplItem::Fn(f) = item
                        && !for_tests(&f.attrs)
                        && reads(&[&block.generics], &f.sig)
                    {
                        found.push((format!("{owner}::{}", f.sig.ident), public(&f.vis)));
                    }
                }
            }
            Item::Trait(of) if !for_tests(&of.attrs) => {
                for item in &of.items {
                    // What it only asks for is read by whoever has it.
                    if let TraitItem::Fn(f) = item
                        && f.default.is_some()
                        && reads(&[&of.generics], &f.sig)
                    {
                        found.push((format!("{}::{}", of.ident, f.sig.ident), public(&of.vis)));
                    }
                }
            }
            Item::Mod(module) if !for_tests(&module.attrs) => {
                if let Some((_, items)) = &module.content {
                    found.extend(functions(items));
                }
            }
            _ => {}
        }
    }
    found
}

fn named(ty: &Type) -> String {
    match ty {
        Type::Path(path) => path.path.segments.last().unwrap().ident.to_string(),
        Type::Reference(of) => named(&of.elem),
        _ => "_".into(),
    }
}

fn reads(around: &[&Generics], sig: &Signature) -> bool {
    let method = matches!(sig.inputs.first(), Some(FnArg::Receiver(_)));
    let name = sig.ident.to_string();
    let verb = name.strip_prefix("try_").unwrap_or(&name);
    let verb = verb.split('_').next().unwrap_or_default();
    (VERBS.contains(&verb) || !method && refuses(sig)) && takes_bytes(around, sig)
}

fn refuses(sig: &Signature) -> bool {
    let ReturnType::Type(_, ty) = &sig.output else {
        return false;
    };
    let mut names = Names::default();
    names.visit_type(ty);
    ["Result", "Option", "Poll"]
        .iter()
        .any(|name| names.all.contains(*name))
}

/// The identifiers in a piece of syntax.
#[derive(Default)]
struct Names {
    all: BTreeSet<String>,
    bytes: bool,
}
impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.all.insert(ident.to_string());
    }
    fn visit_type_slice(&mut self, slice: &'ast syn::TypeSlice) {
        self.bytes |= matches!(&*slice.elem, Type::Path(of) if of.path.is_ident("u8"));
        visit::visit_type_slice(self, slice);
    }
    fn visit_type_reference(&mut self, reference: &'ast syn::TypeReference) {
        // Room to write to, or to work in. What gives bytes is lent this way too.
        if reference.mutability.is_some() && matches!(&*reference.elem, Type::Slice(_)) {
            return;
        }
        visit::visit_type_reference(self, reference);
    }
}

fn takes_bytes(around: &[&Generics], sig: &Signature) -> bool {
    let mut names = Names::default();
    for input in &sig.inputs {
        if let FnArg::Typed(typed) = input {
            names.visit_type(&typed.ty);
        }
    }
    // What the parameters that stand there have to be.
    let mut bounds = Names::default();
    let mut bound = |name: &str, all: &mut dyn Iterator<Item = &TypeParamBound>| {
        if names.all.contains(name) {
            all.for_each(|one| bounds.visit_type_param_bound(one));
        }
    };
    for generics in around.iter().copied().chain([&sig.generics]) {
        for param in &generics.params {
            if let GenericParam::Type(param) = param {
                bound(&param.ident.to_string(), &mut param.bounds.iter());
            }
        }
        for clause in generics.where_clause.iter().flat_map(|all| &all.predicates) {
            if let WherePredicate::Type(clause) = clause {
                bound(&named(&clause.bounded_ty), &mut clause.bounds.iter());
            }
        }
    }
    [names, bounds].iter().any(|names| {
        names.bytes
            || names.all.contains("Vec") && names.all.contains("u8")
            || HOLDERS.iter().any(|holder| names.all.contains(*holder))
    })
}
