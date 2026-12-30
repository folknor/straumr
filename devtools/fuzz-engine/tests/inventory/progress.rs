//! Every loop of a target that could go on without an end counts its turns.

use std::{fs, path::Path};

use syn::{
    Block, Expr, Stmt,
    visit::{self, Visit},
};

/// Whether it begins with a call of `turn`, by whatever path.
fn counts(body: &Block) -> bool {
    let Some(Stmt::Expr(Expr::Call(call), Some(_))) = body.stmts.first() else {
        return false;
    };
    let Expr::Path(of) = &*call.func else {
        return false;
    };
    let last = of.path.segments.last();
    call.args.is_empty() && last.is_some_and(|last| last.ident == "turn")
}

/// The loops that do not, by the function that they are in.
#[derive(Default)]
struct Loops {
    within: Vec<String>,
    found: Vec<String>,
}
impl Loops {
    fn judge(&mut self, kind: &str, body: &Block) {
        if !counts(body) {
            let within = self.within.last().map_or("", |name| name);
            self.found.push(format!("a `{kind}` in {within}"));
        }
    }
    fn within(&mut self, name: &syn::Ident, visit: impl FnOnce(&mut Self)) {
        self.within.push(name.to_string());
        visit(self);
        self.within.pop();
    }
}
impl<'ast> Visit<'ast> for Loops {
    fn visit_expr_loop(&mut self, of: &'ast syn::ExprLoop) {
        self.judge("loop", &of.body);
        visit::visit_expr_loop(self, of);
    }
    fn visit_expr_while(&mut self, of: &'ast syn::ExprWhile) {
        self.judge("while", &of.body);
        visit::visit_expr_while(self, of);
    }
    fn visit_expr_for_loop(&mut self, of: &'ast syn::ExprForLoop) {
        if matches!(&*of.expr, Expr::Range(range) if range.end.is_none()) {
            self.judge("for", &of.body);
        }
        visit::visit_expr_for_loop(self, of);
    }
    fn visit_item_fn(&mut self, of: &'ast syn::ItemFn) {
        self.within(&of.sig.ident, |this| visit::visit_item_fn(this, of));
    }
    fn visit_impl_item_fn(&mut self, of: &'ast syn::ImplItemFn) {
        self.within(&of.sig.ident, |this| visit::visit_impl_item_fn(this, of));
    }
}

fn endless(source: &str) -> Vec<String> {
    let mut loops = Loops::default();
    loops.visit_file(&syn::parse_file(source).unwrap());
    loops.found
}

#[test]
fn every_loop_counts_its_turns() {
    let mut found = Vec::new();
    for package in ["fuzz", "fuzz-ws"] {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(package);
        let mut files = 0;
        crate::source::each(&root.join("src"), &mut |path| {
            files += 1;
            let text = fs::read_to_string(path).unwrap();
            let of = endless(&text).into_iter();
            found.extend(of.map(|what| format!("{}: {what}", path.display())));
        });
        assert!(files > 1, "{package}");
    }
    assert!(
        found.is_empty(),
        "these begin without straumr_fuzz_engine::turn():\n{}",
        found.join("\n")
    );
}

#[test]
fn a_loop_without_a_count_is_found() {
    let source = "
        fn good() {
            loop { straumr_fuzz_engine::turn(); break; }
            while a() { turn(); b(); }
            for a in b {}
        }
        fn bad() { loop { a(); turn(); } for a in 0.. {} }
        impl A { fn worse() { let b = || while a() {}; while let Some(a) = b { turn(1); } } }
    ";
    assert_eq!(
        endless(source),
        [
            "a `loop` in bad",
            "a `for` in bad",
            "a `while` in worse",
            "a `while` in worse"
        ]
    );
}
