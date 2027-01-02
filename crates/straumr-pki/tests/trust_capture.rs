//! A test process without libtest threads so it can change its own environment.
use std::{env, fs, path::Path};
use straumr_pki::{Admission, RootCertStore, RootPlan, RootRequirement};

fn select(file: &str, dirs: &str) {
    // SAFETY: this executable runs only main and never starts a thread.
    unsafe {
        env::set_var("SSL_CERT_FILE", file);
        env::set_var("SSL_CERT_DIR", dirs);
    }
}

// This harness has a single case. Support text discovery and libtest's
// event stream so the runner can supervise it just like a threaded test.
#[expect(
    clippy::print_stdout,
    reason = "supply libtest discovery and events to the runner"
)]
fn main() {
    use serde_json::json;
    let name = "locations_survive_process_changes";
    let flag = |name: &str| env::args_os().any(|arg| arg == name);
    if flag("--list") {
        // Nextest parses every terse line as a case, including on its
        // second pass for ignored tests, where the list must be empty.
        if flag("terse") || flag("--format=terse") {
            if !flag("--ignored") {
                println!("{name}: test");
            }
        } else if flag("--ignored") {
            println!("0 tests, 0 benchmarks");
        } else {
            println!("{name}: test\n\n1 test, 0 benchmarks");
        }
        return;
    }
    if flag("--ignored") {
        return;
    }
    let emit = |event| {
        if flag("json") || flag("--format=json") {
            println!("{event}");
        }
    };
    emit(json!({"type":"suite","event":"started","test_count":1}));
    emit(json!({"type":"test","event":"started","name":name}));
    let result = std::panic::catch_unwind(locations_survive_process_changes);
    let event = if result.is_ok() { "ok" } else { "failed" };
    emit(json!({"type":"test","event":event,"name":name}));
    emit(
        json!({"type":"suite","event":event,"passed":usize::from(result.is_ok()),
        "failed":usize::from(result.is_err()),"ignored":0,"measured":0,"filtered_out":0}),
    );
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

fn locations_survive_process_changes() {
    let original = env::current_dir().unwrap();
    let scratch = straumr_test_base::Scratch::new("trust-capture");
    let base = scratch.path();
    let bundle = base.join("bundle");
    let certs = base.join("certs");
    let other = base.join("other");
    fs::create_dir(&other).unwrap();
    fs::create_dir(&certs).unwrap();
    let pem = fs::read_to_string(straumr_test_base::pem::TEST_ROOT).unwrap();
    env::set_current_dir(base).unwrap();
    let captured = env::current_dir().unwrap();
    select("bundle", "certs");
    let plan = RootPlan::from_env().unwrap(); // machine trust
    let load = RootCertStore::configured_loader(); // machine trust
    let explicit =
        RootPlan::with_overrides(Some(Path::new("bundle")), Some(&["certs".into()])).unwrap();
    select("missing", "absent");
    env::set_current_dir(&other).unwrap();
    assert!(load().is_err());
    fs::write(&bundle, &pem).unwrap();
    fs::write(certs.join("aaaaaaaa.0"), &pem).unwrap();
    let supplied = RootPlan::relative_to(base)
        .unwrap()
        .with_overrides(Some(Path::new("bundle")), Some(&["certs".into()]))
        .unwrap();
    for plan in [&plan, &explicit, &supplied] {
        for _ in 0..2 {
            let mut store = RootCertStore::new();
            let roots = plan
                .load_with(&mut store, RootRequirement::EachNamed)
                .unwrap();
            assert_eq!(roots.report().usable(), 2);
            assert!(matches!(
                store.add_pem(&pem).unwrap(),
                Admission::AlreadyGranted
            ));
        }
    }
    assert_eq!(plan.files(), [captured.join("bundle")]);
    assert_eq!(plan.directories(), [captured.join("certs")]);
    assert!(matches!(
        load().unwrap().add_pem(&pem).unwrap(),
        Admission::AlreadyGranted
    ));
    fs::remove_file(&bundle).unwrap();
    assert!(load().is_err());
    fs::write(&bundle, &pem).unwrap();
    assert!(load().is_ok());
    assert!(RootCertStore::configured().is_err()); // machine trust
    assert!(RootPlan::relative_to(Path::new("relative")).is_err());

    #[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
    {
        env::set_current_dir(base).unwrap();
        select("bundle", "certs");
        let extras = std::iter::from_fn(|| {
            select("missing", "absent");
            env::set_current_dir(&other).unwrap();
            None
        });
        let trust = straumr_pki::SystemTrust::with_extra_roots(extras).unwrap(); // machine trust
        assert_eq!(trust.installed_report().unwrap().usable(), 2);
    }

    #[cfg(target_os = "linux")]
    {
        use straumr_pki::{InstalledRootsReason, LoadStop, RootsError};
        fs::remove_dir(&other).unwrap();
        assert!(env::current_dir().is_err());
        let failure = RootPlan::from_env().unwrap_err(); // machine trust
        assert!(matches!(
            failure.reason(),
            InstalledRootsReason::Stopped(LoadStop::Resolve(_))
        ));
        assert!(RootPlan::with_overrides(Some(Path::new("bundle")), Some(&[])).is_err());
        let failed = RootCertStore::configured_loader(); // machine trust
        RootPlan::with_overrides(Some(&bundle), Some(&[certs])).unwrap();
        RootPlan::relative_to(base).unwrap().from_env().unwrap();
        RootPlan::with_overrides(None, None).unwrap();
        env::set_current_dir(base).unwrap();
        select("bundle", "certs");
        for _ in 0..2 {
            assert!(
                matches!(failed(), Err(RootsError::Installed(e)) if matches!(e.reason(), InstalledRootsReason::Stopped(LoadStop::Resolve(_))))
            );
        }
    }
    env::set_current_dir(original).unwrap();
}
