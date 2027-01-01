use super::validity;
#[test]
fn installed_roots_that_cannot_be_read_are_told_with_their_number() {
    let scratch = straumr_test_base::Scratch::new("skipped-roots");
    let bundle = scratch.path().join("bundle.pem");
    let bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(&bundle, bad.repeat(2)).unwrap();
    let (count, told) = straumr_test_events::observed(|| {
        let mut roots = straumr_pki::RootCertStore::new();
        let plan = straumr_pki::RootPlan::with_overrides(Some(&bundle), Some(&[])).unwrap();
        plan.load(&mut roots).unwrap_err().report().skipped().len()
    });
    assert_eq!(count, 2);
    assert_eq!(
        told,
        [straumr_pki::telemetry::Event::PkiInstalledRootsSkipped {
            load: straumr_pki::model::PkiRootLoad {
                refused: 2,
                ..Default::default()
            },
            aborted: false
        }]
    );
}

#[test]
fn installed_roots_report_duplicates_and_rollback() {
    let scratch = straumr_test_base::Scratch::new("installed-roots");
    let bundle = scratch.path().join("bundle.pem");
    let pem = straumr_pki::x509::Certificate::loopback_server(&validity(), &[])
        .unwrap()
        .0
        .to_pem();
    let mut store = straumr_pki::RootCertStore::new();
    store.add_pem(&pem).unwrap();
    std::fs::write(&bundle, "").unwrap();
    assert!(
        straumr_pki::RootPlan::with_overrides(Some(&bundle), Some(&[]))
            .unwrap()
            .load(&mut store)
            .is_err()
    );
    std::fs::write(&bundle, &pem).unwrap();
    let plan = straumr_pki::RootPlan::with_overrides(Some(&bundle), Some(&[])).unwrap();
    let duplicate = plan.load(&mut store).unwrap();
    assert_eq!((duplicate.report().usable(), duplicate.loaded()), (1, 0));
    std::fs::write(
        &bundle,
        format!("{pem}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
    )
    .unwrap();
    let mixed = plan.load(&mut store).unwrap();
    let report = mixed.report();
    assert_eq!(
        (report.usable(), report.skipped().len(), mixed.loaded()),
        (1, 1, 0)
    );
    // The store keeps what it had and gets nothing of what the failed load found.
    let other = straumr_pki::x509::Certificate::loopback_server(&validity(), &[])
        .unwrap()
        .0
        .to_pem();
    std::fs::write(&bundle, format!("{pem}{other}")).unwrap();
    let failed = straumr_pki::RootPlan::with_overrides(
        Some(&bundle),
        Some(&[scratch.path().join("missing")]),
    )
    .unwrap()
    .load(&mut store)
    .unwrap_err();
    assert_eq!((failed.report().usable(), store.len()), (2, 1));
    use straumr_pki::Admission;
    assert!(matches!(
        store.add_pem(&pem).unwrap(),
        Admission::AlreadyGranted
    ));
    assert!(matches!(
        store.add_pem(&other).unwrap(),
        Admission::Inserted
    ));
}
