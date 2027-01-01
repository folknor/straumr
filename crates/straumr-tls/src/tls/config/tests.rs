use super::*;

#[test]
fn runtime_variants_keep_builder_and_engine_in_agreement() {
    let build = |policy| {
        ClientConfig::builder(policy, Trust::in_a_stranger())
            .build()
            .unwrap()
    };
    let private = build(ClientPolicy::private());
    assert_eq!(
        private.with_runtime(Some(false), None, None).err(),
        Some(ConfigError::NotInProfile(
            PolicySetting::ExtendedMasterSecret
        ))
    );
    let base = build(ClientPolicy::public());
    let clock: straumr_base::Shared<dyn WallClock> = Arc::new(SystemClock).into();
    let rng: straumr_base::entropy::SharedEntropy = straumr_base::entropy::SharedEntropy::default();
    let variant = base
        .clone()
        .with_runtime(Some(false), Some(rng.clone()), Some(clock.clone()))
        .unwrap();
    assert!(Arc::ptr_eq(&base.engines.plan, &variant.engines.plan));
    for config in [variant.clone(), variant.to_builder().build().unwrap()] {
        assert!(!config.engines.common.core.require_extended_master_secret);
        assert!(straumr_base::Shared::ptr_eq(
            &clock,
            &config.engines.common.core.clock
        ));
        assert!(&rng == config.entropy_source());
    }
    assert!(base.engines.common.core.require_extended_master_secret);
}
