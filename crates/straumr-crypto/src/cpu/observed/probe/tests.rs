use super::*;

#[test]
#[should_panic(expected = "nothing was chosen by the CPU at host")]
fn nested_queries_do_not_count_for_the_outer_level() {
    at_level(Level::HOST, || {
        at_level(Level::PORTABLE, || crate::cpu::available(Features(0)));
    });
}

#[test]
#[should_panic(expected = "nothing was chosen by the CPU at host")]
fn unwinding_a_nested_level_restores_the_query_count() {
    at_level(Level::HOST, || {
        let result = std::panic::catch_unwind(|| {
            at_level(Level::PORTABLE, || {
                crate::cpu::available(Features(0));
                panic!("inner panic");
            });
        });
        assert!(result.is_err());
    });
}
