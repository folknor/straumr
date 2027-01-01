use super::*;

#[test]
fn public_arithmetic_operands_agree() {
    let work = P256Work::checked().unwrap();
    work.multiply();
    work.square();
    work.add();
    work.double();
}
