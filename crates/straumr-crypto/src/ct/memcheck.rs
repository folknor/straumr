//! The operations of this module that release their whole answer, on secret bytes. There
//! is no secret result to look for the marks in, so what shows that they were there is
//! that the bytes are still secret afterwards. Comparison, selection and the masks are
//! covered by the algorithms that are made of them.
use super::*;
use crate::memcheck::{all_hidden, check, hidden, hide};
use alloc::vec;

#[test]
#[ignore = "requires Valgrind Memcheck and a release build"]
fn searches() {
    check("ct::memcheck::searches", || {
        // Around the words and the blocks of the search.
        for len in [1, 7, 8, 9, 127, 128, 129, 300, 16385] {
            for at in [None, Some(0), Some(len / 2), Some(len - 1)] {
                let mut bytes = vec![0; len];
                if let Some(at) = at {
                    bytes[at] = 23;
                }
                hide(&mut bytes[..]);
                let found = last_nonzero(&bytes);
                assert_eq!(found, at.map(|offset| LastNonzero { byte: 23, offset }));
                assert!(all_hidden(&bytes));
            }
        }
        for (pad, end) in [(1, Some(31)), (16, Some(16)), (0, None), (17, None)] {
            let mut bytes = [pad; 32];
            hide(&mut bytes);
            assert_eq!(crate::cipher::pkcs7_unpad(&bytes), end);
            assert_eq!(hidden(&bytes), 32);
        }
    });
}
