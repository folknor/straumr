//! The round unrolling SHA-256 and SHA-512 share.

/// Eight `$round!`s - rounds `$t .. $t + 8`, one full rotation of the
/// variable names, so the variables hold `a..h` again afterwards. `$wk(t)`
/// yields `K + W` for round `t`.
macro_rules! rounds8 {
    ($round:ident, [$a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident],
     $wk:expr, $t:expr) => {
        $round!($a, $b, $c, $d, $e, $f, $g, $h, ($wk)($t + 0));
        $round!($h, $a, $b, $c, $d, $e, $f, $g, ($wk)($t + 1));
        $round!($g, $h, $a, $b, $c, $d, $e, $f, ($wk)($t + 2));
        $round!($f, $g, $h, $a, $b, $c, $d, $e, ($wk)($t + 3));
        $round!($e, $f, $g, $h, $a, $b, $c, $d, ($wk)($t + 4));
        $round!($d, $e, $f, $g, $h, $a, $b, $c, ($wk)($t + 5));
        $round!($c, $d, $e, $f, $g, $h, $a, $b, ($wk)($t + 6));
        $round!($b, $c, $d, $e, $f, $g, $h, $a, ($wk)($t + 7));
    };
}
pub(super) use rounds8;
