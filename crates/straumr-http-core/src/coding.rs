macro_rules! codings {
    ($($name:ident => $token:literal $(| $alias:literal)*),+ $(,)?)=>{
        /// Content codings shared by HTTP clients and servers.
        #[derive(Clone,Copy,Debug,Eq,PartialEq)]
        pub enum ContentCoding{$($name),+}
        impl ContentCoding{
            pub const ALL:[Self;[$($token),+].len()]=[$(Self::$name),+];

            pub fn parse(token:&str)->Option<Self>{
                $(if token.eq_ignore_ascii_case($token) $(|| token.eq_ignore_ascii_case($alias))* {return Some(Self::$name);})+
                None
            }
            pub const fn token(self)->&'static str{
                match self{$(Self::$name=>$token),+}
            }
            /// Require every coding exactly once in a preference order.
            #[must_use]
            pub const fn permutation(order:[Self;Self::ALL.len()])->bool{
                let mut seen=[false;Self::ALL.len()];
                let mut i=0;
                while i<order.len(){
                    let index=order[i] as usize;
                    if seen[index]{return false;}
                    seen[index]=true;
                    i+=1;
                }
                true
            }
        }
    }
}
codings!(Zstd=>"zstd",Br=>"br",Gzip=>"gzip"|"x-gzip",Identity=>"identity");

impl ContentCoding {
    /// Whether a field list contains any transformation, including an unknown one.
    /// Pass the elements of all Content-Encoding lines in order.
    pub fn is_coded<'a>(mut elements: impl Iterator<Item = &'a [u8]>) -> bool {
        elements.any(|element| !element.eq_ignore_ascii_case(Self::Identity.token().as_bytes()))
    }
}

#[test]
fn every_coding_round_trips_at_its_index() {
    for (i, c) in ContentCoding::ALL.into_iter().enumerate() {
        assert_eq!(i, c as usize);
        assert_eq!(ContentCoding::parse(c.token()), Some(c));
    }
    assert_eq!(ContentCoding::parse("X-GZIP"), Some(ContentCoding::Gzip));
}
