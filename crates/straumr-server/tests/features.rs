//! Reserve names that must be absent from the public API. If the crate
//! exports one too, the two glob imports make its use ambiguous.
macro_rules! absent {
    ($($name:ident),+) => {
        const _: () = {
            mod reserved {
                $(pub struct $name;)+
            }
            use reserved::*;
            use straumr_server::*;
            // The callback server always has ReceiveError.
            fn check<T>() {}
            let _ = check::<ReceiveError>;
            $(let _ = check::<$name>;)+
        };
    };
}

#[cfg(not(feature = "web"))]
absent!(FieldError, Silent, BodyError);
#[cfg(not(feature = "json"))]
absent!(JsonPosition);
#[cfg(not(any(feature = "json", feature = "extract")))]
absent!(ContentProblem);
#[cfg(not(feature = "multipart"))]
absent!(MultipartLimit, MultipartProblem);
#[cfg(not(any(feature = "json", feature = "form", feature = "multipart")))]
absent!(BodyFormat, DeclarationError);
#[cfg(not(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
)))]
absent!(ContentError, Format);

// The service contract stays private even with every feature on.
absent!(Service, Delivery, UploadState, Reports);
