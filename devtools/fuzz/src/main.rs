//! `straumr-fuzz run TARGET SECONDS [SEED]`, or `replay TARGET FILE`.
//!
//! Parsers, drivers and reply encoders. HTTP body decoding is here.
//! The HTTP pump and pool share the scripted line with WebSocket in
//! the other package. Keeping the source sets separate lets that package
//! reuse its passes when only the server or SFTP changes. The list of parsers to
//! cover follows rama's `fuzz/fuzz_targets` (MIT OR Apache-2.0), mapped onto
//! straumr's; DER and X.509 have no rama target and are designed here. Every target must
//! not panic on any input, and most check a property besides.
//!
//! Each module has its targets in a slice `TARGETS`, with their properties, words and seeds
//! beside them, and here they are only put together. DER, PEM, the ClientHello, HTTP/2 and
//! proxies are in the modules of that name. The HTTP/1.1
//! ones are in [`http1`], those for heads that no connection reads in [`heads`], the encoder's in [`gzip`], that for the bodies of the HTTP client in [`bodies`], those for certificates and what is signed
//! like one in [`x509`], for paths of certificates in [`path`] and for keys in [`keys`]. What a server reads for an
//! application is in [`request`], and the answers to an upload in [`resume`]. The four
//! handshakes of TLS are in [`tls_handshake`], with a scripted server for what our client takes and no
//! server of ours does, and the stream over them in [`tls_stream`], one stream within another in
//! [`tls_tunnel`], and the wait for a signer in [`tls_signer`]. A whole
//! connection of the server is in [`server`], and the multipart forms that it reads in [`forms`].
//! SFTP replies and the diagnostics of ssh are in [`sftp`].
//!
//! `devtools/fuzz-engine/tests/inventory/readers.txt` says for every reader of the published
//! crates which target has it, or why none does.

// A complete prefix is required. Keep the raw selectors (including aliases)
// until the target interprets them. The field list fixes both directions.
macro_rules! prefix {
    ($name:ident { $($field:ident),+ }) => {
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
        pub(super) struct $name { $(pub(super) $field: u8),+ }
        impl $name {
            const LEN: usize = [$(stringify!($field)),+].len();

            fn read(bytes: &[u8]) -> Option<(Self, &[u8])> {
                let (&[$($field),+], tail) = bytes.split_first_chunk()?;
                Some((Self { $($field),+ }, tail))
            }

            fn bytes(self) -> [u8; Self::LEN] {
                [$(self.$field),+]
            }

            pub(super) fn with(self, tail: &[u8]) -> Vec<u8> {
                [self.bytes().as_slice(), tail].concat()
            }
        }
    };
}

mod accept_encoding;
mod basic;
mod bodies;
mod challenge;
mod client_hello;
mod date;
mod der;
mod fields;
mod fixtures;
mod forms;
mod gzip;
mod heads;
mod http1;
mod http2;
mod keys;
mod ntlm;
mod pac;
mod pac_script;
mod path;
mod pem;
mod pq;
mod priority;
mod proxy;
mod request;
mod resume;
mod server;
mod sftp;
mod ssh_channel;
mod ssh_clear;
mod ssh_exchange;
mod ssh_hosts;
mod ssh_identification;
mod ssh_key;
mod ssh_key_file;
mod ssh_login;
mod ssh_wire;
mod text;
mod tls_handshake;
mod tls_peers;
mod tls_signer;
mod tls_stream;
mod tls_tunnel;
mod tls_wire;
mod tree;
mod wake;
mod x509;

use straumr_fuzz_engine::Target;

fn targets() -> Vec<Target> {
    [
        der::TARGETS,
        pem::TARGETS,
        client_hello::TARGETS,
        http2::TARGETS,
        proxy::TARGETS,
        x509::TARGETS,
        path::TARGETS,
        keys::TARGETS,
        http1::TARGETS,
        heads::TARGETS,
        pq::TARGETS,
        tls_handshake::shares::TARGETS,
        tls_stream::TARGETS,
        tls_tunnel::TARGETS,
        tls_signer::TARGETS,
        tls_handshake::TARGETS,
        gzip::TARGETS,
        server::TARGETS,
        sftp::TARGETS,
        ssh_channel::TARGETS,
        ssh_clear::TARGETS,
        ssh_exchange::TARGETS,
        ssh_hosts::TARGETS,
        ssh_identification::TARGETS,
        ssh_key::TARGETS,
        ssh_key_file::TARGETS,
        ssh_login::TARGETS,
        ssh_wire::TARGETS,
        bodies::TARGETS,
        forms::TARGETS,
        date::TARGETS,
        challenge::TARGETS,
        basic::TARGETS,
        accept_encoding::TARGETS,
        request::TARGETS,
        resume::TARGETS,
        pac::TARGETS,
        pac_script::TARGETS,
        ntlm::TARGETS,
        priority::TARGETS,
    ]
    .concat()
}

fn main() -> std::io::Result<()> {
    straumr_fuzz_engine::main(&targets(), std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}

#[test]
fn seeds_and_regressions() -> std::io::Result<()> {
    straumr_fuzz_engine::smoke(
        "seeds_and_regressions",
        &targets(),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}
