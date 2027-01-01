//! Release peers. The gate uses expect_before_post, chunked_post,
//! expect_and_keep_alive, many_requests_share_a_connection and
//! a_call_streams_both_ways_and_ends_with_trailers. versions_names_alpn_and_clean_close
//! checks negotiation, reuse and shutdown. identities_from_pem and
//! ca_under_a_non_utf8_directory exercise the key forms and path locally.
//! Coding cases have the same names in the gate and use independent Rust readers there.
mod coding;
mod h2;
mod https;
mod posts;

use crate::{Evidence, Run};
use std::{io, process::Command};
use straumr_test_wait::child;

fn version(tool: &str) -> io::Result<String> {
    let arg = if tool == "openssl" {
        "version"
    } else {
        "--version"
    };
    let bytes = child::checked(Command::new(tool).arg(arg), 8192);
    let line = str::from_utf8(&bytes)
        .map_err(io::Error::other)?
        .lines()
        .next()
        .unwrap_or_default();
    let number = match tool {
        "openssl" => line.strip_prefix("OpenSSL "),
        "node" => line.strip_prefix('v'),
        "curl" => line.strip_prefix("curl "),
        "gzip" => line.strip_prefix("gzip "),
        "zstd" if line.contains("Zstandard") => line.split_once(" v").map(|(_, v)| v),
        _ => None,
    }
    .ok_or_else(|| io::Error::other(format!("unexpected {tool} version {line}")))?;
    let mut parts = number.split('.');
    let mut part = || {
        parts
            .next()
            .unwrap_or_default()
            .parse::<u32>()
            .map_err(io::Error::other)
    };
    let pair = (part()?, part()?);
    if tool == "openssl" && pair < (3, 6) {
        return Err(io::Error::other("OpenSSL 3.6 required"));
    }
    Ok(if tool == "node" {
        format!("Node {line}")
    } else {
        line.to_owned()
    })
}

macro_rules! cases {
    ($($id:literal => [$($tool:literal),+] $run:expr),+ $(,)?) => {
        pub(super) const CASES: &[(&str, Run)] = &[
            $((concat!("server.", $id), || {
                let version = [$(version($tool)?),+].join(", ");
                $run;
                Ok(Evidence { version, recording: None })
            })),+
        ];
    }
}
cases! {
    "curl_posts" => ["curl"] posts::curl_posts(),
    "node_posts" => ["node"] posts::node_posts(),
    "test_expect_keep_alive_and_curl" => ["curl"] posts::callback(),
    "node_speaks_with_both_servers" => ["node"] h2::node_speaks_with_both_servers(),
    "openssl_s_client" => ["openssl"] https::openssl_s_client(),
    "node_https" => ["node"] https::node_https(),
    "identities_from_openssl" => ["openssl"] https::identities_from_openssl(),
    "openssl_reads_a_ca_under_a_non_utf8_directory" => ["openssl"] https::non_utf8(),
    "independent_codecs.gzip" => ["gzip"] coding::independent("gzip"),
    "independent_codecs.zstd" => ["zstd"] coding::independent("zstd"),
    "a_compressed_stream_holds_nothing_back_while_its_source_waits" => ["gzip","zstd"] coding::progress(),
    "compressed_writer_runs_on_the_thread_of_its_connection" => ["gzip"] coding::writer(),
}
