//! Protocol and driver tests. Tests that own process state run separately.

use straumr_test_ws::frames as common;

mod async_driver;
mod autobahn;
mod blocking_driver;
mod closing;
mod delivery;
mod diagnostics;
mod feed_all;
mod frame_errors;
mod handshake;
mod keepalive;
mod opening_policy;
mod output_budget;
mod own_driver;
mod prepared;
mod prop;
mod reassembly;
mod settings;
mod storage;
mod timeouts;
mod transcript;
