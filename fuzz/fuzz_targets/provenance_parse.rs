#![no_main]
//! The provenance ledger parser must reject arbitrary TOML without panicking.
use libfuzzer_sys::fuzz_target;
use license_core::provenance::parse_ledger;

fuzz_target!(|data: &[u8]| {
    let _ = parse_ledger(&String::from_utf8_lossy(data));
});
