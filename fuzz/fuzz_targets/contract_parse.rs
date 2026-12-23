#![no_main]
//! The contract parser validates arbitrary TOML; it must never panic.
use libfuzzer_sys::fuzz_target;
use license_contract::parse_contract;

fuzz_target!(|data: &[u8]| {
    let _ = parse_contract(&String::from_utf8_lossy(data));
});
