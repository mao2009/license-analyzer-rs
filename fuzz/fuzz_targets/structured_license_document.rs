#![no_main]
//! Structured license extraction must terminate and never panic on arbitrary
//! JSON/TOML/YAML/SPDX-like input.
use libfuzzer_sys::fuzz_target;
use license_core::detect::structured_license_expressions;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let name = match data.first().copied().unwrap_or(0) % 4 {
        0 => "LICENSE.json",
        1 => "LICENSE.toml",
        2 => "LICENSE.yaml",
        _ => "LICENSE.spdx",
    };
    let _ = structured_license_expressions(&text, name);
});
