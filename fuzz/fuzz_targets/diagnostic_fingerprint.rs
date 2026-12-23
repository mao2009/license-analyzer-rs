#![no_main]
//! The fingerprint encoder must never panic on arbitrary field content, and
//! equal inputs must stay equal (the round-trip property is checked in tests;
//! this target looks for panics and encoding overflow).
use libfuzzer_sys::fuzz_target;
use license_core::diagnostic::{Diagnostic, Location, Severity};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\u{0}');
    let mut diagnostic = Diagnostic::new(
        parts.next().unwrap_or(""),
        Severity::Major,
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    diagnostic.detected = parts.next().unwrap_or("").to_string();
    diagnostic.location = Location::file(parts.next().unwrap_or(""));
    diagnostic.evidence = parts.map(str::to_string).collect();
    let identity = diagnostic.finding_identity();
    let fingerprint = diagnostic.compute_fingerprint();
    assert_eq!(identity, diagnostic.finding_identity());
    assert_eq!(fingerprint, diagnostic.compute_fingerprint());
    let _ = diagnostic.legacy_fingerprint_v1();
});
