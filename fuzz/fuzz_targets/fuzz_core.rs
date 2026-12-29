#![no_main]
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let mut dl = hostnavik_core::DownloadPolicy::default();
        dl.enabled = true;
        let _ = dl.validate_download(s, data.len() as u64, Path::new("/tmp/hostnavik-fuzz"));
        let _ = hostnavik_core::updater::SemVer::parse(s);
        let _ = hostnavik_core::redact::scrub_url_secrets(s, s);
    }
    let _ = hostnavik_core::updater::sha256_hex(data);
});
