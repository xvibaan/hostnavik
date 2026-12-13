//! Fix2 probe: verifier B3/B4 (brotli trailing/concat), F1 (duplicate
//! Content-Encoding), F2 (wire cap pehle). Assertion = secure ummeed.
use hostnavik_combined::encoding::*;
use std::io::{self, Read};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
const BR_HEX: &str = "1b6b0200c4ced695742d4a42a7ddd86cd87f6a22516369715ed1de337f4cc4f415f1991bd6f7fe8010";

// ---- B3/B4 ----
#[test]
fn b3_trailing_garbage_reject() {
    let mut wire = unhex(BR_HEX);
    wire.extend_from_slice(b"GARBAGE!");
    assert_eq!(
        decode_content_encoding(Some("br"), &wire, 8192).unwrap_err().code(),
        "brotli_trailing_data_reject"
    );
    // Ek akela trailing zero byte bhi reject (padding ka bahana nahi).
    let mut wire = unhex(BR_HEX);
    wire.push(0);
    assert!(decode_content_encoding(Some("br"), &wire, 8192).is_err());
}

#[test]
fn b4_concat_second_stream_reject() {
    let mut wire = unhex(BR_HEX);
    wire.extend_from_slice(&unhex(BR_HEX));
    assert_eq!(
        decode_content_encoding(Some("br"), &wire, 8192).unwrap_err().code(),
        "brotli_trailing_data_reject"
    );
}

#[test]
fn b_valid_stream_decode_barkarar() {
    let body = decode_content_encoding(Some("br"), &unhex(BR_HEX), 8192).unwrap();
    assert_eq!(body, b"HostNavik brotli wiring saboot\n".repeat(20));
    // Cap boundary: exact 620 ok, 619 reject (decoded cap barkarar).
    assert!(decode_content_encoding(Some("br"), &unhex(BR_HEX), 620).is_ok());
    assert_eq!(
        decode_content_encoding(Some("br"), &unhex(BR_HEX), 619).unwrap_err().code(),
        "decoded_cap_exceeded"
    );
    // Trailing reject cap ke andar bhi, aur stacked coding me bhi.
    let mut wire = unhex(BR_HEX);
    wire.push(0xff);
    assert!(decode_content_encoding(Some("identity, br"), &wire, 8192).is_err());
    // Truncated ab bhi sakht reject.
    assert!(decode_content_encoding(Some("br"), &unhex(BR_HEX)[..8], 8192).is_err());
}

// ---- F1 ----
#[test]
fn f1_duplicate_ce_surakshit_jod() {
    // br ke baad identity: last-wins par raw compressed aage gaya tha.
    // Jod = "br, identity" -> ulta kram decode -> asal body.
    let combined = combine_content_encoding_headers(&["br", "identity"]).unwrap();
    assert_eq!(combined.as_deref(), Some("br, identity"));
    let body = decode_content_encoding(combined.as_deref(), &unhex(BR_HEX), 8192).unwrap();
    assert_eq!(body.len(), 620);
    // identity ke baad br bhi asal body, raw kabhi identity nahi banta.
    let combined = combine_content_encoding_headers(&["identity", "br"]).unwrap();
    let body = decode_content_encoding(combined.as_deref(), &unhex(BR_HEX), 8192).unwrap();
    assert_eq!(body.len(), 620);
    // Case/space normalize, ek header waisa hi, zero header = None.
    assert_eq!(
        combine_content_encoding_headers(&[" BR "]).unwrap().as_deref(),
        Some("br")
    );
    assert_eq!(combine_content_encoding_headers(&[]).unwrap(), None);
}

#[test]
fn f1_duplicate_ce_abuse_reject() {
    assert!(combine_content_encoding_headers(&["br", ""]).is_err());
    assert!(combine_content_encoding_headers(&["br,,identity"]).is_err());
    assert!(combine_content_encoding_headers(&["br"; 9]).is_err());
    // Ajnabee coding duplicate me chhup nahi sakti.
    let combined = combine_content_encoding_headers(&["br", "zstd"]).unwrap();
    assert!(decode_content_encoding(combined.as_deref(), &unhex(BR_HEX), 8192).is_err());
    // Khaali token single header me bhi ab reject (B6 kone).
    assert!(decode_content_encoding(Some("br,,identity"), &unhex(BR_HEX), 8192).is_err());
}

// ---- F2 ----
struct CountingReader {
    remaining: usize,
    read_total: usize,
}
impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.remaining);
        for b in &mut buf[..n] {
            *b = b'x';
        }
        self.remaining -= n;
        self.read_total += n;
        Ok(n)
    }
}

#[test]
fn f2_wire_cap_poora_padhe_bina_reject() {
    // 100 MiB ka wire, cap 1 MiB: reader se cap+1 se zyada padha hi nahi.
    let mut r = CountingReader { remaining: 100 * 1024 * 1024, read_total: 0 };
    assert_eq!(read_capped_wire(&mut r, 1024 * 1024).unwrap_err().code(), "wire_cap_exceeded");
    assert_eq!(r.read_total, 1024 * 1024 + 1);
}

#[test]
fn f2_wire_cap_boundary() {
    let mut r = CountingReader { remaining: 100, read_total: 0 };
    assert_eq!(read_capped_wire(&mut r, 100).unwrap().len(), 100);
    let mut r = CountingReader { remaining: 101, read_total: 0 };
    assert!(read_capped_wire(&mut r, 100).is_err());
    assert_eq!(r.read_total, 101);
    let mut r = CountingReader { remaining: 0, read_total: 0 };
    assert_eq!(read_capped_wire(&mut r, 0).unwrap().len(), 0);
}
