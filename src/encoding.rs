//! HostNavik ek content-encoding decoder (fix4 Team4, 2026-12-13 IST).
//!
//! Fix3 me do decoder the: session (gzip/deflate, br reject) aur wiring
//! (br, gzip nahi). Ye ek hi decoder hai jo asal fetch raaste par chalta
//! hai: identity + gzip/x-gzip + deflate (zlib aur raw) + br, ulta kram
//! stacked codings, decoded cap har parat par, khaali token reject,
//! duplicate header ka surakshit jod (F1, last-wins kabhi nahi), wire
//! cap reader (F2), brotli trailing/truncated reject (B3/B4), gzip/
//! deflate trailing data reject. Ajnabee coding (zstd/compress) =
//! fail-closed reject, chup pass kabhi nahi. Aadha body kabhi aage nahi.

use std::io::Read;

/// Accept-Encoding jo ek fetch raasta bhejta hai — decoder in sab ko
/// cap ke saath kholta hai, isliye maangna surakshit hai.
pub const ACCEPT_ENCODING: &str = "br, gzip, deflate, identity";

#[derive(Clone, PartialEq, Eq)]
pub enum EncodingError {
    Unsupported(String), // zstd/compress — fail-closed
    TooLarge,            // decoded cap cross (bomb)
    Corrupt,             // gzip/deflate/br data kharab
    EmptyToken,          // "br,,identity" jaisa khaali token
    TooManyHeaders,
    TooManyCodings,
    TrailingData, // stream ke baad extra byte (dusri stream/garbage)
    Truncated,    // stream adhoora
    EmptyWire,    // br par khaali wire
    NoProgress,
    WireCapExceeded,
    Read(String),
}

impl EncodingError {
    /// Purane wiring string code — saboot/report me wahi pehchan.
    pub fn code(&self) -> String {
        match self {
            EncodingError::Unsupported(_) => "content_encoding_unsupported".into(),
            EncodingError::TooLarge => "decoded_cap_exceeded".into(),
            EncodingError::Corrupt => "content_encoding_corrupt".into(),
            EncodingError::EmptyToken => "content_encoding_empty_token".into(),
            EncodingError::TooManyHeaders => "content_encoding_too_many_headers".into(),
            EncodingError::TooManyCodings => "content_encoding_too_many_codings".into(),
            EncodingError::TrailingData => "brotli_trailing_data_reject".into(),
            EncodingError::Truncated => "brotli_truncated_reject".into(),
            EncodingError::EmptyWire => "brotli_empty_wire".into(),
            EncodingError::NoProgress => "brotli_decode_no_progress".into(),
            EncodingError::WireCapExceeded => "wire_cap_exceeded".into(),
            EncodingError::Read(_) => "wire_read".into(),
        }
    }
}

/// Debug me ajnabi coding ka naam kabhi nahi (fix8 na-echo niyam).
impl std::fmt::Debug for EncodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncodingError({})", self.code())
    }
}

impl std::fmt::Display for EncodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl std::error::Error for EncodingError {}

/// Wire body ko Content-Encoding ke hisaab se decode karo, decoded cap
/// ke saath. Codings ulta kram me khulti hain (RFC 9110).
pub fn decode_content_encoding(
    content_encoding: Option<&str>,
    wire: &[u8],
    decoded_cap: usize,
) -> Result<Vec<u8>, EncodingError> {
    let Some(enc) = content_encoding else {
        return capped(wire.to_vec(), decoded_cap);
    };
    let codings: Vec<String> =
        enc.split(',').map(|s| s.trim().to_ascii_lowercase()).collect();
    // Khaali token chup-chaap ignore nahi: do parat alag matlab
    // nikaalein, isliye fail-closed reject.
    if codings.iter().any(|c| c.is_empty()) {
        return Err(EncodingError::EmptyToken);
    }
    if codings.len() > MAX_CONTENT_ENCODING_HEADERS {
        return Err(EncodingError::TooManyCodings);
    }
    let mut body = wire.to_vec();
    for coding in codings.iter().rev() {
        body = match coding.as_str() {
            "identity" => capped(body, decoded_cap)?,
            "br" => decode_brotli_capped(&body, decoded_cap)?,
            "gzip" | "x-gzip" => decode_gzip_capped(&body, decoded_cap)?,
            "deflate" => {
                // RFC 7230: zlib wrapper; kuch purane server raw dete hain.
                let mut d = flate2::bufread::ZlibDecoder::new(&body[..]);
                match read_decoded_capped(&mut d, decoded_cap) {
                    Ok(out) => {
                        if !d.into_inner().is_empty() {
                            return Err(EncodingError::TrailingData);
                        }
                        out
                    }
                    Err(EncodingError::Corrupt) => {
                        let mut raw = flate2::bufread::DeflateDecoder::new(&body[..]);
                        let out = read_decoded_capped(&mut raw, decoded_cap)?;
                        if !raw.into_inner().is_empty() {
                            return Err(EncodingError::TrailingData);
                        }
                        out
                    }
                    Err(e) => return Err(e),
                }
            }
            other => return Err(EncodingError::Unsupported(other.to_string())),
        };
    }
    capped(body, decoded_cap)
}

/// Gzip: ek ya zyada member (concatenated) chalega, member ke baad
/// garbage/dusri ajnabee stream trailing reject hai. Har member ka
/// consumed hisaab bache hue slice se rakha jata hai.
/// Fix7 note: fix6 Team2 ne apni session copy me GzDecoder ->
/// MultiGzDecoder kiya tha; combined decoder pehle se member-loop
/// se wahi (aur trailing par sakht) bartav deta hai, isliye yahan
/// doosra decoder nahi joda — EDGE case tests/fix7_edge_merge.rs
/// me is ek decoder par naape gaye hain. Cap saare member ke kul
/// output par hai (room = cap - ab tak ka out).
fn decode_gzip_capped(body: &[u8], cap: usize) -> Result<Vec<u8>, EncodingError> {
    if body.is_empty() {
        return Err(EncodingError::Corrupt);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    while offset < body.len() {
        let mut d = flate2::bufread::GzDecoder::new(&body[offset..]);
        let room = cap.saturating_sub(out.len());
        let member = read_decoded_capped(&mut d, room)?;
        let consumed = (body.len() - offset) - d.into_inner().len();
        if consumed == 0 {
            return Err(EncodingError::Corrupt);
        }
        out.extend_from_slice(&member);
        offset += consumed;
        if offset < body.len() && body[offset..].len() < 18 {
            // Agla member ban hi nahi sakta (header+trailer se chhota)
            // = trailing garbage.
            return Err(EncodingError::TrailingData);
        }
    }
    capped(out, cap)
}

fn capped(v: Vec<u8>, cap: usize) -> Result<Vec<u8>, EncodingError> {
    if v.len() > cap {
        Err(EncodingError::TooLarge)
    } else {
        Ok(v)
    }
}

fn read_decoded_capped<R: Read>(reader: &mut R, cap: usize) -> Result<Vec<u8>, EncodingError> {
    // Cap+1 tak hi padho: bomb poora memory me khule hi nahi.
    let mut out = Vec::new();
    let mut limited = reader.take((cap as u64).saturating_add(1));
    limited.read_to_end(&mut out).map_err(|_| EncodingError::Corrupt)?;
    capped(out, cap)
}

fn decode_brotli_capped(wire: &[u8], decoded_cap: usize) -> Result<Vec<u8>, EncodingError> {
    if wire.is_empty() {
        return Err(EncodingError::EmptyWire);
    }
    // Low-level stream API: consumed byte ka hisaab khud rakho.
    // High-level reader trailing garbage/dusri stream chup-chaap chhod
    // deta tha (verifier B3/B4) — Success ke baad ek bhi unconsumed
    // byte bacha to pura reject.
    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut available_in = wire.len();
    let mut input_offset = 0usize;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let room = decoded_cap.saturating_add(1).saturating_sub(out.len());
        if room == 0 {
            return Err(EncodingError::TooLarge);
        }
        let mut chunk = vec![0u8; room.min(8192)];
        let mut available_out = chunk.len();
        let mut output_offset = 0usize;
        let mut total_out = 0usize;
        let before_in = input_offset;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            wire,
            &mut available_out,
            &mut output_offset,
            &mut chunk,
            &mut total_out,
            &mut state,
        );
        out.extend_from_slice(&chunk[..output_offset]);
        if out.len() > decoded_cap {
            return Err(EncodingError::TooLarge);
        }
        match result {
            BrotliResult::ResultSuccess => {
                if available_in > 0 || input_offset < wire.len() {
                    return Err(EncodingError::TrailingData);
                }
                return Ok(out);
            }
            BrotliResult::NeedsMoreOutput => {
                if output_offset == 0 && input_offset == before_in {
                    return Err(EncodingError::NoProgress);
                }
            }
            BrotliResult::NeedsMoreInput => {
                return Err(EncodingError::Truncated);
            }
            BrotliResult::ResultFailure => {
                return Err(EncodingError::Corrupt);
            }
        }
    }
}

/// Duplicate Content-Encoding header ka surakshit jod (verifier F1).
/// RFC 9110 list-rule: kai header = ek comma-list, kram wahi.
/// Last-wins kabhi nahi. Khaali header/token ya hadd se zyada = reject.
pub const MAX_CONTENT_ENCODING_HEADERS: usize = 8;
pub fn combine_content_encoding_headers(
    headers: &[&str],
) -> Result<Option<String>, EncodingError> {
    if headers.is_empty() {
        return Ok(None);
    }
    if headers.len() > MAX_CONTENT_ENCODING_HEADERS {
        return Err(EncodingError::TooManyHeaders);
    }
    let mut tokens: Vec<String> = Vec::new();
    for h in headers {
        for t in h.split(',') {
            let t = t.trim().to_ascii_lowercase();
            if t.is_empty() {
                return Err(EncodingError::EmptyToken);
            }
            tokens.push(t);
        }
    }
    if tokens.len() > MAX_CONTENT_ENCODING_HEADERS {
        return Err(EncodingError::TooManyCodings);
    }
    Ok(Some(tokens.join(", ")))
}

/// Wire cap pehle (verifier F2): reader se cap+1 byte se zyada kabhi
/// padho hi mat. Cap se bada wire poora RAM me liye bina reject.
pub fn read_capped_wire<R: Read>(reader: &mut R, wire_cap: usize) -> Result<Vec<u8>, EncodingError> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let room = wire_cap.saturating_add(1).saturating_sub(out.len());
        if room == 0 {
            return Err(EncodingError::WireCapExceeded);
        }
        let mut chunk = vec![0u8; room.min(16384)];
        let n = reader.read(&mut chunk).map_err(|e| EncodingError::Read(e.to_string()))?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..n]);
        if out.len() > wire_cap {
            return Err(EncodingError::WireCapExceeded);
        }
    }
}

// Fix5: purana `read_capped` alias hata diya — ek naam, ek pehchan
// (`read_capped_wire`); downstream test naye naam par aa gaye hain.
