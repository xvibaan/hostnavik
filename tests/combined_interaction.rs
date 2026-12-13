//! Fix3 cross-fix jaanch: ek hi combined crate/jar me team2+team3+team5
//! fix ek saath — alag copy me pass hona kaafi nahi tha.
use hostnavik_combined::cookie::*;
use hostnavik_combined::encoding::*;
const NOW: u64 = 1_700_000_000;
fn unhex(s:&str)->Vec<u8>{(0..s.len()/2).map(|i|u8::from_str_radix(&s[i*2..i*2+2],16).unwrap()).collect()}
const BR:&str="1b6b0200c4ced695742d4a42a7ddd86cd87f6a22516369715ed1de337f4cc4f415f1991bd6f7fe8010";
#[test]
fn ek_jar_me_tossing_secure_prefix_teeno() {
    let mut jar = CookieJar::new("combined-test");
    jar.receive("sess=orig; Path=/", "example.test", "/", true, NOW).unwrap();
    // team2 C3 tossing
    assert_eq!(jar.receive("sess=tossed; Domain=example.test; Path=/", "app.example.test", "/", true, NOW).unwrap_err().code(),"host_only_cookie_tossing_reject");
    // team3 Secure http plant refuse
    assert!(jar.receive("plant=1; Secure; Path=/", "example.test", "/", false, NOW).is_err());
    // team3 C1 prefix case-insensitive
    assert!(jar.receive("__HOST-a=1; Path=/", "example.test", "/", true, NOW).is_err());
    assert_eq!(jar.receive("__HOST-a=1; Secure; Path=/", "example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Stored);
    // team2 C4 subdomain delete band, asal host delete chale
    assert_eq!(jar.receive("sess=; Domain=example.test; Path=/; Max-Age=0", "app.example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Noop);
    assert_eq!(jar.receive("sess=; Path=/; Max-Age=0", "example.test", "/", true, NOW).unwrap(), ReceiveOutcome::Deleted);
}
#[test]
fn brotli_dupce_wirecap_ek_saath() {
    let mut wire=unhex(BR); wire.push(0);
    assert_eq!(decode_content_encoding(Some("br"),&wire,8192).unwrap_err().code(),"brotli_trailing_data_reject");
    let ce=combine_content_encoding_headers(&["br","identity"]).unwrap();
    assert_eq!(decode_content_encoding(ce.as_deref(),&unhex(BR),8192).unwrap().len(),620);
    let mut r=&b"0123456789"[..];
    assert!(read_capped_wire(&mut r,4).is_err());
}
#[test]
fn env_aur_ek_jar_type_ek_crate_me() {
    // Env lib me hai: galat value fail-closed, sahi value plan banata hai.
    assert!(hostnavik_combined::env::FetchConfig::from_values(Some("400"), Some("1")).is_ok());
    assert!(hostnavik_combined::env::FetchConfig::from_values(None, Some("yes")).is_err());
    // Fetch client ka jar wahi ek CookieJar type hai jo profile
    // save/load use karta hai — dusra type compile hi nahi hoga yahan.
    let client = hostnavik_combined::fetch::FetchClient::new(
        hostnavik_combined::fetch::ClientConfig::default(),
    ).unwrap();
    let j: CookieJar = client.export_jar();
    assert!(j.len()==0);
}
