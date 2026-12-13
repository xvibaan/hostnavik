//! SSRF policy: kaunsi IP / hostname / port par jaana allowed hai.
//!
//! Design notes (original, Obscura-type headless browser ke network layer se
//! seekh kar apne andaaz me):
//! - Default = sirf public internet. Private/loopback/link-local/CGNAT/
//!   documentation/multicast/reserved sab block.
//! - Kuch cheezein HARD block hain: koi config unhe allow nahi kar sakti
//!   (cloud metadata 169.254.169.254, link-local, multicast, unspecified,
//!   reserved, documentation ranges). `allow_private_lan` on karne par bhi nahi.
//! - `allow_loopback` sirf local dummy-server test ke liye hai; ye sirf
//!   127.0.0.0/8 aur ::1 kholta hai, baaki private band rehta hai. Isi liye
//!   test me "loopback page se metadata IP par redirect" phir bhi block hota hai.
//! - IPv6 ke andar chhupa IPv4 (mapped ::ffff:a.b.c.d, translated
//!   ::ffff:0:a.b.c.d, 6to4 2002::/16, NAT64 64:ff9b::/96) nikaal kar wahi
//!   IPv4 check lagta hai, warna SSRF IPv6 lapet kar nikal jata. Teredo
//!   (2001::/32) ka embedded IPv4 obfuscated hota hai, isliye poora band.
//! - Fix8 HN-P25: IPv6 **default-deny** hai, denylist nahi. Embedded roop
//!   aur do config chhoot (::1 loopback, ULA private-LAN) ke baad sirf
//!   global unicast `2000::/3` aage jata hai; uske bahar ka saara reserved/
//!   non-global space (4000::, 5f00:: SRv6, 100:: discard/dummy, multicast,
//!   link-local, ...) apne aap band hai — kal koi naya reserved range aaye
//!   to denylist update ka intezaar nahi, pehle se band milega. `2000::/3`
//!   ke andar bhi special band hain: `2001::/23` me sirf tay global
//!   allocation (2001:1::1/2/3, 2001:3::/32, 2001:4:112::/48) chalte hain,
//!   baaki (Teredo, benchmarking, ORCHIDv1/v2, DET, bina-allocation) band;
//!   documentation 2001:db8::/32 aur 3fff::/20 bhi band.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::net::error::{ErrorKind, NetError, NetResult};

#[derive(Debug, Clone)]
pub struct Policy {
    /// Sirf 127.0.0.0/8 + ::1 (local test dummy server). Default false.
    pub allow_loopback: bool,
    /// RFC1918 LAN (10/8, 172.16/12, 192.168/16) + ULA fc00::/7.
    /// Default false; intranet mode chahiye to owner explicitly on kare.
    pub allow_private_lan: bool,
    /// Allowed destination ports. Default sirf 80/443.
    pub allowed_ports: Vec<u16>,
    /// https -> http redirect allowed? Default false (downgrade block).
    pub allow_https_downgrade: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allow_loopback: false,
            allow_private_lan: false,
            allowed_ports: vec![80, 443],
            allow_https_downgrade: false,
        }
    }
}

fn v4_in(ip: Ipv4Addr, base: [u8; 4], prefix: u32) -> bool {
    let a = u32::from(ip);
    let b = u32::from(Ipv4Addr::from(base));
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix);
    (a & mask) == (b & mask)
}

/// Hard-block IPv4 ranges: koi config inhe allow nahi kar sakti.
fn v4_hard_blocked(ip: Ipv4Addr) -> bool {
    v4_in(ip, [0, 0, 0, 0], 8)          // "this network" / unspecified-ish
        || v4_in(ip, [100, 64, 0, 0], 10) // CGNAT shared address space
        || v4_in(ip, [169, 254, 0, 0], 16) // link-local, isme cloud metadata 169.254.169.254
        || v4_in(ip, [192, 0, 0, 0], 24) // IETF special (NAT64/DNS64 discovery samet)
        || v4_in(ip, [192, 0, 2, 0], 24) // TEST-NET-1 documentation
        || v4_in(ip, [192, 88, 99, 0], 24) // deprecated 6to4 relay anycast
        || v4_in(ip, [198, 18, 0, 0], 15) // benchmarking
        || v4_in(ip, [198, 51, 100, 0], 24) // TEST-NET-2
        || v4_in(ip, [203, 0, 113, 0], 24) // TEST-NET-3
        || v4_in(ip, [224, 0, 0, 0], 4)  // multicast
        || v4_in(ip, [240, 0, 0, 0], 4) // reserved + 255.255.255.255 broadcast
}

fn v4_is_loopback(ip: Ipv4Addr) -> bool {
    v4_in(ip, [127, 0, 0, 0], 8)
}

fn v4_is_private_lan(ip: Ipv4Addr) -> bool {
    v4_in(ip, [10, 0, 0, 0], 8)
        || v4_in(ip, [172, 16, 0, 0], 12)
        || v4_in(ip, [192, 168, 0, 0], 16)
}

fn check_v4(ip: Ipv4Addr, policy: &Policy) -> NetResult<()> {
    // Fix8 HN-P25 overblock ghatao: 192.0.0.9 (PCP anycast) aur
    // 192.0.0.10 (TURN anycast) IANA globally-reachable hain — AS112/AMT
    // anycast ki tarah jaan-bujh allowed. Baaki 192.0.0/24 hard-block barkarar.
    if ip == Ipv4Addr::new(192, 0, 0, 9) || ip == Ipv4Addr::new(192, 0, 0, 10) {
        return Ok(());
    }
    if v4_hard_blocked(ip) {
        return Err(blocked_ip(&IpAddr::V4(ip), "hard-blocked range (metadata/link-local/reserved/...)"));
    }
    if v4_is_loopback(ip) {
        if policy.allow_loopback {
            return Ok(());
        }
        return Err(blocked_ip(&IpAddr::V4(ip), "loopback"));
    }
    if v4_is_private_lan(ip) {
        if policy.allow_private_lan {
            return Ok(());
        }
        return Err(blocked_ip(&IpAddr::V4(ip), "private LAN"));
    }
    Ok(())
}

/// Embedded roop ko loopback chhoot nahi milti: `allow_loopback` sirf
/// seedhe 127.0.0.0/8 aur ::1 ke liye hai (local dummy test). Warna
/// testing me dummy se mapped/translated/6to4/NAT64 loopback par redirect
/// chhoot ka fayda utha kar nikal jata (fix8 probe me pakda gaya).
/// `allow_private_lan` barkarar hai — LAN mode me mapped LAN wahi host hai.
fn embedded_policy(policy: &Policy) -> Policy {
    Policy { allow_loopback: false, ..policy.clone() }
}

fn last32_v4(seg: &[u16; 8]) -> Ipv4Addr {
    Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8)
}

/// Fix8 HN-P25: default-deny. Pehle embedded-IPv4 roop andar wale IPv4
/// check se guzarte hain, phir do config chhoot, phir sirf 2000::/3
/// global unicast (andar ke special band karke) allow hota hai. Baaki
/// sab — jo range aaj reserved hai ya kal hogi — bina naam liye band hai.
fn check_v6(ip: Ipv6Addr, policy: &Policy) -> NetResult<()> {
    let seg = ip.segments();
    // --- Embedded IPv4 roop: andar wala IPv4 hi asal manzil hai ---
    // IPv4-mapped ::ffff:a.b.c.d
    if let Some(v4) = ip.to_ipv4_mapped() {
        return check_v4(v4, &embedded_policy(policy));
    }
    // IPv4-translated ::ffff:0:a.b.c.d (SIIT, ::ffff:0:0/96) — fix7
    // verifier me ye lapet chhoot gaya tha, ab mapped jaisa hi check.
    if seg[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return check_v4(last32_v4(&seg), &embedded_policy(policy));
    }
    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        // :: (unspecified), ::1 (loopback), ::a.b.c.d (compatible, deprecated)
        if ip == Ipv6Addr::LOCALHOST {
            if policy.allow_loopback {
                return Ok(());
            }
            return Err(blocked_ip(&IpAddr::V6(ip), "loopback"));
        }
        if ip == Ipv6Addr::UNSPECIFIED {
            return Err(blocked_ip(&IpAddr::V6(ip), "unspecified"));
        }
        return check_v4(last32_v4(&seg), &embedded_policy(policy));
    }
    // NAT64 well-known 64:ff9b::/96 -> andar wala IPv4 check karo
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return check_v4(last32_v4(&seg), &embedded_policy(policy));
    }
    // Local-use NAT64 64:ff9b:1::/48 -> hard block (embedded roop alag hai)
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        return Err(blocked_ip(&IpAddr::V6(ip), "local-use NAT64"));
    }
    // 6to4 2002::/16 -> relay IPv4 segments 1-2 me hai
    if seg[0] == 0x2002 {
        let v4 = Ipv4Addr::new((seg[1] >> 8) as u8, seg[1] as u8, (seg[2] >> 8) as u8, seg[2] as u8);
        return check_v4(v4, &embedded_policy(policy));
    }
    // --- Config chhoot: ULA fc00::/7 = private LAN jaisa ---
    if seg[0] & 0xfe00 == 0xfc00 {
        if policy.allow_private_lan {
            return Ok(());
        }
        return Err(blocked_ip(&IpAddr::V6(ip), "unique-local (private)"));
    }
    // --- Default-deny gate: sirf global unicast 2000::/3 ---
    // Iske bahar multicast, link-local, site-local, discard 100::/64,
    // dummy 100:0:0:1::/64, SRv6 5f00::/16, 4000::/6000::/e000:: jaisa
    // reserved space — sab bina alag naam ke band.
    if seg[0] & 0xe000 != 0x2000 {
        return Err(blocked_ip(
            &IpAddr::V6(ip),
            "global unicast 2000::/3 ke bahar (reserved/non-global, default-deny)",
        ));
    }
    // --- 2000::/3 ke andar ke special ---
    // 2001::/23 IETF protocol assignments: sirf tay global allocation
    // chalte hain. Baaki band — Teredo 2001::/32 (embedded obfuscated),
    // benchmarking 2001:2::/48, ORCHIDv1 2001:10::/28, ORCHIDv2
    // 2001:20::/28, DET 2001:30::/28, aur bina-allocation hissa
    // (2001:5::, 2001:1::4, 2001:2:1:: benchmarking /48 ke bahar par
    // /23 ke andar bina-allocation hai, isliye band hi sahi hai).
    if seg[0] == 0x2001 && seg[1] & 0xfe00 == 0 {
        let allowed = (seg[1] == 0x0001 && seg[2..] == [0, 0, 0, 0, 0, 1])
            || (seg[1] == 0x0001 && seg[2..] == [0, 0, 0, 0, 0, 2])
            || (seg[1] == 0x0001 && seg[2..] == [0, 0, 0, 0, 0, 3])
            || seg[1] == 0x0003 // AMT 2001:3::/32
            || (seg[1] == 0x0004 && seg[2] == 0x0112); // AS112 2001:4:112::/48
        if !allowed {
            return Err(blocked_ip(
                &IpAddr::V6(ip),
                "2001::/23 IETF special (Teredo/benchmarking/ORCHID/DET/unallocated)",
            ));
        }
        return Ok(());
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return Err(blocked_ip(&IpAddr::V6(ip), "documentation 2001:db8::/32"));
    }
    if seg[0] == 0x3fff && seg[1] & 0xf000 == 0 {
        return Err(blocked_ip(&IpAddr::V6(ip), "documentation 3fff::/20"));
    }
    Ok(())
}

fn blocked_ip(ip: &IpAddr, why: &str) -> NetError {
    NetError::new(ErrorKind::BlockedIp, format!("IP {ip} blocked: {why}"))
}

/// Ek IP policy se pass hai ya nahi.
pub(crate) fn check_ip(ip: IpAddr, policy: &Policy) -> NetResult<()> {
    match ip {
        IpAddr::V4(v4) => check_v4(v4, policy),
        IpAddr::V6(v6) => check_v6(v6, policy),
    }
}

/// DNS se aaye SAARE addresses check karo. Ek bhi blocked = pura hostname
/// block (mixed public+private answer DNS-rebinding ki nishani hai).
/// Pass hone par caller inhi validated IPs par connect karega (pinning),
/// dobara resolve nahi karega — TOCTOU/rebinding window band.
pub(crate) fn check_resolved(addrs: &[IpAddr], policy: &Policy) -> NetResult<()> {
    if addrs.is_empty() {
        return Err(NetError::new(ErrorKind::Dns, "DNS ne koi address nahi diya"));
    }
    for ip in addrs {
        check_ip(*ip, policy).map_err(|e| {
            NetError::new(
                ErrorKind::BlockedIp,
                format!("DNS answer me blocked IP mila, pura host block: {}", e.message),
            )
        })?;
    }
    Ok(())
}

/// Hostname-level blocklist: DNS tak jaane se pehle hi roko.
/// (Asli suraksha IP check hai; ye extra parat hai, khaaskar metadata naam.)
pub(crate) fn check_hostname(host: &str) -> NetResult<()> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let blocked_exact = [
        "localhost",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    ];
    let blocked_suffix = [".localhost", ".local", ".internal", ".intranet", ".home.arpa", ".lan", ".corp"];
    if blocked_exact.contains(&h.as_str()) || blocked_suffix.iter().any(|s| h.ends_with(s)) {
        return Err(NetError::new(ErrorKind::BlockedHost, "hostname blocked (naam chhapa nahi)".to_string()));
    }
    Ok(())
}

pub(crate) fn check_port(port: u16, policy: &Policy) -> NetResult<()> {
    if policy.allowed_ports.contains(&port) {
        Ok(())
    } else {
        Err(NetError::new(
            ErrorKind::BlockedPort,
            format!("port {port} allowed list {:?} me nahi hai", policy.allowed_ports),
        ))
    }
}

#[cfg(test)]
mod p25_default_deny_tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Fix7 fresh verifier ke 13 khule kinare — sab ab band hone chahiye.
    #[test]
    fn p25_verifier_13_gap_band() {
        let p = Policy::default();
        for s in [
            // IPv4-translated embedded private/loopback/metadata
            "::ffff:0:7f00:1", "::ffff:0:a00:1", "::ffff:0:a9fe:a9fe",
            // dummy prefix
            "100:0:0:1::1",
            // ORCHIDv1 deprecated
            "2001:10::1", "2001:1f::1",
            // DET
            "2001:30::1",
            // 2001::/23 bina-allocation
            "2001:5::1", "2001:1::4",
            // 2000::/3 bahar reserved
            "4000::1", "6000::1", "e000::1", "200::1",
        ] {
            assert!(check_ip(ip(s), &p).is_err(), "{s} band hona chahiye tha");
        }
    }

    #[test]
    fn p25_baaki_non_global_band() {
        let p = Policy::default();
        for s in [
            "::1", "::", "fe80::1", "febf::1", "fc00::1", "fdff::1",
            "ff02::1", "fec0::1", "100::1", "5f00::1", "5f00:ffff::1",
            "2001:db8::1", "3fff::1", "3fff:fff::1",
            "2001:20::1", "2001:2f::1", "2001:3f::1",
            "2001:2::1", "2001:2:0:ffff::1",
            // benchmarking /48 ke bahar par 2001::/23 bina-allocation
            "2001:2:1::1",
            "2001:0::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "1fff::1", "4000:ffff::1", "8000::1", "c000::1",
            // embedded private roop
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
            "::127.0.0.1", "::a00:1",
            "64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1", "64:ff9b:1:808:808::1",
            "2002:7f00:1::", "2002:a00:1::", "2002:a9fe:a9fe::",
            "::ffff:0:c0a8:101", "::ffff:0:6440:1",
        ] {
            assert!(check_ip(ip(s), &p).is_err(), "{s} band hona chahiye tha");
        }
    }

    /// Benign global IPv6 overblock naap: ye sab policy pass hone chahiye.
    #[test]
    fn p25_benign_global_ipv6_overblock_nahi() {
        let p = Policy::default();
        for s in [
            "2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::fe",
            "2000::1", "3ffe::1", "3fff:1000::1", "3fff:ffff::1",
            "2001:1::1", "2001:1::2", "2001:1::3",
            "2001:3::1", "2001:3:ffff::1", "2001:4:112::1",
            "2001:200::1", "2001:db9::1", "2001:500::1", "2001:503::1",
            "2400::1", "2600::1", "2620:0:2d0::1", "2800::1", "2a00::1",
            "2a01::1", "2c00::1", "2610::1", "2a00:1450:4000::1",
            // embedded public roop: andar wala IPv4 public hai
            "::ffff:8.8.8.8", "::ffff:0:808:808", "64:ff9b::808:808",
            "2002:808:808::",
        ] {
            assert!(check_ip(ip(s), &p).is_ok(), "{s} benign global hai, overblock hua");
        }
    }

    #[test]
    fn p25_overblock_v4_anycast_exception() {
        let p = Policy::default();
        assert!(check_ip(ip("192.0.0.9"), &p).is_ok());
        assert!(check_ip(ip("192.0.0.10"), &p).is_ok());
        for s in ["192.0.0.8", "192.0.0.11", "192.0.0.1", "192.0.0.255"] {
            assert!(check_ip(ip(s), &p).is_err(), "{s} band rehna chahiye");
        }
    }

    #[test]
    fn p25_hard_block_config_se_nahi_khulta() {
        let p = Policy { allow_loopback: true, allow_private_lan: true, ..Policy::default() };
        for s in [
            "::ffff:0:a9fe:a9fe", "4000::1", "2001:20::1", "2001:db8::1",
            "3fff::1", "5f00::1", "100:0:0:1::1", "fe80::1", "ff02::1",
            "2001:30::1", "169.254.169.254",
        ] {
            assert!(check_ip(ip(s), &p).is_err(), "{s} hard-band rehna chahiye");
        }
        // Chhoot sirf apni seema me: ::1 aur ULA khulte hain
        assert!(check_ip(ip("::1"), &p).is_ok());
        assert!(check_ip(ip("fd00::1"), &p).is_ok());
        let only_loop = Policy { allow_loopback: true, ..Policy::default() };
        assert!(check_ip(ip("::1"), &only_loop).is_ok());
        assert!(check_ip(ip("fd00::1"), &only_loop).is_err());
    }

    #[test]
    fn p25_embedded_loopback_chhoot_nahi() {
        // allow_loopback on par bhi embedded loopback band; seedha khula
        let p = Policy { allow_loopback: true, ..Policy::default() };
        for s in ["::ffff:127.0.0.1", "::ffff:0:7f00:1", "::127.0.0.1",
                  "64:ff9b::7f00:1", "2002:7f00:1::"] {
            assert!(check_ip(ip(s), &p).is_err(), "{s} embedded loopback band rehna chahiye");
        }
        assert!(check_ip(ip("127.0.0.1"), &p).is_ok());
        assert!(check_ip(ip("::1"), &p).is_ok());
    }

    #[test]
    fn p25_dns_mixed_v6_pura_block() {
        let p = Policy::default();
        assert!(check_resolved(&[ip("2606:4700:4700::1111"), ip("4000::1")], &p).is_err());
        assert!(check_resolved(&[ip("::ffff:0:a00:1")], &p).is_err());
        assert!(check_resolved(&[ip("2001:30::1"), ip("8.8.8.8")], &p).is_err());
        assert!(check_resolved(&[ip("2606:4700:4700::1111"), ip("8.8.8.8")], &p).is_ok());
        assert!(check_resolved(&[], &p).is_err());
    }
}
