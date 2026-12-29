use serde::{Deserialize, Serialize};
use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

/// Protocol obfuscation and traffic fingerprint reduction profiles for Cellular Curse v2.0.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObfuscationProfile {
    Off,
    StealthTls,
    RandomPadding,
    MssClamped,
    HttpHeaderNorm,
}

impl Default for ObfuscationProfile {
    fn default() -> Self {
        Self::Off
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ObfuscationConfig {
    pub enabled: bool,
    pub profile: ObfuscationProfile,
    pub min_chunk_bytes: usize,
    pub max_chunk_bytes: usize,
    pub tcp_mss_clamp: u16,
    pub randomize_http_headers: bool,
    pub jitter_micros: u32,
}

impl Default for ObfuscationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            profile: ObfuscationProfile::Off,
            min_chunk_bytes: 2,
            max_chunk_bytes: 24,
            tcp_mss_clamp: 1280,
            randomize_http_headers: false,
            jitter_micros: 0,
        }
    }
}

impl ObfuscationConfig {
    pub fn sanitize(&mut self) {
        self.min_chunk_bytes = self.min_chunk_bytes.clamp(1, 512);
        self.max_chunk_bytes = self.max_chunk_bytes.clamp(self.min_chunk_bytes, 1460);
        if self.tcp_mss_clamp != 0 {
            self.tcp_mss_clamp = self.tcp_mss_clamp.clamp(536, 1460);
        }
        self.jitter_micros = self.jitter_micros.min(250_000);
    }
}

/// Lightweight deterministic/time-seeded xorshift64 PRNG (zero external dependencies).
#[derive(Debug, Clone)]
pub struct FastPrng {
    state: u64,
}

impl FastPrng {
    pub fn from_seed(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    pub fn from_time() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xA5A5_5A5A_1234_5678);
        Self::from_seed(nanos ^ 0xD1B5_4A32_D192_ED03)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    #[inline]
    pub fn gen_range(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        if hi_inclusive <= lo {
            return lo;
        }
        let span = (hi_inclusive - lo) as u64 + 1;
        lo + (self.next_u64() % span) as usize
    }
}

/// Compute a safe TCP_MAXSEG value for cellular / NAT64 / utun links.
pub fn recommended_mss(base_mtu: u16, is_ipv6: bool) -> i32 {
    let overhead: u16 = if is_ipv6 { 60 } else { 40 };
    let mtu = base_mtu.clamp(576, 1500);
    mtu.saturating_sub(overhead).max(536) as i32
}

/// Extract SNI hostname from a TLS ClientHello record if present.
pub fn extract_tls_sni(record: &[u8]) -> Option<String> {
    if record.len() < 43 || record[0] != 0x16 || record[5] != 0x01 {
        return None;
    }
    let mut pos = 43; // 5 (record hdr) + 4 (handshake hdr) + 2 (version) + 32 (random)
    if pos >= record.len() {
        return None;
    }
    let sid_len = record[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > record.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= record.len() {
        return None;
    }
    let comp_len = record[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > record.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(record.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let name_type = record[pos + 2];
            let name_len = u16::from_be_bytes([record[pos + 3], record[pos + 4]]) as usize;
            if name_type == 0x00 && 5 + name_len <= ext_len {
                let sni_bytes = &record[pos + 5..pos + 5 + name_len];
                if let Ok(host) = std::str::from_utf8(sni_bytes) {
                    return Some(host.to_string());
                }
            }
        }
        pos += ext_len;
    }
    None
}

/// Plan randomized segment ranges across an initial handshake payload to defeat static DPI signatures.
pub fn plan_record_splits(
    payload_len: usize,
    min_chunk: usize,
    max_chunk: usize,
    seed: Option<u64>,
) -> Vec<Range<usize>> {
    if payload_len == 0 {
        return Vec::new();
    }
    let lo = min_chunk.max(1);
    let hi = max_chunk.max(lo);
    let mut prng = match seed {
        Some(s) => FastPrng::from_seed(s),
        None => FastPrng::from_time(),
    };
    let mut ranges = Vec::new();
    let mut offset = 0;
    while offset < payload_len {
        let step = prng.gen_range(lo, hi);
        let end = (offset + step).min(payload_len);
        ranges.push(offset..end);
        offset = end;
    }
    ranges
}

/// Normalize or case-obfuscate HTTP/1.1 Host header key while preserving RFC 9110 semantics.
pub fn obfuscate_http_host_header(req: &[u8]) -> Option<Vec<u8>> {
    let header_end = req.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&req[..header_end]).ok()?;
    let mut out = String::with_capacity(req.len() + 4);
    let mut modified = false;
    for (idx, line) in head.split("\r\n").enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        if !modified && line.len() >= 5 && line[..5].eq_ignore_ascii_case("host:") {
            const VARIANTS: [&str; 6] = ["hOsT:", "HoSt:", "hOSt:", "hoSt:", "HOst:", "hOst:"];
            let mut prng = FastPrng::from_time();
            let chosen = VARIANTS[prng.gen_range(0, VARIANTS.len() - 1)];
            out.push_str(chosen);
            out.push_str(&line[5..]);
            modified = true;
        } else {
            out.push_str(line);
        }
    }
    if !modified {
        return None;
    }
    out.push_str("\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&req[header_end + 4..]);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_cover_exact_length() {
        let plan = plan_record_splits(128, 3, 19, Some(42));
        assert!(!plan.is_empty());
        assert_eq!(plan.first().unwrap().start, 0);
        assert_eq!(plan.last().unwrap().end, 128);
        for w in plan.windows(2) {
            assert_eq!(w[0].end, w[1].start);
        }
    }

    #[test]
    fn http_host_obfuscation_preserves_body() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\nBODY";
        let obf = obfuscate_http_host_header(raw).expect("host header");
        let obf_s = std::str::from_utf8(&obf).expect("utf8");
        assert!(obf_s.to_ascii_lowercase().starts_with("get / http/1.1\r\nhost: example.com\r\n"));
        assert!(!obf_s.starts_with("GET / HTTP/1.1\r\nHost:"));
        assert!(obf.ends_with(b"\r\n\r\nBODY"));
    }

    #[test]
    fn mss_clamp_bounds() {
        assert_eq!(recommended_mss(1500, false), 1460);
        assert_eq!(recommended_mss(1280, true), 1220);
        assert_eq!(recommended_mss(400, true), 536);
    }
}
