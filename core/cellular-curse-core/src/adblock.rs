use crate::config::{detect_jbroot, CellularCurseConfig, DnsConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Hard cap on deduplicated blocklist entries (~10.8 MB at 9 bytes/entry),
/// keeping RSS comfortably below the 30 MB budget and 256 MB iOS Jetsam limit.
pub const MAX_BLOCKLIST_ENTRIES: usize = 1_200_000;
/// Maximum number of recent blocked events kept in the in-memory ring buffer.
pub const MAX_RECENT_LOGS: usize = 500;
/// Maximum number of tracked per-device stat buckets.
const MAX_DEVICE_BUCKETS: usize = 128;

const FALLBACK_SNAPSHOT: &str = include_str!("../assets/adblock_fallback.txt");

const LIST_ID_FALLBACK: u8 = 62;
const LIST_ID_CUSTOM: u8 = 63;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdBlockCategory {
    Ads,
    Trackers,
    PopupsThreats,
}

impl AdBlockCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdBlockCategory::Ads => "ads",
            AdBlockCategory::Trackers => "trackers",
            AdBlockCategory::PopupsThreats => "popups_threats",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BuiltinListDef {
    pub id: &'static str,
    pub name: &'static str,
    pub category: AdBlockCategory,
    pub url: &'static str,
}

pub const BUILTIN_LISTS: &[BuiltinListDef] = &[
    // --- ADS (maximum non-NSFW coverage) ---
    BuiltinListDef {
        id: "hagezi_pro_plus",
        name: "HaGeZi Multi PRO++ (Wildcard)",
        category: AdBlockCategory::Ads,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.plus-onlydomains.txt",
    },
    BuiltinListDef {
        id: "oisd_big",
        name: "OISD Big (Non-NSFW Wildcard)",
        category: AdBlockCategory::Ads,
        url: "https://big.oisd.nl/domainswild2",
    },
    BuiltinListDef {
        id: "adguard_sdns",
        name: "AdGuard DNS Filter",
        category: AdBlockCategory::Ads,
        url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    },
    BuiltinListDef {
        id: "easylist",
        name: "EasyList Domains (Firebog)",
        category: AdBlockCategory::Ads,
        url: "https://v.firebog.net/hosts/Easylist.txt",
    },
    BuiltinListDef {
        id: "stevenblack_unified",
        name: "StevenBlack Unified Hosts (Adware + Malware Base)",
        category: AdBlockCategory::Ads,
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
    // --- TRACKERS ---
    BuiltinListDef {
        id: "easyprivacy",
        name: "EasyPrivacy Domains (Firebog)",
        category: AdBlockCategory::Trackers,
        url: "https://v.firebog.net/hosts/Easyprivacy.txt",
    },
    BuiltinListDef {
        id: "hagezi_native_apple",
        name: "HaGeZi Native Trackers (Apple)",
        category: AdBlockCategory::Trackers,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.apple.txt",
    },
    BuiltinListDef {
        id: "hagezi_native_tiktok",
        name: "HaGeZi Native Trackers (TikTok)",
        category: AdBlockCategory::Trackers,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.tiktok.txt",
    },
    BuiltinListDef {
        id: "hagezi_native_samsung",
        name: "HaGeZi Native Trackers (Samsung)",
        category: AdBlockCategory::Trackers,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.samsung.txt",
    },
    BuiltinListDef {
        id: "hagezi_native_xiaomi",
        name: "HaGeZi Native Trackers (Xiaomi)",
        category: AdBlockCategory::Trackers,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.xiaomi.txt",
    },
    BuiltinListDef {
        id: "hagezi_native_huawei",
        name: "HaGeZi Native Trackers (Huawei)",
        category: AdBlockCategory::Trackers,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.huawei.txt",
    },
    BuiltinListDef {
        id: "hagezi_native_oppo",
        name: "HaGeZi Native Trackers (Oppo/Realme)",
        category: AdBlockCategory::Trackers,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.oppo-realme.txt",
    },
    BuiltinListDef {
        id: "hagezi_native_winoffice",
        name: "HaGeZi Native Trackers (Windows/Office)",
        category: AdBlockCategory::Trackers,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.winoffice.txt",
    },
    // --- POP-UPS & THREATS / SCAM REDIRECTS ---
    BuiltinListDef {
        id: "hagezi_popupads",
        name: "HaGeZi Pop-Up Ads (Wildcard)",
        category: AdBlockCategory::PopupsThreats,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/popupads-onlydomains.txt",
    },
    BuiltinListDef {
        id: "hagezi_tif_medium",
        name: "HaGeZi Threat Intelligence Feeds (Medium)",
        category: AdBlockCategory::PopupsThreats,
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium-onlydomains.txt",
    },
];

/// Critical built-in allowlist: Apple push/captive/certs, YouTube & Twitch playback core,
/// and our own blocklist update CDNs so playback, iOS services, and updates never break.
pub const BUILTIN_ALLOWLIST: &[&str] = &[
    // Apple critical services (do NOT add bare icloud.com so metrics.icloud.com stays blockable)
    "push.apple.com",
    "init.push.apple.com",
    "captive.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "valid.apple.com",
    "time.apple.com",
    "mesu.apple.com",
    "gdmf.apple.com",
    "bag.itunes.apple.com",
    "gspe1-ssl.ls.apple.com",
    "gateway.icloud.com",
    "setup.icloud.com",
    "p01-keyvalueservice.icloud.com",
    "itunes.apple.com",
    "apps.apple.com",
    "buy.itunes.apple.com",
    "amp-api.apps.apple.com",
    "is1-ssl.mzstatic.com",
    "is2-ssl.mzstatic.com",
    "is3-ssl.mzstatic.com",
    "is4-ssl.mzstatic.com",
    "is5-ssl.mzstatic.com",
    // YouTube core playback (SSAI ads share content domains; never break playback)
    "googlevideo.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "youtubei.googleapis.com",
    // Twitch core playback (SSAI ads share content domains; never break playback)
    "twitch.tv",
    "ttvnw.net",
    "jtvnw.net",
    "twitchcdn.net",
    // Blocklist update CDNs
    "cdn.jsdelivr.net",
    "big.oisd.nl",
    "small.oisd.nl",
    "adguardteam.github.io",
    "v.firebog.net",
    "raw.githubusercontent.com",
    // Common DoT/DoH resolver hostnames
    "dns.adguard-dns.com",
    "cloudflare-dns.com",
    "dns.google",
    "dns.quad9.net",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdBlockMatch {
    pub category: AdBlockCategory,
    pub list_id: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdBlockLogEntry {
    pub ts_unix: u64,
    pub device: String,
    #[serde(default)]
    pub mac: String,
    pub domain: String,
    pub category: AdBlockCategory,
    pub list: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdBlockDeviceStats {
    pub device: String,
    #[serde(default)]
    pub mac: String,
    pub ads_blocked: u64,
    pub trackers_blocked: u64,
    #[serde(default)]
    pub popups_threats_blocked: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdBlockListStatus {
    pub id: String,
    pub name: String,
    pub category: String,
    pub url: String,
    pub domain_count: usize,
    pub last_updated_unix: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdBlockSnapshot {
    pub enabled: bool,
    pub ads_blocked: u64,
    pub trackers_blocked: u64,
    #[serde(default)]
    pub popups_threats_blocked: u64,
    pub total_blocked: u64,
    pub total_domains_loaded: usize,
    pub estimated_memory_kb: usize,
    pub last_updated_unix: u64,
    pub updating: bool,
    pub per_device: Vec<AdBlockDeviceStats>,
    pub lists: Vec<AdBlockListStatus>,
    pub recent: Vec<AdBlockLogEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedStats {
    ads_blocked: u64,
    trackers_blocked: u64,
    #[serde(default)]
    popups_threats_blocked: u64,
    per_device: Vec<AdBlockDeviceStats>,
}

#[derive(Debug, Default)]
struct StatsStore {
    ads_blocked: u64,
    trackers_blocked: u64,
    popups_threats_blocked: u64,
    per_device: HashMap<String, AdBlockDeviceStats>,
    recent: VecDeque<AdBlockLogEntry>,
    dirty: bool,
    last_saved_unix: u64,
}

/// Compact compiled blocklist using parallel sorted 64-bit hashes + 1-byte metadata (9 bytes/domain).
#[derive(Debug, Default)]
pub struct CompiledBlocklist {
    hashes: Vec<u64>,
    meta: Vec<u8>,
    allow_hashes: Vec<u64>,
    custom_block_hashes: Vec<u64>,
}

fn pack_meta(category: AdBlockCategory, list_idx: u8) -> u8 {
    let cat_bits = match category {
        AdBlockCategory::Ads => 0u8 << 6,
        AdBlockCategory::Trackers => 1u8 << 6,
        AdBlockCategory::PopupsThreats => 2u8 << 6,
    };
    cat_bits | (list_idx & 0x3F)
}

fn unpack_meta(meta: u8) -> AdBlockMatch {
    let category = match meta >> 6 {
        2 => AdBlockCategory::PopupsThreats,
        1 => AdBlockCategory::Trackers,
        _ => AdBlockCategory::Ads,
    };
    let idx = meta & 0x3F;
    let list_id = if idx == LIST_ID_CUSTOM {
        "custom"
    } else if idx == LIST_ID_FALLBACK {
        "bundled_fallback"
    } else {
        BUILTIN_LISTS
            .get(idx as usize)
            .map(|d| d.id)
            .unwrap_or("builtin")
    };
    AdBlockMatch { category, list_id }
}

/// Deterministic 64-bit FNV-1a + SplitMix64 finalizer over ASCII-lowercased domain (without trailing dot).
/// Zero allocations on the hot DNS lookup path.
#[inline]
pub fn hash_domain(domain: &str) -> u64 {
    let bytes = domain.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && (bytes[start] == b'.' || bytes[start].is_ascii_whitespace()) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == b'.' || bytes[end - 1].is_ascii_whitespace()) {
        end -= 1;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in &bytes[start..end] {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // SplitMix64 avalanche to eliminate FNV-1a short-string clustering
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    h
}

/// Parses a single line from any supported blocklist format:
/// - Plain domain: `ads.example.com`
/// - Wildcard domain: `*.ads.example.com` or `.ads.example.com`
/// - AdBlock / AdGuard DNS rule: `||ads.example.com^`
/// - Hosts file: `0.0.0.0 ads.example.com` or `127.0.0.1 ads.example.com`
/// Returns a normalized domain slice if valid, or `None` for comments/exceptions/invalid lines.
pub fn parse_blocklist_line(line: &str) -> Option<&str> {
    let mut s = line.trim();
    if s.is_empty()
        || s.starts_with('#')
        || s.starts_with('!')
        || s.starts_with('[')
        || s.starts_with("@@")
        || s.starts_with('/')
    {
        return None;
    }
    // Strip inline comment
    if let Some(pos) = s.find('#') {
        s = s[..pos].trim();
        if s.is_empty() {
            return None;
        }
    }
    if let Some(rest) = s.strip_prefix("||") {
        let dom = match rest.find('^') {
            Some(idx) => {
                let after = &rest[idx + 1..];
                // Skip rules with path or unsupported modifiers (allow empty or $important/$all)
                if !after.is_empty()
                    && !after.eq_ignore_ascii_case("$important")
                    && !after.eq_ignore_ascii_case("$all")
                {
                    return None;
                }
                &rest[..idx]
            }
            None => rest,
        };
        if dom.contains('/') || dom.contains('$') || dom.contains('*') || dom.contains(' ') {
            return None;
        }
        s = dom;
    } else if s.contains(' ') || s.contains('\t') {
        let mut parts = s.split_whitespace();
        let first = parts.next()?;
        let second = parts.next()?;
        if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
            s = second;
        } else {
            return None;
        }
    }

    s = s.trim_start_matches('*').trim_start_matches('.').trim_end_matches('.');
    if s.len() < 4 || s.len() > 253 || !s.contains('.') {
        return None;
    }
    // Reject localhost / IP literals
    if s.eq_ignore_ascii_case("localhost")
        || s.eq_ignore_ascii_case("localhost.localdomain")
        || s.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    // Validate domain characters (ASCII hostname labels)
    let mut prev_dot = true;
    for b in s.bytes() {
        if b == b'.' {
            if prev_dot {
                return None;
            }
            prev_dot = true;
        } else if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            prev_dot = false;
        } else {
            return None;
        }
    }
    if prev_dot {
        return None;
    }
    Some(s)
}

impl CompiledBlocklist {
    pub fn build_from_pairs(
        mut entries: Vec<(u64, u8)>,
        allow_domains: &[String],
        custom_block_domains: &[String],
    ) -> Self {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        // Deduplicate by hash; because we sorted meta descending (Trackers=0x80 > Ads=0x00),
        // keeping the first entry for each hash preserves Trackers attribution over Ads.
        entries.dedup_by_key(|e| e.0);
        if entries.len() > MAX_BLOCKLIST_ENTRIES {
            entries.truncate(MAX_BLOCKLIST_ENTRIES);
        }

        let mut hashes = Vec::with_capacity(entries.len());
        let mut meta = Vec::with_capacity(entries.len());
        for (h, m) in entries {
            hashes.push(h);
            meta.push(m);
        }
        hashes.shrink_to_fit();
        meta.shrink_to_fit();

        let mut allow_hashes: Vec<u64> = BUILTIN_ALLOWLIST
            .iter()
            .map(|d| hash_domain(d))
            .chain(
                allow_domains
                    .iter()
                    .filter_map(|d| {
                        let t = d.trim().trim_start_matches("*.").trim_end_matches('.');
                        if t.contains('.') {
                            Some(hash_domain(t))
                        } else {
                            None
                        }
                    }),
            )
            .collect();
        allow_hashes.sort_unstable();
        allow_hashes.dedup();
        allow_hashes.shrink_to_fit();

        let mut custom_block_hashes: Vec<u64> = custom_block_domains
            .iter()
            .filter_map(|d| {
                let t = d.trim().trim_start_matches("*.").trim_end_matches('.');
                if t.contains('.') {
                    Some(hash_domain(t))
                } else {
                    None
                }
            })
            .collect();
        custom_block_hashes.sort_unstable();
        custom_block_hashes.dedup();
        custom_block_hashes.shrink_to_fit();

        Self {
            hashes,
            meta,
            allow_hashes,
            custom_block_hashes,
        }
    }

    pub fn len(&self) -> usize {
        self.hashes.len() + self.custom_block_hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty() && self.custom_block_hashes.is_empty()
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        self.hashes.capacity() * std::mem::size_of::<u64>()
            + self.meta.capacity() * std::mem::size_of::<u8>()
            + self.allow_hashes.capacity() * std::mem::size_of::<u64>()
            + self.custom_block_hashes.capacity() * std::mem::size_of::<u64>()
    }

    /// Checks whether `domain` (or any parent domain suffix with >= 2 labels) is allowlisted.
    pub fn is_allowlisted(&self, domain: &str) -> bool {
        let trimmed = domain.trim().trim_end_matches('.');
        if !trimmed.contains('.') {
            return false;
        }
        let mut cur = trimmed;
        loop {
            if self.allow_hashes.binary_search(&hash_domain(cur)).is_ok() {
                return true;
            }
            match cur.find('.') {
                Some(idx) => {
                    let rest = &cur[idx + 1..];
                    if !rest.contains('.') {
                        break;
                    }
                    cur = rest;
                }
                None => break,
            }
        }
        false
    }

    /// Checks `domain` against allowlist first, then custom blocklist, then compiled blocklists
    /// with subdomain/wildcard suffix matching. Zero heap allocations.
    pub fn check(&self, domain: &str) -> Option<AdBlockMatch> {
        let trimmed = domain.trim().trim_end_matches('.');
        if trimmed.len() < 4 || !trimmed.contains('.') {
            return None;
        }
        if self.is_allowlisted(trimmed) {
            return None;
        }
        // Check custom blocklist (subdomain matching)
        if !self.custom_block_hashes.is_empty() {
            let mut cur = trimmed;
            loop {
                if self
                    .custom_block_hashes
                    .binary_search(&hash_domain(cur))
                    .is_ok()
                {
                    return Some(AdBlockMatch {
                        category: AdBlockCategory::Ads,
                        list_id: "custom",
                    });
                }
                match cur.find('.') {
                    Some(idx) => {
                        let rest = &cur[idx + 1..];
                        if !rest.contains('.') {
                            break;
                        }
                        cur = rest;
                    }
                    None => break,
                }
            }
        }
        // Check compiled blocklist (subdomain matching)
        let mut cur = trimmed;
        loop {
            let h = hash_domain(cur);
            if let Ok(pos) = self.hashes.binary_search(&h) {
                return Some(unpack_meta(self.meta[pos]));
            }
            match cur.find('.') {
                Some(idx) => {
                    let rest = &cur[idx + 1..];
                    if !rest.contains('.') {
                        break;
                    }
                    cur = rest;
                }
                None => break,
            }
        }
        None
    }
}

pub fn default_adblock_dir() -> PathBuf {
    let root = detect_jbroot();
    PathBuf::from(format!("{root}/var/lib/cellular-curse/adblock"))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn collect_allow_domains(cfg: &CellularCurseConfig) -> Vec<String> {
    let mut out = Vec::new();
    for own in [
        &cfg.dns.dot_sni,
        &cfg.dns.dot_secondary_sni,
        &cfg.dns.doh_sni,
    ] {
        let s = own.trim();
        if !s.is_empty() && s.contains('.') {
            out.push(s.to_string());
        }
    }
    for b in &cfg.bypass_domains {
        let s = b.trim();
        if !s.is_empty() && s.contains('.') {
            out.push(s.to_string());
        }
    }
    for a in &cfg.adblock.custom_allowlist {
        let s = a.trim();
        if !s.is_empty() && s.contains('.') {
            out.push(s.to_string());
        }
    }
    out
}

fn parse_fallback_snapshot(entries: &mut Vec<(u64, u8)>) -> usize {
    let mut cat = AdBlockCategory::Ads;
    let mut count = 0usize;
    for line in FALLBACK_SNAPSHOT.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# CATEGORY:") {
            if rest.trim().eq_ignore_ascii_case("trackers") {
                cat = AdBlockCategory::Trackers;
            } else {
                cat = AdBlockCategory::Ads;
            }
            continue;
        }
        if let Some(dom) = parse_blocklist_line(trimmed) {
            entries.push((hash_domain(dom), pack_meta(cat, LIST_ID_FALLBACK)));
            count += 1;
        }
    }
    count
}

#[derive(Debug, Default)]
struct ListMetaFile {
    etag: String,
    last_modified: String,
    updated_unix: u64,
}

fn read_list_meta(dir: &Path, id: &str) -> ListMetaFile {
    let path = dir.join(format!("{id}.meta"));
    let Ok(raw) = fs::read_to_string(path) else {
        return ListMetaFile::default();
    };
    let mut m = ListMetaFile::default();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("etag=") {
            m.etag = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("last_modified=") {
            m.last_modified = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("updated_unix=") {
            m.updated_unix = v.trim().parse().unwrap_or(0);
        }
    }
    m
}

fn write_list_meta(dir: &Path, id: &str, m: &ListMetaFile) {
    let path = dir.join(format!("{id}.meta"));
    let tmp = dir.join(format!("{id}.meta.tmp"));
    let body = format!(
        "etag={}\nlast_modified={}\nupdated_unix={}\n",
        m.etag, m.last_modified, m.updated_unix
    );
    if fs::write(&tmp, body).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
}

fn load_lists_from_dir(
    dir: &Path,
    allow_domains: &[String],
    custom_block_domains: &[String],
) -> (CompiledBlocklist, Vec<AdBlockListStatus>, u64) {
    let mut entries: Vec<(u64, u8)> = Vec::with_capacity(64_000);
    let mut statuses: Vec<AdBlockListStatus> = Vec::with_capacity(BUILTIN_LISTS.len());
    let mut any_disk_loaded = false;
    let mut latest_updated = 0u64;

    for (idx, def) in BUILTIN_LISTS.iter().enumerate() {
        let file_path = dir.join(format!("{}.txt", def.id));
        let meta = read_list_meta(dir, def.id);
        let mut dom_count = 0usize;
        if let Ok(file) = File::open(&file_path) {
            let reader = BufReader::with_capacity(64 * 1024, file);
            let packed = pack_meta(def.category, idx as u8);
            for line in reader.lines().map_while(Result::ok) {
                if let Some(dom) = parse_blocklist_line(&line) {
                    entries.push((hash_domain(dom), packed));
                    dom_count += 1;
                }
            }
            if dom_count > 0 {
                any_disk_loaded = true;
                if meta.updated_unix > latest_updated {
                    latest_updated = meta.updated_unix;
                }
            }
        }
        statuses.push(AdBlockListStatus {
            id: def.id.to_string(),
            name: def.name.to_string(),
            category: def.category.as_str().to_string(),
            url: def.url.to_string(),
            domain_count: dom_count,
            last_updated_unix: meta.updated_unix,
            last_error: String::new(),
        });
    }

    // Always include bundled fallback snapshot so core ad/tracker domains are covered even before first sync.
    if !any_disk_loaded {
        parse_fallback_snapshot(&mut entries);
    }

    let compiled = CompiledBlocklist::build_from_pairs(entries, allow_domains, custom_block_domains);
    (compiled, statuses, latest_updated)
}

pub struct AdBlockEngine {
    enabled: AtomicBool,
    updating: AtomicBool,
    last_updated_unix: AtomicU64,
    data_dir: PathBuf,
    compiled: RwLock<Arc<CompiledBlocklist>>,
    list_statuses: RwLock<Vec<AdBlockListStatus>>,
    stats: Mutex<StatsStore>,
}

impl AdBlockEngine {
    pub fn new(data_dir: PathBuf) -> Self {
        let mut entries = Vec::with_capacity(512);
        parse_fallback_snapshot(&mut entries);
        let initial = CompiledBlocklist::build_from_pairs(entries, &[], &[]);
        let statuses = BUILTIN_LISTS
            .iter()
            .map(|d| AdBlockListStatus {
                id: d.id.to_string(),
                name: d.name.to_string(),
                category: d.category.as_str().to_string(),
                url: d.url.to_string(),
                domain_count: 0,
                last_updated_unix: 0,
                last_error: String::new(),
            })
            .collect();
        Self {
            enabled: AtomicBool::new(true),
            updating: AtomicBool::new(false),
            last_updated_unix: AtomicU64::new(0),
            data_dir,
            compiled: RwLock::new(Arc::new(initial)),
            list_statuses: RwLock::new(statuses),
            stats: Mutex::new(StatsStore::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    pub fn load_from_disk(&self, cfg: &CellularCurseConfig) {
        self.enabled.store(cfg.adblock.enabled, Ordering::Relaxed);
        let _ = fs::create_dir_all(&self.data_dir);
        self.load_persisted_stats();
        let allow = collect_allow_domains(cfg);
        let (compiled, statuses, latest) =
            load_lists_from_dir(&self.data_dir, &allow, &cfg.adblock.custom_blocklist);
        if let Ok(mut w) = self.compiled.write() {
            *w = Arc::new(compiled);
        }
        if let Ok(mut sw) = self.list_statuses.write() {
            *sw = statuses;
        }
        if latest > 0 {
            self.last_updated_unix.store(latest, Ordering::Relaxed);
        }
    }

    fn stats_path(&self) -> PathBuf {
        self.data_dir.join("stats.toml")
    }

    fn load_persisted_stats(&self) {
        let Ok(raw) = fs::read_to_string(self.stats_path()) else {
            return;
        };
        let Ok(saved) = toml::from_str::<PersistedStats>(&raw) else {
            return;
        };
        if let Ok(mut s) = self.stats.lock() {
            s.ads_blocked = saved.ads_blocked;
            s.trackers_blocked = saved.trackers_blocked;
            s.popups_threats_blocked = saved.popups_threats_blocked;
            s.per_device.clear();
            for d in saved.per_device.into_iter().take(MAX_DEVICE_BUCKETS) {
                s.per_device.insert(d.device.clone(), d);
            }
            s.dirty = false;
            s.last_saved_unix = now_unix_secs();
        }
    }

    pub fn flush_stats_to_disk(&self, force: bool) {
        let payload = {
            let Ok(mut s) = self.stats.lock() else {
                return;
            };
            let now = now_unix_secs();
            if !force && (!s.dirty || now.saturating_sub(s.last_saved_unix) < 30) {
                return;
            }
            s.dirty = false;
            s.last_saved_unix = now;
            PersistedStats {
                ads_blocked: s.ads_blocked,
                trackers_blocked: s.trackers_blocked,
                popups_threats_blocked: s.popups_threats_blocked,
                per_device: s.per_device.values().cloned().collect(),
            }
        };
        let _ = fs::create_dir_all(&self.data_dir);
        let path = self.stats_path();
        let tmp = self.data_dir.join("stats.toml.tmp");
        if let Ok(json) = toml::to_string(&payload) {
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, &path);
            }
        }
    }

    pub fn check_domain(&self, domain: &str) -> Option<AdBlockMatch> {
        if !self.enabled.load(Ordering::Relaxed) {
            return None;
        }
        let table = self.compiled.read().ok()?.clone();
        table.check(domain)
    }

    pub fn check_and_record(
        &self,
        domain: &str,
        device: &str,
        mac: Option<&str>,
    ) -> Option<AdBlockMatch> {
        let matched = self.check_domain(domain)?;
        self.record_hit(domain, device, mac, &matched);
        Some(matched)
    }

    pub fn record_hit(
        &self,
        domain: &str,
        device: &str,
        mac: Option<&str>,
        matched: &AdBlockMatch,
    ) {
        let now = now_unix_secs();
        let dev_key = if device.trim().is_empty() {
            "iPhone".to_string()
        } else {
            device.trim().to_string()
        };
        let mac_str = mac.unwrap_or("").trim().to_string();
        let clean_dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();

        if let Ok(mut s) = self.stats.lock() {
            match matched.category {
                AdBlockCategory::Ads => s.ads_blocked = s.ads_blocked.saturating_add(1),
                AdBlockCategory::Trackers => {
                    s.trackers_blocked = s.trackers_blocked.saturating_add(1)
                }
                AdBlockCategory::PopupsThreats => {
                    s.popups_threats_blocked = s.popups_threats_blocked.saturating_add(1)
                }
            }
            if s.per_device.len() >= MAX_DEVICE_BUCKETS && !s.per_device.contains_key(&dev_key) {
                // Evict lowest-count device bucket if cap reached
                if let Some(evict_k) = s
                    .per_device
                    .iter()
                    .min_by_key(|(_, v)| v.ads_blocked + v.trackers_blocked + v.popups_threats_blocked)
                    .map(|(k, _)| k.clone())
                {
                    s.per_device.remove(&evict_k);
                }
            }
            let entry = s
                .per_device
                .entry(dev_key.clone())
                .or_insert_with(|| AdBlockDeviceStats {
                    device: dev_key.clone(),
                    mac: mac_str.clone(),
                    ads_blocked: 0,
                    trackers_blocked: 0,
                    popups_threats_blocked: 0,
                });
            if entry.mac.is_empty() && !mac_str.is_empty() {
                entry.mac = mac_str.clone();
            }
            match matched.category {
                AdBlockCategory::Ads => entry.ads_blocked = entry.ads_blocked.saturating_add(1),
                AdBlockCategory::Trackers => {
                    entry.trackers_blocked = entry.trackers_blocked.saturating_add(1)
                }
                AdBlockCategory::PopupsThreats => {
                    entry.popups_threats_blocked = entry.popups_threats_blocked.saturating_add(1)
                }
            }
            if s.recent.len() >= MAX_RECENT_LOGS {
                s.recent.pop_front();
            }
            s.recent.push_back(AdBlockLogEntry {
                ts_unix: now,
                device: dev_key,
                mac: mac_str,
                domain: clean_dom,
                category: matched.category,
                list: matched.list_id.to_string(),
            });
            s.dirty = true;
        }
    }

    pub fn reset_stats(&self) {
        if let Ok(mut s) = self.stats.lock() {
            s.ads_blocked = 0;
            s.trackers_blocked = 0;
            s.popups_threats_blocked = 0;
            s.per_device.clear();
            s.recent.clear();
            s.dirty = true;
        }
        self.flush_stats_to_disk(true);
    }

    pub fn snapshot(&self, recent_limit: usize) -> AdBlockSnapshot {
        let (total_domains_loaded, estimated_memory_kb) = self
            .compiled
            .read()
            .map(|c| (c.len(), c.estimated_memory_bytes() / 1024))
            .unwrap_or((0, 0));
        let lists = self
            .list_statuses
            .read()
            .map(|l| l.clone())
            .unwrap_or_default();
        let (ads_blocked, trackers_blocked, popups_threats_blocked, mut per_device, recent) = self
            .stats
            .lock()
            .map(|s| {
                let devs: Vec<AdBlockDeviceStats> = s.per_device.values().cloned().collect();
                let rec: Vec<AdBlockLogEntry> = s
                    .recent
                    .iter()
                    .rev()
                    .take(recent_limit.min(MAX_RECENT_LOGS))
                    .cloned()
                    .collect();
                (s.ads_blocked, s.trackers_blocked, s.popups_threats_blocked, devs, rec)
            })
            .unwrap_or_default();
        per_device.sort_by(|a, b| {
            (b.ads_blocked + b.trackers_blocked + b.popups_threats_blocked)
                .cmp(&(a.ads_blocked + a.trackers_blocked + a.popups_threats_blocked))
                .then_with(|| a.device.cmp(&b.device))
        });

        AdBlockSnapshot {
            enabled: self.enabled.load(Ordering::Relaxed),
            ads_blocked,
            trackers_blocked,
            popups_threats_blocked,
            total_blocked: ads_blocked
                .saturating_add(trackers_blocked)
                .saturating_add(popups_threats_blocked),
            total_domains_loaded,
            estimated_memory_kb,
            last_updated_unix: self.last_updated_unix.load(Ordering::Relaxed),
            updating: self.updating.load(Ordering::Relaxed),
            per_device,
            lists,
            recent,
        }
    }

    /// Downloads updated lists over encrypted HTTPS (resolved via the tool's own DoT/DoH)
    /// using ETag / If-Modified-Since, keeps last good copy on disk, and atomically swaps
    /// the compiled in-memory table.
    pub async fn update_lists(
        &self,
        cfg: &CellularCurseConfig,
        force: bool,
    ) -> Result<usize, String> {
        if self.updating.swap(true, Ordering::SeqCst) {
            return Err("update already in progress".to_string());
        }
        let _guard = UpdatingReset(&self.updating);
        let _ = fs::create_dir_all(&self.data_dir);

        let now = now_unix_secs();
        let max_age_secs = cfg.adblock.auto_update_hours.max(1) * 3600;
        let mut updated_any = false;
        let mut per_list_errors: HashMap<String, String> = HashMap::new();

        for def in BUILTIN_LISTS {
            let file_path = self.data_dir.join(format!("{}.txt", def.id));
            let mut meta = read_list_meta(&self.data_dir, def.id);
            let file_exists = file_path.exists()
                && fs::metadata(&file_path)
                    .map(|m| m.len() > 64)
                    .unwrap_or(false);
            if !force && file_exists && now.saturating_sub(meta.updated_unix) < max_age_secs {
                continue;
            }
            let tmp_dest = self.data_dir.join(format!("{}.txt.tmp", def.id));
            let mut fetch_res = fetch_list_https(
                def.url,
                &cfg.dns,
                if file_exists { Some(meta.etag.as_str()) } else { None },
                if file_exists { Some(meta.last_modified.as_str()) } else { None },
                &tmp_dest,
            )
            .await;
            if fetch_res.is_err() {
                let _ = fs::remove_file(&tmp_dest);
                tokio::time::sleep(Duration::from_millis(350)).await;
                fetch_res = fetch_list_https(
                    def.url,
                    &cfg.dns,
                    if file_exists { Some(meta.etag.as_str()) } else { None },
                    if file_exists { Some(meta.last_modified.as_str()) } else { None },
                    &tmp_dest,
                )
                .await;
            }
            match fetch_res
            {
                Ok(FetchOutcome::NotModified) => {
                    meta.updated_unix = now;
                    write_list_meta(&self.data_dir, def.id, &meta);
                }
                Ok(FetchOutcome::Downloaded {
                    etag,
                    last_modified,
                }) => {
                    let tmp = self.data_dir.join(format!("{}.txt.tmp", def.id));
                    if fs::rename(&tmp, &file_path).is_ok() {
                        meta.etag = etag;
                        meta.last_modified = last_modified;
                        meta.updated_unix = now;
                        write_list_meta(&self.data_dir, def.id, &meta);
                        updated_any = true;
                    } else {
                        let _ = fs::remove_file(&tmp);
                        per_list_errors.insert(def.id.to_string(), "atomic rename failed".to_string());
                    }
                }
                Err(e) => {
                    let _ = fs::remove_file(self.data_dir.join(format!("{}.txt.tmp", def.id)));
                    per_list_errors.insert(def.id.to_string(), e);
                }
            }
        }

        // Rebuild compiled table if any list updated or if we were still on the small fallback
        let allow = collect_allow_domains(cfg);
        let (compiled, mut statuses, latest) =
            load_lists_from_dir(&self.data_dir, &allow, &cfg.adblock.custom_blocklist);
        for st in &mut statuses {
            if let Some(err) = per_list_errors.get(&st.id) {
                st.last_error = err.clone();
            }
        }
        let total = compiled.len();
        if let Ok(mut w) = self.compiled.write() {
            *w = Arc::new(compiled);
        }
        if let Ok(mut sw) = self.list_statuses.write() {
            *sw = statuses;
        }
        if latest > 0 || updated_any {
            self.last_updated_unix
                .store(latest.max(now), Ordering::Relaxed);
        }
        Ok(total)
    }
}

struct UpdatingReset<'a>(&'a AtomicBool);
impl Drop for UpdatingReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

enum FetchOutcome {
    NotModified,
    Downloaded { etag: String, last_modified: String },
}

fn parse_https_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.trim().strip_prefix("https://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (host_port.to_string(), 443),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path.to_string()))
}

fn build_list_http_request(
    host: &str,
    path: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> String {
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CellularCurse/2.7\r\nAccept: text/plain, */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    if let Some(et) = etag.filter(|s| !s.is_empty()) {
        req.push_str(&format!("If-None-Match: {et}\r\n"));
    }
    if let Some(lm) = last_modified.filter(|s| !s.is_empty()) {
        req.push_str(&format!("If-Modified-Since: {lm}\r\n"));
    }
    req.push_str("\r\n");
    req
}

#[cfg(feature = "encrypted-dns")]
async fn fetch_list_https(
    url: &str,
    dns_cfg: &DnsConfig,
    etag: Option<&str>,
    last_modified: Option<&str>,
    dest_tmp: &Path,
) -> Result<FetchOutcome, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut current_url = url.to_string();
    for _redirect in 0..4 {
        let (host, port, path) =
            parse_https_url(&current_url).ok_or_else(|| format!("invalid https url: {current_url}"))?;

        // Resolve via the tool's own encrypted Smart DNS (DoT/DoH) first, fallback to OS lookup
        let mut ips = crate::dns::resolve_host_direct(&host, dns_cfg, true).await;
        if ips.is_empty() {
            if let Ok(Ok(iter)) = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            {
                ips = iter.map(|sa| sa.ip()).collect();
            }
        }
        if ips.is_empty() {
            return Err(format!("dns resolution failed for {host}"));
        }

        // Connect TCP bound to detected uplink interface so we bypass utun loop
        let uplink = crate::darwin::cached_uplink_iface();
        let mut connected = None;
        for ip in ips.iter().take(4) {
            let sa = std::net::SocketAddr::new(*ip, port);
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            let stream_opt = if !uplink.is_empty() && uplink != "lo0" {
                match ip {
                    std::net::IpAddr::V4(v4) => {
                        crate::darwin::tcp_connect_bound_v4(*v4, port, &uplink, 5000)
                            .ok()
                            .and_then(|fd| {
                                use std::os::unix::io::FromRawFd;
                                let std_s = unsafe { std::net::TcpStream::from_raw_fd(fd) };
                                let _ = std_s.set_nonblocking(true);
                                tokio::net::TcpStream::from_std(std_s).ok()
                            })
                    }
                    std::net::IpAddr::V6(_) => {
                        tokio::time::timeout(Duration::from_secs(6), tokio::net::TcpStream::connect(sa))
                            .await
                            .ok()
                            .and_then(Result::ok)
                    }
                }
            } else {
                tokio::time::timeout(Duration::from_secs(6), tokio::net::TcpStream::connect(sa))
                    .await
                    .ok()
                    .and_then(Result::ok)
            };
            #[cfg(not(any(target_os = "ios", target_os = "macos")))]
            let stream_opt = {
                let _ = &uplink;
                tokio::time::timeout(Duration::from_secs(6), tokio::net::TcpStream::connect(sa))
                    .await
                    .ok()
                    .and_then(Result::ok)
            };
            if let Some(s) = stream_opt {
                connected = Some(s);
                break;
            }
        }
        let tcp = connected.ok_or_else(|| format!("tcp connect failed for {host}:{port}"))?;

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(
            Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls versions failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid sni: {host}"))?;

        let mut tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(server_name, tcp))
            .await
            .map_err(|_| "tls handshake timeout".to_string())?
            .map_err(|e| format!("tls handshake failed: {e}"))?;

        let req = build_list_http_request(&host, &path, etag, last_modified);

        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("http write failed: {e}"))?;
        tls.flush()
            .await
            .map_err(|e| format!("http flush failed: {e}"))?;

        // Read HTTP headers
        let mut hdr_buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        let hdr_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(15), tls.read(&mut chunk))
                .await
                .map_err(|_| "http header timeout".to_string())?
                .map_err(|e| format!("http read failed: {e}"))?;
            if n == 0 {
                return Err("eof before http headers".to_string());
            }
            hdr_buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if hdr_buf.len() > 32768 {
                return Err("http headers too large".to_string());
            }
        };

        let hdr_text = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
        let mut lines = hdr_text.lines();
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let mut resp_etag = String::new();
        let mut resp_lm = String::new();
        let mut location = String::new();
        let mut is_chunked = false;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim();
                match kl.as_str() {
                    "etag" => resp_etag = vv.to_string(),
                    "last-modified" => resp_lm = vv.to_string(),
                    "location" => location = vv.to_string(),
                    "transfer-encoding" if vv.to_ascii_lowercase().contains("chunked") => {
                        is_chunked = true;
                    }
                    _ => {}
                }
            }
        }

        if status_code == 304 {
            return Ok(FetchOutcome::NotModified);
        }
        if matches!(status_code, 301 | 302 | 307 | 308) && !location.is_empty() {
            if location.starts_with("https://") {
                current_url = location;
                continue;
            } else if location.starts_with('/') {
                current_url = format!("https://{host}{location}");
                continue;
            }
        }
        if status_code != 200 {
            return Err(format!("http status {status_code}"));
        }

        // Stream body to temp file (cap at 24 MB per list to protect storage/RAM)
        const MAX_LIST_BYTES: usize = 24 * 1024 * 1024;
        let mut out = File::create(dest_tmp).map_err(|e| format!("create tmp failed: {e}"))?;
        let initial_body = &hdr_buf[hdr_end + 4..];

        if !is_chunked {
            let mut total = initial_body.len();
            out.write_all(initial_body)
                .map_err(|e| format!("write failed: {e}"))?;
            loop {
                let n = tokio::time::timeout(Duration::from_secs(20), tls.read(&mut chunk))
                    .await
                    .map_err(|_| "http body timeout".to_string())?
                    .map_err(|e| format!("http body read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                total += n;
                if total > MAX_LIST_BYTES {
                    return Err("list exceeds 24MB limit".to_string());
                }
                out.write_all(&chunk[..n])
                    .map_err(|e| format!("write failed: {e}"))?;
            }
        } else {
            let mut pending = initial_body.to_vec();
            let mut total = 0usize;
            loop {
                // Find chunk size line
                let line_end = loop {
                    if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    let n = tokio::time::timeout(Duration::from_secs(20), tls.read(&mut chunk))
                        .await
                        .map_err(|_| "chunked timeout".to_string())?
                        .map_err(|e| format!("chunked read failed: {e}"))?;
                    if n == 0 {
                        return Err("truncated chunked body".to_string());
                    }
                    pending.extend_from_slice(&chunk[..n]);
                };
                let size_str = String::from_utf8_lossy(&pending[..line_end]);
                let hex = size_str.split(';').next().unwrap_or("").trim();
                let chunk_len = usize::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid chunk size: {hex}"))?;
                pending.drain(..line_end + 2);
                if chunk_len == 0 {
                    break;
                }
                total += chunk_len;
                if total > MAX_LIST_BYTES {
                    return Err("chunked list exceeds 24MB limit".to_string());
                }
                while pending.len() < chunk_len + 2 {
                    let n = tokio::time::timeout(Duration::from_secs(20), tls.read(&mut chunk))
                        .await
                        .map_err(|_| "chunk data timeout".to_string())?
                        .map_err(|e| format!("chunk data read failed: {e}"))?;
                    if n == 0 {
                        return Err("truncated chunk data".to_string());
                    }
                    pending.extend_from_slice(&chunk[..n]);
                }
                out.write_all(&pending[..chunk_len])
                    .map_err(|e| format!("write chunk failed: {e}"))?;
                pending.drain(..chunk_len + 2);
            }
        }

        let _ = out.sync_all();
        return Ok(FetchOutcome::Downloaded {
            etag: resp_etag,
            last_modified: resp_lm,
        });
    }
    Err("too many redirects".to_string())
}

#[cfg(not(feature = "encrypted-dns"))]
async fn fetch_list_https(
    _url: &str,
    _dns_cfg: &DnsConfig,
    _etag: Option<&str>,
    _last_modified: Option<&str>,
    _dest_tmp: &Path,
) -> Result<FetchOutcome, String> {
    Err("encrypted-dns feature disabled".to_string())
}

// =========================================================================
// Global Singleton Accessors (used by utun.rs, dns.rs, and daemon main.rs)
// =========================================================================

static GLOBAL_ADBLOCK: OnceLock<Arc<AdBlockEngine>> = OnceLock::new();

pub fn global_adblock() -> &'static Arc<AdBlockEngine> {
    GLOBAL_ADBLOCK.get_or_init(|| Arc::new(AdBlockEngine::new(default_adblock_dir())))
}

pub fn init_global_adblock(cfg: &CellularCurseConfig) {
    global_adblock().load_from_disk(cfg);
}

pub fn sync_global_adblock_config(cfg: &CellularCurseConfig) {
    global_adblock().load_from_disk(cfg);
}

pub fn check_and_record_global(
    domain: &str,
    device: &str,
    mac: Option<&str>,
) -> Option<AdBlockMatch> {
    global_adblock().check_and_record(domain, device, mac)
}

pub fn check_domain_global(domain: &str) -> Option<AdBlockMatch> {
    global_adblock().check_domain(domain)
}

pub fn snapshot_global(recent_limit: usize) -> AdBlockSnapshot {
    global_adblock().snapshot(recent_limit)
}

pub fn reset_stats_global() {
    global_adblock().reset_stats();
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Spawns the periodic background list auto-updater + stats flusher.
pub fn spawn_background_tasks(cfg_arc: Arc<tokio::sync::RwLock<CellularCurseConfig>>) {
    // 1. Periodic stats persistence (every 30s if dirty)
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            global_adblock().flush_stats_to_disk(false);
        }
    });

    // 2. Initial sync (after 8s so tunnel/DNS are up) + periodic auto-update every 24h
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        loop {
            let cfg_snap = cfg_arc.read().await.clone();
            if cfg_snap.adblock.enabled {
                match global_adblock().update_lists(&cfg_snap, false).await {
                    Ok(total) => {
                        println!(
                            "[cellular-curse] adblock lists synced: {} deduped domains ({} KB)",
                            total,
                            global_adblock().snapshot(0).estimated_memory_kb
                        );
                    }
                    Err(e) => {
                        eprintln!("[cellular-curse] adblock sync skipped/error: {e}");
                    }
                }
            }
            let hours = cfg_snap.adblock.auto_update_hours.clamp(1, 168);
            tokio::time::sleep(Duration::from_secs(hours * 3600)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_blocklist_line_supports_all_formats() {
        assert_eq!(parse_blocklist_line("ads.example.com"), Some("ads.example.com"));
        assert_eq!(parse_blocklist_line("*.tracker.example.org"), Some("tracker.example.org"));
        assert_eq!(parse_blocklist_line(".sub.ads.net"), Some("sub.ads.net"));
        assert_eq!(parse_blocklist_line("||doubleclick.net^"), Some("doubleclick.net"));
        assert_eq!(parse_blocklist_line("||pagead2.googlesyndication.com^$important"), Some("pagead2.googlesyndication.com"));
        assert_eq!(parse_blocklist_line("0.0.0.0 metrics.example.com # inline"), Some("metrics.example.com"));
        assert_eq!(parse_blocklist_line("127.0.0.1 telemetry.test.io"), Some("telemetry.test.io"));
        assert_eq!(parse_blocklist_line("# comment"), None);
        assert_eq!(parse_blocklist_line("! adblock comment"), None);
        assert_eq!(parse_blocklist_line("@@||allowed.example.com^"), None);
        assert_eq!(parse_blocklist_line("||example.com/path^"), None);
        assert_eq!(parse_blocklist_line("0.0.0.0 localhost"), None);
        assert_eq!(parse_blocklist_line("192.168.1.1"), None);
        assert_eq!(parse_blocklist_line("singlelabel"), None);
    }

    #[test]
    fn subdomain_matching_and_allowlist_precedence() {
        let entries = vec![
            (hash_domain("doubleclick.net"), pack_meta(AdBlockCategory::Ads, 0)),
            (hash_domain("google-analytics.com"), pack_meta(AdBlockCategory::Trackers, 3)),
            (hash_domain("googlevideo.com"), pack_meta(AdBlockCategory::Ads, 0)), // must be overridden by builtin allowlist!
            (hash_domain("custom-ok.example.com"), pack_meta(AdBlockCategory::Ads, 0)),
        ];
        let compiled = CompiledBlocklist::build_from_pairs(
            entries,
            &["custom-ok.example.com".to_string()],
            &["my-custom-ad.example.net".to_string()],
        );

        // Exact + subdomain match for Ads
        let m1 = compiled.check("doubleclick.net").expect("exact ad match");
        assert_eq!(m1.category, AdBlockCategory::Ads);
        let m2 = compiled.check("ad.g.doubleclick.net.").expect("subdomain ad match");
        assert_eq!(m2.category, AdBlockCategory::Ads);

        // Subdomain match for Trackers
        let m3 = compiled.check("ssl.google-analytics.com").expect("tracker match");
        assert_eq!(m3.category, AdBlockCategory::Trackers);

        // Built-in allowlist beats blocklist (YouTube/Twitch playback & Apple push never blocked)
        assert!(compiled.check("r1---sn-abc.googlevideo.com").is_none());
        assert!(compiled.check("usher.ttvnw.net").is_none());
        assert!(compiled.check("push.apple.com").is_none());

        // User custom allowlist beats blocklist
        assert!(compiled.check("sub.custom-ok.example.com").is_none());

        // User custom blocklist blocks domain + subdomains
        let mc = compiled.check("cdn.my-custom-ad.example.net").expect("custom block match");
        assert_eq!(mc.list_id, "custom");

        // Censored-but-not-ad domains are NOT blocked
        assert!(compiled.check("pornhub.com").is_none());
        assert!(compiled.check("www.pornhub.com").is_none());
        assert!(compiled.check("phncdn.com").is_none());
    }

    #[test]
    fn category_dedup_prefers_trackers_and_counts_per_device() {
        let dir = std::env::temp_dir().join(format!("cc_adblock_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let engine = AdBlockEngine::new(dir.clone());

        // Fallback snapshot is loaded on init and enabled by default
        assert!(engine.is_enabled());
        let hit_ad = engine
            .check_and_record("googleads.g.doubleclick.net", "iPhone", None)
            .expect("ad blocked");
        assert_eq!(hit_ad.category, AdBlockCategory::Ads);

        let hit_trk = engine
            .check_and_record("ssl.google-analytics.com", "172.20.10.7", Some("aa:bb:cc:dd:ee:ff"))
            .expect("tracker blocked");
        assert_eq!(hit_trk.category, AdBlockCategory::Trackers);

        let snap = engine.snapshot(50);
        assert_eq!(snap.ads_blocked, 1);
        assert_eq!(snap.trackers_blocked, 1);
        assert_eq!(snap.total_blocked, 2);
        assert_eq!(snap.per_device.len(), 2);
        assert_eq!(snap.recent.len(), 2);
        assert_eq!(snap.recent[0].domain, "ssl.google-analytics.com");
        assert_eq!(snap.recent[0].mac, "aa:bb:cc:dd:ee:ff");

        // Toggle OFF disables blocking immediately
        engine.set_enabled(false);
        assert!(engine.check_domain("googleads.g.doubleclick.net").is_none());

        // Reset clears counters & recent log
        engine.reset_stats();
        let snap2 = engine.snapshot(50);
        assert_eq!(snap2.total_blocked, 0);
        assert!(snap2.recent.is_empty());
        assert!(snap2.per_device.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fallback_snapshot_never_blocks_youtube_twitch_apple_or_censored() {
        let dir = std::env::temp_dir().join(format!("cc_adblock_safe_{}", std::process::id()));
        let engine = AdBlockEngine::new(dir);
        for safe in [
            "googlevideo.com",
            "r3---sn-4g5e6nzz.googlevideo.com",
            "www.youtube.com",
            "m.youtube.com",
            "twitch.tv",
            "usher.ttvnw.net",
            "static-cdn.jtvnw.net",
            "push.apple.com",
            "captive.apple.com",
            "dns.adguard-dns.com",
            "pornhub.com",
            "www.pornhub.com",
            "ei.phncdn.com",
        ] {
            assert!(
                engine.check_domain(safe).is_none(),
                "critical/non-ad domain must NOT be blocked: {safe}"
            );
        }
    }

    #[test]
    fn adblock_http_request_headers_have_no_leading_whitespace() {
        let req = build_list_http_request(
            "raw.githubusercontent.com",
            "/hagezi/dns-blocklists/main/domains/pro.txt",
            Some("\"abc\""),
            Some("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert!(req.ends_with("\r\n\r\n"));
        for line in req.split("\r\n").filter(|l| !l.is_empty()) {
            assert!(!line.starts_with(' ') && !line.starts_with('\t'), "invalid leading whitespace in HTTP header: {line:?}");
        }
        assert!(req.contains("\r\nHost: raw.githubusercontent.com\r\n"));
    }
}
