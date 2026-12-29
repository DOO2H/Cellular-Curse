use crate::darwin;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedProbeResult {
    pub label: String,
    pub host: String,
    pub ok: bool,
    pub connect_ms: f64,
    pub throughput_mbps: f64,
    pub bytes_received: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedTestReport {
    pub radio_warmup_streams: usize,
    pub radio_warmup_ms: f64,
    pub loopback_engine_mbps: f64,
    pub probes: Vec<SpeedProbeResult>,
    pub throttle_hint_ar: String,
}

struct ProbeDiagnostics {
    result: SpeedProbeResult,
    window_mbps: Vec<f64>,
    rttvar_ms: u32,
    tx_retransmit: u32,
    injected_headers: Vec<String>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn parse_http_status_code(header_bytes: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(header_bytes).ok()?;
    let first_line = text.lines().next()?;
    let code_str = first_line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

fn detect_middlebox_headers(header_bytes: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(header_bytes) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for line in text.lines().skip(1) {
        if let Some((k, _)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(kl.as_str(), "x-uidh" | "x-proxy-id" | "x-imforwards" | "warning") {
                found.push(kl);
            }
        }
    }
    found
}

/// Two-sample Kolmogorov-Smirnov statistic + normalized CDF area difference (0.0..=1.0).
pub fn ks_and_area_diff(a: &[f64], b: &[f64]) -> (f64, f64) {
    if a.is_empty() || b.is_empty() {
        return (0.0, 0.0);
    }
    let mut sa: Vec<f64> = a.iter().copied().filter(|v| v.is_finite()).collect();
    let mut sb: Vec<f64> = b.iter().copied().filter(|v| v.is_finite()).collect();
    if sa.is_empty() || sb.is_empty() {
        return (0.0, 0.0);
    }
    sa.sort_by(|x, y| x.total_cmp(y));
    sb.sort_by(|x, y| x.total_cmp(y));

    let mut all = Vec::with_capacity(sa.len() + sb.len());
    all.extend_from_slice(&sa);
    all.extend_from_slice(&sb);
    all.sort_by(|x, y| x.total_cmp(y));
    all.dedup_by(|x, y| (*x - *y).abs() < 1e-9);

    let min_v = all[0];
    let max_v = *all.last().unwrap_or(&min_v);
    let span = (max_v - min_v).max(1e-6);

    let mut max_d = 0.0f64;
    let mut area = 0.0f64;
    let mut ia = 0usize;
    let mut ib = 0usize;
    let na = sa.len() as f64;
    let nb = sb.len() as f64;

    for idx in 0..all.len() {
        let x = all[idx];
        while ia < sa.len() && sa[ia] <= x {
            ia += 1;
        }
        while ib < sb.len() && sb[ib] <= x {
            ib += 1;
        }
        let fa = ia as f64 / na;
        let fb = ib as f64 / nb;
        let diff = (fa - fb).abs();
        if diff > max_d {
            max_d = diff;
        }
        if idx + 1 < all.len() {
            let dx = (all[idx + 1] - x).max(0.0);
            area += diff * dx;
        }
    }
    (max_d, (area / span).clamp(0.0, 1.0))
}

pub async fn run_loopback_benchmark(total_bytes: usize) -> f64 {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        return 0.0;
    };
    let Ok(addr) = listener.local_addr() else {
        return 0.0;
    };

    let server = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut sent = 0usize;
            while sent < total_bytes {
                let to_send = (total_bytes - sent).min(chunk.len());
                if s.write_all(&chunk[..to_send]).await.is_err() {
                    break;
                }
                sent += to_send;
            }
        }
    });

    let start = Instant::now();
    let mut recvd = 0usize;
    if let Ok(mut client) = TcpStream::connect(addr).await {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => recvd += n,
            }
        }
    }
    let _ = server.await;
    let secs = start.elapsed().as_secs_f64().max(0.0001);
    (recvd as f64 * 8.0) / (secs * 1_000_000.0)
}

async fn probe_http_endpoint_diag(
    label: &str,
    host: &str,
    path: &str,
    max_bytes: usize,
) -> ProbeDiagnostics {
    let t0 = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, 80))).await;
    let mut stream = match conn {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return ProbeDiagnostics {
                result: SpeedProbeResult {
                    label: label.to_string(),
                    host: host.to_string(),
                    ok: false,
                    connect_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    throughput_mbps: 0.0,
                    bytes_received: 0,
                    error: Some(e.to_string()),
                },
                window_mbps: Vec::new(),
                rttvar_ms: 0,
                tx_retransmit: 0,
                injected_headers: Vec::new(),
            };
        }
        Err(_) => {
            return ProbeDiagnostics {
                result: SpeedProbeResult {
                    label: label.to_string(),
                    host: host.to_string(),
                    ok: false,
                    connect_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    throughput_mbps: 0.0,
                    bytes_received: 0,
                    error: Some("انتهت مهلة الاتصال".to_string()),
                },
                window_mbps: Vec::new(),
                rttvar_ms: 0,
                tx_retransmit: 0,
                injected_headers: Vec::new(),
            };
        }
    };
    let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CellularCurse/2.6\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(req.as_bytes()).await {
        return ProbeDiagnostics {
            result: SpeedProbeResult {
                label: label.to_string(),
                host: host.to_string(),
                ok: false,
                connect_ms,
                throughput_mbps: 0.0,
                bytes_received: 0,
                error: Some(e.to_string()),
            },
            window_mbps: Vec::new(),
            rttvar_ms: 0,
            tx_retransmit: 0,
            injected_headers: Vec::new(),
        };
    }

    let dl_start = Instant::now();
    let mut win_start = dl_start;
    let mut win_bytes = 0usize;
    let mut window_mbps = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    let mut header_acc = Vec::with_capacity(2048);
    let mut headers_done = false;
    let mut status_code: Option<u16> = None;
    let mut injected_headers = Vec::new();
    let mut body_bytes = 0usize;

    let deadline = Instant::now() + Duration::from_secs(6);
    while body_bytes < max_bytes && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let added;
                if !headers_done {
                    header_acc.extend_from_slice(&buf[..n]);
                    if let Some(hdr_end) = find_header_end(&header_acc) {
                        status_code = parse_http_status_code(&header_acc[..hdr_end]);
                        injected_headers = detect_middlebox_headers(&header_acc[..hdr_end]);
                        headers_done = true;
                        added = header_acc.len().saturating_sub(hdr_end);
                        header_acc.clear();
                    } else if header_acc.len() > 16 * 1024 {
                        break;
                    } else {
                        added = 0;
                    }
                } else {
                    added = n;
                }
                body_bytes += added;
                win_bytes += added;
                let w_elapsed = win_start.elapsed();
                if w_elapsed >= Duration::from_millis(100) && win_bytes > 0 {
                    window_mbps
                        .push((win_bytes as f64 * 8.0) / (w_elapsed.as_secs_f64() * 1_000_000.0));
                    win_start = Instant::now();
                    win_bytes = 0;
                }
            }
            _ => break,
        }
    }
    if win_bytes > 0 {
        let w_secs = win_start.elapsed().as_secs_f64().max(0.01);
        window_mbps.push((win_bytes as f64 * 8.0) / (w_secs * 1_000_000.0));
    }

    #[cfg(unix)]
    let metrics = darwin::get_tcp_metrics(stream.as_raw_fd());
    #[cfg(not(unix))]
    let metrics = darwin::TcpMetrics::default();

    let http_ok = status_code.map(|c| (200..=399).contains(&c)).unwrap_or(false);
    if !headers_done || !http_ok {
        let err_msg = match status_code {
            Some(code) => format!("استجابة HTTP غير صالحة ({code})"),
            None => "لم تصل ترويسة HTTP صالحة".to_string(),
        };
        return ProbeDiagnostics {
            result: SpeedProbeResult {
                label: label.to_string(),
                host: host.to_string(),
                ok: false,
                connect_ms,
                throughput_mbps: 0.0,
                bytes_received: body_bytes,
                error: Some(err_msg),
            },
            window_mbps,
            rttvar_ms: metrics.rttvar_ms,
            tx_retransmit: metrics.tx_retransmit,
            injected_headers,
        };
    }

    let secs = dl_start.elapsed().as_secs_f64().max(0.001);
    let mbps = (body_bytes as f64 * 8.0) / (secs * 1_000_000.0);

    ProbeDiagnostics {
        result: SpeedProbeResult {
            label: label.to_string(),
            host: host.to_string(),
            ok: body_bytes > 0,
            connect_ms,
            throughput_mbps: mbps,
            bytes_received: body_bytes,
            error: if body_bytes == 0 {
                Some("لم تُستلم بيانات في جسم الاستجابة".to_string())
            } else {
                None
            },
        },
        window_mbps,
        rttvar_ms: metrics.rttvar_ms,
        tx_retransmit: metrics.tx_retransmit,
        injected_headers,
    }
}

pub async fn run_speed_trigger(parallel_streams: usize) -> SpeedTestReport {
    let streams = parallel_streams.clamp(1, 8);
    let warm_t0 = Instant::now();
    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        handles.push(tokio::spawn(async {
            probe_http_endpoint_diag(
                "Cloudflare Warmup",
                "speed.cloudflare.com",
                "/__down?bytes=500000",
                500_000,
            )
            .await
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let radio_warmup_ms = warm_t0.elapsed().as_secs_f64() * 1000.0;

    let loopback_engine_mbps = run_loopback_benchmark(8 * 1024 * 1024).await;

    let d_cf = probe_http_endpoint_diag(
        "قياس CDN عالمي (Cloudflare)",
        "speed.cloudflare.com",
        "/__down?bytes=3000000",
        3_000_000,
    )
    .await;
    let d_cdn = probe_http_endpoint_diag(
        "قياس مسار فيديو/ملفات (OVH/Cache)",
        "proof.ovh.net",
        "/files/1Mb.dat",
        1_048_576,
    )
    .await;

    let mut notes = Vec::new();
    if d_cf.result.ok && d_cdn.result.ok {
        let (ks, area) = ks_and_area_diff(&d_cf.window_mbps, &d_cdn.window_mbps);
        let ratio = if d_cdn.result.throughput_mbps > 0.01 {
            d_cf.result.throughput_mbps / d_cdn.result.throughput_mbps
        } else {
            1.0
        };
        if (ks >= 0.45 && area >= 0.25) || ratio > 2.2 {
            notes.push(format!(
                "رُصد تباين إحصائي بين المسارين (KS={ks:.2}، Area={area:.2}) — مؤشر محتمل لتقييد انتقائي؛ يُنصح بتفعيل وضع Stealth Anti-DPI."
            ));
        } else {
            notes.push(format!(
                "تم تنشيط الراديو بنجاح والسرعات متوازنة (KS={ks:.2}، Area={area:.2})."
            ));
        }
        if d_cdn.result.throughput_mbps > 0.5
            && d_cdn.result.throughput_mbps <= 2.4
            && d_cdn.rttvar_ms > 0
            && d_cdn.rttvar_ms <= 25
        {
            notes.push(format!(
                "مؤشر Policer/Token-Bucket محتمل (سقف ~{:.1} Mbps مع تذبذب منخفض {}ms).",
                d_cdn.result.throughput_mbps, d_cdn.rttvar_ms
            ));
        }
        if d_cf.tx_retransmit > 0 || d_cdn.tx_retransmit > 0 {
            notes.push(format!(
                "إعادة إرسال TCP صادرة: {} بايت.",
                d_cf.tx_retransmit.saturating_add(d_cdn.tx_retransmit)
            ));
        }
    } else {
        notes.push(
            "تم تنشيط الراديو، لكن أحد خوادم القياس لم يستجب — تحقق من الاتصال أو قواعد الحظر."
                .to_string(),
        );
    }

    let mut injected = d_cf.injected_headers;
    injected.extend(d_cdn.injected_headers);
    if !injected.is_empty() {
        notes.push(format!(
            "تنبيه: رُصدت ترويسات وسيط/حقن في استجابة HTTP ({}).",
            injected.join(", ")
        ));
    }

    SpeedTestReport {
        radio_warmup_streams: streams,
        radio_warmup_ms,
        loopback_engine_mbps,
        probes: vec![d_cf.result, d_cdn.result],
        throttle_hint_ar: notes.join(" "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ks_area_detects_clear_differentiation() {
        let fast = [20.0, 22.0, 21.5, 23.0, 19.8];
        let capped = [1.4, 1.5, 1.55, 1.48, 1.52];
        let (ks, area) = ks_and_area_diff(&fast, &capped);
        assert!(ks > 0.9);
        assert!(area > 0.8);

        let (ks_same, area_same) = ks_and_area_diff(&fast, &fast);
        assert!(ks_same < 1e-6);
        assert!(area_same < 1e-6);
    }

    #[test]
    fn middlebox_header_detector_flags_supercookie() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-UIDH: abc123\r\n\r\n";
        let hits = detect_middlebox_headers(raw);
        assert_eq!(hits, vec!["x-uidh".to_string()]);
    }
}
