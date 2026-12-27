use cellular_curse_core::config::{default_config_path, CellularCurseConfig};
use cellular_curse_core::darwin;
use cellular_curse_core::pf;
use cellular_curse_core::speedtest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn api_call(method: &str, path: &str, body: &str) -> Result<String, String> {
    let mut s = TcpStream::connect("127.0.0.1:8899")
        .await
        .map_err(|e| format!("تعذر الاتصال بـ cellular-curse-daemon على 127.0.0.1:8899: {e}"))?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8899\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&resp).to_string();
    Ok(text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or(text))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");

    match cmd {
        "--reset" | "reset" => {
            let msg = pf::flush_pf_anchor();
            let _ = darwin::keep_awake_set(false);
            let mut def = CellularCurseConfig::default();
            def.safe_standby = true;
            let caps = darwin::probe_capabilities();
            if !caps.detected_uplink.is_empty() && caps.detected_uplink != "lo0" {
                let _ = darwin::set_iface_ipv6_disabled(&caps.detected_uplink, false);
            }
            let _ = darwin::set_iface_ipv6_disabled(&def.proxy.hotspot_interface, false);
            let _ = darwin::sc_apply_system_proxy(
                false,
                "127.0.0.1",
                def.proxy.http_proxy_port,
                def.proxy.socks5_port,
                None,
                None,
            );
            let cfg_path = default_config_path();
            let _ = def.save(cfg_path.as_path());
            let _ = api_call("POST", "/api/reset", "{}").await;
            println!("[Cellular Curse Emergency Reset] {msg}");
        }
        "status" => match api_call("GET", "/api/status", "").await {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("{e}"),
        },
        "ipv6-status" => match api_call("GET", "/api/ipv6/status", "").await {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("{e}"),
        },
        "preset" => {
            let name = args.get(1).map(|s| s.as_str()).unwrap_or("balanced");
            let body = serde_json::json!({ "preset": name }).to_string();
            match api_call("POST", "/api/preset", &body).await {
                Ok(json) => println!("{json}"),
                Err(e) => eprintln!("{e}"),
            }
        }
        "flush-dns" => match api_call("POST", "/api/dns/flush", "{}").await {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("{e}"),
        },
        "links" => {
            let cfg = CellularCurseConfig::load_or_default(default_config_path().as_path());
            let gw = darwin::interface_ipv4_addr(&cfg.proxy.hotspot_interface)
                .unwrap_or_else(|| "172.20.10.1".to_string());
            println!("=== Cellular Curse Quick Endpoints ===");
            println!("Dashboard (Local): http://127.0.0.1:{}", cfg.ui.api_port);
            println!("Dashboard (LAN)  : http://{gw}:{}", cfg.ui.api_port);
            println!("PAC Auto-Config  : http://127.0.0.1:{}/pac", cfg.ui.api_port);
            println!("HTTP Proxy       : 127.0.0.1:{}", cfg.proxy.http_proxy_port);
            println!("SOCKS5 (TCP/UDP) : 127.0.0.1:{}", cfg.proxy.socks5_port);
            println!("Smart DNS        : 127.0.0.1:{}", cfg.dns.listen_port);
        }
        "confirm" => match api_call("POST", "/api/confirm", "{}").await {
            Ok(json) => println!("{json}"),
            Err(e) => eprintln!("{e}"),
        },
        "bypass" => {
            let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(60);
            let body = format!("{{\"seconds\":{secs}}}");
            match api_call("POST", "/api/bypass", &body).await {
                Ok(json) => println!("{json}"),
                Err(e) => eprintln!("{e}"),
            }
        }
        "speedtest" => {
            let report = speedtest::run_speed_trigger(4).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        }
        "probe" => {
            let caps = darwin::probe_capabilities();
            println!("{}", serde_json::to_string_pretty(&caps).unwrap_or_default());
        }
        _ => {
            println!("Cellular Curse CLI (cellular-curse-ctl v2.2.0)");
            println!("  cellular-curse-ctl status            Show daemon JSON status");
            println!("  cellular-curse-ctl ipv6-status       Show real IPv6 lockdown diagnostics");
            println!("  cellular-curse-ctl preset <name>     Apply preset: balanced | stealth_antidpi | ipv4_lockdown | low_latency_gaming | hotspot_shield");
            println!("  cellular-curse-ctl flush-dns         Flush Smart DNS cache");
            println!("  cellular-curse-ctl links             Print Dashboard, PAC & Proxy links");
            println!("  cellular-curse-ctl confirm           Confirm Dead-Man's Switch changes");
            println!("  cellular-curse-ctl bypass 60         Temporarily bypass rules for N seconds");
            println!("  cellular-curse-ctl speedtest         Run Trigger Speed Test & radio warm-up");
            println!("  cellular-curse-ctl probe             Run Darwin XNU capability probe");
            println!("  cellular-curse-ctl --reset           Emergency PF/ND6 rollback & Safe-Standby");
        }
    }
}
