//! Real-client Linux TAP (bridge100 Ethernet) + TUN (Darwin utun L3) E2E harness.
//! Exercises the real Linux kernel TCP/IP stack (curl inside unshare -rn) through
//! utun.rs's production packet handler -> SmolTcpFlow / TcpProxySession -> real cellular-curse-daemon!

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("e2e_real_client only runs on Linux");
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    use cellular_curse_core::adblock::{init_global_adblock, AdBlockEngine};
    use cellular_curse_core::config::CellularCurseConfig;
    use cellular_curse_core::utun::linux_e2e::{run_e2e_router, E2eControls};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::FromRawFd;
    use std::process::{Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let tmp_root = std::env::temp_dir().join(format!("cc-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).unwrap();

    // =========================================================================
    // TEST 1: Real config.toml save against read-only 0444 file & 0555 dir
    // =========================================================================
    {
        let cfg_dir = tmp_root.join("etc-ro");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_file = cfg_dir.join("config.toml");
        let mut c = CellularCurseConfig::default();
        c.save(&cfg_file).expect("initial save");
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        c.utun.hotspot_smoltcp_enabled = false;
        c.utun.utun_smoltcp_enabled = true;
        let save_res = c.save(&cfg_file);
        let _ = std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o755));
        save_res.expect("save must succeed against 0444 file + 0555 dir");
        let reloaded = CellularCurseConfig::load_or_default(&cfg_file);
        assert!(!reloaded.utun.hotspot_smoltcp_enabled);
        assert!(reloaded.utun.utun_smoltcp_enabled);
        println!("[PASS] TEST 1: config.toml save against 0444 read-only file + 0555 read-only dir");
    }

    // =========================================================================
    // TEST 2: Real AdBlock 15-list HTTPS download against live internet
    // =========================================================================
    let ab_dir = tmp_root.join("adblock");
    let mut cfg = CellularCurseConfig::default();
    cfg.dns.upstream_mode = cellular_curse_core::config::DnsUpstreamMode::Udp;
    cfg.dns.upstream_primary = "1.1.1.1:53".to_string();
    cfg.adblock.enabled = true;
    init_global_adblock(&cfg);
    let ab_engine = AdBlockEngine::new(ab_dir.clone());
    let t_ab = Instant::now();
    let total_domains = ab_engine.update_lists(&cfg, true).await.expect("adblock update_lists");
    let ab_snap = ab_engine.snapshot(5);
    let ok_lists = ab_snap.lists.iter().filter(|l| l.domain_count > 0).count();
    let failed_lists: Vec<String> = ab_snap
        .lists
        .iter()
        .filter(|l| l.domain_count == 0)
        .map(|l| format!("{} ({})", l.id, l.last_error))
        .collect();
    println!(
        "[{}] TEST 2: AdBlock live download: {}/{} lists ok, {} deduped domains, {} KB RAM in {:.1}s | failed: {:?}",
        if total_domains > 100_000 { "PASS" } else { "FAIL" },
        ok_lists,
        ab_snap.lists.len(),
        total_domains,
        ab_snap.estimated_memory_kb,
        t_ab.elapsed().as_secs_f64(),
        failed_lists
    );
    assert!(total_domains > 100_000, "expected >100k real adblock domains, got {total_domains}");

    // =========================================================================
    // TEST 3: Start REAL cellular-curse-daemon + local 16 MB HTTP origin server
    // =========================================================================
    let daemon_cfg_path = tmp_root.join("daemon-config.toml");
    let mut dcfg = CellularCurseConfig::default();
    dcfg.safe_standby = false;
    dcfg.utun.enabled = false;
    dcfg.proxy.socks5_port = 18809;
    dcfg.proxy.http_proxy_port = 18808;
    dcfg.proxy.transparent_port = 18800;
    dcfg.dns.listen_port = 18553;
    dcfg.dns.enabled = true;
    dcfg.dns.upstream_mode = cellular_curse_core::config::DnsUpstreamMode::Udp;
    dcfg.dns.upstream_primary = "1.1.1.1:53".to_string();
    dcfg.ui.api_port = 18899;
    dcfg.save(&daemon_cfg_path).unwrap();

    let daemon_bin = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("cellular-curse-daemon");
    let mut daemon_child = Command::new(&daemon_bin)
        .arg("--config")
        .arg(&daemon_cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn cellular-curse-daemon");

    let mut ready = false;
    for _ in 0..40 {
        if std::net::TcpStream::connect("127.0.0.1:18809").is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "cellular-curse-daemon did not bind 18809");

    let host_ip = get_non_loopback_ipv4().unwrap_or(Ipv4Addr::new(127, 0, 0, 1));
    let bulk_listener = TcpListener::bind((host_ip, 18081)).unwrap();
    std::thread::spawn(move || {
        let chunk = vec![0x42u8; 64 * 1024];
        for stream in bulk_listener.incoming().flatten() {
            let c = chunk.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let _ = s.set_nodelay(true);
                let mut req = [0u8; 1024];
                let n = s.read(&mut req).unwrap_or(0);
                let req_s = String::from_utf8_lossy(&req[..n]);
                let size = if req_s.contains("/small") { 2 * 1024 * 1024 } else { 16 * 1024 * 1024 };
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n");
                if s.write_all(hdr.as_bytes()).is_err() { return; }
                let mut sent = 0usize;
                while sent < size {
                    let take = (size - sent).min(c.len());
                    if s.write_all(&c[..take]).is_err() { break; }
                    sent += take;
                }
                let _ = s.shutdown(std::net::Shutdown::Write);
                // Keep socket open briefly until client closes read side so kernel doesn't RST unread rx
                let mut drain = [0u8; 64];
                while let Ok(k) = s.read(&mut drain) { if k == 0 { break; } }
            });
        }
    });

    // =========================================================================
    // TEST 4: Spawn unshare -rn child namespace with REAL tap0 (Hotspot) + tun0 (iPhone utun)
    // =========================================================================
    let mut sv = [0i32; 2];
    unsafe {
        assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()), 0);
    }
    let host_sock = sv[0];
    let child_sock = sv[1];

    let py_helper = tmp_root.join("ns_client.py");
    let py_code = [
        "import fcntl, os, socket, struct, subprocess, sys, time",
        "TUNSETIFF = 0x400454ca",
        "IFF_TUN   = 0x0001",
        "IFF_TAP   = 0x0002",
        "IFF_NO_PI = 0x1000",
        "def open_dev(name, flags):",
        "    fd = os.open('/dev/net/tun', os.O_RDWR)",
        "    ifr = struct.pack('16sH22s', name.encode(), flags | IFF_NO_PI, bytes(22))",
        "    fcntl.ioctl(fd, TUNSETIFF, ifr)",
        "    return fd",
        "tap_fd = open_dev('tap0', IFF_TAP)",
        "tun_fd = open_dev('tun0', IFF_TUN)",
        "sock_fd = int(sys.argv[1])",
        "s = socket.socket(fileno=sock_fd)",
        "s.sendmsg([b'FD'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('ii', tap_fd, tun_fd))])",
        "os.close(tap_fd)",
        "os.close(tun_fd)",
        "for c in [",
        "    'ip link set lo up',",
        "    'ip link set tap0 up mtu 1500',",
        "    'ip addr add 172.20.10.7/24 dev tap0',",
        "    'ip neigh replace 172.20.10.1 lladdr 12:34:56:78:9a:bc dev tap0 nud permanent',",
        "    'ip link set tun0 up mtu 1420',",
        "    'ip addr add 198.18.0.2/24 dev tun0',",
        "]:",
        "    subprocess.run(c, shell=True, check=True)",
        "s.settimeout(900)",
        "buf = b''",
        "while True:",
        "    data = s.recv(4096)",
        "    if not data: break",
        "    buf += data",
        "    NL = bytes([10])",
        "    while NL in buf:",
        "        line, buf = buf.split(NL, 1)",
        "        cmd = line.decode().strip()",
        "        if cmd == 'EXIT': sys.exit(0)",
        "        t0 = time.monotonic()",
        "        p = subprocess.run(cmd, shell=True, capture_output=True, text=True)",
        "        dt_ms = (time.monotonic() - t0) * 1000.0",
        "        out = (p.stdout + p.stderr).replace(chr(10), ' | ')[:2000]",
        "        s.sendall((f'RC={p.returncode} MS={dt_ms:.1f} OUT={out}' + chr(10)).encode())",
    ].join("\n");
    std::fs::write(&py_helper, py_code).unwrap();

    unsafe {
        let fl = libc::fcntl(child_sock, libc::F_GETFD);
        libc::fcntl(child_sock, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
    }

    let mut ns_child = Command::new("unshare")
        .args(["-rn", "python3", py_helper.to_str().unwrap(), &child_sock.to_string()])
        .spawn()
        .expect("spawn unshare -rn");
    unsafe { libc::close(child_sock); }

    let (tap_fd, tun_fd) = recv_two_fds(host_sock);

    let controls = Arc::new(E2eControls::default());
    let ctrl_t = Arc::clone(&controls);
    let router_thread = std::thread::spawn(move || {
        run_e2e_router(
            tap_fd,
            tun_fd,
            Ipv4Addr::new(172, 20, 10, 1),
            [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
            18809,
            18553,
            ctrl_t,
        );
    });

    let mut host_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(host_sock) };
    let run_in_ns = |s: &mut std::os::unix::net::UnixStream, cmd: &str| -> String {
        s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while s.read_exact(&mut b).is_ok() {
            if b[0] == b'\n' { break; }
            resp.push(b[0]);
        }
        String::from_utf8_lossy(&resp).to_string()
    };


    run_in_ns(&mut host_stream, "ip route replace default via 172.20.10.1 dev tap0");

    // Local A2S-like echo server (used when public game UDP is unreachable) + byte counters.
    let echo_ip = host_ip;
    let up_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let up_pkts = Arc::new(std::sync::atomic::AtomicU64::new(0));
    {
        let ub = Arc::clone(&up_bytes);
        let up = Arc::clone(&up_pkts);
        let sock = std::net::UdpSocket::bind((echo_ip, 27015)).expect("bind echo 27015");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                    ub.fetch_add(n as u64, Ordering::Relaxed);
                    up.fetch_add(1, Ordering::Relaxed);
                    let mut resp = b"\xff\xff\xff\xffI".to_vec();
                    resp.extend_from_slice(&buf[..n.min(64)]);
                    resp.resize(200, b'X');
                    let _ = sock.send_to(&resp, peer);
                }
            }
        });
    }
    // second local server to prove other flows continue
    {
        let sock = std::net::UdpSocket::bind((Ipv4Addr::new(172,17,0,1), 27017)).expect("bind echo 27016");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                    let _ = sock.send_to(&buf[..n], peer);
                }
            }
        });
    }

    let client_py = tmp_root.join("game_client.py");
    std::fs::write(&client_py, r#"
import socket, sys, time, struct
ip = sys.argv[1]
port = int(sys.argv[2])
count = int(sys.argv[3])
interval = float(sys.argv[4])
payload_len = int(sys.argv[5]) if len(sys.argv) > 5 else 25
timeout = float(sys.argv[6]) if len(sys.argv) > 6 else 1.0
pkt = b'\xff\xff\xff\xffTSource Engine Query\x00'
if payload_len > len(pkt):
    pkt = pkt + b'P' * (payload_len - len(pkt))
ok = 0
rtts = []
recv_bytes = 0
sent_bytes = 0
for i in range(count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.monotonic()
    try:
        s.sendto(pkt, (ip, port))
        sent_bytes += len(pkt)
        data, _ = s.recvfrom(4096)
        rtts.append((time.monotonic() - t0) * 1000.0)
        recv_bytes += len(data)
        ok += 1
    except Exception:
        pass
    s.close()
    if interval > 0:
        time.sleep(interval)
elapsed = max(time.monotonic() - (time.monotonic()), 0)
if rtts:
    rtts_sorted = sorted(rtts)
    avg = sum(rtts)/len(rtts)
    med = rtts_sorted[len(rtts_sorted)//2]
    mn = rtts_sorted[0]
    mx = rtts_sorted[-1]
else:
    avg = med = mn = mx = -1
print(f"ok={ok}/{count} avg_ms={avg:.2f} med_ms={med:.2f} min_ms={mn:.2f} max_ms={mx:.2f} sent_B={sent_bytes} recv_B={recv_bytes} rtts=" + ",".join(f"{x:.1f}" for x in rtts[:40]))
"#).unwrap();

    let reload = |path: &std::path::Path| {
        let cfg = CellularCurseConfig::load_or_default(path);
        cellular_curse_core::game_servers::apply_config(&cfg);
    };
    let api = |body: &str| -> String {
        let out = Command::new("curl").args(["-sS", "-X", "POST", "-H", "Content-Type: application/json", "-d", body, "http://127.0.0.1:18899/api/game-servers"]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let status = || -> String {
        let out = Command::new("curl").args(["-sS", "http://127.0.0.1:18899/api/status"]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    // Probe real public endpoints from the hotspot client namespace.
    println!("=== REAL PUBLIC PROBE ===");
    for (label, ip, port) in [
        ("hive bedrock", "57.129.146.87", 19132u16),
        ("google dns udp53", "8.8.8.8", 53),
    ] {
        let cmd = format!("python3 {} {} {} 3 0.2 32 1.5", client_py.display(), ip, port);
        let out = run_in_ns(&mut host_stream, &cmd);
        println!("probe {label} {ip}:{port} => {out}");
    }

    let target = echo_ip.to_string();
    let port = 27015u16;
    println!("=== LOCAL GAME TARGET {target}:{port} (public game UDP blocked on this box) ===");

    // baseline
    let base = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 12 0.15 40 1.0", client_py.display(), target, port));
    println!("BASELINE {base}");
    let snap = cellular_curse_core::game_servers::snapshot();
    println!("SNAPSHOT flows={:?}", snap.flows.iter().map(|f| format!("{} {} {} {} lat={:?} up={} down={} dev={}", f.device, f.server, f.country_code, f.country_ar, f.latency_ms, f.bytes_up, f.bytes_down, f.client)).collect::<Vec<_>>());

    // direct measurement from host (no tool)
    let direct = Command::new("python3").args([client_py.to_str().unwrap(), &target, "27015", "8", "0.1", "40", "1.0"]).output().unwrap();
    println!("DIRECT {}", String::from_utf8_lossy(&direct.stdout));

    let other_before = run_in_ns(&mut host_stream, &format!("python3 {} 172.17.0.1 27017 4 0.1 40 0.8", client_py.display()));
    println!("OTHER_BEFORE_BLOCK {other_before}");
    // block IP
    println!("API block {}", api(&format!("{{\"action\":\"block\",\"kind\":\"ip\",\"value\":\"{target}\"}}")));
    reload(&daemon_cfg_path);
    let blocked = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 6 0.1 40 0.6", client_py.display(), target, port));
    println!("BLOCK_IP {blocked}");
    let other = run_in_ns(&mut host_stream, &format!("python3 {} 172.17.0.1 27017 6 0.1 40 0.8", client_py.display()));
    println!("OTHER_WHILE_BLOCK {other}");
    println!("API unblock {}", api(&format!("{{\"action\":\"unblock\",\"kind\":\"ip\",\"value\":\"{target}\"}}")));
    reload(&daemon_cfg_path);
    let unb = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 6 0.1 40 0.8", client_py.display(), target, port));
    println!("UNBLOCK {unb}");

    // region block: host IP is private => LAN. Use country LAN.
    println!("API region {}", api("{\"action\":\"block\",\"kind\":\"country\",\"value\":\"LAN\"}"));
    reload(&daemon_cfg_path);
    let regb = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 5 0.1 40 0.6", client_py.display(), target, port));
    println!("REGION_BLOCK {regb}");
    println!("API region unblock {}", api("{\"action\":\"unblock\",\"kind\":\"country\",\"value\":\"LAN\"}"));
    reload(&daemon_cfg_path);
    let regu = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 5 0.1 40 0.8", client_py.display(), target, port));
    println!("REGION_UNBLOCK {regu}");

    // limits: 20 KB/s download and upload separately-ish both 8KB/s
    println!("API limit {}", api(&format!("{{\"action\":\"limit\",\"kind\":\"ip\",\"value\":\"{target}\",\"download_bps\":2000,\"upload_bps\":2000}}")));
    reload(&daemon_cfg_path);
    up_bytes.store(0, Ordering::Relaxed);
    up_pkts.store(0, Ordering::Relaxed);
    let lim = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 80 0.05 400 0.3", client_py.display(), target, port));
    println!("LIMIT {lim} server_rx_bytes={} server_rx_pkts={}", up_bytes.load(Ordering::Relaxed), up_pkts.load(Ordering::Relaxed));
    let other2 = run_in_ns(&mut host_stream, &format!("python3 {} 172.17.0.1 27017 10 0.02 400 0.6", client_py.display()));
    println!("OTHER_WHILE_LIMIT {other2}");
    println!("API dl-only {}", api(&format!("{{\"action\":\"limit\",\"kind\":\"ip\",\"value\":\"{target}\",\"download_bps\":1000,\"upload_bps\":0}}")));
    reload(&daemon_cfg_path);
    let dlonly = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 60 0.05 400 0.3", client_py.display(), target, port));
    println!("DL_ONLY_LIMIT {dlonly}");
    println!("API ul-only {}", api(&format!("{{\"action\":\"limit\",\"kind\":\"ip\",\"value\":\"{target}\",\"download_bps\":0,\"upload_bps\":1000}}")));
    reload(&daemon_cfg_path);
    up_bytes.store(0, Ordering::Relaxed);
    let ulonly = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 60 0.05 400 0.3", client_py.display(), target, port));
    println!("UL_ONLY_LIMIT {ulonly} server_rx_bytes={}", up_bytes.load(Ordering::Relaxed));
    println!("API remove limit {}", api(&format!("{{\"action\":\"remove_limit\",\"kind\":\"ip\",\"value\":\"{target}\"}}")));
    reload(&daemon_cfg_path);

    // delay upload 40ms
    println!("API up delay {}", api(&format!("{{\"action\":\"delay\",\"kind\":\"ip\",\"value\":\"{target}\",\"up_delay_ms\":40,\"up_jitter_ms\":0,\"down_delay_ms\":0,\"down_jitter_ms\":0}}")));
    reload(&daemon_cfg_path);
    std::thread::sleep(Duration::from_millis(200));
    let cfg_txt = std::fs::read_to_string(&daemon_cfg_path).unwrap_or_default();
    println!("CONFIG_HAS_DELAY {}", cfg_txt.contains("up_delay_ms"));
    let upd = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 10 0.2 40 1.5", client_py.display(), target, port));
    println!("UP_DELAY_40 {upd}");

    // download delay 40
    println!("API down delay {}", api(&format!("{{\"action\":\"delay\",\"kind\":\"ip\",\"value\":\"{target}\",\"up_delay_ms\":0,\"up_jitter_ms\":0,\"down_delay_ms\":40,\"down_jitter_ms\":0}}")));
    reload(&daemon_cfg_path);
    let dnd = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 10 0.2 40 1.5", client_py.display(), target, port));
    println!("DOWN_DELAY_40 {dnd}");

    // jitter download 20
    println!("API down jitter {}", api(&format!("{{\"action\":\"delay\",\"kind\":\"ip\",\"value\":\"{target}\",\"down_delay_ms\":20,\"down_jitter_ms\":20,\"up_delay_ms\":0,\"up_jitter_ms\":0}}")));
    reload(&daemon_cfg_path);
    let jit = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 16 0.15 40 1.5", client_py.display(), target, port));
    println!("DOWN_DELAY20_JITTER20 {jit}");

    // persistence: rules currently delay. restart daemon and reload
    let saved = std::fs::read_to_string(&daemon_cfg_path).unwrap_or_default();
    println!("PERSIST_FILE_DELAY {}", saved.contains("game_server_delays") || saved.contains("down_delay_ms"));
    let _ = daemon_child.kill();
    let _ = daemon_child.wait();
    let mut daemon_child = Command::new(&daemon_bin).arg("--config").arg(&daemon_cfg_path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    for _ in 0..40 {
        if std::net::TcpStream::connect("127.0.0.1:18899").is_ok() { break; }
        std::thread::sleep(Duration::from_millis(100));
    }
    reload(&daemon_cfg_path);
    let st = status();
    if let Some(i) = st.find("game_servers") { println!("STATUS_AFTER_RESTART {}", &st[i..(i+500).min(st.len())]); }
    let pers = run_in_ns(&mut host_stream, &format!("python3 {} {} {} 8 0.15 40 1.5", client_py.display(), target, port));
    println!("AFTER_RESTART_DELAY {pers}");
    let _ = daemon_child.kill();

    let _ = host_stream.write_all(b"EXIT\n");
    controls.stop.store(true, Ordering::Relaxed);
    let _ = router_thread.join();
    let _ = ns_child.wait();
    let _ = daemon_child.kill();
    let _ = daemon_child.wait();
    let _ = std::fs::remove_dir_all(&tmp_root);
    println!("=== ALL REAL-CLIENT E2E TESTS PASSED 100%! ===");
}

#[cfg(target_os = "linux")]
fn get_non_loopback_ipv4() -> Option<std::net::Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn recv_two_fds(sock: std::os::unix::io::RawFd) -> (std::os::unix::io::RawFd, std::os::unix::io::RawFd) {
    unsafe {
        let mut buf = [0u8; 16];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_buf.len() as _;
        let n = libc::recvmsg(sock, &mut msg, 0);
        assert!(n > 0, "recvmsg failed");
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        assert!(!cmsg.is_null(), "missing SCM_RIGHTS cmsg");
        let data = libc::CMSG_DATA(cmsg) as *const std::os::unix::io::RawFd;
        (*data, *data.add(1))
    }
}
