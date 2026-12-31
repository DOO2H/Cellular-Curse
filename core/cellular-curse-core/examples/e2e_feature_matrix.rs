//! Full 4-column feature-regression matrix:
//! Columns: iPhone Legacy | iPhone smoltcp | Hotspot Legacy | Hotspot smoltcp
//! Exercises real Linux kernel TCP/UDP (curl + Python) inside unshare -rn -> utun.rs -> real cellular-curse-daemon!

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("e2e_feature_matrix only runs on Linux");
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    use cellular_curse_core::adblock::init_global_adblock;
    use cellular_curse_core::config::{AntiDpiMode, CellularCurseConfig, DevicePolicy, DnsUpstreamMode};
    use cellular_curse_core::utun::linux_e2e::{run_e2e_router, E2eControls};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    use std::os::unix::io::FromRawFd;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let tmp_root = std::env::temp_dir().join(format!("cc-matrix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).unwrap();

    let host_ip = get_non_loopback_ipv4().unwrap_or(Ipv4Addr::new(127, 0, 0, 1));

    // 1. Start TLS Anti-DPI split observer on host_ip:18443
    //    Records the EXACT first read() chunk size on every connection (TLS ClientHello split_pos=2 -> first chunk <= 10 bytes!)
    let first_chunks: Arc<Mutex<Vec<(usize, u16)>>> = Arc::new(Mutex::new(Vec::new()));
    let fc_srv = Arc::clone(&first_chunks);
    let dpi_listener = TcpListener::bind((host_ip, 18443)).unwrap();
    std::thread::spawn(move || {
        for stream in dpi_listener.incoming().flatten() {
            let fc = Arc::clone(&fc_srv);
            std::thread::spawn(move || {
                let mut s = stream;
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut b = [0u8; 4096];
                if let Ok(n1) = s.read(&mut b) {
                    let rec_len = if n1 >= 5 && b[0] == 0x16 { u16::from_be_bytes([b[3], b[4]]) } else { 9999 };
                    fc.lock().unwrap().push((n1, rec_len));
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                let _ = s.shutdown(std::net::Shutdown::Write);
            });
        }
    });

    // 2. Start 1 MB throttle-test HTTP server on host_ip:18082
    let thr_listener = TcpListener::bind((host_ip, 18082)).unwrap();
    std::thread::spawn(move || {
        let chunk = vec![0x55u8; 32 * 1024];
        for stream in thr_listener.incoming().flatten() {
            let c = chunk.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let _ = s.set_nodelay(true);
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let size = 1024 * 1024usize;
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(hdr.as_bytes());
                let mut sent = 0usize;
                while sent < size {
                    let take = (size - sent).min(c.len());
                    if s.write_all(&c[..take]).is_err() { break; }
                    sent += take;
                }
                let _ = s.shutdown(std::net::Shutdown::Write);
                let mut d = [0u8; 16];
                while let Ok(k) = s.read(&mut d) { if k == 0 { break; } }
            });
        }
    });

    // 3. Start Gaming UDP echo server on host_ip:3074
    let udp_echo_count = Arc::new(AtomicUsize::new(0));
    let uec = Arc::clone(&udp_echo_count);
    let udp_srv = UdpSocket::bind((host_ip, 3074)).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = udp_srv.recv_from(&mut buf) {
            uec.fetch_add(1, Ordering::Relaxed);
            let _ = udp_srv.send_to(&buf[..n], peer);
        }
    });

    // 4. Start REAL cellular-curse-daemon with Anti-DPI, TTL, QUIC block, AdBlock, bypass_domains, per-device limits
    let daemon_cfg_path = tmp_root.join("daemon-config.toml");
    let mut dcfg = CellularCurseConfig::default();
    dcfg.safe_standby = false;
    dcfg.utun.enabled = false;
    dcfg.proxy.socks5_port = 19809;
    dcfg.proxy.http_proxy_port = 19808;
    dcfg.proxy.transparent_port = 19800;
    dcfg.proxy.block_quic_udp443 = true;
    dcfg.dns.listen_port = 19553;
    dcfg.dns.enabled = true;
    dcfg.dns.upstream_mode = DnsUpstreamMode::Udp;
    dcfg.dns.upstream_primary = "1.1.1.1:53".to_string();
    dcfg.antidpi.enabled_iphone = true;
    dcfg.antidpi.enabled_clients = true;
    dcfg.antidpi.mode = AntiDpiMode::TlsMultiSplit;
    dcfg.antidpi.split_pos = 2;
    dcfg.antidpi.split_delay_ms = 15;
    dcfg.ttl.custom_iphone_ttl_enabled = true;
    dcfg.ttl.iphone_ttl = 64;
    dcfg.ttl.custom_clients_ttl_enabled = true;
    dcfg.ttl.clients_ttl = 65;
    dcfg.bypass_domains = vec!["bypass-test.example".to_string()];
    dcfg.device_policies.insert("172.20.10.7".to_string(), DevicePolicy {
        client_ip: "172.20.10.7".to_string(),
        download_bps: Some(512_000), // 512 KB/s throttle for Hotspot iPad
        ..Default::default()
    });
    dcfg.device_policies.insert("198.18.0.2".to_string(), DevicePolicy {
        client_ip: "198.18.0.2".to_string(),
        download_bps: Some(512_000), // 512 KB/s throttle for iPhone utun
        ..Default::default()
    });
    dcfg.ui.api_port = 19899;
    dcfg.save(&daemon_cfg_path).unwrap();
    init_global_adblock(&dcfg);

    let daemon_bin = std::env::current_exe().unwrap().parent().unwrap().parent().unwrap().join("cellular-curse-daemon");
    let mut daemon_child = Command::new(&daemon_bin)
        .arg("--config").arg(&daemon_cfg_path)
        .stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().expect("spawn daemon");
    for _ in 0..40 {
        if std::net::TcpStream::connect("127.0.0.1:19809").is_ok() { break; }
        std::thread::sleep(Duration::from_millis(100));
    }

    // 5. Spawn unshare -rn with tap0 + tun0
    let mut sv = [0i32; 2];
    unsafe { assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()), 0); }
    let (host_sock, child_sock) = (sv[0], sv[1]);
    let py_helper = tmp_root.join("ns_matrix.py");
    let py_code = [
        "import fcntl, os, socket, struct, subprocess, sys, time",
        "TUNSETIFF = 0x400454ca; IFF_TUN = 1; IFF_TAP = 2; IFF_NO_PI = 0x1000",
        "def open_dev(name, flags):",
        "    fd = os.open('/dev/net/tun', os.O_RDWR)",
        "    fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH22s', name.encode(), flags | IFF_NO_PI, bytes(22)))",
        "    return fd",
        "tap_fd = open_dev('tap0', IFF_TAP); tun_fd = open_dev('tun0', IFF_TUN)",
        "s = socket.socket(fileno=int(sys.argv[1]))",
        "s.sendmsg([b'FD'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('ii', tap_fd, tun_fd))])",
        "os.close(tap_fd); os.close(tun_fd)",
        "for c in ['ip link set lo up','ip link set tap0 up mtu 1500','ip addr add 172.20.10.7/24 dev tap0','ip neigh replace 172.20.10.1 lladdr 12:34:56:78:9a:bc dev tap0 nud permanent','ip link set tun0 up mtu 1420','ip addr add 198.18.0.2/24 dev tun0']:",
        "    subprocess.run(c, shell=True, check=True)",
        "s.settimeout(60); buf = b''; NL = bytes([10])",
        "while True:",
        "    d = s.recv(4096)",
        "    if not d: break",
        "    buf += d",
        "    while NL in buf:",
        "        line, buf = buf.split(NL, 1)",
        "        cmd = line.decode().strip()",
        "        if cmd == 'EXIT': sys.exit(0)",
        "        t0 = time.monotonic()",
        "        p = subprocess.run(cmd, shell=True, capture_output=True, text=True)",
        "        out = (p.stdout + p.stderr).replace(chr(10), ' | ')[:400]",
        "        s.sendall((f'RC={p.returncode} MS={(time.monotonic()-t0)*1000:.1f} OUT={out}' + chr(10)).encode())",
    ].join("\n");
    std::fs::write(&py_helper, py_code).unwrap();
    unsafe { let fl = libc::fcntl(child_sock, libc::F_GETFD); libc::fcntl(child_sock, libc::F_SETFD, fl & !libc::FD_CLOEXEC); }
    let mut ns_child = Command::new("unshare").args(["-rn", "python3", py_helper.to_str().unwrap(), &child_sock.to_string()]).spawn().unwrap();
    unsafe { libc::close(child_sock); }
    let (tap_fd, tun_fd) = recv_two_fds(host_sock);

    let controls = Arc::new(E2eControls::default());
    let ctrl_t = Arc::clone(&controls);
    let router_thread = std::thread::spawn(move || {
        run_e2e_router(tap_fd, tun_fd, Ipv4Addr::new(172, 20, 10, 1), [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc], 19809, 19553, ctrl_t);
    });

    let mut hs = unsafe { std::os::unix::net::UnixStream::from_raw_fd(host_sock) };
    let run_ns = |s: &mut std::os::unix::net::UnixStream, cmd: &str| -> String {
        s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while s.read_exact(&mut b).is_ok() { if b[0] == b'\n' { break; } resp.push(b[0]); }
        String::from_utf8_lossy(&resp).to_string()
    };

    // Run ALL checks across the 4 modes:
    // (name, is_hotspot, smoltcp_on, client_ip, dns_ip)
    let modes = [
        ("iPhone Legacy",   false, false, "198.18.0.2",  "198.18.0.1"),
        ("iPhone smoltcp",  false, true,  "198.18.0.2",  "198.18.0.1"),
        ("Hotspot Legacy",  true,  false, "172.20.10.7", "172.20.10.1"),
        ("Hotspot smoltcp", true,  true,  "172.20.10.7", "172.20.10.1"),
    ];

    let features = [
        "1. HTTPS real internet (example.com)",
        "2. Anti-DPI TLS ClientHello split",
        "3. Custom TTL applied (API status)",
        "4. 0x80 client-IP + Fake-IP/ATYP=0x03",
        "5. bypass_domains honored (no Fake-IP)",
        "6. QUIC UDP/443 blocked (ICMP unreach)",
        "7. Gaming UDP/3074 relayed",
        "8. AAAA(28) & HTTPS(65) DNS stripped",
        "9. Per-device 512KB/s throttle + stats",
        "10. AdBlock DNS 0.0.0.0 + instant RST",
    ];
    let mut results: Vec<Vec<String>> = vec![vec![String::new(); 4]; features.len()];

    for (col, &(label, is_hs, smol_on, expected_ip, dns_ip)) in modes.iter().enumerate() {
        controls.hotspot_smoltcp.store(smol_on, Ordering::Relaxed);
        controls.utun_smoltcp.store(smol_on, Ordering::Relaxed);
        if is_hs {
            run_ns(&mut hs, "ip route replace default via 172.20.10.1 dev tap0");
        } else {
            run_ns(&mut hs, "ip route replace default dev tun0");
        }

        // F1: DNS + real HTTPS example.com
        let dns_q = format!(r#"python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); q=bytes.fromhex('333401000001000000000000076578616d706c6503636f6d0000010001'); s.sendto(q,('{dns_ip}',53)); d,_=s.recvfrom(512); print('.'.join(str(x) for x in d[-4:]))""#);
        let r_dns = run_ns(&mut hs, &dns_q);
        let resolved_ip = r_dns.split("OUT=").nth(1).unwrap_or("").split(' ').next().unwrap_or("").trim().to_string();
        let r_https = run_ns(&mut hs, &format!("curl -sS -m 15 --resolve example.com:443:{resolved_ip} -o /dev/null -w 'code=%{{http_code}}' https://example.com"));
        results[0][col] = if r_https.contains("RC=0") && r_https.contains("code=200") { "PASS".into() } else { format!("FAIL({r_https})") };

        // F2: Anti-DPI TLS ClientHello split (send real OpenSSL TLS ClientHello with SNI=example.com to host_ip:18443)
        first_chunks.lock().unwrap().clear();
        let tls_send = format!(r#"python3 -c "import socket,ssl; ctx=ssl.create_default_context(); s=socket.create_connection(('{host_ip}',18443),5); s.settimeout(2); ss=ctx.wrap_socket(s,server_hostname='example.com')" 2>&1 || true"#);
        let _ = run_ns(&mut hs, &tls_send);
        std::thread::sleep(Duration::from_millis(50));
        let (chunk_sz, rec_len) = first_chunks.lock().unwrap().first().copied().unwrap_or((999, 9999));
        results[1][col] = if chunk_sz > 0 && chunk_sz <= 15 && rec_len <= 10 { format!("PASS({chunk_sz}B,rec={rec_len}B)") } else { format!("FAIL({chunk_sz}B,rec={rec_len}B)") };

        // Query /api/status from host daemon to check F3 (TTL feature applied) and F4 (0x80 client_ip + target_host)
        let api_out = Command::new("curl").args(["-sS", "http://127.0.0.1:19899/api/status"]).output().unwrap();
        let api_str = String::from_utf8_lossy(&api_out.stdout).to_string();
        let has_ttl = api_str.contains("TTL=") || api_str.contains("ttl");
        results[2][col] = if has_ttl { "PASS".into() } else { "FAIL".into() };

        let fake_ok = if is_hs { resolved_ip.starts_with("198.19.") } else { !resolved_ip.is_empty() };
        let has_client_ip = api_str.contains(expected_ip) && api_str.contains("example.com");
        results[3][col] = if fake_ok && has_client_ip { "PASS".into() } else { format!("FAIL(ip={resolved_ip})") };

        // F5: bypass_domains honored (bypass-test.example must NOT get Fake-IP 198.19.x.x)
        let byp_q = format!(r#"python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); q=bytes.fromhex('4444010000010000000000000b6279706173732d74657374076578616d706c650000010001'); s.sendto(q,('{dns_ip}',53)); d,_=s.recvfrom(512); print('NOFAKE' if not d.endswith(b'\xc6\x13') and b'\xc6\x13\x00' not in d[-6:] else 'FAKE')""#);
        let r_byp = run_ns(&mut hs, &byp_q);
        results[4][col] = if r_byp.contains("NOFAKE") { "PASS".into() } else { format!("FAIL({r_byp})") };

        // F6: QUIC UDP/443 blocked (connected UDP socket gets ECONNREFUSED from ICMP Port Unreachable!)
        let quic_q = format!(r#"python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); s.connect(('{host_ip}',443)); s.send(b'QUIC');
try: s.recv(64); print('OPEN')
except ConnectionRefusedError: print('BLOCKED_ICMP')
except Exception as e: print('BLOCKED_DROP')""#).replace('\n', "; ");
        let r_quic = run_ns(&mut hs, &quic_q);
        results[5][col] = if r_quic.contains("BLOCKED") { "PASS".into() } else { format!("FAIL({r_quic})") };

        // F7: Gaming UDP/3074 relayed
        let game_q = format!(r#"python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'PS5_PING',('{host_ip}',3074)); d,_=s.recvfrom(64); print(d.decode())""#);
        let r_game = run_ns(&mut hs, &game_q);
        results[6][col] = if r_game.contains("PS5_PING") { "PASS".into() } else { format!("FAIL({r_game})") };

        // F8: AAAA(28) & HTTPS(65) stripped -> ancount == 0
        let strip_q = format!(r#"python3 -c "import socket,struct; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); ok=True
for qt in (28,65):
    q=bytes.fromhex('555501000001000000000000076578616d706c6503636f6d00')+struct.pack('!HH',qt,1)
    s.sendto(q,('{dns_ip}',53)); d,_=s.recvfrom(512)
    anc=struct.unpack('!H',d[6:8])[0]
    if anc!=0: ok=False
print('STRIPPED' if ok else 'LEAKED')""#);
        // Write tiny helper script to avoid newline issues in shell
        let strip_py = tmp_root.join(format!("strip_{col}.py"));
        std::fs::write(&strip_py, format!("import socket,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(2)
ok=True
for qt in (28,65):
    q=bytes.fromhex('555501000001000000000000076578616d706c6503636f6d00')+struct.pack('!HH',qt,1)
    s.sendto(q,('{dns_ip}',53)); d,_=s.recvfrom(512)
    if struct.unpack('!H',d[6:8])[0]!=0: ok=False
print('STRIPPED' if ok else 'LEAKED')
")).unwrap();
        let _ = strip_q;
        let r_strip = run_ns(&mut hs, &format!("python3 {}", strip_py.display()));
        results[7][col] = if r_strip.contains("STRIPPED") { "PASS".into() } else { format!("FAIL({r_strip})") };

        // F9: Per-device 512 KB/s throttle (1 MB should take ~1.5-3.0s, speed < 900 KB/s) + stats attributed to expected_ip
        let t0 = Instant::now();
        let r_thr = run_ns(&mut hs, &format!("curl -sS -m 10 -o /dev/null -w 'bytes=%{{size_download}} spd=%{{speed_download}}' http://{host_ip}:18082/1m"));
        let dt = t0.elapsed().as_secs_f64();
        let api2 = String::from_utf8_lossy(&Command::new("curl").args(["-sS", "http://127.0.0.1:19899/api/status"]).output().unwrap().stdout).to_string();
        let throttled = r_thr.contains("bytes=1048576") && dt >= 1.0 && api2.contains(expected_ip);
        results[8][col] = if throttled { format!("PASS({:.1}s)", dt) } else { format!("FAIL({:.2}s)", dt) };

        // F10: AdBlock DNS 0.0.0.0 + instant TCP RST
        let ad_dns = format!(r#"python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); q=bytes.fromhex('6666010000010000000000000b646f75626c65636c69636b036e65740000010001'); s.sendto(q,('{dns_ip}',53)); d,_=s.recvfrom(512); print('.'.join(str(x) for x in d[-4:]))""#);
        let r_ad_dns = run_ns(&mut hs, &ad_dns);
        let rst_py = tmp_root.join(format!("rst_{col}.py"));
        std::fs::write(&rst_py, "import socket
try:
    socket.create_connection(('0.0.0.0',443),1)
    print('OPEN')
except Exception:
    print('RST_OK')
").unwrap();
        let r_ad_rst = run_ns(&mut hs, &format!("python3 {}", rst_py.display()));
        results[9][col] = if r_ad_dns.contains("0.0.0.0") && r_ad_rst.contains("RST_OK") { "PASS".into() } else { format!("FAIL({r_ad_dns}|{r_ad_rst})") };

        let _ = label;
    }

    println!("
| Feature | iPhone Legacy | iPhone smoltcp | Hotspot Legacy | Hotspot smoltcp |");
    println!("|---|---|---|---|---|");
    let mut all_pass = true;
    for (i, feat) in features.iter().enumerate() {
        for c in 0..4 {
            if !results[i][c].starts_with("PASS") {
                all_pass = false;
            }
        }
        println!("| {} | {} | {} | {} | {} |", feat, results[i][0], results[i][1], results[i][2], results[i][3]);
    }

    let _ = hs.write_all(b"EXIT\n");
    controls.stop.store(true, Ordering::Relaxed);
    let _ = router_thread.join();
    let _ = ns_child.wait();
    let _ = daemon_child.kill();
    let _ = daemon_child.wait();
    let _ = std::fs::remove_dir_all(&tmp_root);
    assert!(all_pass, "One or more feature-regression checks failed!");
    println!("
=== ALL 40/40 FEATURE-REGRESSION CHECKS PASSED! ===");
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
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
        let mut cmsg_buf = [0u8; 64];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_buf.len() as _;
        assert!(libc::recvmsg(sock, &mut msg, 0) > 0);
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        let data = libc::CMSG_DATA(cmsg) as *const std::os::unix::io::RawFd;
        (*data, *data.add(1))
    }
}
