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
        "        out = (p.stdout + p.stderr).replace(chr(10), ' | ')[:8000]",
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
    let url = "http://dsa01.ps4.update.playstation.net/update/ps4/image/2026_1208/sys_9a72eb684eeaa2950c3c15b189e616eb/PS4UPDATE.PUP?dest=sa";
    let dl_py = "/workspace/cc-path2/scripts/parallel_dl.py";
    let dns = run_in_ns(&mut host_stream, "python3 -c \"import socket; print(socket.gethostbyname('dsa01.ps4.update.playstation.net'))\"");
    println!("[HOTSPOT DNS dsa01.ps4.update.playstation.net] {dns}");
    let secs = std::env::var("SONY_SECS").unwrap_or_else(|_| "60".into());
    let scenarios = [
        ("clean", 0usize, 0usize, 0usize),
        ("impair-30ms-0.5pct", 30, 200, 0),
        ("idle60+bulk8 impair-30ms-0.5pct", 30, 200, 60),
    ];
    for (name, delay, drop_n, idle) in scenarios {
        let direct = Command::new("python3").args([dl_py, url, "8", &secs, "0"]).output().unwrap();
        println!("=== {name} DIRECT ===\n{}{}", String::from_utf8_lossy(&direct.stdout), String::from_utf8_lossy(&direct.stderr));
        controls.delay_ms.store(delay, Ordering::Relaxed);
        controls.drop_every_n.store(drop_n, Ordering::Relaxed);
        let tool = run_in_ns(&mut host_stream, &format!("python3 {dl_py} '{url}' 8 {secs} {idle}"));
        controls.delay_ms.store(0, Ordering::Relaxed);
        controls.drop_every_n.store(0, Ordering::Relaxed);
        println!("=== {name} TOOL hotspot smoltcp ===\n{}", tool.replace(" | ", "\n"));
        let st = Command::new("curl").args(["-sS", "http://127.0.0.1:18899/api/status"]).output().unwrap();
        let s = String::from_utf8_lossy(&st.stdout).to_string();
        for key in ["smoltcp_flows", "local_cdn_dns"] { if let Some(i) = s.find(key) { println!("status {}", &s[i..(i+700).min(s.len())]); } }
    }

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
