//! Realistic apples-to-apples Hotspot Wi-Fi + WAN benchmark:
//! Topology:
//!   Client NS (172.20.10.7, tap0)
//!     <-- Wi-Fi wire: 3 ms RTT (1.5 ms each way) + 0.5% or 1.0% random packet loss -->
//!   Router/iPhone NS (172.20.10.1 / 10.200.0.1)
//!     - DIRECT mode: pure Linux kernel ip_forward=1 (no Cellular Curse)
//!     - TOOL mode:   utun.rs (smoltcp) -> cellular-curse-daemon SOCKS5 -> kernel WAN socket
//!     <-- WAN wire: 40 ms RTT (20 ms each way) -->
//!   Origin NS (10.200.0.2:80, tun0): multi-threaded Rust HTTP/1.1 206 Range server (504 MB file)

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("e2e_realistic_bench only runs on Linux");
}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 {
        match args[1].as_str() {
            "--origin" => {
                run_origin_ns(args[2].parse().unwrap());
                return;
            }
            "--router-direct" => {
                run_router_direct_ns(args[2].parse().unwrap());
                return;
            }
            "--router-tool" => {
                run_router_tool_ns(args[2].parse().unwrap(), &args[3], &args[4]);
                return;
            }
            "--client" => {
                run_client_ns(args[2].parse().unwrap());
                return;
            }
            _ => {}
        }
    }
    run_coordinator();
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use cellular_curse_core::config::CellularCurseConfig;
    use cellular_curse_core::utun::linux_e2e::{run_e2e_router, E2eControls};
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::os::unix::io::{FromRawFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const FILE_SIZE: u64 = 504_153_600;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: u16 = 0x0001;
    const IFF_TAP: u16 = 0x0002;
    const IFF_NO_PI: u16 = 0x1000;

    fn open_tun_tap(name: &str, flags: u16) -> RawFd {
        unsafe {
            let fd = libc::open(b"/dev/net/tun\0".as_ptr() as *const libc::c_char, libc::O_RDWR);
            assert!(fd >= 0, "open /dev/net/tun failed");
            let mut ifr = [0u8; 40];
            let nb = name.as_bytes();
            ifr[..nb.len().min(15)].copy_from_slice(&nb[..nb.len().min(15)]);
            ifr[16..18].copy_from_slice(&(flags | IFF_NO_PI).to_ne_bytes());
            assert_eq!(libc::ioctl(fd, TUNSETIFF as _, ifr.as_mut_ptr()), 0, "TUNSETIFF failed");
            fd
        }
    }

    fn sh(cmd: &str) {
        let st = Command::new("sh").args(["-c", cmd]).status().expect("sh");
        assert!(st.success(), "cmd failed: {cmd}");
    }

    fn send_fds(sock: RawFd, fds: &[RawFd]) {
        unsafe {
            let mut buf = [b'F'; 2];
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut cmsg_buf = [0u8; 64];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = libc::CMSG_SPACE((std::mem::size_of::<RawFd>() * fds.len()) as u32) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN((std::mem::size_of::<RawFd>() * fds.len()) as u32) as _;
            let data = libc::CMSG_DATA(cmsg) as *mut RawFd;
            for (i, &fd) in fds.iter().enumerate() {
                *data.add(i) = fd;
            }
            assert!(libc::sendmsg(sock, &msg, 0) > 0, "sendmsg failed");
        }
    }

    fn recv_fds(sock: RawFd, count: usize) -> Vec<RawFd> {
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
            assert!(libc::recvmsg(sock, &mut msg, 0) > 0, "recvmsg failed");
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null(), "missing SCM_RIGHTS");
            let data = libc::CMSG_DATA(cmsg) as *const RawFd;
            (0..count).map(|i| *data.add(i)).collect()
        }
    }

    fn set_nonblock(fd: RawFd) {
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
    }

    fn set_sock_bufs(fd: RawFd, bytes: libc::c_int) {
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &bytes as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &bytes as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    pub fn run_origin_ns(sock_fd: RawFd) {
        let tun = open_tun_tap("tun0", IFF_TUN);
        send_fds(sock_fd, &[tun]);
        unsafe { libc::close(tun); }
        sh("ip link set lo up");
        sh("ip link set tun0 up mtu 1500");
        sh("ip addr add 10.200.0.2/24 dev tun0");
        sh("ip route replace default via 10.200.0.1 dev tun0");
        sh("ip route replace 172.20.10.0/24 via 10.200.0.1 dev tun0");

        let listener = TcpListener::bind("10.200.0.2:80").expect("bind origin :80");
        let chunk = Arc::new(vec![0x5Au8; 64 * 1024]);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let c = Arc::clone(&chunk);
                std::thread::spawn(move || handle_http(stream, &c));
            }
        });

        let mut s = unsafe { UnixStream::from_raw_fd(sock_fd) };
        let _ = s.write_all(b"READY\n");
        let mut r = BufReader::new(s);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
    }

    fn handle_http(mut s: std::net::TcpStream, chunk: &[u8]) {
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_secs(90)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
        let mut req_buf = [0u8; 4096];
        loop {
            let mut filled = 0usize;
            let mut found = None;
            while filled < req_buf.len() {
                match s.read(&mut req_buf[filled..]) {
                    Ok(0) => return,
                    Ok(n) => {
                        filled += n;
                        if let Some(pos) = req_buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                            found = Some(pos + 4);
                            break;
                        }
                    }
                    Err(_) => return,
                }
            }
            let Some(end_hdr) = found else { return };
            let req = String::from_utf8_lossy(&req_buf[..end_hdr]);
            let first = req.lines().next().unwrap_or("");
            let is_head = first.starts_with("HEAD ");
            let close = req.to_ascii_lowercase().contains("connection: close");
            let mut range: Option<(u64, u64)> = None;
            for line in req.lines() {
                let lower = line.to_ascii_lowercase();
                if let Some(rest) = lower.strip_prefix("range: bytes=") {
                    if let Some((a, b)) = rest.trim().split_once('-') {
                        if let Ok(start) = a.trim().parse::<u64>() {
                            let end = b.trim().parse::<u64>().unwrap_or(FILE_SIZE - 1).min(FILE_SIZE - 1);
                            if start <= end {
                                range = Some((start, end));
                            }
                        }
                    }
                }
            }
            let (status, start, end) = match range {
                Some((a, b)) => ("206 Partial Content", a, b),
                None => ("200 OK", 0, FILE_SIZE - 1),
            };
            let len = end - start + 1;
            let conn_hdr = if close { "close" } else { "keep-alive" };
            let hdr = if range.is_some() {
                format!(
                    "HTTP/1.1 {status}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{FILE_SIZE}\r\nContent-Length: {len}\r\nConnection: {conn_hdr}\r\n\r\n"
                )
            } else {
                format!(
                    "HTTP/1.1 {status}\r\nAccept-Ranges: bytes\r\nContent-Length: {len}\r\nConnection: {conn_hdr}\r\n\r\n"
                )
            };
            if s.write_all(hdr.as_bytes()).is_err() {
                return;
            }
            if !is_head {
                let mut rem = len as usize;
                while rem > 0 {
                    let take = rem.min(chunk.len());
                    if s.write_all(&chunk[..take]).is_err() {
                        return;
                    }
                    rem -= take;
                }
            }
            if close {
                let _ = s.shutdown(std::net::Shutdown::Write);
                let mut drain = [0u8; 64];
                while let Ok(k) = s.read(&mut drain) {
                    if k == 0 { break; }
                }
                return;
            }
        }
    }

    pub fn run_router_direct_ns(sock_fd: RawFd) {
        let tap = open_tun_tap("tap0", IFF_TAP);
        let tun = open_tun_tap("tun0", IFF_TUN);
        send_fds(sock_fd, &[tap, tun]);
        unsafe {
            libc::close(tap);
            libc::close(tun);
        }
        sh("ip link set lo up");
        sh("ip link set tap0 address 12:34:56:78:9a:bc up mtu 1500");
        sh("ip addr add 172.20.10.1/24 dev tap0");
        sh("ip link set tun0 up mtu 1500");
        sh("ip addr add 10.200.0.1/24 dev tun0");
        sh("echo 1 > /proc/sys/net/ipv4/ip_forward");

        let mut s = unsafe { UnixStream::from_raw_fd(sock_fd) };
        let _ = s.write_all(b"READY\n");
        let mut r = BufReader::new(s);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
    }

    pub fn run_router_tool_ns(sock_fd: RawFd, daemon_bin: &str, daemon_cfg: &str) {
        let tun = open_tun_tap("tun0", IFF_TUN);
        let mut sv = [0i32; 2];
        unsafe {
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()), 0);
        }
        set_sock_bufs(sv[0], 4 * 1024 * 1024);
        set_sock_bufs(sv[1], 4 * 1024 * 1024);
        let tap_wire_fd = sv[0];
        let tap_local_fd = sv[1];
        send_fds(sock_fd, &[tap_wire_fd, tun]);
        unsafe {
            libc::close(tap_wire_fd);
            libc::close(tun);
        }
        sh("ip link set lo up");
        sh("ip link set tun0 up mtu 1500");
        sh("ip addr add 10.200.0.1/24 dev tun0");
        sh("echo 0 > /proc/sys/net/ipv4/ip_forward");

        let mut daemon = Command::new(daemon_bin)
            .args(["--config", daemon_cfg])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon in router ns");

        for _ in 0..50 {
            if std::net::TcpStream::connect("127.0.0.1:18809").is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }

        let controls = Arc::new(E2eControls::default());
        let ctrl_t = Arc::clone(&controls);
        let router_t = std::thread::spawn(move || {
            run_e2e_router(
                tap_local_fd,
                -1,
                Ipv4Addr::new(172, 20, 10, 1),
                [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
                18809,
                18553,
                ctrl_t,
            );
        });

        let mut s = unsafe { UnixStream::from_raw_fd(sock_fd) };
        let _ = s.write_all(b"READY\n");
        let mut r = BufReader::new(s.try_clone().unwrap());
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let cmd = line.trim();
            if cmd == "EXIT" {
                break;
            } else if cmd == "DIAG" {
                let diag = cellular_curse_core::tcp_stack::smoltcp_flows_snapshot();
                let j = format!("total={} bulk={} next_tx_kb={} next_rx_kb={} top={:?}", diag.total_sessions, diag.bulk_sessions, diag.next_tx_buf_kb, diag.next_rx_buf_kb, diag.top_flows.iter().take(3).map(|f| format!("{}kbps tx={}K retx={}", f.recent_kbps, f.tx_buf_kb, f.retransmits)).collect::<Vec<_>>());
                let _ = s.write_all(format!("{j}\n").as_bytes());
            }
        }
        controls.stop.store(true, Ordering::Relaxed);
        let _ = router_t.join();
        let _ = daemon.kill();
        let _ = daemon.wait();
    }

    pub fn run_client_ns(sock_fd: RawFd) {
        let tap = open_tun_tap("tap0", IFF_TAP);
        send_fds(sock_fd, &[tap]);
        unsafe { libc::close(tap); }
        sh("ip link set lo up");
        sh("ip link set tap0 up mtu 1500");
        sh("ip addr add 172.20.10.7/24 dev tap0");
        sh("ip neigh replace 172.20.10.1 lladdr 12:34:56:78:9a:bc dev tap0 nud permanent");
        sh("ip route replace default via 172.20.10.1 dev tap0");

        let mut s = unsafe { UnixStream::from_raw_fd(sock_fd) };
        let _ = s.write_all(b"READY\n");
        let mut r = BufReader::new(s.try_clone().unwrap());
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let cmd = line.trim();
            if cmd == "EXIT" {
                break;
            }
            let out = Command::new("sh").args(["-c", cmd]).output().expect("client cmd");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .replace('\n', " | ");
            let _ = s.write_all(format!("RC={} {}\n", out.status.code().unwrap_or(-1), text).as_bytes());
        }
    }

    struct WireStats {
        a_to_b: AtomicU64,
        b_to_a: AtomicU64,
        dropped_b_to_a: AtomicU64,
    }

    /// Bidirectional userspace wire with exact one-way delay (microseconds) and random
    /// packet loss (parts per 10,000) on B->A (server->client) data packets (> 80 B).
    fn spawn_wire(
        fd_a: RawFd,
        fd_b: RawFd,
        one_way_us: u64,
        loss_ppm_b_to_a: u64, // e.g., 5000 = 0.5%, 10000 = 1.0% (out of 1_000_000)
        stop: Arc<AtomicBool>,
    ) -> (std::thread::JoinHandle<()>, Arc<WireStats>) {
        set_nonblock(fd_a);
        set_nonblock(fd_b);
        let stats = Arc::new(WireStats {
            a_to_b: AtomicU64::new(0),
            b_to_a: AtomicU64::new(0),
            dropped_b_to_a: AtomicU64::new(0),
        });
        let st = Arc::clone(&stats);
        let h = std::thread::spawn(move || {
            let mut q_ab: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut q_ba: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut buf = vec![0u8; 4096];
            let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
            let mut next_u64 = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let delay = Duration::from_micros(one_way_us);
            let mut pfds = [
                libc::pollfd { fd: fd_a, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: fd_b, events: libc::POLLIN, revents: 0 },
            ];
            while !stop.load(Ordering::Relaxed) {
                let mut did_work = false;
                // Drain A -> B
                for _ in 0..1024 {
                    let n = unsafe { libc::read(fd_a, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                    if n <= 0 { break; }
                    did_work = true;
                    st.a_to_b.fetch_add(1, Ordering::Relaxed);
                    if one_way_us == 0 {
                        unsafe { let _ = libc::write(fd_b, buf.as_ptr() as *const libc::c_void, n as usize); }
                    } else {
                        q_ab.push_back((Instant::now() + delay, buf[..n as usize].to_vec()));
                    }
                }
                // Drain B -> A
                for _ in 0..1024 {
                    let n = unsafe { libc::read(fd_b, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                    if n <= 0 { break; }
                    did_work = true;
                    let len = n as usize;
                    if loss_ppm_b_to_a > 0 && len > 80 && (next_u64() % 1_000_000) < loss_ppm_b_to_a {
                        st.dropped_b_to_a.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    st.b_to_a.fetch_add(1, Ordering::Relaxed);
                    if one_way_us == 0 {
                        unsafe { let _ = libc::write(fd_a, buf.as_ptr() as *const libc::c_void, len); }
                    } else {
                        q_ba.push_back((Instant::now() + delay, buf[..len].to_vec()));
                    }
                }
                // Flush due packets
                let now = Instant::now();
                while let Some((due, _)) = q_ab.front() {
                    if *due <= now {
                        let (_, pkt) = q_ab.pop_front().unwrap();
                        unsafe { let _ = libc::write(fd_b, pkt.as_ptr() as *const libc::c_void, pkt.len()); }
                        did_work = true;
                    } else {
                        break;
                    }
                }
                while let Some((due, _)) = q_ba.front() {
                    if *due <= now {
                        let (_, pkt) = q_ba.pop_front().unwrap();
                        unsafe { let _ = libc::write(fd_a, pkt.as_ptr() as *const libc::c_void, pkt.len()); }
                        did_work = true;
                    } else {
                        break;
                    }
                }
                if !did_work {
                    let mut wait_ms: libc::c_int = 2;
                    let next_due = match (q_ab.front(), q_ba.front()) {
                        (Some((a, _)), Some((b, _))) => Some((*a).min(*b)),
                        (Some((a, _)), None) => Some(*a),
                        (None, Some((b, _))) => Some(*b),
                        (None, None) => None,
                    };
                    if let Some(d) = next_due {
                        let rem = d.saturating_duration_since(Instant::now());
                        if rem <= Duration::from_micros(300) {
                            std::thread::yield_now();
                            continue;
                        }
                        wait_ms = (rem.as_millis() as libc::c_int).clamp(1, 2);
                    }
                    unsafe {
                        let _ = libc::poll(pfds.as_mut_ptr(), 2, wait_ms);
                    }
                }
            }
            unsafe {
                libc::close(fd_a);
                libc::close(fd_b);
            }
        });
        (h, stats)
    }

    fn spawn_ns(exe: &std::path::Path, extra_args: &[&str], fd_count: usize, env_cc: Option<&str>) -> (Child, UnixStream, Vec<RawFd>) {
        let mut sv = [0i32; 2];
        unsafe {
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()), 0);
            let fl = libc::fcntl(sv[1], libc::F_GETFD);
            libc::fcntl(sv[1], libc::F_SETFD, fl & !libc::FD_CLOEXEC);
        }
        let mut cmd = Command::new("unshare");
        cmd.arg("-rn").arg(exe);
        cmd.arg(extra_args[0]).arg(sv[1].to_string());
        for a in &extra_args[1..] {
            cmd.arg(a);
        }
        if let Ok(kb) = std::env::var("CELLULAR_CURSE_SMOLTCP_TX_KB") { cmd.env("CELLULAR_CURSE_SMOLTCP_TX_KB", kb); }
        if let Ok(v) = std::env::var("CELLULAR_CURSE_LOW_LATENCY") { cmd.env("CELLULAR_CURSE_LOW_LATENCY", v); }
        if let Some(cc) = env_cc {
            cmd.env("CELLULAR_CURSE_SMOLTCP_CC", cc);
        }
        let child = cmd.spawn().expect("spawn unshare -rn");
        unsafe { libc::close(sv[1]); }
        let fds = recv_fds(sv[0], fd_count);
        let stream = unsafe { UnixStream::from_raw_fd(sv[0]) };
        let mut r = BufReader::new(stream.try_clone().unwrap());
        let mut ready = String::new();
        r.read_line(&mut ready).expect("ready");
        assert!(ready.trim() == "READY", "unexpected ready: {ready}");
        (child, stream, fds)
    }

    fn run_one(
        exe: &std::path::Path,
        daemon_bin: &std::path::Path,
        daemon_cfg: &std::path::Path,
        tool: bool,
        cc: &str,
        wifi_one_way_us: u64,
        wifi_loss_ppm: u64,
        wan_one_way_us: u64,
        secs: u64,
        idle: usize,
    ) -> (String, String) {
        let (mut orig_child, mut orig_sock, orig_fds) = spawn_ns(exe, &["--origin"], 1, None);
        let (mut cli_child, mut cli_sock, cli_fds) = spawn_ns(exe, &["--client"], 1, None);
        let (mut rtr_child, mut rtr_sock, rtr_fds) = if tool {
            spawn_ns(
                exe,
                &["--router-tool", daemon_bin.to_str().unwrap(), daemon_cfg.to_str().unwrap()],
                2,
                Some(cc),
            )
        } else {
            spawn_ns(exe, &["--router-direct"], 2, None)
        };

        let stop = Arc::new(AtomicBool::new(false));
        let (w_wifi, st_wifi) = spawn_wire(cli_fds[0], rtr_fds[0], wifi_one_way_us, wifi_loss_ppm, Arc::clone(&stop));
        let (w_wan, _st_wan) = spawn_wire(rtr_fds[1], orig_fds[0], wan_one_way_us, 0, Arc::clone(&stop));

        // Optional mid-run smoltcp diag capture
        let diag_out = Arc::new(std::sync::Mutex::new(String::new()));
        let diag_t = if tool && secs >= 10 {
            let mut rs = rtr_sock.try_clone().unwrap();
            let d_out = Arc::clone(&diag_out);
            let wait_s = (secs / 2).clamp(4, 25);
            Some(std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(wait_s));
                if rs.write_all(b"DIAG\n").is_ok() {
                    let mut br = BufReader::new(rs);
                    let mut line = String::new();
                    if br.read_line(&mut line).is_ok() {
                        *d_out.lock().unwrap() = line.trim().to_string();
                    }
                }
            }))
        } else {
            None
        };

        let dl_cmd = if std::env::var("BENCH_PING").ok().as_deref() == Some("1") {
            format!(
                "(python3 /workspace/cc-path2/scripts/parallel_dl.py 'http://10.200.0.2/PS4UPDATE.PUP' 8 {secs} {idle} > /tmp/cc-bench-dl.txt 2>&1 & python3 /tmp/lat_probe.py; wait; cat /tmp/cc-bench-dl.txt)\n"
            )
        } else {
            format!(
                "python3 /workspace/cc-path2/scripts/parallel_dl.py 'http://10.200.0.2/PS4UPDATE.PUP' 8 {secs} {idle}\n"
            )
        };
        cli_sock.write_all(dl_cmd.as_bytes()).unwrap();
        let mut br = BufReader::new(cli_sock.try_clone().unwrap());
        let mut res_line = String::new();
        br.read_line(&mut res_line).unwrap();

        if let Some(t) = diag_t {
            let _ = t.join();
        }
        let diag_str = diag_out.lock().unwrap().clone();
        let dropped = st_wifi.dropped_b_to_a.load(Ordering::Relaxed);
        let delivered = st_wifi.b_to_a.load(Ordering::Relaxed);
        let eff_loss = if dropped + delivered > 0 {
            (dropped as f64) * 100.0 / ((dropped + delivered) as f64)
        } else {
            0.0
        };

        let _ = cli_sock.write_all(b"EXIT\n");
        let _ = rtr_sock.write_all(b"EXIT\n");
        let _ = orig_sock.write_all(b"EXIT\n");
        stop.store(true, Ordering::Relaxed);
        let _ = w_wifi.join();
        let _ = w_wan.join();
        let _ = cli_child.wait();
        let _ = rtr_child.wait();
        let _ = orig_child.wait();

        (
            format!(
                "{} | wifi_b2a_pkts={} dropped={} ({:.2}%)",
                res_line.trim(),
                delivered,
                dropped,
                eff_loss
            ),
            diag_str,
        )
    }

    pub fn run_coordinator() {
        let exe = std::env::current_exe().unwrap();
        let daemon_bin = exe.parent().unwrap().parent().unwrap().join("cellular-curse-daemon");
        assert!(daemon_bin.exists(), "missing daemon binary at {:?}", daemon_bin);

        let tmp = std::env::temp_dir().join(format!("cc-rbench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg_path = tmp.join("daemon.toml");
        let mut dcfg = CellularCurseConfig::default();
        dcfg.safe_standby = false;
        dcfg.utun.enabled = false;
        dcfg.proxy.socks5_port = 18809;
        dcfg.proxy.http_proxy_port = 18808;
        dcfg.proxy.transparent_port = 18800;
        dcfg.dns.listen_port = 18553;
        dcfg.dns.enabled = true;
        dcfg.ui.api_port = 18899;
        dcfg.save(&cfg_path).unwrap();

        let secs: u64 = std::env::var("BENCH_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
        let mode = std::env::var("BENCH_MODE").unwrap_or_else(|_| "full".into());

        if mode == "compare_cc" {
            println!("=== CC COMPARISON (wifi 3ms+0.5% loss, wan 40ms, {secs}s, 8 conns) ===");
            let (dir, _) = run_one(&exe, &daemon_bin, &cfg_path, false, "none", 1500, 5000, 20000, secs, 0);
            println!("DIRECT      : {dir}");
            for cc in ["cubic", "reno", "none"] {
                let (t, d) = run_one(&exe, &daemon_bin, &cfg_path, true, cc, 1500, 5000, 20000, secs, 0);
                println!("TOOL({cc:5}) : {t}");
                if !d.is_empty() {
                    println!("  DIAG({cc}): {}", &d[..d.len().min(320)]);
                }
            }
        } else if mode == "soak" {
            println!("=== SOAK: wifi-3ms-0.5pct + wan-40ms (8 bulk) ({secs}s) TOOL ===");
            let (tool, diag) = run_one(&exe, &daemon_bin, &cfg_path, true, "none", 1500, 5000, 20000, secs, 0);
            println!("TOOL   : {tool}");
            if !diag.is_empty() {
                println!("DIAG   : {}", &diag[..diag.len().min(500)]);
            }
        } else if mode == "one" {
            println!("=== ONE: wifi-3ms-0.5pct + wan-40ms (8 bulk) ({secs}s) ===");
            let (dir, _) = run_one(&exe, &daemon_bin, &cfg_path, false, "none", 1500, 5000, 20000, secs, 0);
            println!("DIRECT : {dir}");
            let (tool, diag) = run_one(&exe, &daemon_bin, &cfg_path, true, "none", 1500, 5000, 20000, secs, 0);
            println!("TOOL   : {tool}");
            if !diag.is_empty() {
                println!("DIAG   : {}", &diag[..diag.len().min(500)]);
            }
        } else {
            let scenarios = [
                ("wifi-3ms-0.5pct + wan-40ms (8 bulk)", 1500u64, 5000u64, 20000u64, 0usize),
                ("wifi-3ms-1.0pct + wan-40ms (8 bulk)", 1500, 10000, 20000, 0),
                ("wifi-3ms-0.5pct + wan-40ms (60 idle + 8 bulk)", 1500, 5000, 20000, 60),
            ];
            for (name, wifi_us, loss_ppm, wan_us, idle) in scenarios {
                println!("\n=== SCENARIO: {name} ({secs}s) ===");
                let (dir, _) = run_one(&exe, &daemon_bin, &cfg_path, false, "none", wifi_us, loss_ppm, wan_us, secs, idle);
                println!("DIRECT : {dir}");
                let (tool, diag) = run_one(&exe, &daemon_bin, &cfg_path, true, "none", wifi_us, loss_ppm, wan_us, secs, idle);
                println!("TOOL   : {tool}");
                if !diag.is_empty() {
                    println!("DIAG   : {}", &diag[..diag.len().min(500)]);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(target_os = "linux")]
use linux_impl::{run_client_ns, run_coordinator, run_origin_ns, run_router_direct_ns, run_router_tool_ns};
