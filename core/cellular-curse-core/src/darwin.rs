use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceAddr {
    pub name: String,
    pub family: String,
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TcpMetrics {
    pub ok: bool,
    pub srtt_ms: u32,
    pub rttvar_ms: u32,
    pub tx_retransmit: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub target_os: String,
    pub hw_machine: String,
    pub os_version: String,
    pub detected_uplink: String,
    pub has_pdp_ip0: bool,
    pub has_bridge100: bool,
    pub utun_ok: bool,
    pub utun_name: String,
    pub utun_errno: i32,
    pub pf_dev_ok: bool,
    pub pf_dev_errno: i32,
    pub raw_hdrincl_ok: bool,
    pub raw_hdrincl_errno: i32,
    pub bound_if_v4_ok: bool,
    pub bound_if_v6_ok: bool,
    pub bound_if_errno: i32,
    pub pcblist_ok: bool,
    pub pcblist_bytes: u32,
    pub libproc_ok: bool,
    pub libproc_pid_count: i32,
    pub iokit_ok: bool,
    pub iopm_sym_ok: bool,
    pub core_telephony_ok: bool,
    pub ct_sym_ok: bool,
    #[serde(default)]
    pub sc_ok: bool,
    #[serde(default)]
    pub sc_write_ok: bool,
    pub nat64_checked: bool,
    pub nat64_v4_found: bool,
    pub nat64_v6_found: bool,
    pub nat64_v6_sample: String,
    pub sysctl_ip_ttl: Option<i32>,
    pub sysctl_ip6_hlim: Option<i32>,
    pub sysctl_ip_forwarding: Option<i32>,
    pub sysctl_tcp_tfo: Option<i32>,
    pub interfaces: Vec<InterfaceAddr>,
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
mod ffi {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;

    #[repr(C)]
    #[derive(Default)]
    struct NpUtunProbe {
        ok: i32,
        err: i32,
        ifname: [c_char; 32],
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpBytesProbe {
        ok: i32,
        err: i32,
        bytes: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpBoundIfProbe {
        v4_ok: i32,
        v6_ok: i32,
        err: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpFrameworksProbe {
        iokit_ok: i32,
        iopm_sym_ok: i32,
        ct_ok: i32,
        ct_sym_ok: i32,
        sc_ok: i32,
        sc_write_ok: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct NpTcpMetrics {
        ok: i32,
        srtt_ms: u32,
        rttvar_ms: u32,
        tx_retransmit: u32,
    }

    extern "C" {
        fn np_open_utun(
            ifname_out: *mut c_char,
            ifname_len: usize,
            err_out: *mut i32,
        ) -> i32;
        fn np_fd_set_nonblocking(fd: i32, nonblocking: i32, err_out: *mut i32) -> i32;
        fn np_utun_read(fd: i32, buf: *mut u8, len: usize, err_out: *mut i32) -> i32;
        fn np_utun_write(fd: i32, buf: *const u8, len: usize, err_out: *mut i32) -> i32;
        fn np_close_fd(fd: i32) -> i32;
        fn np_set_tcp_maxseg(fd: i32, mss: i32, err_out: *mut i32) -> i32;
        fn np_set_iface_ipv6_disabled(
            ifname: *const c_char,
            disable: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_sc_apply_system_proxy(
            enable: i32,
            proxy_host: *const c_char,
            http_port: i32,
            socks_port: i32,
            pac_url: *const c_char,
            dns_ip: *const c_char,
            services_updated_out: *mut i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_probe_utun(out: *mut NpUtunProbe) -> i32;
        fn np_probe_pf_dev(err_out: *mut i32) -> i32;
        fn np_probe_raw_hdrincl(err_out: *mut i32) -> i32;
        fn np_probe_bound_if(
            ifname: *const c_char,
            out: *mut NpBoundIfProbe,
        ) -> i32;
        fn np_probe_pcblist_n(out: *mut NpBytesProbe) -> i32;
        fn np_probe_libproc(pid_count_out: *mut i32, err_out: *mut i32) -> i32;
        fn np_probe_frameworks(out: *mut NpFrameworksProbe);
        fn np_sysctl_get_i32(name: *const c_char, val_out: *mut i32) -> i32;
        fn np_sysctl_set_i32(
            name: *const c_char,
            val: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_sysctl_get_str(
            name: *const c_char,
            buf: *mut c_char,
            buf_len: usize,
        ) -> i32;
        fn np_list_interfaces(buf: *mut c_char, buf_len: usize) -> i32;
        fn np_bind_socket_if(
            fd: i32,
            is_v6: i32,
            ifname: *const c_char,
            err_out: *mut i32,
        ) -> i32;
        fn np_tcp_connect_bound_v4(
            ip_host: u32,
            port_host: u16,
            ifname: *const c_char,
            timeout_ms: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_socket_ttl(
            fd: i32,
            is_v6: i32,
            ttl: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_net_service_type(
            fd: i32,
            svc_type: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_ack_priority(
            fd: i32,
            is_v6: i32,
            enable: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_socket_buffers(
            fd: i32,
            rcvbuf: i32,
            sndbuf: i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_set_socket_keepalive(
            fd: i32,
            idle: i32,
            interval: i32,
            count: i32,
        ) -> i32;
        fn np_get_tcp_metrics(fd: i32, out: *mut NpTcpMetrics) -> i32;
        fn np_keep_awake_set(enable: i32) -> i32;
        fn np_pf_natlook_v4(
            src_ip_be: u32,
            src_port_be: u16,
            dst_ip_be: u32,
            dst_port_be: u16,
            orig_ip_be_out: *mut u32,
            orig_port_be_out: *mut u16,
        ) -> i32;
        fn np_interface_ipv4_cidr(
            ifname: *const c_char,
            ip_out: *mut c_char,
            ip_len: usize,
            cidr_out: *mut c_char,
            cidr_len: usize,
        ) -> i32;
        fn np_interface_mac(ifname: *const c_char, mac_out: *mut u8) -> i32;
        fn np_bind_udp_reuse_v4(ipv4_be: u32, port: u16, err_out: *mut i32) -> i32;
        fn np_bind_udp_reuse_v6_ll(ifname: *const c_char, port: u16, err_out: *mut i32) -> i32;
        fn np_raise_jetsam_limit() -> i32;
        fn np_process_rss_kb() -> u64;
        fn np_open_bpf_iface(
            ifname: *const c_char,
            buflen_out: *mut i32,
            err_out: *mut i32,
        ) -> i32;
        fn np_bpf_read(fd: i32, buf: *mut u8, len: usize, err_out: *mut i32) -> i32;
        fn np_bpf_write(fd: i32, buf: *const u8, len: usize, err_out: *mut i32) -> i32;
    }

    pub fn sysctl_get_i32(name: &str) -> Option<i32> {
        let c = CString::new(name).ok()?;
        let mut val = 0i32;
        if unsafe { np_sysctl_get_i32(c.as_ptr(), &mut val) } == 1 {
            Some(val)
        } else {
            None
        }
    }

    pub fn sysctl_set_i32(name: &str, val: i32) -> Result<(), i32> {
        let c = CString::new(name).map_err(|_| 22)?;
        let mut err = 0i32;
        if unsafe { np_sysctl_set_i32(c.as_ptr(), val, &mut err) } == 1 {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub fn sysctl_get_str(name: &str) -> String {
        let Ok(c) = CString::new(name) else {
            return String::new();
        };
        let mut buf = [0u8; 128];
        let ok = unsafe {
            np_sysctl_get_str(
                c.as_ptr(),
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
            )
        };
        if ok == 1 {
            unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
                .to_string_lossy()
                .to_string()
        } else {
            String::new()
        }
    }

    pub fn list_interfaces() -> Vec<InterfaceAddr> {
        let mut buf = vec![0u8; 16384];
        let ok = unsafe {
            np_list_interfaces(buf.as_mut_ptr() as *mut c_char, buf.len())
        };
        if ok != 1 {
            return Vec::new();
        }
        let s = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .to_string();
        s.lines()
            .filter_map(|line| {
                let mut parts = line.split('|');
                Some(InterfaceAddr {
                    name: parts.next()?.to_string(),
                    family: parts.next()?.to_string(),
                    address: parts.next()?.to_string(),
                })
            })
            .collect()
    }

    pub fn probe_native() -> CapabilityReport {
        let interfaces = list_interfaces();
        let has_pdp_ip0 = interfaces.iter().any(|i| i.name == "pdp_ip0");
        let has_bridge100 = interfaces.iter().any(|i| i.name == "bridge100");
        let detected_uplink = select_best_uplink(&interfaces);

        let mut utun = NpUtunProbe::default();
        unsafe { np_probe_utun(&mut utun) };
        let utun_name = unsafe { CStr::from_ptr(utun.ifname.as_ptr()) }
            .to_string_lossy()
            .to_string();

        let mut pf_err = 0i32;
        let pf_ok = unsafe { np_probe_pf_dev(&mut pf_err) } == 1;

        let mut raw_err = 0i32;
        let raw_ok = unsafe { np_probe_raw_hdrincl(&mut raw_err) } == 1;

        let mut bound = NpBoundIfProbe::default();
        if let Ok(c_if) = CString::new(detected_uplink.as_str()) {
            unsafe { np_probe_bound_if(c_if.as_ptr(), &mut bound) };
        }

        let mut pcb = NpBytesProbe::default();
        unsafe { np_probe_pcblist_n(&mut pcb) };

        let mut pid_cnt = 0i32;
        let mut lp_err = 0i32;
        let lp_ok = unsafe { np_probe_libproc(&mut pid_cnt, &mut lp_err) } == 1;

        let mut fw = NpFrameworksProbe::default();
        unsafe { np_probe_frameworks(&mut fw) };

        let (mut nat64_checked, mut nat64_v4, mut nat64_v6, mut nat64_sample) = detect_nat64();
        if (!nat64_v6 || nat64_v4) && interface_is_ipv6_only(&interfaces, &detected_uplink) {
            nat64_checked = true;
            nat64_v4 = false;
            nat64_v6 = true;
            if nat64_sample.is_empty() {
                nat64_sample = interfaces
                    .iter()
                    .find(|i| {
                        i.name == detected_uplink
                            && i.family == "v6"
                            && !i.address.starts_with("fe80:")
                            && i.address != "::1"
                    })
                    .map(|i| i.address.clone())
                    .unwrap_or_default();
            }
        }

        CapabilityReport {
            target_os: std::env::consts::OS.to_string(),
            hw_machine: sysctl_get_str("hw.machine"),
            os_version: sysctl_get_str("kern.osproductversion"),
            detected_uplink,
            has_pdp_ip0,
            has_bridge100,
            utun_ok: utun.ok == 1,
            utun_name,
            utun_errno: utun.err,
            pf_dev_ok: pf_ok,
            pf_dev_errno: pf_err,
            raw_hdrincl_ok: raw_ok,
            raw_hdrincl_errno: raw_err,
            bound_if_v4_ok: bound.v4_ok == 1,
            bound_if_v6_ok: bound.v6_ok == 1,
            bound_if_errno: bound.err,
            pcblist_ok: pcb.ok == 1,
            pcblist_bytes: pcb.bytes,
            libproc_ok: lp_ok,
            libproc_pid_count: pid_cnt,
            iokit_ok: fw.iokit_ok == 1,
            iopm_sym_ok: fw.iopm_sym_ok == 1,
            core_telephony_ok: fw.ct_ok == 1,
            ct_sym_ok: fw.ct_sym_ok == 1,
            sc_ok: fw.sc_ok == 1,
            sc_write_ok: fw.sc_write_ok == 1,
            nat64_checked,
            nat64_v4_found: nat64_v4,
            nat64_v6_found: nat64_v6,
            nat64_v6_sample: nat64_sample,
            sysctl_ip_ttl: sysctl_get_i32("net.inet.ip.ttl"),
            sysctl_ip6_hlim: sysctl_get_i32("net.inet6.ip6.hlim"),
            sysctl_ip_forwarding: sysctl_get_i32("net.inet.ip.forwarding"),
            sysctl_tcp_tfo: sysctl_get_i32("net.inet.tcp.fastopen"),
            interfaces,
        }
    }

    pub fn bind_socket_if(
        fd: i32,
        is_v6: bool,
        ifname: &str,
    ) -> Result<(), i32> {
        let c = CString::new(ifname).map_err(|_| 22)?;
        let mut err = 0i32;
        let ok = unsafe {
            np_bind_socket_if(
                fd,
                if is_v6 { 1 } else { 0 },
                c.as_ptr(),
                &mut err,
            )
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn tcp_connect_bound_v4(
        ip: std::net::Ipv4Addr,
        port: u16,
        ifname: &str,
        timeout_ms: i32,
    ) -> Result<i32, i32> {
        let c = CString::new(ifname).map_err(|_| 22)?;
        let mut err = 0i32;
        let fd = unsafe {
            np_tcp_connect_bound_v4(u32::from(ip), port, c.as_ptr(), timeout_ms, &mut err)
        };
        if fd >= 0 { Ok(fd) } else { Err(err) }
    }

    pub fn set_socket_ttl(fd: i32, is_v6: bool, ttl: u8) -> Result<(), i32> {
        let mut err = 0i32;
        let ok = unsafe {
            np_set_socket_ttl(
                fd,
                if is_v6 { 1 } else { 0 },
                ttl as i32,
                &mut err,
            )
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn set_net_service_type(fd: i32, svc_type: i32) -> Result<(), i32> {
        let mut err = 0i32;
        if unsafe { np_set_net_service_type(fd, svc_type, &mut err) } == 1 {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub fn set_ack_priority(
        fd: i32,
        is_v6: bool,
        enable: bool,
    ) -> Result<(), i32> {
        let mut err = 0i32;
        let ok = unsafe {
            np_set_ack_priority(
                fd,
                if is_v6 { 1 } else { 0 },
                if enable { 1 } else { 0 },
                &mut err,
            )
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn set_socket_buffers(
        fd: i32,
        rcvbuf: i32,
        sndbuf: i32,
    ) -> Result<(), i32> {
        let mut err = 0i32;
        let ok = unsafe {
            np_set_socket_buffers(fd, rcvbuf, sndbuf, &mut err)
        };
        if ok == 1 { Ok(()) } else { Err(err) }
    }

    pub fn set_socket_keepalive(
        fd: i32,
        idle: i32,
        interval: i32,
        count: i32,
    ) {
        unsafe {
            np_set_socket_keepalive(fd, idle, interval, count);
        }
    }

    pub fn get_tcp_metrics(fd: i32) -> TcpMetrics {
        let mut m = NpTcpMetrics::default();
        if unsafe { np_get_tcp_metrics(fd, &mut m) } == 1 {
            TcpMetrics {
                ok: true,
                srtt_ms: m.srtt_ms,
                rttvar_ms: m.rttvar_ms,
                tx_retransmit: m.tx_retransmit,
            }
        } else {
            TcpMetrics::default()
        }
    }

    pub fn keep_awake_set(enable: bool) -> bool {
        unsafe { np_keep_awake_set(if enable { 1 } else { 0 }) == 1 }
    }

    pub fn pf_natlook_v4(
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<SocketAddr> {
        let (IpAddr::V4(s4), IpAddr::V4(d4)) = (src.ip(), dst.ip()) else {
            return None;
        };
        let mut orig_ip_be = 0u32;
        let mut orig_port_be = 0u16;
        let ok = unsafe {
            np_pf_natlook_v4(
                u32::from_ne_bytes(s4.octets()),
                src.port().to_be(),
                u32::from_ne_bytes(d4.octets()),
                dst.port().to_be(),
                &mut orig_ip_be,
                &mut orig_port_be,
            )
        };
        if ok == 1 {
            let ip = Ipv4Addr::from(orig_ip_be.to_ne_bytes());
            let port = u16::from_be(orig_port_be);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        } else {
            None
        }
    }

    pub fn interface_ipv4_cidr(ifname: &str) -> Option<(String, String)> {
        let c = CString::new(ifname).ok()?;
        let mut ip_buf = [0u8; 64];
        let mut cidr_buf = [0u8; 64];
        let ok = unsafe {
            np_interface_ipv4_cidr(
                c.as_ptr(),
                ip_buf.as_mut_ptr() as *mut c_char,
                ip_buf.len(),
                cidr_buf.as_mut_ptr() as *mut c_char,
                cidr_buf.len(),
            )
        };
        if ok == 1 {
            let ip = unsafe { CStr::from_ptr(ip_buf.as_ptr() as *const c_char) }
                .to_string_lossy()
                .to_string();
            let cidr = unsafe { CStr::from_ptr(cidr_buf.as_ptr() as *const c_char) }
                .to_string_lossy()
                .to_string();
            if !ip.is_empty() && !cidr.is_empty() {
                return Some((ip, cidr));
            }
        }
        None
    }

    pub fn bind_udp_reuse_v4(ip: std::net::Ipv4Addr, port: u16) -> Result<i32, i32> {
        let mut err = 0i32;
        let ip_be = u32::from_ne_bytes(ip.octets());
        let fd = unsafe { np_bind_udp_reuse_v4(ip_be, port, &mut err) };
        if fd >= 0 { Ok(fd) } else { Err(err) }
    }

    pub fn raise_jetsam_limit() -> i32 {
        unsafe { np_raise_jetsam_limit() }
    }

    pub fn process_rss_kb() -> u64 {
        unsafe { np_process_rss_kb() }
    }

    pub fn bind_udp_reuse_v6_ll(ifname: &str, port: u16) -> Result<i32, i32> {
        let c_name = CString::new(ifname).map_err(|_| 22)?;
        let mut err = 0i32;
        let fd = unsafe { np_bind_udp_reuse_v6_ll(c_name.as_ptr(), port, &mut err) };
        if fd >= 0 { Ok(fd) } else { Err(err) }
    }

    pub fn interface_mac(ifname: &str) -> Option<[u8; 6]> {
        let c_if = CString::new(ifname).ok()?;
        let mut mac = [0u8; 6];
        let ok = unsafe { np_interface_mac(c_if.as_ptr(), mac.as_mut_ptr()) };
        if ok != 0 { Some(mac) } else { None }
    }

    pub fn open_bpf_iface(ifname: &str) -> Result<(i32, usize), i32> {
        let c = CString::new(ifname).map_err(|_| 22)?;
        let mut buflen = 0i32;
        let mut err = 0i32;
        let fd = unsafe { np_open_bpf_iface(c.as_ptr(), &mut buflen, &mut err) };
        if fd >= 0 {
            let blen = if buflen > 0 { buflen as usize } else { 32768 };
            Ok((fd, blen))
        } else {
            Err(err)
        }
    }

    pub fn bpf_read(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let mut err = 0i32;
        let n = unsafe { np_bpf_read(fd, buf.as_mut_ptr(), buf.len(), &mut err) };
        if n >= 0 {
            Ok(n as usize)
        } else {
            Err(err)
        }
    }

    pub fn bpf_write(fd: i32, buf: &[u8]) -> Result<usize, i32> {
        let mut err = 0i32;
        let n = unsafe { np_bpf_write(fd, buf.as_ptr(), buf.len(), &mut err) };
        if n >= 0 {
            Ok(n as usize)
        } else {
            Err(err)
        }
    }


    pub fn open_utun() -> Result<(i32, String), i32> {
        let mut name_buf = [0 as c_char; 32];
        let mut err: i32 = 0;
        let fd = unsafe { np_open_utun(name_buf.as_mut_ptr(), name_buf.len(), &mut err) };
        if fd >= 0 {
            let name = unsafe { CStr::from_ptr(name_buf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            Ok((fd, name))
        } else {
            Err(err)
        }
    }

    pub fn fd_set_nonblocking(fd: i32, nonblocking: bool) -> Result<(), i32> {
        let mut err: i32 = 0;
        let ok = unsafe { np_fd_set_nonblocking(fd, if nonblocking { 1 } else { 0 }, &mut err) };
        if ok != 0 { Ok(()) } else { Err(err) }
    }

    pub fn utun_read(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        let mut err: i32 = 0;
        let n = unsafe { np_utun_read(fd, buf.as_mut_ptr(), buf.len(), &mut err) };
        if n >= 0 { Ok(n as usize) } else { Err(err) }
    }

    pub fn utun_write(fd: i32, buf: &[u8]) -> Result<usize, i32> {
        let mut err: i32 = 0;
        let n = unsafe { np_utun_write(fd, buf.as_ptr(), buf.len(), &mut err) };
        if n >= 0 { Ok(n as usize) } else { Err(err) }
    }

    pub fn close_fd(fd: i32) {
        unsafe {
            let _ = np_close_fd(fd);
        }
    }

    pub fn set_tcp_maxseg(fd: i32, mss: i32) -> Result<(), i32> {
        let mut err: i32 = 0;
        let ok = unsafe { np_set_tcp_maxseg(fd, mss, &mut err) };
        if ok != 0 { Ok(()) } else { Err(err) }
    }

    pub fn set_iface_ipv6_disabled(ifname: &str, disable: bool) -> Result<(), i32> {
        let c_if = CString::new(ifname).map_err(|_| libc_einval())?;
        let mut err: i32 = 0;
        let ok = unsafe {
            np_set_iface_ipv6_disabled(c_if.as_ptr(), if disable { 1 } else { 0 }, &mut err)
        };
        if ok != 0 { Ok(()) } else { Err(err) }
    }

    pub fn sc_apply_system_proxy(
        enable: bool,
        proxy_host: &str,
        http_port: u16,
        socks_port: u16,
        pac_url: Option<&str>,
        dns_ip: Option<&str>,
    ) -> Result<i32, i32> {
        let c_host = CString::new(proxy_host).map_err(|_| libc_einval())?;
        let c_pac = match pac_url {
            Some(p) if !p.is_empty() => Some(CString::new(p).map_err(|_| libc_einval())?),
            _ => None,
        };
        let c_dns = match dns_ip {
            Some(d) if !d.is_empty() => Some(CString::new(d).map_err(|_| libc_einval())?),
            _ => None,
        };
        let mut updated: i32 = 0;
        let mut err: i32 = 0;
        let ok = unsafe {
            np_sc_apply_system_proxy(
                if enable { 1 } else { 0 },
                c_host.as_ptr(),
                http_port as i32,
                socks_port as i32,
                c_pac.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                c_dns.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                &mut updated,
                &mut err,
            )
        };
        if ok != 0 { Ok(updated) } else { Err(err) }
    }

    #[inline]
    fn libc_einval() -> i32 {
        22
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
mod ffi {
    use super::*;

    pub fn sysctl_get_i32(_name: &str) -> Option<i32> {
        None
    }
    pub fn sysctl_set_i32(_name: &str, _val: i32) -> Result<(), i32> {
        Ok(())
    }
    pub fn list_interfaces() -> Vec<InterfaceAddr> {
        vec![InterfaceAddr {
            name: "lo0".to_string(),
            family: "v4".to_string(),
            address: "127.0.0.1".to_string(),
        }]
    }
    pub fn probe_native() -> CapabilityReport {
        let (nat64_checked, nat64_v4, nat64_v6, nat64_sample) = detect_nat64();
        CapabilityReport {
            target_os: std::env::consts::OS.to_string(),
            hw_machine: std::env::consts::ARCH.to_string(),
            os_version: "non-darwin-host".to_string(),
            detected_uplink: "lo0".to_string(),
            has_pdp_ip0: false,
            has_bridge100: false,
            utun_ok: false,
            utun_name: String::new(),
            utun_errno: 0,
            pf_dev_ok: false,
            pf_dev_errno: 0,
            raw_hdrincl_ok: false,
            raw_hdrincl_errno: 0,
            bound_if_v4_ok: false,
            bound_if_v6_ok: false,
            bound_if_errno: 0,
            pcblist_ok: false,
            pcblist_bytes: 0,
            libproc_ok: false,
            libproc_pid_count: 0,
            iokit_ok: false,
            iopm_sym_ok: false,
            core_telephony_ok: false,
            ct_sym_ok: false,
            sc_ok: false,
            sc_write_ok: false,
            nat64_checked,
            nat64_v4_found: nat64_v4,
            nat64_v6_found: nat64_v6,
            nat64_v6_sample: nat64_sample,
            sysctl_ip_ttl: Some(64),
            sysctl_ip6_hlim: Some(64),
            sysctl_ip_forwarding: Some(0),
            sysctl_tcp_tfo: None,
            interfaces: list_interfaces(),
        }
    }
    pub fn bind_socket_if(
        _fd: i32,
        _is_v6: bool,
        _ifname: &str,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn tcp_connect_bound_v4(
        _ip: std::net::Ipv4Addr,
        _port: u16,
        _ifname: &str,
        _timeout_ms: i32,
    ) -> Result<i32, i32> {
        Err(38)
    }
    pub fn set_socket_ttl(
        _fd: i32,
        _is_v6: bool,
        _ttl: u8,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_net_service_type(
        _fd: i32,
        _svc_type: i32,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_ack_priority(
        _fd: i32,
        _is_v6: bool,
        _enable: bool,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_socket_buffers(
        _fd: i32,
        _rcvbuf: i32,
        _sndbuf: i32,
    ) -> Result<(), i32> {
        Ok(())
    }
    pub fn set_socket_keepalive(
        _fd: i32,
        _idle: i32,
        _interval: i32,
        _count: i32,
    ) {
    }
    pub fn get_tcp_metrics(_fd: i32) -> TcpMetrics {
        TcpMetrics::default()
    }
    pub fn keep_awake_set(_enable: bool) -> bool {
        true
    }
    pub fn pf_natlook_v4(
        _src: SocketAddr,
        _dst: SocketAddr,
    ) -> Option<SocketAddr> {
        None
    }

    pub fn interface_ipv4_cidr(_ifname: &str) -> Option<(String, String)> {
        None
    }

    pub fn bind_udp_reuse_v4(_ip: std::net::Ipv4Addr, _port: u16) -> Result<i32, i32> {
        Err(38)
    }

    pub fn raise_jetsam_limit() -> i32 {
        0
    }

    pub fn process_rss_kb() -> u64 {
        0
    }

    pub fn bind_udp_reuse_v6_ll(_ifname: &str, _port: u16) -> Result<i32, i32> {
        Err(38)
    }

    pub fn interface_mac(_ifname: &str) -> Option<[u8; 6]> {
        None
    }

    pub fn open_bpf_iface(_ifname: &str) -> Result<(i32, usize), i32> {
        Err(78)
    }

    pub fn bpf_read(_fd: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(78)
    }

    pub fn bpf_write(_fd: i32, _buf: &[u8]) -> Result<usize, i32> {
        Err(78)
    }


    pub fn open_utun() -> Result<(i32, String), i32> {
        Err(45)
    }

    pub fn fd_set_nonblocking(_fd: i32, _nonblocking: bool) -> Result<(), i32> {
        Err(45)
    }

    pub fn utun_read(_fd: i32, _buf: &mut [u8]) -> Result<usize, i32> {
        Err(45)
    }

    pub fn utun_write(_fd: i32, _buf: &[u8]) -> Result<usize, i32> {
        Err(45)
    }

    pub fn close_fd(_fd: i32) {}

    pub fn set_tcp_maxseg(_fd: i32, _mss: i32) -> Result<(), i32> {
        Ok(())
    }

    pub fn set_iface_ipv6_disabled(_ifname: &str, _disable: bool) -> Result<(), i32> {
        Ok(())
    }

    pub fn sc_apply_system_proxy(
        _enable: bool,
        _proxy_host: &str,
        _http_port: u16,
        _socks_port: u16,
        _pac_url: Option<&str>,
        _dns_ip: Option<&str>,
    ) -> Result<i32, i32> {
        Ok(0)
    }
}

pub fn detect_nat64() -> (bool, bool, bool, String) {
    match ("ipv4only.arpa", 80u16).to_socket_addrs() {
        Ok(iter) => {
            let mut v4 = false;
            let mut v6 = false;
            let mut sample = String::new();
            for addr in iter {
                match addr.ip() {
                    IpAddr::V4(_) => v4 = true,
                    IpAddr::V6(ip6) => {
                        v6 = true;
                        if sample.is_empty() {
                            sample = ip6.to_string();
                        }
                    }
                }
            }
            (true, v4, v6, sample)
        }
        Err(_) => (false, false, false, String::new()),
    }
}

pub fn probe_capabilities() -> CapabilityReport {
    ffi::probe_native()
}

pub fn sysctl_get_i32(name: &str) -> Option<i32> {
    ffi::sysctl_get_i32(name)
}

pub fn sysctl_set_i32(name: &str, val: i32) -> Result<(), i32> {
    ffi::sysctl_set_i32(name, val)
}

pub fn list_interfaces() -> Vec<InterfaceAddr> {
    ffi::list_interfaces()
}

pub fn bind_socket_if(fd: i32, is_v6: bool, ifname: &str) -> Result<(), i32> {
    ffi::bind_socket_if(fd, is_v6, ifname)
}

pub fn tcp_connect_bound_v4(
    ip: Ipv4Addr,
    port: u16,
    ifname: &str,
    timeout_ms: i32,
) -> Result<i32, i32> {
    ffi::tcp_connect_bound_v4(ip, port, ifname, timeout_ms)
}

pub fn set_socket_ttl(fd: i32, is_v6: bool, ttl: u8) -> Result<(), i32> {
    ffi::set_socket_ttl(fd, is_v6, ttl)
}

pub fn set_net_service_type(fd: i32, svc_type: i32) -> Result<(), i32> {
    ffi::set_net_service_type(fd, svc_type)
}

pub fn set_ack_priority(fd: i32, is_v6: bool, enable: bool) -> Result<(), i32> {
    ffi::set_ack_priority(fd, is_v6, enable)
}

pub fn set_socket_buffers(
    fd: i32,
    rcvbuf: i32,
    sndbuf: i32,
) -> Result<(), i32> {
    ffi::set_socket_buffers(fd, rcvbuf, sndbuf)
}

pub fn set_socket_keepalive(fd: i32, idle: i32, interval: i32, count: i32) {
    ffi::set_socket_keepalive(fd, idle, interval, count);
}

pub fn get_tcp_metrics(fd: i32) -> TcpMetrics {
    ffi::get_tcp_metrics(fd)
}

pub fn keep_awake_set(enable: bool) -> bool {
    ffi::keep_awake_set(enable)
}

pub fn pf_natlook_v4(src: SocketAddr, dst: SocketAddr) -> Option<SocketAddr> {
    ffi::pf_natlook_v4(src, dst)
}

pub fn interface_ipv4_cidr(ifname: &str) -> Option<(String, String)> {
    ffi::interface_ipv4_cidr(ifname)
}

pub fn open_bpf_iface(ifname: &str) -> Result<(i32, usize), i32> {
    ffi::open_bpf_iface(ifname)
}

pub fn bpf_read(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    ffi::bpf_read(fd, buf)
}

pub fn bpf_write(fd: i32, buf: &[u8]) -> Result<usize, i32> {
    ffi::bpf_write(fd, buf)
}


pub fn open_utun() -> Result<(i32, String), i32> {
    ffi::open_utun()
}

pub fn fd_set_nonblocking(fd: i32, nonblocking: bool) -> Result<(), i32> {
    ffi::fd_set_nonblocking(fd, nonblocking)
}

pub fn utun_read(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    ffi::utun_read(fd, buf)
}

pub fn utun_write(fd: i32, buf: &[u8]) -> Result<usize, i32> {
    ffi::utun_write(fd, buf)
}

pub fn close_fd(fd: i32) {
    ffi::close_fd(fd);
}

pub fn set_tcp_maxseg(fd: i32, mss: i32) -> Result<(), i32> {
    ffi::set_tcp_maxseg(fd, mss)
}

pub fn set_iface_ipv6_disabled(ifname: &str, disable: bool) -> Result<(), i32> {
    ffi::set_iface_ipv6_disabled(ifname, disable)
}

pub fn sc_apply_system_proxy(
    enable: bool,
    proxy_host: &str,
    http_port: u16,
    socks_port: u16,
    pac_url: Option<&str>,
    dns_ip: Option<&str>,
) -> Result<i32, i32> {
    ffi::sc_apply_system_proxy(enable, proxy_host, http_port, socks_port, pac_url, dns_ip)
}

pub fn interface_mac(ifname: &str) -> Option<[u8; 6]> {
    ffi::interface_mac(ifname)
}

/// Returns the first non-loopback IPv4 address bound to a given interface (e.g. bridge100 -> 172.20.10.1).
pub fn interface_ipv4_addr(ifname: &str) -> Option<String> {
    list_interfaces()
        .into_iter()
        .find(|i| i.name == ifname && i.family == "v4" && !i.address.starts_with("127."))
        .map(|i| i.address)
}

fn is_usable_interface_addr(i: &InterfaceAddr) -> bool {
    if i.family == "v4" {
        !i.address.starts_with("127.") && !i.address.starts_with("169.254.")
    } else {
        !i.address.starts_with("fe80:") && i.address != "::1"
    }
}

/// RFC 6052 Well-Known NAT64 /96 prefix (`64:ff9b::/96`).
pub const WELL_KNOWN_NAT64_PREFIX: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

/// Selects the best active outbound uplink interface by inspecting actual usable IPv4/IPv6 addresses.
/// Strictly prefers `pdp_ip0` (primary cellular internet PDP context, even when IPv6-only/NAT64)
/// over auxiliary IMS/VoLTE contexts (`pdp_ip1`/`pdp_ip2`) that return ENETUNREACH for internet traffic.
pub fn select_best_uplink(interfaces: &[InterfaceAddr]) -> String {
    if interfaces
        .iter()
        .any(|i| i.name == "pdp_ip0" && is_usable_interface_addr(i))
    {
        return "pdp_ip0".to_string();
    }
    if interfaces
        .iter()
        .any(|i| i.name == "en0" && is_usable_interface_addr(i))
    {
        return "en0".to_string();
    }
    let mut pdp_candidates: Vec<&InterfaceAddr> = interfaces
        .iter()
        .filter(|i| i.name.starts_with("pdp_ip") && is_usable_interface_addr(i))
        .collect();
    pdp_candidates.sort_by_key(|i| {
        i.name
            .trim_start_matches("pdp_ip")
            .parse::<u32>()
            .unwrap_or(u32::MAX)
    });
    if let Some(pdp) = pdp_candidates.first() {
        return pdp.name.clone();
    }
    if let Some(other) = interfaces.iter().find(|i| {
        !i.name.starts_with("lo")
            && !i.name.starts_with("bridge")
            && !i.name.starts_with("utun")
            && !i.name.starts_with("awdl")
            && !i.name.starts_with("llw")
            && !i.name.starts_with("ipsec")
            && !i.name.starts_with("anpi")
            && is_usable_interface_addr(i)
    }) {
        return other.name.clone();
    }
    if interfaces.iter().any(|i| i.name == "pdp_ip0") {
        return "pdp_ip0".to_string();
    }
    if interfaces.iter().any(|i| i.name == "en0") {
        return "en0".to_string();
    }
    "lo0".to_string()
}

/// Returns true when `ifname` carries a global IPv6 address and no usable IPv4 address (IPv6-only/NAT64).
pub fn interface_is_ipv6_only(interfaces: &[InterfaceAddr], ifname: &str) -> bool {
    if ifname.is_empty() || ifname == "lo0" {
        return false;
    }
    let has_v4 = interfaces
        .iter()
        .any(|i| i.name == ifname && i.family == "v4" && is_usable_interface_addr(i));
    let has_global_v6 = interfaces
        .iter()
        .any(|i| i.name == ifname && i.family == "v6" && is_usable_interface_addr(i));
    has_global_v6 && !has_v4
}

/// Fast cached lookup of the active uplink interface (avoids expensive full framework/utun/pf probing per DNS packet).
pub fn cached_uplink_iface() -> String {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    static CACHE: OnceLock<Mutex<(Instant, String)>> = OnceLock::new();
    let lock = CACHE.get_or_init(|| {
        let iface = select_best_uplink(&list_interfaces());
        Mutex::new((Instant::now(), iface))
    });
    if let Ok(mut guard) = lock.lock() {
        if guard.0.elapsed() >= Duration::from_secs(10) {
            let fresh = select_best_uplink(&list_interfaces());
            guard.0 = Instant::now();
            guard.1 = fresh;
        }
        return guard.1.clone();
    }
    select_best_uplink(&list_interfaces())
}

/// Returns all non-link-local global IPv6 addresses currently assigned to `ifname`.
pub fn interface_global_ipv6_addrs(ifname: &str) -> Vec<String> {
    list_interfaces()
        .into_iter()
        .filter(|i| {
            i.name == ifname
                && i.family == "v6"
                && !i.address.starts_with("fe80:")
                && i.address != "::1"
        })
        .map(|i| i.address)
        .collect()
}

/// Extracts a 96-bit (12-byte) NAT64 prefix from a synthesized IPv6 address (e.g. `ipv4only.arpa` answer).
pub fn extract_nat64_prefix(sample: &str) -> Option<[u8; 12]> {
    let ip6: Ipv6Addr = sample.trim().parse().ok()?;
    let oct = ip6.octets();
    // RFC 7050 ipv4only.arpa resolves to 192.0.0.170 (c0.00.00.aa) or 192.0.0.171 (c0.00.00.ab)
    let is_ipv4only_tail = oct[12] == 192 && oct[13] == 0 && oct[14] == 0 && (oct[15] == 170 || oct[15] == 171);
    // RFC 6052 Well-Known Prefix 64:ff9b::/96
    let is_wkp = oct[0] == 0x00 && oct[1] == 0x64 && oct[2] == 0xff && oct[3] == 0x9b;
    if is_ipv4only_tail || is_wkp {
        let mut prefix = [0u8; 12];
        prefix.copy_from_slice(&oct[..12]);
        return Some(prefix);
    }
    None
}

/// Synthesizes an RFC 6052 /96 NAT64 IPv6 address from a 12-byte prefix and an IPv4 address.
pub fn synthesize_nat64_v6(v4: Ipv4Addr, prefix: [u8; 12]) -> Ipv6Addr {
    let mut oct = [0u8; 16];
    oct[..12].copy_from_slice(&prefix);
    oct[12..16].copy_from_slice(&v4.octets());
    Ipv6Addr::from(oct)
}

/// Fast cached lookup of the active NAT64 /96 prefix (returns `None` when not on an IPv6-only/NAT64 network).
pub fn cached_nat64_prefix() -> Option<[u8; 12]> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const WKP_NAT64: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

    fn compute_prefix() -> Option<[u8; 12]> {
        let (_checked, v4, v6, sample) = detect_nat64();
        if v6 && !v4 {
            if let Some(p) = extract_nat64_prefix(&sample) {
                return Some(p);
            }
            return Some(WKP_NAT64);
        }
        let ifaces = list_interfaces();
        let uplink = select_best_uplink(&ifaces);
        if interface_is_ipv6_only(&ifaces, &uplink) {
            if let Some(p) = extract_nat64_prefix(&sample) {
                return Some(p);
            }
            return Some(WKP_NAT64);
        }
        None
    }

    static CACHE: OnceLock<Mutex<(Instant, Option<[u8; 12]>)>> = OnceLock::new();
    let lock = CACHE.get_or_init(|| Mutex::new((Instant::now(), compute_prefix())));
    if let Ok(mut guard) = lock.lock() {
        if guard.0.elapsed() >= Duration::from_secs(15) {
            guard.1 = compute_prefix();
            guard.0 = Instant::now();
        }
        return guard.1;
    }
    compute_prefix()
}

#[cfg(test)]
mod nat64_tests {
    use super::*;

    #[test]
    fn extracts_nat64_prefix_and_synthesizes_v6() {
        let wkp = extract_nat64_prefix("64:ff9b::192.0.0.170").expect("wkp prefix");
        assert_eq!(wkp[0..4], [0x00, 0x64, 0xff, 0x9b]);
        let synth = synthesize_nat64_v6(Ipv4Addr::new(1, 1, 1, 1), wkp);
        assert_eq!(synth.to_string(), "64:ff9b::101:101");

        let custom = extract_nat64_prefix("2001:db8:64:ff9b::c000:aa").expect("custom prefix");
        let synth2 = synthesize_nat64_v6(Ipv4Addr::new(8, 8, 8, 8), custom);
        assert_eq!(synth2.to_string(), "2001:db8:64:ff9b::808:808");
    }
}

pub fn bind_udp_reuse_v4(ip: std::net::Ipv4Addr, port: u16) -> Result<i32, i32> {
    ffi::bind_udp_reuse_v4(ip, port)
}

pub fn bind_udp_reuse_v6_ll(ifname: &str, port: u16) -> Result<i32, i32> {
    ffi::bind_udp_reuse_v6_ll(ifname, port)
}

pub fn raise_jetsam_limit() -> i32 {
    ffi::raise_jetsam_limit()
}

pub fn process_rss_kb() -> u64 {
    ffi::process_rss_kb()
}

#[cfg(unix)]
extern "C" {
    fn np_poll_read_fds(fds: *const i32, count: usize, timeout_ms: i32) -> i32;
}

/// Event-driven readiness wait on a slice of file descriptors (utun, BPF, UDP/TCP sockets).
/// Returns >0 when at least one fd is readable, 0 on timeout, <0 on error/EINTR.
pub fn poll_read_fds(fds: &[i32], timeout_ms: i32) -> i32 {
    #[cfg(unix)]
    {
        if fds.is_empty() {
            return 0;
        }
        unsafe { np_poll_read_fds(fds.as_ptr(), fds.len(), timeout_ms) }
    }
    #[cfg(not(unix))]
    {
        let _ = (fds, timeout_ms);
        0
    }
}

/// Read-only SCDynamicStore dump of per-service DNS servers (iOS/macOS).
/// Lines: "<service-id>|<interface>|<server>". Empty on other platforms.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub fn sc_copy_dns_servers_text() -> String {
    let mut buf = vec![0u8; 8192];
    let n = unsafe { np_sc_copy_dns_servers(buf.as_mut_ptr() as *mut std::os::raw::c_char, buf.len()) };
    if n <= 0 {
        return String::new();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).to_string()
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
extern "C" {
    fn np_sc_copy_dns_servers(buf: *mut std::os::raw::c_char, buf_len: usize) -> i32;
}
