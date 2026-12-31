#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#ifdef __APPLE__
#include <net/if_dl.h>
#endif
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __APPLE__
#if defined(__has_include)
#if __has_include(<net/bpf.h>)
#include <net/bpf.h>
#endif
#endif
#include <sys/sysctl.h>

/* XNU bsd/net/bpf.h ioctl definitions (omitted from iPhoneOS SDK headers) */
#ifndef BIOCGBLEN
#define BIOCGBLEN     _IOR('B', 102, unsigned int)
#endif
#ifndef BIOCSBLEN
#define BIOCSBLEN     _IOWR('B', 102, unsigned int)
#endif
#ifndef BIOCSETIF
#define BIOCSETIF     _IOW('B', 108, struct ifreq)
#endif
#ifndef BIOCIMMEDIATE
#define BIOCIMMEDIATE _IOW('B', 112, unsigned int)
#endif
#ifndef BIOCSHDRCMPLT
#define BIOCSHDRCMPLT _IOW('B', 117, unsigned int)
#endif
#ifndef BIOCSSEESENT
#define BIOCSSEESENT  _IOW('B', 119, unsigned int)
#endif
#else
/* Host syntax-check shim when compiling outside Darwin */
static int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    (void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
    errno = ENOSYS;
    return -1;
}
#endif

#ifndef PF_SYSTEM
#define PF_SYSTEM 32
#endif
#ifndef AF_SYSTEM
#define AF_SYSTEM 32
#endif
#ifndef SYSPROTO_CONTROL
#define SYSPROTO_CONTROL 2
#endif
#ifndef AF_SYS_CONTROL
#define AF_SYS_CONTROL 2
#endif
#ifndef UTUN_OPT_IFNAME
#define UTUN_OPT_IFNAME 2
#endif
#ifndef IP_HDRINCL
#define IP_HDRINCL 2
#endif
#ifndef IP_TOS
#define IP_TOS 3
#endif
#ifndef IP_TTL
#define IP_TTL 4
#endif
#ifndef IPV6_UNICAST_HOPS
#define IPV6_UNICAST_HOPS 4
#endif
#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
#endif
#ifndef IPV6_TCLASS
#define IPV6_TCLASS 36
#endif
#ifndef IPV6_BOUND_IF
#define IPV6_BOUND_IF 125
#endif
#ifndef TCP_MAXSEG
#define TCP_MAXSEG 2
#endif
#ifndef TCP_KEEPALIVE
#define TCP_KEEPALIVE 0x10
#endif
#ifndef TCP_KEEPINTVL
#define TCP_KEEPINTVL 0x101
#endif
#ifndef TCP_KEEPCNT
#define TCP_KEEPCNT 0x102
#endif
#ifndef TCP_CONNECTION_INFO
#define TCP_CONNECTION_INFO 0x106
#endif
#ifndef SO_NET_SERVICE_TYPE
#define SO_NET_SERVICE_TYPE 0x1116
#endif

#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif

/* XNU ND6 interface flags ioctl (bsd/netinet6/nd6.h & in6_var.h) */
#define NP_ND6_IFF_ACCEPT_RTADV 0x2u
#define NP_ND6_IFF_IFDISABLED   0x8u
#define NP_ND6_IFF_AUTO_LINKLOCAL 0x20u

struct np_nd_ifinfo {
    uint32_t linkmtu;
    uint32_t maxmtu;
    uint32_t basereachable;
    uint32_t reachable;
    uint32_t retrans;
    uint32_t flags;
    int32_t recalctm;
    uint8_t chlim;
    uint8_t initialized;
    uint8_t randomseed0[8];
    uint8_t randomseed1[8];
    uint8_t randomid[8];
};

struct np_in6_ndireq {
    char ifname[IFNAMSIZ];
    struct np_nd_ifinfo ndi;
};

#define NP_SIOCGIFINFO_IN6   _IOWR('i', 76, struct np_in6_ndireq)
#define NP_SIOCSIFINFO_FLAGS _IOWR('i', 87, struct np_in6_ndireq)

struct np_utun_probe {
    int32_t ok;
    int32_t err;
    char ifname[32];
};

struct np_bytes_probe {
    int32_t ok;
    int32_t err;
    uint32_t bytes;
};

struct np_bound_if_probe {
    int32_t v4_ok;
    int32_t v6_ok;
    int32_t err;
};

struct np_frameworks_probe {
    int32_t iokit_ok;
    int32_t iopm_sym_ok;
    int32_t ct_ok;
    int32_t ct_sym_ok;
    int32_t sc_ok;
    int32_t sc_write_ok;
};

struct np_tcp_metrics {
    int32_t ok;
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    uint32_t tx_retransmit;
};

struct np_ctl_info {
    uint32_t ctl_id;
    char ctl_name[96];
};

struct np_sockaddr_ctl {
    uint8_t sc_len;
    uint8_t sc_family;
    uint16_t ss_sysaddr;
    uint32_t sc_id;
    uint32_t sc_unit;
    uint32_t sc_reserved[5];
};

#define NP_CTLIOCGINFO _IOWR('N', 3, struct np_ctl_info)

struct np_pf_addr {
    union {
        struct in_addr v4;
        struct in6_addr v6;
        uint8_t addr8[16];
    } pfa;
};

union np_pf_state_xport {
    uint16_t port;
    uint16_t call_id;
    uint32_t spi;
};

struct np_pfioc_natlook {
    struct np_pf_addr saddr;
    struct np_pf_addr daddr;
    struct np_pf_addr rsaddr;
    struct np_pf_addr rdaddr;
    union np_pf_state_xport sxport;
    union np_pf_state_xport dxport;
    union np_pf_state_xport rsxport;
    union np_pf_state_xport rdxport;
    uint8_t af;
    uint8_t proto;
    uint8_t proto_variant;
    uint8_t direction;
};

#define NP_PF_INOUT 0
#define NP_PF_IN 1
#define NP_PF_OUT 2
#define NP_DIOCNATLOOK _IOWR('D', 23, struct np_pfioc_natlook)

struct np_tcp_conn_info_prefix {
    uint8_t tcpi_state;
    uint8_t tcpi_snd_wscale;
    uint8_t tcpi_rcv_wscale;
    uint8_t __pad1;
    uint32_t tcpi_options;
    uint32_t tcpi_flags;
    uint32_t tcpi_rto;
    uint32_t tcpi_maxseg;
    uint32_t tcpi_snd_ssthresh;
    uint32_t tcpi_snd_cwnd;
    uint32_t tcpi_snd_wnd;
    uint32_t tcpi_snd_sbbytes;
    uint32_t tcpi_rcv_wnd;
    uint32_t tcpi_rttcur;
    uint32_t tcpi_srtt;
    uint32_t tcpi_rttvar;
    uint32_t tcpi_tfo_cookie_req;
    uint64_t tcpi_txpackets;
    uint64_t tcpi_txbytes;
    uint64_t tcpi_txretransmitbytes;
    uint64_t tcpi_rxpackets;
    uint64_t tcpi_rxbytes;
};

/* Opens a live utun control socket and returns fd >= 0 on success, or -1 on error */
int32_t np_open_utun(char *ifname_out, size_t ifname_len, int32_t *err_out) {
    if (err_out != NULL) {
        *err_out = 0;
    }
    if (ifname_out != NULL && ifname_len > 0) {
        ifname_out[0] = '\0';
    }

    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return -1;
    }

    struct np_ctl_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.ctl_name, sizeof(info.ctl_name), "%s", "com.apple.net.utun_control");
    if (ioctl(fd, NP_CTLIOCGINFO, &info) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        close(fd);
        return -1;
    }

    struct np_sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_len = (uint8_t)sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = info.ctl_id;
    sc.sc_unit = 0;

    if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        close(fd);
        return -1;
    }

    if (ifname_out != NULL && ifname_len > 0) {
        socklen_t optlen = (socklen_t)ifname_len;
        if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname_out, &optlen) < 0) {
            snprintf(ifname_out, ifname_len, "utun?");
        }
        ifname_out[ifname_len - 1] = '\0';
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    return fd;
}

int32_t np_probe_utun(struct np_utun_probe *out) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    int32_t err = 0;
    int32_t fd = np_open_utun(out->ifname, sizeof(out->ifname), &err);
    if (fd < 0) {
        out->err = err;
        return 0;
    }
    close(fd);
    out->ok = 1;
    out->err = 0;
    return 1;
}

int32_t np_probe_pf_dev(int32_t *err_out) {
    int fd = open("/dev/pf", O_RDONLY);
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    close(fd);
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_probe_raw_hdrincl(int32_t *err_out) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        close(fd);
        return 0;
    }
    close(fd);
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_probe_bound_if(const char *ifname, struct np_bound_if_probe *out) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    if (ifname == NULL || ifname[0] == '\0') {
        out->err = EINVAL;
        return 0;
    }
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        out->err = ENXIO;
        return 0;
    }

    int fd4 = socket(AF_INET, SOCK_STREAM, 0);
    if (fd4 >= 0) {
        if (setsockopt(fd4, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx)) == 0) {
            out->v4_ok = 1;
        } else {
            out->err = errno;
        }
        close(fd4);
    }

    int fd6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd6 >= 0) {
        if (setsockopt(fd6, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx)) == 0) {
            out->v6_ok = 1;
        } else if (out->err == 0) {
            out->err = errno;
        }
        close(fd6);
    }

    return (out->v4_ok || out->v6_ok) ? 1 : 0;
}

int32_t np_probe_pcblist_n(struct np_bytes_probe *out) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    size_t len = 0;
    if (sysctlbyname("net.inet.tcp.pcblist_n", NULL, &len, NULL, 0) < 0) {
        out->err = errno;
        return 0;
    }
    out->ok = 1;
    out->err = 0;
    out->bytes = (len > 0xFFFFFFFFu) ? 0xFFFFFFFFu : (uint32_t)len;
    return 1;
}

int32_t np_probe_libproc(int32_t *pid_count_out, int32_t *err_out) {
    typedef int (*fn_proc_listallpids)(void *buffer, int buffersize);

    if (pid_count_out != NULL) {
        *pid_count_out = 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }

    fn_proc_listallpids list_fn = (fn_proc_listallpids)dlsym(RTLD_DEFAULT, "proc_listallpids");
    if (list_fn == NULL) {
        if (err_out != NULL) {
            *err_out = ENOSYS;
        }
        return 0;
    }

    int n = list_fn(NULL, 0);
    if (n <= 0) {
        if (err_out != NULL) {
            *err_out = (errno != 0) ? errno : EPERM;
        }
        return 0;
    }

    if (pid_count_out != NULL) {
        *pid_count_out = n;
    }
    return 1;
}

void np_probe_frameworks(struct np_frameworks_probe *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));

    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (iokit != NULL) {
        out->iokit_ok = 1;
        if (dlsym(iokit, "IOPMAssertionCreateWithName") != NULL) {
            out->iopm_sym_ok = 1;
        }
        dlclose(iokit);
    }

    void *ct = dlopen("/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony", RTLD_LAZY);
    if (ct != NULL) {
        out->ct_ok = 1;
        if (dlsym(ct, "_CTServerConnectionCreateOnTargetQueue") != NULL ||
            dlsym(ct, "_CTServerConnectionCreate") != NULL) {
            out->ct_sym_ok = 1;
        }
        dlclose(ct);
    }

    void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY);
    if (sc != NULL) {
        out->sc_ok = 1;
        if (dlsym(sc, "SCPreferencesCreate") != NULL &&
            dlsym(sc, "SCPreferencesLock") != NULL &&
            dlsym(sc, "SCPreferencesCommitChanges") != NULL &&
            dlsym(sc, "SCPreferencesApplyChanges") != NULL) {
            out->sc_write_ok = 1;
        }
        dlclose(sc);
    }
}

int32_t np_sysctl_get_i32(const char *name, int32_t *val_out) {
    if (name == NULL || val_out == NULL) {
        return 0;
    }
    int32_t v = 0;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) < 0) {
        return 0;
    }
    *val_out = v;
    return 1;
}

int32_t np_sysctl_set_i32(const char *name, int32_t val, int32_t *err_out) {
    if (name == NULL) {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return 0;
    }
    if (sysctlbyname(name, NULL, NULL, &val, sizeof(val)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_sysctl_get_str(const char *name, char *buf, size_t buf_len) {
    if (name == NULL || buf == NULL || buf_len == 0) {
        return 0;
    }
    size_t len = buf_len - 1;
    memset(buf, 0, buf_len);
    if (sysctlbyname(name, buf, &len, NULL, 0) < 0) {
        return 0;
    }
    buf[buf_len - 1] = '\0';
    return 1;
}

int32_t np_list_interfaces(char *buf, size_t buf_len) {
    if (buf == NULL || buf_len == 0) {
        return 0;
    }
    buf[0] = '\0';

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL) {
        return 0;
    }

    size_t used = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || ifa->ifa_addr == NULL) {
            continue;
        }
        int fam = ifa->ifa_addr->sa_family;
        if (fam != AF_INET && fam != AF_INET6) {
            continue;
        }

        char addr_str[INET6_ADDRSTRLEN];
        memset(addr_str, 0, sizeof(addr_str));
        if (fam == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, addr_str, sizeof(addr_str)) == NULL) {
                continue;
            }
        } else {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (inet_ntop(AF_INET6, &sin6->sin6_addr, addr_str, sizeof(addr_str)) == NULL) {
                continue;
            }
        }

        size_t rem = buf_len - used;
        if (rem <= 1) {
            break;
        }
        int n = snprintf(buf + used, rem, "%s|%s|%s\n", ifa->ifa_name, (fam == AF_INET) ? "v4" : "v6", addr_str);
        if (n < 0 || (size_t)n >= rem) {
            break;
        }
        used += (size_t)n;
    }

    freeifaddrs(ifap);
    return 1;
}

int32_t np_bind_socket_if(int32_t fd, int32_t is_v6, const char *ifname, int32_t *err_out) {
    if (ifname == NULL || ifname[0] == '\0') {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return 0;
    }
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        if (err_out != NULL) {
            *err_out = ENXIO;
        }
        return 0;
    }
    int rc = is_v6
        ? setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx))
        : setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
    if (rc < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_socket_ttl(int32_t fd, int32_t is_v6, int32_t ttl, int32_t *err_out) {
    int opt = (int)ttl;
    int rc = is_v6
        ? setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &opt, sizeof(opt))
        : setsockopt(fd, IPPROTO_IP, IP_TTL, &opt, sizeof(opt));
    if (rc < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_tcp_maxseg(int32_t fd, int32_t mss, int32_t *err_out) {
    int opt = (int)mss;
    if (opt < 256 || opt > 1460) {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return 0;
    }
    if (setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &opt, sizeof(opt)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_iface_ipv6_disabled(const char *ifname, int32_t disable, int32_t *err_out) {
    if (ifname == NULL || ifname[0] == '\0') {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return 0;
    }
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    struct np_in6_ndireq req;
    memset(&req, 0, sizeof(req));
    snprintf(req.ifname, sizeof(req.ifname), "%s", ifname);
    if (ioctl(fd, NP_SIOCGIFINFO_IN6, &req) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        close(fd);
        return 0;
    }
    if (disable) {
        req.ndi.flags |= NP_ND6_IFF_IFDISABLED;
        req.ndi.flags &= ~NP_ND6_IFF_ACCEPT_RTADV;
    } else {
        req.ndi.flags &= ~NP_ND6_IFF_IFDISABLED;
        req.ndi.flags |= NP_ND6_IFF_ACCEPT_RTADV;
    }
    if (ioctl(fd, NP_SIOCSIFINFO_FLAGS, &req) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        close(fd);
        return 0;
    }
    close(fd);
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_net_service_type(int32_t fd, int32_t svc_type, int32_t *err_out) {
    int val = (int)svc_type;
    if (setsockopt(fd, SOL_SOCKET, SO_NET_SERVICE_TYPE, &val, sizeof(val)) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_ack_priority(int32_t fd, int32_t is_v6, int32_t enable, int32_t *err_out) {
    int tos = enable ? 0x10 : 0;
    int rc = is_v6
        ? setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos))
        : setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
    if (rc < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (err_out != NULL) {
        *err_out = 0;
    }
    return 1;
}

int32_t np_set_socket_buffers(int32_t fd, int32_t rcvbuf, int32_t sndbuf, int32_t *err_out) {
    if (err_out != NULL) {
        *err_out = 0;
    }
    if (rcvbuf > 0) {
        int val = (int)rcvbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val, sizeof(val)) < 0) {
            if (err_out != NULL) {
                *err_out = errno;
            }
            return 0;
        }
    }
    if (sndbuf > 0) {
        int val = (int)sndbuf;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val, sizeof(val)) < 0) {
            if (err_out != NULL) {
                *err_out = errno;
            }
            return 0;
        }
    }
    return 1;
}

int32_t np_set_socket_keepalive(int32_t fd, int32_t idle, int32_t interval, int32_t count) {
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) < 0) {
        return 0;
    }
    if (idle > 0) {
        int v = (int)idle;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &v, sizeof(v));
    }
    if (interval > 0) {
        int v = (int)interval;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &v, sizeof(v));
    }
    if (count > 0) {
        int v = (int)count;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &v, sizeof(v));
    }
    return 1;
}

int32_t np_get_tcp_metrics(int32_t fd, struct np_tcp_metrics *out) {
    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));

    uint8_t buf[512];
    socklen_t len = (socklen_t)sizeof(buf);
    memset(buf, 0, sizeof(buf));
    if (getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, buf, &len) < 0) {
        return 0;
    }
    if ((size_t)len >= sizeof(struct np_tcp_conn_info_prefix)) {
        struct np_tcp_conn_info_prefix info;
        memcpy(&info, buf, sizeof(info));
        out->ok = 1;
        out->srtt_ms = info.tcpi_srtt;
        out->rttvar_ms = info.tcpi_rttvar;
        out->tx_retransmit = (uint32_t)info.tcpi_txretransmitbytes;
        return 1;
    }
    return 0;
}

static uint32_t g_iopm_assertion_id = 0;

int32_t np_keep_awake_set(int32_t enable) {
    typedef void *(*fn_cfstr_create)(void *alloc, const char *cstr, uint32_t encoding);
    typedef void (*fn_cf_release)(void *cf);
    typedef int (*fn_iopm_create)(void *type, uint32_t level, void *name, uint32_t *id_out);
    typedef int (*fn_iopm_release)(uint32_t id);

    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (!cf || !iokit) {
        if (cf) dlclose(cf);
        if (iokit) dlclose(iokit);
        return 0;
    }

    fn_cfstr_create cfstr = (fn_cfstr_create)dlsym(cf, "CFStringCreateWithCString");
    fn_cf_release cfrel = (fn_cf_release)dlsym(cf, "CFRelease");
    fn_iopm_create iopm_create = (fn_iopm_create)dlsym(iokit, "IOPMAssertionCreateWithName");
    fn_iopm_release iopm_release = (fn_iopm_release)dlsym(iokit, "IOPMAssertionRelease");

    int32_t ok = 0;
    if (cfstr && cfrel && iopm_create && iopm_release) {
        if (enable) {
            if (g_iopm_assertion_id != 0) {
                ok = 1;
            } else {
                void *atype = cfstr(NULL, "NoIdleSleepAssertion", 0x08000100);
                void *aname = cfstr(NULL, "Cellular Curse High-Speed Network Priority", 0x08000100);
                if (atype && aname) {
                    uint32_t aid = 0;
                    if (iopm_create(atype, 255, aname, &aid) == 0) {
                        g_iopm_assertion_id = aid;
                        ok = 1;
                    }
                }
                if (atype) cfrel(atype);
                if (aname) cfrel(aname);
            }
        } else {
            if (g_iopm_assertion_id != 0) {
                iopm_release(g_iopm_assertion_id);
                g_iopm_assertion_id = 0;
            }
            ok = 1;
        }
    }

    dlclose(iokit);
    dlclose(cf);
    return ok;
}

/*
 * System-wide iOS proxy & PAC + DNS injection via SystemConfiguration (SCPreferences).
 * Writes Setup:/Network/Service/<serviceID>/Proxies (and /DNS when dns_ip != NULL) across
 * all registered network services (Cellular pdp_ip0, Wi-Fi en0, etc.) and commits/applies.
 * When enable == 0, cleanly removes Cellular Curse-managed proxy/PAC/DNS overrides so iOS reverts.
 */
int32_t np_sc_apply_system_proxy(
    int32_t enable,
    const char *proxy_host,
    int32_t http_port,
    int32_t socks_port,
    const char *pac_url,
    const char *dns_ip,
    int32_t *services_updated_out,
    int32_t *err_out
) {
    typedef void *(*fn_cfstr_create)(void *alloc, const char *cstr, uint32_t encoding);
    typedef void (*fn_cf_release)(void *cf);
    typedef int (*fn_cfstr_get_cstr)(void *str, char *buf, long bufsize, uint32_t encoding);
    typedef void *(*fn_cfnum_create)(void *alloc, int theType, const void *valuePtr);
    typedef void *(*fn_cfdict_create_mut)(void *alloc, long cap, const void *kcb, const void *vcb);
    typedef void *(*fn_cfdict_create_mut_copy)(void *alloc, long cap, void *dict);
    typedef void (*fn_cfdict_set)(void *dict, const void *key, const void *val);
    typedef void (*fn_cfdict_remove)(void *dict, const void *key);
    typedef long (*fn_cfdict_count)(void *dict);
    typedef void (*fn_cfdict_get_keys_vals)(void *dict, const void **keys, const void **vals);
    typedef void *(*fn_cfarr_create_mut)(void *alloc, long cap, const void *cb);
    typedef void (*fn_cfarr_append)(void *arr, const void *val);

    typedef void *(*fn_sc_create)(void *alloc, void *name, void *prefs_id);
    typedef int (*fn_sc_lock)(void *prefs, int wait);
    typedef int (*fn_sc_unlock)(void *prefs);
    typedef void *(*fn_sc_get_val)(void *prefs, void *key);
    typedef void *(*fn_sc_path_get)(void *prefs, void *path);
    typedef int (*fn_sc_path_set)(void *prefs, void *path, void *dict);
    typedef int (*fn_sc_commit)(void *prefs);
    typedef int (*fn_sc_apply)(void *prefs);
    typedef int (*fn_sc_error)(void);

    if (services_updated_out != NULL) *services_updated_out = 0;
    if (err_out != NULL) *err_out = 0;

    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY);
    if (!cf || !sc) {
        if (cf) dlclose(cf);
        if (sc) dlclose(sc);
        if (err_out != NULL) *err_out = ENOENT;
        return 0;
    }

    fn_cfstr_create cfstr = (fn_cfstr_create)dlsym(cf, "CFStringCreateWithCString");
    fn_cf_release cfrel = (fn_cf_release)dlsym(cf, "CFRelease");
    fn_cfstr_get_cstr cfstr_get = (fn_cfstr_get_cstr)dlsym(cf, "CFStringGetCString");
    fn_cfnum_create cfnum = (fn_cfnum_create)dlsym(cf, "CFNumberCreate");
    fn_cfdict_create_mut cfdict_new = (fn_cfdict_create_mut)dlsym(cf, "CFDictionaryCreateMutable");
    fn_cfdict_create_mut_copy cfdict_copy = (fn_cfdict_create_mut_copy)dlsym(cf, "CFDictionaryCreateMutableCopy");
    fn_cfdict_set cfdict_set = (fn_cfdict_set)dlsym(cf, "CFDictionarySetValue");
    fn_cfdict_remove cfdict_rem = (fn_cfdict_remove)dlsym(cf, "CFDictionaryRemoveValue");
    fn_cfdict_count cfdict_cnt = (fn_cfdict_count)dlsym(cf, "CFDictionaryGetCount");
    fn_cfdict_get_keys_vals cfdict_kv = (fn_cfdict_get_keys_vals)dlsym(cf, "CFDictionaryGetKeysAndValues");
    fn_cfarr_create_mut cfarr_new = (fn_cfarr_create_mut)dlsym(cf, "CFArrayCreateMutable");
    fn_cfarr_append cfarr_add = (fn_cfarr_append)dlsym(cf, "CFArrayAppendValue");
    const void *k_cb = dlsym(cf, "kCFTypeDictionaryKeyCallBacks");
    const void *v_cb = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
    const void *a_cb = dlsym(cf, "kCFTypeArrayCallBacks");

    fn_sc_create sc_create = (fn_sc_create)dlsym(sc, "SCPreferencesCreate");
    fn_sc_lock sc_lock = (fn_sc_lock)dlsym(sc, "SCPreferencesLock");
    fn_sc_unlock sc_unlock = (fn_sc_unlock)dlsym(sc, "SCPreferencesUnlock");
    fn_sc_get_val sc_get_val = (fn_sc_get_val)dlsym(sc, "SCPreferencesGetValue");
    fn_sc_path_get sc_path_get = (fn_sc_path_get)dlsym(sc, "SCPreferencesPathGetValue");
    fn_sc_path_set sc_path_set = (fn_sc_path_set)dlsym(sc, "SCPreferencesPathSetValue");
    fn_sc_commit sc_commit = (fn_sc_commit)dlsym(sc, "SCPreferencesCommitChanges");
    fn_sc_apply sc_apply = (fn_sc_apply)dlsym(sc, "SCPreferencesApplyChanges");
    fn_sc_error sc_error = (fn_sc_error)dlsym(sc, "SCError");

    if (!cfstr || !cfrel || !cfstr_get || !cfnum || !cfdict_new || !cfdict_copy ||
        !cfdict_set || !cfdict_rem || !cfdict_cnt || !cfdict_kv || !cfarr_new || !cfarr_add ||
        !sc_create || !sc_lock || !sc_unlock || !sc_get_val || !sc_path_get || !sc_path_set ||
        !sc_commit || !sc_apply) {
        dlclose(sc);
        dlclose(cf);
        if (err_out != NULL) *err_out = ENOSYS;
        return 0;
    }

    const uint32_t kUTF8 = 0x08000100u;
    const int kCFNumberSInt32Type = 3;

    void *app_name = cfstr(NULL, "com.cellularcurse.daemon", kUTF8);
    void *prefs = sc_create(NULL, app_name, NULL);
    if (app_name) cfrel(app_name);
    if (!prefs) {
        if (err_out != NULL) *err_out = sc_error ? sc_error() : EACCES;
        dlclose(sc);
        dlclose(cf);
        return 0;
    }

    if (!sc_lock(prefs, 1)) {
        if (err_out != NULL) *err_out = sc_error ? sc_error() : EPERM;
        cfrel(prefs);
        dlclose(sc);
        dlclose(cf);
        return 0;
    }

    int32_t updated = 0;
    void *k_net_services = cfstr(NULL, "NetworkServices", kUTF8);
    void *services_dict = sc_get_val(prefs, k_net_services);
    if (k_net_services) cfrel(k_net_services);

    if (services_dict != NULL) {
        long count = cfdict_cnt(services_dict);
        if (count > 0 && count < 256) {
            const void **keys = (const void **)calloc((size_t)count, sizeof(void *));
            const void **vals = (const void **)calloc((size_t)count, sizeof(void *));
            if (keys && vals) {
                cfdict_kv(services_dict, keys, vals);

                int32_t one_val = 1;
                int32_t zero_val = 0;
                void *num_one = cfnum(NULL, kCFNumberSInt32Type, &one_val);
                void *num_zero = cfnum(NULL, kCFNumberSInt32Type, &zero_val);
                void *num_http = cfnum(NULL, kCFNumberSInt32Type, &http_port);
                void *num_socks = cfnum(NULL, kCFNumberSInt32Type, &socks_port);
                void *cf_host = cfstr(NULL, (proxy_host && proxy_host[0]) ? proxy_host : "127.0.0.1", kUTF8);
                void *cf_pac = (pac_url && pac_url[0]) ? cfstr(NULL, pac_url, kUTF8) : NULL;

                void *k_http_en = cfstr(NULL, "HTTPEnable", kUTF8);
                void *k_http_p = cfstr(NULL, "HTTPProxy", kUTF8);
                void *k_http_pt = cfstr(NULL, "HTTPPort", kUTF8);
                void *k_https_en = cfstr(NULL, "HTTPSEnable", kUTF8);
                void *k_https_p = cfstr(NULL, "HTTPSProxy", kUTF8);
                void *k_https_pt = cfstr(NULL, "HTTPSPort", kUTF8);
                void *k_socks_en = cfstr(NULL, "SOCKSEnable", kUTF8);
                void *k_socks_p = cfstr(NULL, "SOCKSProxy", kUTF8);
                void *k_socks_pt = cfstr(NULL, "SOCKSPort", kUTF8);
                void *k_pac_en = cfstr(NULL, "ProxyAutoConfigEnable", kUTF8);
                void *k_pac_url = cfstr(NULL, "ProxyAutoConfigURLString", kUTF8);
                void *k_exc = cfstr(NULL, "ExceptionsList", kUTF8);
                void *k_np_tag = cfstr(NULL, "CellularCurseManaged", kUTF8);

                void *exc_list = cfarr_new(NULL, 0, a_cb);
                if (exc_list) {
                    const char *excs[] = {
                        "127.0.0.1", "localhost", "::1", "*.local", "172.20.10.1",
                        "dns.adguard-dns.com", "dns.adguard.com", "dns.google",
                        "cloudflare-dns.com", "dns.quad9.net", "*.nextdns.io",
                        "push.apple.com", "init.push.apple.com", "captive.apple.com"
                    };
                    for (size_t e = 0; e < sizeof(excs) / sizeof(excs[0]); e++) {
                        void *es = cfstr(NULL, excs[e], kUTF8);
                        if (es) { cfarr_add(exc_list, es); cfrel(es); }
                    }
                }

                for (long i = 0; i < count; i++) {
                    char sid[128];
                    memset(sid, 0, sizeof(sid));
                    if (!cfstr_get((void *)keys[i], sid, (long)sizeof(sid), kUTF8)) {
                        continue;
                    }
                    char proxy_path[256];
                    snprintf(proxy_path, sizeof(proxy_path), "/NetworkServices/%s/Proxies", sid);
                    void *cf_ppath = cfstr(NULL, proxy_path, kUTF8);
                    void *existing = cf_ppath ? sc_path_get(prefs, cf_ppath) : NULL;
                    void *mdict = existing
                        ? cfdict_copy(NULL, 0, existing)
                        : cfdict_new(NULL, 0, k_cb, v_cb);

                    if (mdict && cf_ppath) {
                        if (enable) {
                            cfdict_set(mdict, k_http_en, num_one);
                            cfdict_set(mdict, k_http_p, cf_host);
                            cfdict_set(mdict, k_http_pt, num_http);
                            cfdict_set(mdict, k_https_en, num_one);
                            cfdict_set(mdict, k_https_p, cf_host);
                            cfdict_set(mdict, k_https_pt, num_http);
                            if (socks_port > 0) {
                                cfdict_set(mdict, k_socks_en, num_one);
                                cfdict_set(mdict, k_socks_p, cf_host);
                                cfdict_set(mdict, k_socks_pt, num_socks);
                            } else {
                                cfdict_set(mdict, k_socks_en, num_zero);
                                cfdict_rem(mdict, k_socks_p);
                                cfdict_rem(mdict, k_socks_pt);
                            }
                            if (cf_pac) {
                                cfdict_set(mdict, k_pac_en, num_one);
                                cfdict_set(mdict, k_pac_url, cf_pac);
                            }
                            if (exc_list) {
                                cfdict_set(mdict, k_exc, exc_list);
                            }
                            cfdict_set(mdict, k_np_tag, num_one);
                        } else {
                            cfdict_set(mdict, k_http_en, num_zero);
                            cfdict_set(mdict, k_https_en, num_zero);
                            cfdict_set(mdict, k_socks_en, num_zero);
                            cfdict_set(mdict, k_pac_en, num_zero);
                            cfdict_rem(mdict, k_http_p);
                            cfdict_rem(mdict, k_http_pt);
                            cfdict_rem(mdict, k_https_p);
                            cfdict_rem(mdict, k_https_pt);
                            cfdict_rem(mdict, k_socks_p);
                            cfdict_rem(mdict, k_socks_pt);
                            cfdict_rem(mdict, k_pac_url);
                            cfdict_rem(mdict, k_np_tag);
                        }
                        if (sc_path_set(prefs, cf_ppath, mdict)) {
                            updated++;
                        }
                        cfrel(mdict);
                    }
                    if (cf_ppath) cfrel(cf_ppath);

                    /* Optional system DNS ServerAddresses update */
                    if (dns_ip != NULL) {
                        char dns_path[256];
                        snprintf(dns_path, sizeof(dns_path), "/NetworkServices/%s/DNS", sid);
                        void *cf_dpath = cfstr(NULL, dns_path, kUTF8);
                        void *existing_dns = cf_dpath ? sc_path_get(prefs, cf_dpath) : NULL;
                        void *ddict = existing_dns
                            ? cfdict_copy(NULL, 0, existing_dns)
                            : cfdict_new(NULL, 0, k_cb, v_cb);
                        if (ddict && cf_dpath) {
                            void *k_srv = cfstr(NULL, "ServerAddresses", kUTF8);
                            if (enable && dns_ip[0] != '\0') {
                                void *darr = cfarr_new(NULL, 0, a_cb);
                                void *ds = cfstr(NULL, dns_ip, kUTF8);
                                if (darr && ds) {
                                    cfarr_add(darr, ds);
                                    cfdict_set(ddict, k_srv, darr);
                                }
                                if (ds) cfrel(ds);
                                if (darr) cfrel(darr);
                            } else {
                                cfdict_rem(ddict, k_srv);
                            }
                            if (k_srv) cfrel(k_srv);
                            (void)sc_path_set(prefs, cf_dpath, ddict);
                            cfrel(ddict);
                        }
                        if (cf_dpath) cfrel(cf_dpath);
                    }
                }

                if (exc_list) cfrel(exc_list);
                if (k_http_en) cfrel(k_http_en);
                if (k_http_p) cfrel(k_http_p);
                if (k_http_pt) cfrel(k_http_pt);
                if (k_https_en) cfrel(k_https_en);
                if (k_https_p) cfrel(k_https_p);
                if (k_https_pt) cfrel(k_https_pt);
                if (k_socks_en) cfrel(k_socks_en);
                if (k_socks_p) cfrel(k_socks_p);
                if (k_socks_pt) cfrel(k_socks_pt);
                if (k_pac_en) cfrel(k_pac_en);
                if (k_pac_url) cfrel(k_pac_url);
                if (k_exc) cfrel(k_exc);
                if (k_np_tag) cfrel(k_np_tag);
                if (cf_pac) cfrel(cf_pac);
                if (cf_host) cfrel(cf_host);
                if (num_socks) cfrel(num_socks);
                if (num_http) cfrel(num_http);
                if (num_zero) cfrel(num_zero);
                if (num_one) cfrel(num_one);
            }
            if (keys) free(keys);
            if (vals) free(vals);
        }
    }

    int ok = 0;
    if (updated > 0) {
        if (sc_commit(prefs) && sc_apply(prefs)) {
            ok = 1;
        } else if (err_out != NULL) {
            *err_out = sc_error ? sc_error() : EIO;
        }
    } else if (err_out != NULL) {
        *err_out = ENOENT;
    }

    if (services_updated_out != NULL) {
        *services_updated_out = updated;
    }

    (void)sc_unlock(prefs);
    cfrel(prefs);
    dlclose(sc);
    dlclose(cf);
    return ok;
}

int32_t np_pf_natlook_v4(
    uint32_t src_ip_be,
    uint16_t src_port_be,
    uint32_t dst_ip_be,
    uint16_t dst_port_be,
    uint32_t *orig_ip_be_out,
    uint16_t *orig_port_be_out
) {
    if (orig_ip_be_out == NULL || orig_port_be_out == NULL) {
        return 0;
    }

    int fd = open("/dev/pf", O_RDWR);
    if (fd < 0) {
        fd = open("/dev/pf", O_RDONLY);
    }
    if (fd < 0) {
        return 0;
    }

    const uint8_t dirs[3] = { NP_PF_OUT, NP_PF_IN, NP_PF_INOUT };
    struct np_pfioc_natlook nl;
    int found = 0;

    for (size_t i = 0; i < 3; i++) {
        memset(&nl, 0, sizeof(nl));
        nl.af = AF_INET;
        nl.proto = IPPROTO_TCP;
        nl.direction = dirs[i];
        nl.saddr.pfa.v4.s_addr = src_ip_be;
        nl.daddr.pfa.v4.s_addr = dst_ip_be;
        nl.sxport.port = src_port_be;
        nl.dxport.port = dst_port_be;

        if (ioctl(fd, NP_DIOCNATLOOK, &nl) == 0) {
            found = 1;
            break;
        }
    }
    close(fd);

    if (!found) {
        return 0;
    }

    *orig_ip_be_out = nl.rdaddr.pfa.v4.s_addr;
    *orig_port_be_out = nl.rdxport.port;
    return 1;
}

int32_t np_fd_set_nonblocking(int32_t fd, int32_t nonblocking, int32_t *err_out) {
    if (err_out != NULL) {
        *err_out = 0;
    }
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = EBADF;
        }
        return 0;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    if (nonblocking != 0) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    if (fcntl(fd, F_SETFL, flags) < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return 0;
    }
    return 1;
}

int32_t np_utun_read(int32_t fd, uint8_t *buf, size_t len, int32_t *err_out) {
    if (err_out != NULL) {
        *err_out = 0;
    }
    if (fd < 0 || buf == NULL || len == 0) {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return -1;
    }
    ssize_t n = read(fd, buf, len);
    if (n < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return -1;
    }
    return (int32_t)n;
}

int32_t np_utun_write(int32_t fd, const uint8_t *buf, size_t len, int32_t *err_out) {
    if (err_out != NULL) {
        *err_out = 0;
    }
    if (fd < 0 || buf == NULL || len == 0) {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        return -1;
    }
    ssize_t n = write(fd, buf, len);
    if (n < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return -1;
    }
    return (int32_t)n;
}

int32_t np_close_fd(int32_t fd) {
    if (fd < 0) {
        return 1;
    }
    return close(fd) == 0 ? 1 : 0;
}

int32_t np_tcp_connect_bound_v4(
    uint32_t ip_host,
    uint16_t port_host,
    const char *ifname,
    int32_t timeout_ms,
    int32_t *err_out
) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        if (err_out != NULL) {
            *err_out = errno;
        }
        return -1;
    }

    if (ifname != NULL && ifname[0] != '\0') {
        int32_t bind_err = 0;
        if (!np_bind_socket_if(fd, 0, ifname, &bind_err)) {
            close(fd);
            if (err_out != NULL) {
                *err_out = bind_err;
            }
            return -1;
        }
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port_host);
    sin.sin_addr.s_addr = htonl(ip_host);

    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc < 0 && errno != EINPROGRESS) {
        int saved = errno;
        close(fd);
        if (err_out != NULL) {
            *err_out = saved;
        }
        return -1;
    }

    if (rc < 0) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int wait_ms = timeout_ms > 0 ? timeout_ms : 800;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc <= 0) {
            int saved = (prc == 0) ? ETIMEDOUT : errno;
            close(fd);
            if (err_out != NULL) {
                *err_out = saved;
            }
            return -1;
        }
        int so_err = 0;
        socklen_t so_len = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
            int saved = (so_err != 0) ? so_err : errno;
            close(fd);
            if (err_out != NULL) {
                *err_out = saved;
            }
            return -1;
        }
    }

    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (err_out != NULL) {
        *err_out = 0;
    }
    return (int32_t)fd;
}

/* Exact IPv4 address + CIDR subnet (e.g. 172.20.10.1 & 172.20.10.0/28) via getifaddrs netmask */
int32_t np_interface_ipv4_cidr(
    const char *ifname,
    char *ip_out,
    size_t ip_len,
    char *cidr_out,
    size_t cidr_len
) {
    if (ifname == NULL || ifname[0] == '\0' || ip_out == NULL || ip_len < 16 || cidr_out == NULL || cidr_len < 20) {
        return 0;
    }
    ip_out[0] = '\0';
    cidr_out[0] = '\0';

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL) {
        return 0;
    }

    int found = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || ifa->ifa_addr == NULL) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, ifname) != 0) continue;

        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        uint32_t ip_h = ntohl(sin->sin_addr.s_addr);
        uint32_t mask_h = 0xFFFFFF00u;
        if (ifa->ifa_netmask != NULL && ifa->ifa_netmask->sa_family == AF_INET) {
            struct sockaddr_in *msin = (struct sockaddr_in *)ifa->ifa_netmask;
            mask_h = ntohl(msin->sin_addr.s_addr);
        }

        int prefix = 0;
        uint32_t m = mask_h;
        while (m != 0) {
            prefix += (int)(m & 1u);
            m >>= 1;
        }
        if (prefix < 1 || prefix > 32) {
            prefix = 24;
            mask_h = 0xFFFFFF00u;
        }

        struct in_addr net_addr;
        net_addr.s_addr = htonl(ip_h & mask_h);

        char ip_buf[INET_ADDRSTRLEN];
        char net_buf[INET_ADDRSTRLEN];
        memset(ip_buf, 0, sizeof(ip_buf));
        memset(net_buf, 0, sizeof(net_buf));
        if (inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf)) != NULL &&
            inet_ntop(AF_INET, &net_addr, net_buf, sizeof(net_buf)) != NULL) {
            snprintf(ip_out, ip_len, "%s", ip_buf);
            snprintf(cidr_out, cidr_len, "%s/%d", net_buf, prefix);
            found = 1;
            break;
        }
    }

    freeifaddrs(ifap);
    return found;
}

/* Open Darwin /dev/bpf* attached to an interface (e.g. bridge100) for L2 Hotspot DNS interception */
int32_t np_open_bpf_iface(const char *ifname, int32_t *buflen_out, int32_t *err_out) {
    if (buflen_out != NULL) *buflen_out = 0;
    if (err_out != NULL) *err_out = 0;
#ifdef __APPLE__
    if (ifname == NULL || ifname[0] == '\0') {
        if (err_out != NULL) *err_out = EINVAL;
        return -1;
    }

    int fd = -1;
    char devpath[32];
    for (int i = 0; i < 32; i++) {
        snprintf(devpath, sizeof(devpath), "/dev/bpf%d", i);
        fd = open(devpath, O_RDWR | O_NONBLOCK);
        if (fd >= 0) break;
        if (errno != EBUSY) {
            if (err_out != NULL) *err_out = errno;
        }
    }
    if (fd < 0) {
        if (err_out != NULL && *err_out == 0) *err_out = EBUSY;
        return -1;
    }

    unsigned int req_blen = 131072u;
    (void)ioctl(fd, BIOCSBLEN, &req_blen);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        if (err_out != NULL) *err_out = errno;
        close(fd);
        return -1;
    }

    unsigned int one = 1u;
    unsigned int zero = 0u;
    (void)ioctl(fd, BIOCIMMEDIATE, &one);
    (void)ioctl(fd, BIOCSHDRCMPLT, &one);
    (void)ioctl(fd, BIOCSSEESENT, &zero);

    unsigned int actual_blen = 0u;
    if (ioctl(fd, BIOCGBLEN, &actual_blen) < 0 || actual_blen == 0u) {
        actual_blen = 32768u;
    }
    if (buflen_out != NULL) {
        *buflen_out = (int32_t)actual_blen;
    }
    return fd;
#else
    (void)ifname;
    if (err_out != NULL) *err_out = ENOSYS;
    return -1;
#endif
}

int32_t np_bpf_read(int32_t fd, uint8_t *buf, size_t len, int32_t *err_out) {
    if (err_out != NULL) *err_out = 0;
    if (fd < 0 || buf == NULL || len == 0) {
        if (err_out != NULL) *err_out = EINVAL;
        return -1;
    }
    ssize_t n = read(fd, buf, len);
    if (n < 0) {
        if (err_out != NULL) *err_out = errno;
        return -1;
    }
    return (int32_t)n;
}

int32_t np_bpf_write(int32_t fd, const uint8_t *buf, size_t len, int32_t *err_out) {
    if (err_out != NULL) *err_out = 0;
    if (fd < 0 || buf == NULL || len == 0) {
        if (err_out != NULL) *err_out = EINVAL;
        return -1;
    }
    ssize_t n = write(fd, buf, len);
    if (n < 0) {
        if (err_out != NULL) *err_out = errno;
        return -1;
    }
    return (int32_t)n;
}

int32_t np_interface_mac(const char *ifname, uint8_t mac_out[6]) {
    if (ifname == NULL || ifname[0] == '\0' || mac_out == NULL) {
        return 0;
    }
#ifdef __APPLE__
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL) {
        return 0;
    }
    int32_t found = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || ifa->ifa_addr == NULL) {
            continue;
        }
        if (strcmp(ifa->ifa_name, ifname) != 0) {
            continue;
        }
        if (ifa->ifa_addr->sa_family == AF_LINK) {
            const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_alen == 6) {
                memcpy(mac_out, LLADDR(sdl), 6);
                found = 1;
                break;
            }
        }
    }
    freeifaddrs(ifap);
    return found;
#else
    (void)ifname;
    (void)mac_out;
    return 0;
#endif
}

int32_t np_bind_udp_reuse_v4(uint32_t ipv4_be, uint16_t port, int32_t *err_out) {
    if (err_out != NULL) *err_out = 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        if (err_out != NULL) *err_out = errno;
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ipv4_be;
    sin.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        if (err_out != NULL) *err_out = errno;
        close(fd);
        return -1;
    }
    return fd;
}

int32_t np_bind_udp_reuse_v6_ll(const char *ifname, uint16_t port, int32_t *err_out) {
    if (err_out != NULL) *err_out = 0;
    if (ifname == NULL || ifname[0] == '\0') {
        if (err_out != NULL) *err_out = EINVAL;
        return -1;
    }
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL) {
        if (err_out != NULL) *err_out = errno;
        return -1;
    }
    struct sockaddr_in6 found;
    int have = 0;
    memset(&found, 0, sizeof(found));
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || ifa->ifa_addr == NULL) continue;
        if (strcmp(ifa->ifa_name, ifname) != 0) continue;
        if (ifa->ifa_addr->sa_family != AF_INET6) continue;
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ifa->ifa_addr;
        if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr)) {
            found = *s6;
            have = 1;
            break;
        }
    }
    freeifaddrs(ifap);
    if (!have) {
        if (err_out != NULL) *err_out = EADDRNOTAVAIL;
        return -1;
    }
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        if (err_out != NULL) *err_out = errno;
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    found.sin6_port = htons(port);
    if (found.sin6_scope_id == 0) {
        found.sin6_scope_id = if_nametoindex(ifname);
    }
    if (bind(fd, (struct sockaddr *)&found, sizeof(found)) < 0) {
        if (err_out != NULL) *err_out = errno;
        close(fd);
        return -1;
    }
    return fd;
}

#if defined(__APPLE__)
#include <dlfcn.h>
#include <mach/mach.h>

typedef int (*np_memorystatus_control_fn)(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t buffersize);

struct np_jetsam_priority_props {
    int32_t priority;
    uint64_t user_data;
};

int32_t np_raise_jetsam_limit(void) {
    np_memorystatus_control_fn fn = (np_memorystatus_control_fn)dlsym(RTLD_DEFAULT, "memorystatus_control");
    if (fn == NULL) {
        return -1;
    }
    pid_t pid = getpid();
    /* MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES = 2, JETSAM_PRIORITY_IMPORTANT = 14 */
    struct np_jetsam_priority_props props;
    props.priority = 14;
    props.user_data = 0;
    (void)fn(2, (int32_t)pid, 0, &props, sizeof(props));
    /* MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK = 5 (-1 = disable HWM kill) */
    int rc_hwm = fn(5, (int32_t)pid, (uint32_t)-1, NULL, 0);
    if (rc_hwm != 0) {
        (void)fn(5, (int32_t)pid, 256, NULL, 0);
    }
    /* MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT = 6 (-1 = unlimited, fallback 256 MB) */
    int rc_lim = fn(6, (int32_t)pid, (uint32_t)-1, NULL, 0);
    if (rc_lim != 0) {
        rc_lim = fn(6, (int32_t)pid, 256, NULL, 0);
    }
    return (rc_hwm == 0 || rc_lim == 0) ? 0 : -2;
}

uint64_t np_process_rss_kb(void) {
    struct mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (uint64_t)(info.resident_size / 1024ULL);
    }
    return 0;
}
#else
int32_t np_raise_jetsam_limit(void) {
    return 0;
}
uint64_t np_process_rss_kb(void) {
    return 0;
}
#endif

#include <poll.h>

/* Event-driven readiness wait over up to 2048 file descriptors (utun + BPF + UDP/TCP sockets).
 * Wakes in microseconds on packet arrival, eliminating iOS timer-coalesced sleep() latency. */
int32_t np_poll_read_fds(const int32_t *fds, size_t count, int32_t timeout_ms) {
    if (fds == NULL || count == 0) {
        return 0;
    }
    if (count > 2048) {
        count = 2048;
    }
    struct pollfd pfds[2048];
    size_t n = 0;
    for (size_t i = 0; i < count; i++) {
        if (fds[i] >= 0) {
            pfds[n].fd = fds[i];
            pfds[n].events = POLLIN;
            pfds[n].revents = 0;
            n++;
        }
    }
    if (n == 0) {
        return 0;
    }
    int rc = poll(pfds, (nfds_t)n, timeout_ms);
    return (rc < 0) ? -1 : (int32_t)rc;
}

/*
 * Carrier DNS discovery via SCDynamicStore.
 * Emits lines "<service-id>|<interface>|<server>" for every State:/Network/Service/<id>/DNS
 * ServerAddresses entry, with the interface taken from State:/Network/Service/<id>/IPv4
 * (InterfaceName) or IPv6. Read-only; never modifies system configuration.
 */
int32_t np_sc_copy_dns_servers(char *buf, size_t buf_len) {
    typedef void *(*fn_store_create)(void *, void *, void *, void *);
    typedef void *(*fn_copy_keys)(void *, void *);
    typedef void *(*fn_copy_value)(void *, void *);
    typedef void *(*fn_str_create)(void *, const char *, uint32_t);
    typedef long (*fn_arr_count)(void *);
    typedef void *(*fn_arr_get)(void *, long);
    typedef const void *(*fn_dict_get)(void *, const void *);
    typedef unsigned char (*fn_str_get)(void *, char *, long, uint32_t);
    typedef void (*fn_release)(void *);
    typedef unsigned long (*fn_get_type)(void *);
    typedef unsigned long (*fn_arr_type)(void);
    typedef unsigned long (*fn_str_type)(void);

    if (buf == NULL || buf_len == 0) return 0;
    buf[0] = '\0';
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY);
    if (!cf || !sc) {
        if (cf) dlclose(cf);
        if (sc) dlclose(sc);
        return 0;
    }
    fn_store_create store_create = (fn_store_create)dlsym(sc, "SCDynamicStoreCreate");
    fn_copy_keys copy_keys = (fn_copy_keys)dlsym(sc, "SCDynamicStoreCopyKeyList");
    fn_copy_value copy_value = (fn_copy_value)dlsym(sc, "SCDynamicStoreCopyValue");
    fn_str_create str_create = (fn_str_create)dlsym(cf, "CFStringCreateWithCString");
    fn_arr_count arr_count = (fn_arr_count)dlsym(cf, "CFArrayGetCount");
    fn_arr_get arr_get = (fn_arr_get)dlsym(cf, "CFArrayGetValueAtIndex");
    fn_dict_get dict_get = (fn_dict_get)dlsym(cf, "CFDictionaryGetValue");
    fn_str_get str_get = (fn_str_get)dlsym(cf, "CFStringGetCString");
    fn_release release = (fn_release)dlsym(cf, "CFRelease");
    fn_get_type get_type = (fn_get_type)dlsym(cf, "CFGetTypeID");
    fn_arr_type arr_type = (fn_arr_type)dlsym(cf, "CFArrayGetTypeID");
    fn_str_type str_type = (fn_str_type)dlsym(cf, "CFStringGetTypeID");
    int32_t lines = 0;
    if (store_create && copy_keys && copy_value && str_create && arr_count && arr_get && dict_get && str_get && release && get_type && arr_type && str_type) {
        void *name = str_create(NULL, "cellular-curse-dns-discovery", 0x08000100);
        void *store = store_create(NULL, name, NULL, NULL);
        void *pattern = str_create(NULL, "State:/Network/Service/.*/DNS", 0x08000100);
        void *keys = (store && pattern) ? copy_keys(store, pattern) : NULL;
        size_t used = 0;
        if (keys && get_type(keys) == arr_type()) {
            long n = arr_count(keys);
            for (long k = 0; k < n; k++) {
                void *key = arr_get(keys, k);
                char keybuf[256];
                if (!key || !str_get(key, keybuf, sizeof(keybuf), 0x08000100)) continue;
                /* keybuf: State:/Network/Service/<id>/DNS */
                const char *prefix = "State:/Network/Service/";
                if (strncmp(keybuf, prefix, strlen(prefix)) != 0) continue;
                char sid[160];
                const char *rest = keybuf + strlen(prefix);
                const char *slash = strchr(rest, '/');
                if (!slash || (size_t)(slash - rest) >= sizeof(sid)) continue;
                memcpy(sid, rest, (size_t)(slash - rest));
                sid[slash - rest] = '\0';

                char ifname[64] = "";
                const char *fams[2] = {"IPv4", "IPv6"};
                for (int f = 0; f < 2 && ifname[0] == '\0'; f++) {
                    char ikey[256];
                    snprintf(ikey, sizeof(ikey), "State:/Network/Service/%s/%s", sid, fams[f]);
                    void *iks = str_create(NULL, ikey, 0x08000100);
                    void *iv = iks ? copy_value(store, iks) : NULL;
                    if (iv) {
                        void *ifkey = str_create(NULL, "InterfaceName", 0x08000100);
                        const void *ifv = ifkey ? dict_get(iv, ifkey) : NULL;
                        if (ifv && get_type((void *)ifv) == str_type()) {
                            str_get((void *)ifv, ifname, sizeof(ifname), 0x08000100);
                        }
                        if (ifkey) release(ifkey);
                        release(iv);
                    }
                    if (iks) release(iks);
                }

                void *dns = copy_value(store, key);
                if (dns) {
                    void *sakey = str_create(NULL, "ServerAddresses", 0x08000100);
                    const void *arr = sakey ? dict_get(dns, sakey) : NULL;
                    if (arr && get_type((void *)arr) == arr_type()) {
                        long m = arr_count((void *)arr);
                        for (long j = 0; j < m; j++) {
                            void *sv = arr_get((void *)arr, j);
                            char srv[128];
                            if (sv && get_type(sv) == str_type() && str_get(sv, srv, sizeof(srv), 0x08000100)) {
                                int w = snprintf(buf + used, buf_len - used, "%s|%s|%s\n", sid, ifname, srv);
                                if (w < 0 || (size_t)w >= buf_len - used) break;
                                used += (size_t)w;
                                lines++;
                            }
                        }
                    }
                    if (sakey) release(sakey);
                    release(dns);
                }
            }
        }
        if (keys) release(keys);
        if (pattern) release(pattern);
        if (store) release(store);
        if (name) release(name);
    }
    dlclose(sc);
    dlclose(cf);
    return lines;
}
