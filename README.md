## Path-2 Userspace Hotspot Router Branch (`path2-userspace-router`)

> **Experimental Beta (`v2.7.0-path2-beta1`)** — Built purely additively on top of `main` (`v2.6.2`). The iPhone's own `utun` tunnel path and all phone features remain 100% unchanged.

### What This Branch Adds
- **Userspace Software Router for Hotspot Clients (`bridge100`) without `pfctl`**:
  - Opens one unified BPF read/write descriptor on `bridge100` (`BIOCSETIF`, `BIOCIMMEDIATE`, `BIOCSHDRCMPLT=1`, `BIOCSSEESENT=0`) with passive ARP learning and strict anti-loop filtering (`src_mac != gw_mac`, `src_ip != gw_ip`, subnet check).
  - Feeds routed hotspot-client IPv4 packets (TCP, UDP, DNS, ICMP) into the **same** session/NAT/SOCKS5 engine keyed by full `client_ip`, giving connected hotspot devices full feature parity: Anti-DPI, Obfuscation, custom `clients_ttl`, Smart DNS (DoT/DoH), QUIC/UDP-443 blocking, NAT64, per-device TokenBucket rate limiting, domain/device policies, GeoIP, and live stats.
  - Leaves gateway-local services (DHCP, dashboard on port 8899, local ARP) untouched for the iOS kernel.
- **Crash-Safe `net.inet.ip.forwarding` Management (Fail-Open)**:
  - Persists a dirty-state flag to disk *before* setting `net.inet.ip.forwarding=0`, restores `=1` on stop/reconfigure/SIGTERM/drop, and automatically recovers `=1` on launchd KeepAlive restart if a previous run crashed.
- **Review Fixes Applied**:
  - Fixed XNU `SIOCSIFINFO_FLAGS` ioctl constant in `darwin_net.c` (`104` -> `87`, verified against Apple XNU `xnu-8796.141.3` / iOS 16.6 `bsd/netinet6/in6_var.h`).
  - Switched `[profile.release]` from `panic = "abort"` to `panic = "unwind"` with per-packet/per-flow `catch_unwind` isolation.
  - Unified TLS SNI parsing (`obfuscation::extract_tls_sni` delegates to `antidpi::parse_tls_client_hello_sni`) and unified MTU/MSS clamping (`compute_effective_mss`).
  - Added UI toggle in both the Arabic Web Dashboard and the SwiftUI iOS App.

---

## فرع راوتر الهوتسبوت بمساحة المستخدم — الطريق الثاني (`path2-userspace-router`)

> **نسخة تجريبية (`v2.7.0-path2-beta1`)** — إضافة بحتة على `main` (`v2.6.2`) دون أي تغيير على مسار الآيفون نفسه عبر نفق `utun` أو أي ميزة من ميزات الآيفون.

### ما يضيفه هذا الفرع
- **راوتر برمجي في مساحة المستخدم لأجهزة الهوتسبوت (`bridge100`) بدون `pfctl`**:
  - فتح مقبس BPF موحّد للقراءة والكتابة على `bridge100` مع تعلم جدول ARP وفلتر منع الحلقات (`anti-loop`).
  - تمرير حزم أجهزة الهوتسبوت (TCP/UDP/DNS/ICMP) عبر نفس المحرك المشترك مع الحفاظ على عنوان العميل `client_ip`، مما يمنح الأجهزة المتصلة كل ميزات الأداة: تخطي الفحص العميق (Anti-DPI)، التشويش، TTL مخصص للأجهزة، Smart DNS (DoT/DoH)، حجب QUIC (UDP/443)، NAT64، حدود السرعة لكل جهاز، السياسات، والإحصاءات الحية.
  - ترك الخدمات المحلية للبوابة (DHCP ولوحة التحكم 8899 وARP المحلي) لنواة النظام بدون أي تعارض.
- **إدارة آمنة لـ `net.inet.ip.forwarding` (وضع Fail-Open)**:
  - حفظ ملف حالة على القرص *قبل* تعطيل التوجيه النواتي، واستعادته تلقائياً عند الإيقاف أو إعادة التشغيل أو أي تعطل مفاجئ عبر `launchd KeepAlive`.
- **إصلاحات المراجعة المطبّقة**:
  - تصحيح ثابت ioctl `SIOCSIFINFO_FLAGS` في `darwin_net.c` من `104` إلى `87` (موثّق من كود XNU `xnu-8796.141.3` لنظام iOS 16.6).
  - تغيير `panic = "unwind"` مع عزل الـ panics لكل حزمة وجلسة عبر `catch_unwind`.
  - توحيد محلل TLS SNI وحساب MSS/MTU، وإضافة زر تفعيل/تعطيل في لوحة الويب وتطبيق SwiftUI.

---

# Cellular Curse

A jailbreak networking suite for iOS (Dopamine roothide and rootless), written in Rust with a SwiftUI companion app. It runs a local daemon that manages DNS, routing, firewall rules and traffic for the iPhone and for devices connected through its Personal Hotspot, and exposes controls through the app, a web dashboard and a command-line tool.

Version: 2.6.2 · Package: `com.cellularcurse.ios`

## Components

| Component | Path | Purpose |
| --- | --- | --- |
| `cellular-curse-daemon` | `core/cellular-curse-daemon` | Background daemon (LaunchDaemon) with the packet engine, DNS service, dashboard and HTTP API |
| `cellular-curse-ctl` | `core/cellular-curse-ctl` | Command-line control tool |
| `cellular-curse-probe` | `core/cellular-curse-probe` | Diagnostic probe |
| `cellular-curse-core` | `core/cellular-curse-core` | Shared Rust library (DNS, utun engine, pf, shaper, speed test, config) |
| CellularCurse app | `app/CellularCurseApp` | SwiftUI app for configuration and monitoring |

## Features

- **Userspace tunnel:** a pure-Rust `utun` layer-3 engine for TCP and UDP sessions, with a UDP relay that behaves as a NAT type 2 (endpoint-independent mapping, address-restricted cone) and supports IPv4, IPv4-mapped IPv6 and NAT64.
- **Smart DNS:** encrypted DNS over TLS (DoT) and HTTPS (DoH) using rustls, with fallback to UDP, serve-stale, a shared parallel cache, and blocking rules. A BPF-based capture on `bridge100` forwards hotspot clients' DNS queries to Smart DNS.
- **Traffic shaping techniques:** TLS ClientHello splitting, TCP segmentation, HTTP Host splitting, MSS clamping and obfuscation options, configurable through presets.
- **IPv6 controls:** multi-layer IPv6 blocking through pf anchors and ND6 flags, AAAA/HTTPS record filtering, NAT64 detection, and a live enforcement status.
- **Hotspot support:** hotspot watchdog, transparent proxy, HTTP/CONNECT and SOCKS5 proxies, PAC file, and per-device policies.
- **Traffic shaping per host/device:** live rate limits, freeze/cut, and keep-alive controls.
- **Speed test and throttling analysis:** statistical comparison of throughput and TCP connection metrics.
- **Presets:** `balanced`, `stealth_antidpi`, `ipv4_lockdown`, `low_latency_gaming`, `hotspot_shield`.
- **Safety:** dead-man's switch that rolls back automatically, plus an emergency reset.

## Command line

```bash
cellular-curse-ctl --status
cellular-curse-ctl --ipv6-status
cellular-curse-ctl --preset ipv4_lockdown
cellular-curse-ctl --dns-flush
cellular-curse-ctl --bypass 60
cellular-curse-ctl --reset
```

## Build

The iOS packages are built on macOS with Xcode (Rust target `aarch64-apple-ios` and `swiftc`):

```bash
chmod +x scripts/build_ios_rootless.sh scripts/build_ios_roothide.sh scripts/generate_sileo_repo.sh
./scripts/build_ios_rootless.sh
./scripts/build_ios_roothide.sh
./scripts/generate_sileo_repo.sh
```

The GitHub Actions workflow runs the Rust unit tests and builds both packages. Built packages are attached to the [Releases](https://github.com/DOO2H/Cellular-Curse/releases):

- `com.cellularcurse.ios_2.6.2_iphoneos-arm64e.deb` for Dopamine roothide
- `com.cellularcurse.ios_2.6.2_iphoneos-arm64.deb` for Dopamine rootless

## Install

1. Download the `.deb` for your jailbreak from the Releases page.
2. Open it in **Sileo** and install. The package installs the daemon, CLI tools, configuration (`etc/cellular-curse/config.toml`) and the CellularCurse app.
3. Open the **CellularCurse** app to choose a preset and monitor status.

Use these network features only on networks and devices you own or are authorized to manage.

---

<div dir="rtl">

# Cellular Curse (بالعربية)

حزمة شبكات للجلبريك على iOS (Dopamine roothide وrootless)، مكتوبة بلغة Rust مع تطبيق مرافق بـ SwiftUI. تشغّل خدمة خلفية تدير DNS والتوجيه وقواعد الجدار الناري وحركة البيانات للآيفون وللأجهزة المتصلة بنقطة الاتصال الشخصية، ويتم التحكم بها عبر التطبيق أو لوحة ويب أو أداة سطر الأوامر.

## المكونات

- `cellular-curse-daemon`: الخدمة الخلفية ومحرك الحزم وخدمة DNS ولوحة التحكم وواجهة HTTP.
- `cellular-curse-ctl`: أداة التحكم من سطر الأوامر.
- `cellular-curse-probe`: أداة فحص تشخيصية.
- `cellular-curse-core`: مكتبة Rust المشتركة.
- تطبيق CellularCurse: واجهة SwiftUI للإعداد والمراقبة.

## المميزات

- **نفق في مساحة المستخدم** عبر `utun` لجلسات TCP وUDP، مع مرحّل UDP يدعم IPv4 وNAT64.
- **Smart DNS:** DNS مشفّر عبر DoT وDoH مع الرجوع إلى UDP وكاش مشترك، والتقاط استعلامات DNS لأجهزة نقطة الاتصال عبر BPF.
- **تقنيات تشكيل الحركة:** تقسيم TLS ClientHello وتجزئة TCP وتقطيع HTTP Host وضبط MSS وخيارات التمويه، عبر أوضاع جاهزة.
- **التحكم في IPv6:** حجب متعدد الطبقات عبر pf وND6، وتصفية سجلات AAAA، واكتشاف NAT64.
- **دعم نقطة الاتصال:** مراقب لنقطة الاتصال، وبروكسي شفاف وHTTP وSOCKS5 وملف PAC وسياسات لكل جهاز.
- **تحديد السرعة لكل مضيف/جهاز.**
- **اختبار السرعة وتحليل الخنق.**
- **أوضاع جاهزة:** `balanced` و`stealth_antidpi` و`ipv4_lockdown` و`low_latency_gaming` و`hotspot_shield`.
- **الأمان:** تراجع تلقائي عند المشاكل وإعادة ضبط طارئة.

## البناء والتثبيت

يتم البناء على macOS مع Xcode بالأوامر الموجودة في القسم الإنجليزي. الحزم الجاهزة مرفقة في [Releases](https://github.com/DOO2H/Cellular-Curse/releases):
- `com.cellularcurse.ios_2.6.2_iphoneos-arm64e.deb` لـ Dopamine roothide
- `com.cellularcurse.ios_2.6.2_iphoneos-arm64.deb` لـ Dopamine rootless

حمّل الحزمة المناسبة، وافتحها في **Sileo** وثبّتها، ثم افتح تطبيق **CellularCurse** لاختيار الوضع ومتابعة الحالة.

استخدم ميزات الشبكة هذه فقط على الشبكات والأجهزة التي تملكها أو لديك تصريح بإدارتها.

</div>
