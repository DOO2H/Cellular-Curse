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
