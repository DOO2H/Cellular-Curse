# Cellular Curse v2.6.2 (iOS RootHide & Rootless)

## أبرز ما هو جديد في الإصدار v2.6.2
- **تخفّي جراحي وسرعة أعلى للمصافحة (`antidpi.rs`, `obfuscation.rs`, `main.rs`, `config.rs`)**:
  - قطع قيمة `Host` داخل اسم النطاق نفسه وتدوير عشوائي لحالة أحرف `Host:` لتفادي البصمة الثابتة، مع إزاحة عشوائية دقيقة داخل `SNI` في `TlsMultiSplit` و`Aggressive`.
  - إزالة التقطيع المفرط في `StealthTls` وتقليص التأخير في `stealth_antidpi` (`split_delay_ms=1`, `jitter_micros=400`)، وقصر `TCP_MAXSEG` على `MssClamped`/`NAT64`، ورفع مخزن التمرير (`Relay`) إلى `64 KB`.
- **تسريع وإخفاء DNS (`dns.rs`)**: مشاركة `DNS Cache` عالمياً مع `resolve_host_direct` وتنفيذ استعلامَي `A` و`AAAA` بالتوازي مع إبقاء قواعد الحظر قبل الكاش.
- **كشف خنق إحصائي يدوي (`speedtest.rs`)**: دمج `KS + Normalized Area Test` ومقاييس `TCP_CONNECTION_INFO` (`rttvar_ms` و`tx_retransmit`) وفحص ترويسات الحقن دون تغيير بنية JSON.
- **ترقية مرحّل UDP في `utun.rs` إلى NAT Type 2 (EIM + Address-Restricted Cone)** مع دعم IPv4 و`::ffff:a.b.c.d` وNAT64 ومهلة خمول `120s` وتفريغ `16` حزمة/دورة.

---

## أبرز ما هو جديد في الإصدار v2.6.0
- **محرك التقاط DNS لنقطة الاتصال عبر Darwin BPF (`bridge100`) بدون الحاجة لـ `pfctl`**: يلتقط استعلامات `UDP/53` الموجهة لبوابة `172.20.10.1` ويمررها تلقائياً إلى **Smart DNS (DoT/DoH)** ثم يحقن الرد مباشرة على الطبقة الثانية (`Ethernet/IPv4/UDP`).
- **قراءة قناع الشبكة الفعلي تلقائياً (`np_interface_ipv4_cidr`)**: استبدال افتراض `/24` الثابت بقراءة القناع الحقيقي من `getifaddrs` (مثل `/28` على iOS Personal Hotspot) مع تفعيل `net.inet.ip.forwarding = 1` تلقائياً لضمان تمرير حزم الأجهزة المتصلة عبر نفق `utun`.
- **مراقب نقطة الاتصال الذكي (Hotspot Watchdog — كل 8 ثوانٍ)**: يكتشف تشغيل أو إعادة تشغيل `bridge100` فورياً ويعيد تطبيق حجب IPv6/ND6 وتحديث مسارات `utun` وربط BPF تلقائياً.
- **مضاعفة سعة وتدفق نفق `utun` بمقدار 4 أضعاف**: رفع `MAX_TCP_SESSIONS` و`MAX_UDP_SESSIONS` من `256` إلى `1024`، وزيادة دفعة قراءة الحزم إلى `128` حزمة لكل دورة مع تقليل كمون السكون إلى `1ms`.
- **تنظيف سجل التشغيل في وضع النفق الخالص**: عدم إظهار خطأ `pfctl` عند غيابه طالما أن نفق `utun` الخالص نشط.

---


## أبرز ما هو جديد في الإصدار v2.5.0
- **إصلاح حماية NAT64 في Smart DNS (`dns.rs`):** تمرير حالة `cached_nat64_prefix()` إلى `effective_block_iphone_ipv6(nat64_active)` لمنع حجب سجلات `AAAA`/`HTTPS` على شبكات IPv6-only/NAT64 عند تفعيل حارس الأمان.
- **تحسين محرك `utun` (`utun.rs` + `darwin_net.c` + `darwin.rs`):**
  - استعلامات DNS غير حاجبة (`PendingDnsQuery`) داخل حلقة `utun` لمنع تجمّد نقل الحزم.
  - نافذة TCP ديناميكية (`calc_tcp_window`) ومعالجة دقيقة لإعادة استخدام المنافذ عبر التحقق من `expected_isn` عند استقبال `SYN`.
  - ربط مقبس TCP بواجهة `uplink_iface` قبل `connect()` عبر `np_tcp_connect_bound_v4` (`IP_BOUND_IF`) لمنع حلقات التوجيه.
- **إصلاحات قواعد PF والـ sysctl (`pf.rs`):** استثناء `127.0.0.1` و`::1` من قاعدة حظر QUIC (`inet` و`inet6`) وعدم إعادة تفعيل `net.inet6.ip6.forwarding` أثناء وضع الاستعداد الآمن (`safe_standby`).
- **إصلاحات بروكسي HTTP وواجهة التحكم (`main.rs`):** تطبيع مسار طلبات HTTP Proxy الصريحة بدون تسريب ذاكرة وإزالة ترويسة `Proxy-Connection`، وتصحيح ترويسة CORS (`X-CellularCurse-Password`)، وقراءة إصدار `Proxy-Agent` ديناميكياً من `CARGO_PKG_VERSION`.

## أبرز ما هو جديد في الإصدار v2.4.0
- **استعادة فك الحجب الكامل على الآيفون مع دعم NAT64/IPv6-only (`darwin.rs` + `dns.rs` + `main.rs`):**
  - استخراج بادئة NAT64 الفعّالة تلقائياً وتوليف عناوين IPv6 لأي عنوان IPv4 حرفي (بما في ذلك `1.1.1.1:853` و`8.8.8.8:853`) مع عناوين IPv6 المباشرة لـ Cloudflare وGoogle لإنهاء خطأ `os error 51` نهائياً.
  - إعادة أولوية التحليل عبر خادم Smart DNS المشفّر (DoT/DoH) دائماً حتى على شبكات NAT64 لتجاوز حجب DNS مزوّد الخدمة.
- **تمرير أجهزة نقطة الاتصال (Hotspot) تلقائياً دون إعداد بروكسي يدوي (`pf.rs` + `main.rs` + `utun.rs`):**
  - تحويل منافذ `{80, 443, 8080, 8443}` وDNS `53` على `bridge100` إلى عنوان البوابة الفعلي (`172.20.10.1`) بدلاً من `127.0.0.1`، مع حظر QUIC (`UDP/443`) على أجهزة الهوتسبوت لضمان سريان فك الحجب وAnti-DPI تلقائياً.
  - تفضيل اسم النطاق المستخرج (SNI / HTTP Host) في البروكسي الشفاف وجسر SOCKS5/`utun` لتطبيق DoT/DoH وقواعد النطاقات وسياسات الأجهزة بدقة.
- **تنظيف السجل وإزالة الإغراق (`main.rs`):** منع تكرار أخطاء الاتصال بين مستمعي `transparent`/`http`/`socks5` وإيقاف إغراق السجل برسائل `DNS Sinkhole` المكررة.

---


## أبرز ما هو جديد في الإصدار v2.2.0
- **إصلاح جذري لانقطاع الإنترنت على الآيفون (`os error 51` / NAT64):** اكتشاف ذكي لواجهة الخروج النشطة (`select_best_uplink`) وتحديث دوري لقدرات الشبكة وNAT64 كل 20 ثانية مع انتقال تلقائي فوري لمترجم النظام (NAT64/DNS64) عند أي خطأ `ENETUNREACH (51)` أو `EHOSTUNREACH (65)`، ومنع تعطيل IPv6 على شرائح IPv6-Only.
- **مكدس TCP كامل بالـ Pure Rust داخل نفق النواة `utun` (`tun2proxy`):** تمرير فعلي لكل تدفقات TCP من `utun` عبر جسر SOCKS5 المحلي (بدون حلقات توجيه) بجانب ICMP وDNS وUDP مع عدّاد جلسات TCP مباشر في التطبيق ولوحة الويب.
- **تنظيف اللوق وتسريع Smart DNS:** منع التسجيل المزدوج لحظر الإعلانات الصفرية (`0.0.0.0` / DNS Sinkhole)، واستخدام كاش سريع لواجهة الـ Uplink داخل `dns.rs` وربط استعلامات UDP بواجهة الخروج.
- **دعم WPAD/PAC تلقائي لأجهزة نقطة الاتصال + فصل `sysctl` عن `pfctl`:** استجابة DNS لـ `wpad`، وإتاحة `/pac` و`/proxy.pac` و`/wpad.dat` لأجهزة نقطة الاتصال بعنوان البوابة الفعلي (`172.20.10.1`)، وتطبيق `sysctl` على النواة دائماً حتى في غياب `pfctl`.

---

محرك شبكة متقدم لنظام iOS (دعم كامل لـ **Dopamine RootHide `iphoneos-arm64e`** و**Rootless `iphoneos-arm64`**) مبني بلغة Rust + Darwin/XNU C Shim + واجهة SwiftUI عربية أصلية ولوحة تحكم ويب مدمجة.

## أبرز ما هو جديد في الإصدار v2.1.0

### 1. إغلاق IPv6 الفعلي متعدد الطبقات (Real IPv6 Lockdown)
- **جدار PF تحت المرساة الفعلية للنظام (`com.apple/cellularcurse`)**: تحميل القواعد داخل المرساة الفرعية المقيّمة فعلياً من نواة XNU مع تفعيل `pfctl -E`، وإغلاق كامل لحركة `inet6` (TCP / UDP / ICMPv6 Router Solicitation & Advertisement) ومنع تسرب IPv6 للآيفون ولعملاء نقطة الاتصال (`bridge100`).
- **تعطيل ND6 وإزالة عناوين IPv6 على مستوى النواة (`darwin_net.c`)**:
  - ضبط علم `ND6_IFF_IFDISABLED` عبر `SIOCSIFINFO_IN6` على واجهة الإنترنت (`pdp_ip*` / `en0`) وواجهة نقطة الاتصال (`bridge100`).
  - إزالة العناوين العالمية لـ IPv6 (`SIOCDIFADDR_IN6`) وتصفير `net.inet6.ip6.forwarding` عند حظر IPv6 للعملاء.
- **حماية NAT64 + خيار التجاوز الإجباري (`force_block_ipv6_override`)**:
  - يكتشف شبكات NAT64/DNS64 لحماية الاتصال تلقائياً، مع خيار تجاوز صريح لمن يريد إغلاق IPv6 بالكامل.
- **تنظيف DNS الكامل (AAAA + HTTPS/SVCB Type 65 + مسح الكاش الفوري)**:
  - حجب سجلات `AAAA` وإزالة تلميحات `ipv6hint` داخل سجلات `HTTPS/SVCB` مع دعم مسح كاش DNS فوراً عبر `/api/dns/flush` أو تلقائياً عند تغيير الإعدادات.
- **حالة تنفيذ حية (`Ipv6EnforcementStatus` عبر `/api/ipv6/status`)**: تعرض بدقة هل الحظر فعّال على الآيفون/العملاء، حالة PF Anchor، حالة ND6، وعناوين Global IPv6 المتبقية.

### 2. أوضاع التشغيل السريعة (Operational Presets — `/api/preset`)
- `balanced` — الوضع المتوازن.
- `stealth_antidpi` — تخفّي وكسر فحص الحزم (TLS Multi-Split + Stealth Obfuscation + حجب QUIC + DoT).
- `ipv4_lockdown` — إغلاق IPv6 كامل وإجبار IPv4.
- `low_latency_gaming` — تحسين زمن الاستجابة ومخازن المقبس للألعاب.
- `hotspot_shield` — درع نقطة الاتصال الصارم (عزل العملاء، توحيد TTL=64، حجب تحديثات الخلفية وIPv6 للعملاء).

### 3. قدرات الشبكة المتكاملة
- **Strict Hotspot Proxy**: بروكسي شفاف (`10800`)، HTTP/CONNECT (`10808`)، SOCKS5 (`10809`)، ملف PAC (`/pac`)، وحقن بروكسي النظام عبر `SystemConfiguration`.
- **Anti-DPI & Obfuscation**: تقسيم TLS ClientHello (بما فيه PQC)، تجزئة TCP، تقطيع HTTP Host، وTCP MSS Clamping.
- **Encrypted Smart DNS (`rustls 0.23`)**: DoT (TLS 1.3/1.2) وDoH (RFC 8484) مع الرجوع الآمن إلى UDP وServe-Stale.
- **Per-Host & Per-Device Shaper**: تقييد سرعة حي من `1 B/s` حتى `50 MB/s`، تجميد/قطع فوري، وإبقاء صارم (`Strict Keep-Alive`).
- **Dead-Man's Switch & Emergency Reset**: تراجع تلقائي آمن + أداة CLI `cellular-curse-ctl`.

## أوامر CLI (`cellular-curse-ctl`)
```bash
cellular-curse-ctl --status
cellular-curse-ctl --ipv6-status
cellular-curse-ctl --preset ipv4_lockdown
cellular-curse-ctl --dns-flush
cellular-curse-ctl --bypass 60
cellular-curse-ctl --reset
```

## البناء والتصدير (macOS / GitHub Actions)
```bash
chmod +x scripts/build_ios_rootless.sh scripts/build_ios_roothide.sh scripts/generate_sileo_repo.sh
./scripts/build_ios_rootless.sh
./scripts/build_ios_roothide.sh
./scripts/generate_sileo_repo.sh
```


## What's New in v2.1.0
- **Pure Rust `utun` L3 Tunnel (`core/cellular-curse-core/src/utun.rs`)**: Zero extra external crates; implements Darwin 4-byte `AF_INET`/`AF_INET6` framing, RFC 1071 IPv4/ICMP/UDP checksums, local ICMP Echo Reply diagnostics, DNS interception to Smart DNS, and uplink-bound UDP NAT relay (`IP_BOUND_IF`) with RAII route rollback and no PF conflict.
- **Custom App Icon**: Embedded across `app/CellularCurseApp/Resources/` (`120px`, `152px`, `167px`, `180px`, `1024px`, `AppLogo.png`), `Info.plist`, RootHide/Rootless build scripts, and `ContentView.swift`.
