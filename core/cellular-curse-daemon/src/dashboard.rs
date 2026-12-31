pub const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>Cellular Curse — مركز التحكم بالشبكة</title>
<style>
:root{
  --bg:#070d1a;--bg2:#0d1628;--card:#111c33;--card2:#16233f;--border:#233252;
  --accent:#38bdf8;--accent2:#6366f1;--ok:#22c55e;--warn:#f59e0b;--danger:#ef4444;
  --txt:#f1f5f9;--muted:#94a3b8;
}
*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Arabic","Segoe UI",sans-serif}
body{margin:0;background:radial-gradient(circle at top right,#102042 0%,var(--bg) 55%);color:var(--txt);padding-bottom:84px;min-height:100vh}
.wrap{max-width:1240px;margin:0 auto;padding:16px}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;background:rgba(17,28,51,.88);backdrop-filter:blur(12px);border:1px solid var(--border);border-radius:18px;padding:14px 18px;margin-bottom:14px}
.brand h1{margin:0;font-size:20px;font-weight:800;letter-spacing:.2px;display:flex;align-items:center;gap:8px}
.brand .sub{font-size:12px;color:var(--muted);margin-top:4px}
.top-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;font-size:12px;font-weight:700;background:#1e293b;color:var(--accent);border:1px solid transparent}
.pill.ok{background:rgba(34,197,94,.14);color:#4ade80;border-color:rgba(34,197,94,.3)}
.pill.warn{background:rgba(245,158,11,.15);color:#fbbf24;border-color:rgba(245,158,11,.35)}
.pill.danger{background:rgba(239,68,68,.15);color:#f87171;border-color:rgba(239,68,68,.35)}
.pill.info{background:rgba(56,189,248,.14);color:#7dd3fc;border-color:rgba(56,189,248,.3)}
.tabs{display:flex;gap:8px;overflow-x:auto;padding-bottom:6px;margin-bottom:14px;scrollbar-width:none}
.tabs::-webkit-scrollbar{display:none}
.tab{background:var(--card);color:var(--muted);border:1px solid var(--border);border-radius:12px;padding:9px 15px;font-size:13px;font-weight:700;cursor:pointer;white-space:nowrap;transition:.15s}
.tab.active{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#04111d;border-color:transparent;box-shadow:0 4px 14px rgba(56,189,248,.25)}
.tab .cnt{background:rgba(0,0,0,.22);padding:1px 7px;border-radius:999px;font-size:11px;margin-right:4px}
.panel{display:none}.panel.active{display:block}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:14px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:15px;padding:13px;display:flex;flex-direction:column;gap:4px}
.kpi .k{font-size:11px;color:var(--muted)}
.kpi .v{font-size:19px;font-weight:800;color:#fff}
.kpi .s{font-size:11px;color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px}
.gw-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:15px;margin-bottom:12px}
.card h2{margin:0 0 12px 0;font-size:15px;font-weight:800;color:#fff;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.gw-card{background:var(--bg2);border:1px solid var(--border);border-radius:13px;padding:11px 12px;display:flex;flex-direction:column;gap:5px}
.gw-card.on{border-color:rgba(34,197,94,.38)}.gw-card.off{border-color:rgba(239,68,68,.35)}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid rgba(255,255,255,.05)}
.row:last-child{border-bottom:none}
label{font-size:13px;color:var(--txt);font-weight:600}
.sub{font-size:11px;color:var(--muted);line-height:1.45}
input[type=number],input[type=text],input[type=password],select{background:#091122;border:1px solid #2d4066;color:#fff;border-radius:9px;padding:7px 10px;font-size:13px;outline:none}
input:focus,select:focus{border-color:var(--accent)}
input[type=checkbox]{width:19px;height:19px;accent-color:var(--accent);cursor:pointer}
button{background:var(--accent);color:#04111d;border:none;border-radius:10px;padding:8px 13px;font-weight:700;cursor:pointer;font-size:12.5px;transition:.15s}
button:hover{filter:brightness(1.08)}
button.sec{background:#1d2b48;color:#e2e8f0;border:1px solid #2d4066}
button.ok{background:var(--ok);color:#031a0b}
button.warn{background:var(--warn);color:#1f1300}
button.danger{background:var(--danger);color:#fff}
button.sm{padding:5px 9px;font-size:11.5px;border-radius:8px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}
.alert{padding:11px 14px;border-radius:13px;margin-bottom:10px;font-size:13px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.alert.warn{background:rgba(245,158,11,.13);border:1px solid rgba(245,158,11,.5);color:#fde68a}
.alert.danger{background:rgba(239,68,68,.13);border:1px solid rgba(239,68,68,.5);color:#fecaca}
.dev-card{background:var(--bg2);border:1px solid var(--border);border-radius:14px;padding:12px 14px;margin-bottom:10px;display:flex;flex-direction:column;gap:8px}
.dev-head{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.chips{display:flex;gap:5px;flex-wrap:wrap}
.chip{font-size:11px;padding:2px 8px;border-radius:999px;background:#1d2c4a;color:#cbd5e1;border:1px solid #2d4066}
.chip.ok{background:rgba(34,197,94,.14);color:#4ade80;border-color:rgba(34,197,94,.3)}
.chip.warn{background:rgba(245,158,11,.14);color:#fbbf24;border-color:rgba(245,158,11,.3)}
.chip.danger{background:rgba(239,68,68,.14);color:#f87171;border-color:rgba(239,68,68,.3)}
.chip.info{background:rgba(56,189,248,.14);color:#7dd3fc;border-color:rgba(56,189,248,.3)}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:8px 7px;border-bottom:1px solid rgba(255,255,255,.06);text-align:right;vertical-align:middle}
th{color:var(--muted);font-weight:700;background:rgba(9,17,34,.6)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;direction:ltr;unicode-bidi:embed}
.log-row{background:var(--bg2);border:1px solid var(--border);border-right:4px solid var(--accent);border-radius:11px;padding:9px 12px;margin-bottom:8px}
.log-row.error{border-right-color:var(--danger);background:rgba(239,68,68,.07)}
.log-row.warn{border-right-color:var(--warn);background:rgba(245,158,11,.06)}
.log-head{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px}
.modal-bg{position:fixed;inset:0;background:rgba(2,6,17,.75);backdrop-filter:blur(6px);display:none;align-items:center;justify-content:center;padding:16px;z-index:50}
.modal-bg.open{display:flex}
.modal{background:var(--card);border:1px solid var(--border);border-radius:18px;max-width:470px;width:100%;padding:18px;box-shadow:0 18px 50px rgba(0,0,0,.5)}
.presets{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0 12px}
.preset{background:#182744;color:#cbd5e1;border:1px solid #2d4066;padding:5px 9px;border-radius:8px;font-size:11.5px;cursor:pointer}
.preset:hover{border-color:var(--accent);color:#fff}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#0f172a;border:1px solid var(--accent);color:#fff;padding:10px 16px;border-radius:12px;font-size:13px;font-weight:700;display:none;z-index:60;box-shadow:0 10px 30px rgba(0,0,0,.45)}
@media(max-width:760px){.kpis{grid-template-columns:repeat(2,1fr)}.wrap{padding:10px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <h1>⚡ Cellular Curse <span class="pill info" id="verBadge">v2.6.2</span></h1>
      <div class="sub" id="sysInfo">جارٍ الاتصال بمحرك Cellular Curse المحلي...</div>
    </div>
    <div class="top-actions">
      <span id="statusBadge" class="pill">جاري التحميل</span>
      <button class="ok" onclick="applyConfig()">حفظ وتطبيق</button>
    </div>
  </div>

  <div id="deadmanBar" class="alert warn" style="display:none">
    <span id="deadmanText">بانتظار تأكيد الإعدادات...</span>
    <button class="ok" onclick="confirmDeadman()">تأكيد الاحتفاظ بالتعديلات</button>
  </div>
  <div id="lintBox"></div>

  <div class="tabs">
    <button class="tab active" onclick="switchTab('overview',this)">📊 الرئيسية والبوابات</button>
    <button class="tab" onclick="switchTab('traffic',this)">🌐 الأجهزة والاتصالات <span class="cnt" id="cntActive">0</span></button>
    <button class="tab" onclick="switchTab('rules',this)">🎯 القواعد والسرعة <span class="cnt" id="cntRules">0</span></button>
    <button class="tab" onclick="switchTab('engine',this)">⚙️ المحرك وDPI وDNS</button>
    <button class="tab" onclick="switchTab('logs',this)">📜 السجل الكامل <span class="cnt" id="cntLogs">0</span></button>
  </div>

  <!-- TAB 1: OVERVIEW & GATEWAYS -->
  <div id="tab-overview" class="panel active">
    <div class="kpis">
      <div class="kpi"><div class="k">الاتصالات النشطة</div><div class="v" id="stActive">0</div><div class="s" id="stDevices">0 جهاز</div></div>
      <div class="kpi"><div class="k">التحميل الكلي</div><div class="v" id="stDown">0 B</div><div class="s">منفذ الإنترنت</div></div>
      <div class="kpi"><div class="k">الرفع الكلي</div><div class="v" id="stUp">0 B</div><div class="s" id="stUptime">0s تشغيل</div></div>
      <div class="kpi"><div class="k">منفذ الإنترنت</div><div class="v mono" id="stUplink">-</div><div class="s" id="stSc">SC: -</div></div>
      <div class="kpi"><div class="k">سجل الأحداث والأخطاء</div><div class="v" id="stErrs">0</div><div class="s" id="stTotalLogs">0 حدث</div></div>
    </div>

    <div class="toolbar">
      <button class="sec" onclick="runSpeedTest()">⚡ اختبار وتنشيط السرعة (Trigger)</button>
      <button class="sec" onclick="flushDnsCache()">🧹 مسح كاش DNS</button>
      <button class="warn" onclick="bypass(60)">تجاوز مؤقت 60 ثانية</button>
      <button class="danger" onclick="emergencyReset()">استعادة الطوارئ (Reset)</button>
    </div>

    <div class="card">
      <h2>
        <span>🛡️ حجب الإعلانات والمتتبعات والنوافذ المنبثقة (AdBlock)</span>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <label class="pill" style="cursor:pointer;display:flex;align-items:center;gap:6px">
            <input type="checkbox" id="ab_enabled" checked onchange="toggleAdBlock(this.checked)">
            <span id="ab_status_lbl">مفعّل</span>
          </label>
          <button class="sec sm" onclick="updateAdBlockLists()">🔄 تحديث القوائم</button>
          <button class="danger sm" onclick="resetAdBlockStats()">🧹 تصفير الإحصائيات</button>
        </div>
      </h2>
      <div class="kpis" style="margin-bottom:10px">
        <div class="kpi"><div class="k">إعلانات محجوبة</div><div class="v" id="abAds">0</div><div class="s">Ads</div></div>
        <div class="kpi"><div class="k">متتبعات محجوبة</div><div class="v" id="abTrk">0</div><div class="s">Trackers</div></div>
        <div class="kpi"><div class="k">نوافذ منبثقة وتهديدات</div><div class="v" id="abPop">0</div><div class="s">Pop-Ups / Threats</div></div>
        <div class="kpi"><div class="k">النطاقات المحمّلة</div><div class="v" id="abDoms">0</div><div class="s" id="abMem">0 KB</div></div>
        <div class="kpi"><div class="k">أقصى زمن حزمة (1د)</div><div class="v mono" id="stMaxLat">0 µs</div><div class="s">Hotspot Fast-Path</div></div>
      </div>
      <div id="abDevices" class="sub" style="margin-bottom:8px">لا توجد بيانات أجهزة بعد.</div>
      <details>
        <summary class="sub" style="cursor:pointer;padding:4px 0">📜 سجل النطاقات المحجوبة مؤخراً (<span id="abRecCnt">0</span>)</summary>
        <div style="overflow-x:auto;max-height:260px;overflow-y:auto;margin-top:6px">
          <table>
            <thead><tr><th>الوقت</th><th>الجهاز</th><th>النطاق</th><th>التصنيف</th><th>القائمة</th></tr></thead>
            <tbody id="abRecentBody"></tbody>
          </table>
        </div>
      </details>
    </div>

    <div class="card">
      <h2>
        <span>🎯 أوضاع التشغيل السريعة (Cellular Curse Presets)</span>
        <span class="pill info" id="activePresetBadge">مخصص (Custom)</span>
      </h2>
      <div class="presets" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px">
        <button class="preset" id="pre_balanced" onclick="applyPreset('balanced')" style="text-align:right;padding:10px">
          <div style="font-weight:700">⚖️ متوازن (Balanced)</div>
          <div class="sub" style="margin-top:3px">Anti-DPI قياسي، بدون تشويش، IPv6 مسموح، QUIC مفتوح، حجب الإعلانات مفعّل.</div>
        </button>
        <button class="preset" id="pre_stealth_antidpi" onclick="applyPreset('stealth_antidpi')" style="text-align:right;padding:10px">
          <div style="font-weight:700">🥷 تخفّي وكسر DPI (Stealth)</div>
          <div class="sub" style="margin-top:3px">تقطيع TLS متعدد + محرك التشويش + حظر QUIC وDoH المدمج + DoT مشفّر.</div>
        </button>
        <button class="preset" id="pre_ipv4_lockdown" onclick="applyPreset('ipv4_lockdown')" style="text-align:right;padding:10px">
          <div style="font-weight:700">🛡️ إغلاق IPv6 كامل (IPv4 Only)</div>
          <div class="sub" style="margin-top:3px">إغلاق IPv6 للآيفون والعملاء + حذف AAAA عالمياً + حظر QUIC وDoH المدمج.</div>
        </button>
        <button class="preset" id="pre_low_latency_gaming" onclick="applyPreset('low_latency_gaming')" style="text-align:right;padding:10px">
          <div style="font-weight:700">🎮 ألعاب وبنق منخفض (Gaming)</div>
          <div class="sub" style="margin-top:3px">تعطيل التشويش والـ Jitter + أولوية QoS/ACK + منع اختناق القفل + أسرع مسار UDP.</div>
        </button>
        <button class="preset" id="pre_hotspot_shield" onclick="applyPreset('hotspot_shield')" style="text-align:right;padding:10px">
          <div style="font-weight:700">📡 درع نقطة الاتصال (Hotspot Shield)</div>
          <div class="sub" style="margin-top:3px">عزل العملاء + TTL مخصص (64) + حظر التحديثات وIPv6 العملاء وQUIC وDoH.</div>
        </button>
      </div>
      <div id="ipv6LiveBox" class="sub" style="margin-top:8px;padding:10px;border-radius:10px;background:#0b1324;border:1px solid #1e293b">
        جارٍ فحص حالة حظر IPv6 الفعلية على النواة...
      </div>
    </div>

    <div class="card">
      <h2>🚪 البوابات والمنافذ الحية (Gateways)</h2>
      <div class="gw-grid" id="gatewaysGrid"></div>
    </div>

    <div class="card">
      <h2>⚡ نتيجة اختبار وتنشيط السرعة (Trigger Speed Test)</h2>
      <div id="speedResult" class="sub">اضغط زر «اختبار وتنشيط السرعة» لتنشيط الراديو وفحص سقف المحرك المحلي والاختناق.</div>
    </div>
  </div>

  <!-- TAB 2: DEVICES & LIVE CONNECTIONS -->
  <div id="tab-traffic" class="panel">
    <div class="card">
      <h2>📱 الأجهزة المتصلة (تحكم فوري بالسرعة والتجميد والاتصال الصارم) <span class="sub">السرعة من 1 B/s حتى 50 MB/s</span></h2>
      <div id="devicesList"><div class="sub">لا توجد أجهزة متصلة مسجلة بعد.</div></div>
    </div>

    <div class="card">
      <h2>
        <span>🌐 الاتصالات الحية والـ GeoIP</span>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <input type="text" id="connSearch" placeholder="بحث بنطاق أو IP أو بوابة..." oninput="renderConnections()" style="width:200px">
          <label class="sub" style="display:flex;align-items:center;gap:4px"><input type="checkbox" id="connOnlyActive" onchange="renderConnections()"> النشطة فقط</label>
        </div>
      </h2>
      <div style="overflow-x:auto">
        <table>
          <thead><tr><th>العميل / البوابة</th><th>الوجهة والمزايا</th><th>الدولة / الشبكة</th><th>الحد الحي</th><th>الحركة / RTT</th><th>تحكم فوري</th></tr></thead>
          <tbody id="connBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- TAB 3: RULES -->
  <div id="tab-rules" class="panel">
    <div class="grid">
      <div class="card">
        <h2>➕ إضافة / تعديل قاعدة نطاق أو IP</h2>
        <div class="row"><input type="text" id="r_target" placeholder="مثال: youtube.com أو 1.1.1.1" style="width:100%"></div>
        <div class="row">
          <label>حد التحميل</label>
          <div style="display:flex;gap:6px">
            <input type="number" id="r_dl" placeholder="1 .. 50" min="0" step="any" style="width:100px">
            <select id="r_dl_u"><option value="1">B/s</option><option value="1024" selected>KB/s</option><option value="1048576">MB/s</option></select>
          </div>
        </div>
        <div class="row">
          <label>حد الرفع</label>
          <div style="display:flex;gap:6px">
            <input type="number" id="r_ul" placeholder="1 .. 50" min="0" step="any" style="width:100px">
            <select id="r_ul_u"><option value="1">B/s</option><option value="1024" selected>KB/s</option><option value="1048576">MB/s</option></select>
          </div>
        </div>
        <div class="row">
          <label>Jitter تحميل / رفع (ms)</label>
          <div style="display:flex;gap:6px">
            <input type="number" id="r_dj" value="0" min="0" max="2000" style="width:80px">
            <input type="number" id="r_uj" value="0" min="0" max="2000" style="width:80px">
          </div>
        </div>
        <div class="row"><input type="text" id="r_pin" placeholder="Pinned IP اختياري (مثال: 1.1.1.1)" style="width:100%" class="mono"></div>
        <div class="row" style="flex-wrap:wrap">
          <select id="r_jmode"><option value="uniform">Uniform</option><option value="gaussian">Gaussian</option><option value="burst">Burst</option></select>
          <label><input type="checkbox" id="r_block"> حظر</label>
          <label><input type="checkbox" id="r_keep"> اتصال صارم</label>
          <label><input type="checkbox" id="r_aaaa"> حذف AAAA</label>
          <label><input type="checkbox" id="r_nodpi"> استثناء DPI</label>
        </div>
        <div class="row"><button class="ok" style="width:100%" onclick="saveRule()">حفظ القاعدة (1 B/s – 50 MB/s)</button></div>
      </div>

      <div class="card">
        <h2>📋 القواعد النشطة</h2>
        <div id="rulesList"></div>
      </div>
    </div>
  </div>

  <!-- TAB 4: ENGINE SETTINGS -->
  <div id="tab-engine" class="panel">
    <div class="grid">
      <div class="card">
        <h2>1) الوضع العام والبروكسي الإجباري (PF / SC)</h2>
        <div class="row"><label>وضع الاستعداد الآمن (Safe-Standby)<div class="sub">عطّله لتفعيل قواعد PF و TTL</div></label><input type="checkbox" id="safe_standby"></div>
        <div class="row"><label>مؤقت الأمان Dead-Man (ثانية)</label><input type="number" id="deadman_secs" min="0" max="120" style="width:85px"></div>
        <div class="row"><label>البروكسي الإجباري للعملاء (PF Redirect)<div class="sub">يجبر أجهزة نقطة الاتصال على المرور عبر Cellular Curse</div></label><input type="checkbox" id="strict_proxy_enabled"></div>
        <div class="row"><label>حقن بروكسي النظام تلقائياً (SystemConfiguration)</label><input type="checkbox" id="system_proxy_enabled"></div>
        <div class="row"><label>واجهة Hotspot / Uplink</label><div style="display:flex;gap:6px"><input type="text" id="hotspot_if" style="width:95px"><input type="text" id="uplink_if" style="width:85px"></div></div>
        <div class="row"><label>عزل أجهزة نقطة الاتصال (Client Isolation)</label><input type="checkbox" id="client_isolation"></div>
        <div class="row"><label>حظر QUIC (UDP 443) لإجبار TCP/Anti-DPI</label><input type="checkbox" id="block_quic_udp443"></div>
        <div class="row"><label>حظر تحديثات النظام والألعاب (Metered)</label><input type="checkbox" id="block_metered_updates"></div>
        <div class="row"><label>منافذ البروكسي</label><span class="mono sub" id="proxyPorts">HTTP:10808 | SOCKS5:10809</span></div>
      </div>

      <div class="card">
        <h2>1ب) نفق النواة utun (Pure Rust L3) <span class="pill warn" id="utunBadge">متوقف</span></h2>
        <div class="row"><label>تفعيل نفق utun النقي<div class="sub">واجهة L3 بـ Pure Rust بدون أي crates خارجية أو حلقات توجيه</div></label><input type="checkbox" id="utun_enabled"></div>
        <div class="row"><label>عنوان النفق / القرين</label><div style="display:flex;gap:6px"><input type="text" id="utun_ip" style="width:105px"><input type="text" id="utun_peer" style="width:105px"></div></div>
        <div class="row"><label>حجم الحزمة (MTU)</label><input type="number" id="utun_mtu" min="576" max="9000" style="width:90px"></div>
        <div class="row"><label>التقاط المسار الافتراضي (Split 0.0.0.0/1 + 128.0.0.0/1)</label><input type="checkbox" id="utun_capture_route"></div>
        <div class="row"><label>اعتراض DNS عبر النفق إلى Smart DNS</label><input type="checkbox" id="utun_intercept_dns"></div>
        <div class="row"><label>تمرير UDP المرتبط بواجهة Uplink</label><input type="checkbox" id="utun_relay_udp"></div>
        <div class="row"><label>إسقاط حزم IPv6 داخل النفق</label><input type="checkbox" id="utun_drop_v6"></div>
        <div class="row"><label>راوتر الهوتسبوت بمساحة المستخدم (Path-2 على bridge100)<div class="sub">يُمرّر جميع أجهزة الهوتسبوت عبر المحرك الكامل (Anti-DPI/DNS/TTL/التشويش/الحدود) بدون pfctl مع استعادة آمنة لـ ip.forwarding</div></label><input type="checkbox" id="utun_hotspot_router"></div>
        <div class="row"><label>محرك TCP الذكي للهوتسبوت (smoltcp — سرعة تحميل قصوى)<div class="sub">Window Scaling + إعادة إرسال ذكية + Cubic للـ PlayStation و iPad (عطّله للرجوع فوراً للجسر القديم)</div></label><input type="checkbox" id="utun_hotspot_smoltcp"></div>
        <div class="row"><label>بنق منخفض أثناء التحميل<div class="sub">اختياري، مطفأ افتراضياً. عند التفعيل يحدّ البيانات غير المؤكدة نحو العملاء بحجم يقارب BDP لتقليل ارتفاع البنق أثناء التحميل. الوضع الافتراضي يبقي أقصى سرعة تحميل. يُحفظ في config.toml ولا تغيّره الإعدادات المسبقة.</div></label><input type="checkbox" id="utun_low_latency"></div>
        <div class="row"><label>محرك TCP الذكي للآيفون (smoltcp — اختياري)<div class="sub">اختياري لمسار utun على الآيفون نفسه (مُعطّل افتراضياً لأن مسار الآيفون سريع أصلاً)</div></label><input type="checkbox" id="utun_iphone_smoltcp"></div>
        <div class="row"><label>إحصاءات النفق الحية</label><span class="mono sub" id="utunStats">—</span></div>
        <div class="row"><label>DNS محلي لخوادم التنزيل القريبة (PlayStation / Fortnite)<div class="sub">يحل نطاقات تنزيل Sony وEpic عبر DNS شركة الاتصالات ليختار الـ CDN أقرب خادم (الرياض/الدمام أو كاش المشغّل). عند التعذر يرجع إلى DNS المشفّر المعتاد. يمر عبر AdBlock كالمعتاد.</div></label><input type="checkbox" id="local_cdn_dns_enabled"></div>
        <div class="row"><label>نطاقات CDN المحلية (مفصولة بفاصلة)</label><input type="text" id="local_dns_domains" style="width:55%"></div>
        <div class="row"><label>إضافة / حذف نطاق<div class="sub">تشمل القائمة خوادم تنزيل PlayStation وEpic وخدمات الألعاب (PSN وEpic/Fortnite وActivision/CoD وEA وUbisoft وRiot). تُحفظ في config.toml ولا تغيّرها الإعدادات المسبقة.</div></label><div style="display:flex;gap:6px"><input type="text" id="local_dns_new" placeholder="*.ea.com" style="width:160px"><button class="btn" onclick="addLocalDnsDomain()">إضافة</button><button class="btn" onclick="removeLocalDnsDomain()">حذف</button></div></div>
        <div class="row"><label>حالة DNS المشغّل و smoltcp</label><span class="mono sub" id="localCdnStats">—</span></div>
      </div>

      <div class="card">
        <h2>سيرفرات الألعاب</h2>
        <div class="sub">بطاقة لكل سيرفر UDP نشط (الهوتسبوت والآيفون): العلم والدولة، العنوان، الجهاز، البنق الحي، وحركة الرفع والتنزيل. الحظر وحدود السرعة والتأخير والتذبذب تُحفظ في config.toml وتبقى بعد إعادة التشغيل.</div>
        <style>
          .gs-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px;margin-top:10px}
          .gs-card{background:#121826;border:1px solid #243049;border-radius:16px;padding:12px 14px;color:#e8eefc}
          .gs-top{display:flex;justify-content:space-between;align-items:center;gap:8px}
          .gs-flag{font-size:28px;line-height:1}
          .gs-ip{font-family:ui-monospace,monospace;font-size:15px;direction:ltr;text-align:left}
          .gs-meta{color:#9fb0cc;font-size:12px;margin-top:4px}
          .gs-ping{border-radius:999px;padding:3px 10px;font-weight:700;font-size:13px}
          .gs-ping.g{background:#123d2a;color:#5dffa8}.gs-ping.y{background:#3d3412;color:#ffe08a}.gs-ping.r{background:#3d1616;color:#ff8d8d}.gs-ping.n{background:#222a3a;color:#9fb0cc}
          .gs-traffic{display:flex;gap:10px;margin-top:8px;font-size:12px;color:#c9d6ee}
          .gs-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
          .gs-chip{background:#1c2740;border:1px solid #314266;border-radius:999px;padding:2px 8px;font-size:11px}
          .gs-actions{display:flex;gap:8px;margin-top:10px}
          .gs-sheet{display:none;margin-top:10px;border-top:1px solid #243049;padding-top:10px}
          .gs-sheet.open{display:block}
          .gs-group{margin:8px 0;padding:8px;border-radius:12px;background:#0d1320}
          .gs-group h3{margin:0 0 6px;font-size:13px;color:#d5e2ff}
          .gs-line{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:4px 0;font-size:12px}
          .gs-line input[type=number]{width:72px}
          .gs-toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#1b2740;color:#fff;padding:8px 14px;border-radius:10px;display:none;z-index:50}
        </style>
        <div id="gameServersBox" class="gs-grid"><div class="sub">لا توجد اتصالات ألعاب UDP نشطة</div></div>
        <div id="gameServersRules" class="sub" style="margin-top:10px"></div>
        <div id="gsToast" class="gs-toast"></div>
      </div>

      <div class="card">
        <h2>2) تخطي الفحص العميق (Anti-DPI & Obfuscation)</h2>
        <div class="row"><label>Anti-DPI للآيفون / للعملاء</label><div style="display:flex;gap:10px"><input type="checkbox" id="dpi_iphone" title="iPhone"><input type="checkbox" id="dpi_clients" title="Clients"></div></div>
        <div class="row"><label>أسلوب التجزئة</label>
          <select id="dpi_mode">
            <option value="off">إيقاف (Off)</option>
            <option value="tls_record_split">TLS Record Split (الأنسب)</option>
            <option value="tls_multi_split">TLS Multi-Split</option>
            <option value="tcp_fragment">TCP Fragment</option>
            <option value="aggressive">Aggressive</option>
          </select>
        </div>
        <div class="row"><label>موضع التجزئة (B) / تأخير (ms)</label><div style="display:flex;gap:6px"><input type="number" id="dpi_split_pos" min="1" max="64" style="width:70px"><input type="number" id="dpi_delay" min="0" max="500" style="width:70px"></div></div>
        <div class="row"><label>تجزئة ترويسة HTTP Host</label><input type="checkbox" id="dpi_http_split"></div>
        <div class="row"><label>Fake TTL لأول جزء</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="dpi_fake_ttl_en"><input type="number" id="dpi_fake_ttl_val" min="1" max="64" style="width:70px"></div></div>
        <div class="row"><label>محرك التشويش (Obfuscation v1.2)</label><input type="checkbox" id="obf_enabled"></div>
        <div class="row"><label>ملف التشويش</label>
          <select id="obf_profile">
            <option value="off">إيقاف (Off)</option>
            <option value="stealth_tls">Stealth TLS</option>
            <option value="random_padding">TCP Chunk Split (Random)</option>
            <option value="mss_clamped">MSS Clamped</option>
            <option value="http_header_norm">HTTP Header Norm</option>
          </select>
        </div>
        <div class="row"><label>التجزئة العشوائية (min / max B)</label><div style="display:flex;gap:6px"><input type="number" id="obf_min" min="1" max="512" style="width:70px"><input type="number" id="obf_max" min="1" max="1460" style="width:70px"></div></div>
        <div class="row"><label>TCP MSS / تأخير µs</label><div style="display:flex;gap:6px"><input type="number" id="obf_mss" min="536" max="1460" style="width:75px"><input type="number" id="obf_jitter" min="0" max="250000" style="width:80px"></div></div>
        <div class="row"><label>تشويش حالة ترويسة HTTP Host</label><input type="checkbox" id="obf_http_rand"></div>
      </div>

      <div class="card">
        <h2>3) TTL و IPv6 والأداء</h2>
        <div class="row"><label>TTL مخصص للآيفون</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="ttl_iphone_en"><input type="number" id="ttl_iphone" min="1" max="255" style="width:70px"></div></div>
        <div class="row"><label>TTL مخصص للعملاء (توحيد Hotspot)</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="ttl_clients_en"><input type="number" id="ttl_clients" min="1" max="255" style="width:70px"></div></div>
        <div class="row"><label>Split-TTL لأول حزمة</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="ttl_split_en"><input type="number" id="ttl_split_val" min="1" max="255" style="width:70px"></div></div>
        <div class="row"><label>IPv6 للآيفون / NAT64 Guard</label><div style="display:flex;gap:10px"><input type="checkbox" id="ipv6_iphone"><input type="checkbox" id="nat64_guard"></div></div>
        <div class="row"><label>IPv6 للعملاء / Fast Reject</label><div style="display:flex;gap:10px"><input type="checkbox" id="ipv6_clients"><input type="checkbox" id="fast_reject"></div></div>
        <div class="row"><label>تجاوز حماية NAT64 وإجبار حظر IPv6 للآيفون<div class="sub">يغلق IPv6 فعلياً عبر PF وND6 حتى على شبكات NAT64</div></label><input type="checkbox" id="force_block_ipv6_override"></div>
        <div class="row"><label>حذف سجلات AAAA عالمياً</label><input type="checkbox" id="strip_aaaa_globally"></div>
        <div class="row"><label>منع تباطؤ قفل الشاشة (IOKit Keep-Awake)</label><input type="checkbox" id="anti_lock"></div>
        <div class="row"><label>QoS / TCP_NODELAY / أولوية ACK</label><div style="display:flex;gap:10px"><input type="checkbox" id="priority_qos"><input type="checkbox" id="tcp_nodelay"><input type="checkbox" id="ack_priority"></div></div>
      </div>

      <div class="card">
        <h2>4) Smart DNS ولوحة LAN</h2>
        <div class="row"><label>تفعيل Smart DNS المحلي</label><input type="checkbox" id="dns_enabled"></div>
        <div class="row"><label>بروتوكول DNS الصادر</label><select id="dns_mode"><option value="dot">DoT المشفّر (TLS 1.3)</option><option value="doh">DoH المشفّر (HTTPS)</option><option value="udp">UDP التقليدي</option></select></div>
        <div class="row"><label>خادم DoT الأساسي</label><input type="text" id="dns_dot_primary" style="width:155px" class="mono"></div>
        <div class="row"><label>DoT SNI</label><input type="text" id="dns_dot_sni" style="width:165px" class="mono"></div>
        <div class="row"><label>رابط DoH المشفّر</label><input type="text" id="dns_doh_url" style="width:190px" class="mono"></div>
        <div class="row"><label>الرجوع الآمن لـ UDP عند تعذر TLS</label><input type="checkbox" id="dns_fallback_udp"></div>
        <div class="row"><label>UDP الأساسي / الاحتياطي</label><div style="display:flex;gap:6px"><input type="text" id="dns_primary" style="width:105px" class="mono"><input type="text" id="dns_secondary" style="width:105px" class="mono"></div></div>
        <div class="row"><label>Serve Stale / حظر DoH المدمج</label><div style="display:flex;gap:10px"><input type="checkbox" id="dns_stale"><input type="checkbox" id="dns_block_doh"></div></div>
        <div class="row"><label>فتح اللوحة عبر LAN</label><input type="checkbox" id="ui_allow_lan"></div>
        <div class="row"><label>كلمة مرور LAN</label><input type="password" id="ui_lan_pass" placeholder="اختياري" style="width:140px"></div>
      </div>
    </div>
  </div>

  <!-- TAB 5: FULL LOG -->
  <div id="tab-logs" class="panel">
    <div class="card">
      <h2>
        <span>📜 السجل الشامل للأحداث والأخطاء والبوابات</span>
        <button class="danger sm" onclick="clearLogs()">مسح السجل</button>
      </h2>
      <div class="toolbar">
        <select id="logLevel" onchange="renderLogs()">
          <option value="all">كل المستويات</option>
          <option value="error">أخطاء فقط (Error)</option>
          <option value="warn">تحذيرات (Warn)</option>
          <option value="info">معلومات (Info)</option>
        </select>
        <select id="logCat" onchange="renderLogs()">
          <option value="all">كل التصنيفات</option>
          <option value="connection">الاتصالات</option>
          <option value="device">الأجهزة</option>
          <option value="gateway">البوابات والمنافذ</option>
          <option value="pf">جدار PF</option>
          <option value="dns">Smart DNS</option>
          <option value="rule">القواعد</option>
          <option value="config">الإعدادات</option>
          <option value="system">النظام والنواة</option>
        </select>
        <input type="text" id="logSearch" placeholder="بحث داخل السجل..." oninput="renderLogs()" style="flex:1;min-width:170px">
      </div>
      <div id="logsList"><div class="sub">لا توجد أحداث مسجلة بعد.</div></div>
    </div>
  </div>
</div>

<!-- LIVE SPEED LIMIT MODAL -->
<div class="modal-bg" id="limitModal">
  <div class="modal">
    <h2 id="modalTitle" style="margin:0 0 6px 0;font-size:16px">تحديد السرعة المباشر</h2>
    <div id="modalSub" class="sub" style="margin-bottom:10px">اختر السرعة من 1 B/s حتى 50 MB/s (اتركه فارغاً لسرعة مفتوحة).</div>
    <div class="presets">
      <button class="preset" onclick="setModalPreset(1,1)">1 B/s</button>
      <button class="preset" onclick="setModalPreset(100,1)">100 B/s</button>
      <button class="preset" onclick="setModalPreset(1,1024)">1 KB/s</button>
      <button class="preset" onclick="setModalPreset(10,1024)">10 KB/s</button>
      <button class="preset" onclick="setModalPreset(100,1024)">100 KB/s</button>
      <button class="preset" onclick="setModalPreset(1,1048576)">1 MB/s</button>
      <button class="preset" onclick="setModalPreset(10,1048576)">10 MB/s</button>
      <button class="preset" onclick="setModalPreset(50,1048576)">50 MB/s</button>
      <button class="preset" onclick="setModalPreset('',1024)">بلا حد</button>
    </div>
    <div class="row">
      <label>سرعة التحميل</label>
      <div style="display:flex;gap:6px">
        <input type="number" id="m_dl" placeholder="مفتوح" min="0" step="any" style="width:110px">
        <select id="m_dl_u"><option value="1">B/s</option><option value="1024">KB/s</option><option value="1048576">MB/s</option></select>
      </div>
    </div>
    <div class="row">
      <label>سرعة الرفع</label>
      <div style="display:flex;gap:6px">
        <input type="number" id="m_ul" placeholder="مفتوح" min="0" step="any" style="width:110px">
        <select id="m_ul_u"><option value="1">B/s</option><option value="1024">KB/s</option><option value="1048576">MB/s</option></select>
      </div>
    </div>
    <div class="row">
      <label>إبقاء الاتصال الصارم (Strict Keep-Alive)<div class="sub">يمنع سقوط الجلسة عند السرعات المنخفضة</div></label>
      <input type="checkbox" id="m_strict">
    </div>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px">
      <button class="sec" onclick="closeLimitModal()">إلغاء</button>
      <button class="ok" onclick="submitLimitModal()">تطبيق فوراً</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let currentCfg=null, lastSnap=null, modalTarget=null;
function esc(s){return String(s??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));}
function fmtBytes(b){b=Number(b||0);if(b<1024)return b+' B';if(b<1048576)return(b/1024).toFixed(1)+' KB';if(b<1073741824)return(b/1048576).toFixed(2)+' MB';return(b/1073741824).toFixed(2)+' GB';}
function fmtRate(b){return b==null?'بلا حد':(fmtBytes(b)+'/s');}
function fmtTime(ts){if(!ts)return'-';const d=new Date(ts*1000);return d.toLocaleTimeString('ar-SA',{hour12:false});}
function fmtUptime(s){s=Number(s||0);const h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;return h>0?`${h}س ${m}د`:m>0?`${m}د ${sec}ث`:`${sec}ث`;}
function toast(msg){const t=document.getElementById('toast');t.textContent=msg;t.style.display='block';clearTimeout(window._tt);window._tt=setTimeout(()=>t.style.display='none',2600);}
function switchTab(name,btn){document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));document.getElementById('tab-'+name).classList.add('active');btn.classList.add('active');}
async function api(path,method='GET',body=null){const opts={method,headers:{'Content-Type':'application/json'}};if(body!==null)opts.body=JSON.stringify(body);const r=await fetch(path,opts);return await r.json();}
function parseSpeedInput(valId,unitId){const raw=document.getElementById(valId).value.trim();if(!raw)return null;const n=parseFloat(raw);if(isNaN(n)||n<=0)return null;const u=parseInt(document.getElementById(unitId).value,10)||1;return Math.max(1,Math.min(52428800,Math.round(n*u)));}
function fillSpeedInput(valId,unitId,bps){const vEl=document.getElementById(valId),uEl=document.getElementById(unitId);if(bps==null){vEl.value='';uEl.value='1024';return;}if(bps>=1048576&&bps%1048576===0){vEl.value=bps/1048576;uEl.value='1048576';}else if(bps>=1024&&bps%1024===0){vEl.value=bps/1024;uEl.value='1024';}else{vEl.value=bps;uEl.value='1';}}

function hydrateForm(cfg){
  document.getElementById('safe_standby').checked=!!cfg.safe_standby;
  document.getElementById('deadman_secs').value=cfg.deadman_switch_secs;
  document.getElementById('strict_proxy_enabled').checked=!!cfg.proxy.strict_proxy_enabled;
  document.getElementById('system_proxy_enabled').checked=!!cfg.proxy.system_proxy_enabled;
  document.getElementById('hotspot_if').value=cfg.proxy.hotspot_interface||'bridge100';
  document.getElementById('uplink_if').value=cfg.proxy.uplink_interface||'auto';
  document.getElementById('client_isolation').checked=!!cfg.proxy.client_isolation;
  document.getElementById('block_quic_udp443').checked=!!cfg.proxy.block_quic_udp443;
  document.getElementById('block_metered_updates').checked=!!cfg.proxy.block_metered_updates;
  document.getElementById('proxyPorts').textContent=`TP:${cfg.proxy.transparent_port} | HTTP:${cfg.proxy.http_proxy_port} | SOCKS5:${cfg.proxy.socks5_port} | DNS:${cfg.dns.listen_port}`;
  const ut=cfg.utun||{enabled:false,tunnel_ip:'198.18.0.1',peer_ip:'198.18.0.2',mtu:1420,capture_default_route:false,intercept_dns:true,relay_udp:true,drop_ipv6_in_tunnel:false,hotspot_router_enabled:true,hotspot_smoltcp_enabled:true,utun_smoltcp_enabled:false};
  document.getElementById('utun_enabled').checked=!!ut.enabled;
  document.getElementById('utun_ip').value=ut.tunnel_ip||'198.18.0.1';
  document.getElementById('utun_peer').value=ut.peer_ip||'198.18.0.2';
  document.getElementById('utun_mtu').value=ut.mtu||1420;
  document.getElementById('utun_capture_route').checked=!!ut.capture_default_route;
  document.getElementById('utun_intercept_dns').checked=!!ut.intercept_dns;
  document.getElementById('utun_relay_udp').checked=!!ut.relay_udp;
  document.getElementById('utun_drop_v6').checked=!!ut.drop_ipv6_in_tunnel;
  document.getElementById('utun_hotspot_router').checked=ut.hotspot_router_enabled!==false;
  document.getElementById('utun_hotspot_smoltcp').checked=ut.hotspot_smoltcp_enabled!==false;
  document.getElementById('utun_low_latency').checked=!!ut.low_latency_while_downloading;
  const dnsc=cfg.dns||{};
  document.getElementById('local_cdn_dns_enabled').checked=dnsc.local_cdn_dns_enabled!==false;
  document.getElementById('local_dns_domains').value=(dnsc.local_dns_domains||[]).join(', ');
  document.getElementById('utun_iphone_smoltcp').checked=!!ut.utun_smoltcp_enabled;
  document.getElementById('dpi_iphone').checked=!!cfg.antidpi.enabled_iphone;
  document.getElementById('dpi_clients').checked=!!cfg.antidpi.enabled_clients;
  document.getElementById('dpi_mode').value=cfg.antidpi.mode;
  document.getElementById('dpi_split_pos').value=cfg.antidpi.split_pos;
  document.getElementById('dpi_delay').value=cfg.antidpi.split_delay_ms;
  document.getElementById('dpi_http_split').checked=!!cfg.antidpi.http_host_split;
  document.getElementById('dpi_fake_ttl_en').checked=!!cfg.antidpi.fake_ttl_enabled;
  document.getElementById('dpi_fake_ttl_val').value=cfg.antidpi.fake_ttl_value;
  const obf=cfg.obfuscation||{enabled:false,profile:'off',min_chunk_bytes:2,max_chunk_bytes:24,tcp_mss_clamp:1280,randomize_http_headers:false,jitter_micros:0};
  document.getElementById('obf_enabled').checked=!!obf.enabled;
  document.getElementById('obf_profile').value=obf.profile||'off';
  document.getElementById('obf_min').value=obf.min_chunk_bytes||2;
  document.getElementById('obf_max').value=obf.max_chunk_bytes||24;
  document.getElementById('obf_mss').value=obf.tcp_mss_clamp||1280;
  document.getElementById('obf_jitter').value=obf.jitter_micros||0;
  document.getElementById('obf_http_rand').checked=!!obf.randomize_http_headers;
  document.getElementById('ttl_iphone_en').checked=!!cfg.ttl.custom_iphone_ttl_enabled;
  document.getElementById('ttl_iphone').value=cfg.ttl.iphone_ttl;
  document.getElementById('ttl_clients_en').checked=!!cfg.ttl.custom_clients_ttl_enabled;
  document.getElementById('ttl_clients').value=cfg.ttl.clients_ttl;
  document.getElementById('ttl_split_en').checked=!!cfg.ttl.split_ttl_enabled;
  document.getElementById('ttl_split_val').value=cfg.ttl.split_ttl_first_packet;
  document.getElementById('ipv6_iphone').checked=!!cfg.ipv6.iphone_ipv6_enabled;
  document.getElementById('nat64_guard').checked=!!cfg.ipv6.nat64_safety_guard;
  document.getElementById('force_block_ipv6_override').checked=!!cfg.ipv6.force_block_ipv6_override;
  document.getElementById('ipv6_clients').checked=!!cfg.ipv6.clients_ipv6_enabled;
  document.getElementById('fast_reject').checked=!!cfg.ipv6.fast_reject;
  document.getElementById('strip_aaaa_globally').checked=!!cfg.ipv6.strip_aaaa_globally;
  document.getElementById('anti_lock').checked=!!cfg.performance.anti_lockscreen_throttle;
  document.getElementById('priority_qos').checked=!!cfg.performance.priority_qos;
  document.getElementById('tcp_nodelay').checked=!!cfg.performance.tcp_nodelay;
  document.getElementById('ack_priority').checked=!!cfg.performance.ack_priority;
  document.getElementById('dns_enabled').checked=!!cfg.dns.enabled;
  document.getElementById('dns_mode').value=cfg.dns.upstream_mode||'dot';
  document.getElementById('dns_dot_primary').value=cfg.dns.dot_primary||'1.1.1.1:853';
  document.getElementById('dns_dot_sni').value=cfg.dns.dot_sni||'cloudflare-dns.com';
  document.getElementById('dns_doh_url').value=cfg.dns.doh_url||'https://1.1.1.1/dns-query';
  document.getElementById('dns_fallback_udp').checked=cfg.dns.fallback_to_udp!==false;
  document.getElementById('dns_primary').value=cfg.dns.upstream_primary||'1.1.1.1:53';
  document.getElementById('dns_secondary').value=cfg.dns.upstream_secondary||'8.8.8.8:53';
  document.getElementById('dns_stale').checked=!!cfg.dns.serve_stale;
  document.getElementById('dns_block_doh').checked=!!cfg.dns.block_hardcoded_doh;
  document.getElementById('ui_allow_lan').checked=!!cfg.ui.allow_lan_dashboard;
  document.getElementById('ui_lan_pass').value=cfg.ui.lan_password||'';
  if(cfg.adblock){const abcb=document.getElementById('ab_enabled');if(abcb)abcb.checked=cfg.adblock.enabled!==false;}
  renderActivePreset(cfg.active_preset||'custom');
  renderRules(cfg.rules||{});
}

function renderGateways(gws){
  const el=document.getElementById('gatewaysGrid');
  if(!gws||!gws.length){el.innerHTML='<div class="sub">لا توجد بيانات بوابات بعد.</div>';return;}
  el.innerHTML=gws.map(g=>`
    <div class="gw-card ${g.active?'on':'off'}">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
        <strong style="font-size:13px">${esc(g.name)}</strong>
        <span class="chip ${g.active?'ok':'danger'}">${g.active?'تعمل':'متوقفة'}</span>
      </div>
      <div class="mono" style="font-size:12px;color:#7dd3fc">${esc(g.bind_addr)} • ${esc(g.protocol)}</div>
      <div class="sub">${esc(g.detail)}</div>
      ${g.connections_served>0?`<div class="sub">إجمالي الاتصالات المخدومة: <strong>${g.connections_served}</strong></div>`:''}
    </div>
  `).join('');
}

function renderDevices(devs){
  const el=document.getElementById('devicesList');
  if(!devs||!devs.length){el.innerHTML='<div class="sub">لا توجد أجهزة متصلة مسجلة حتى الآن. بمجرد مرور أي اتصال سيظهر الجهاز هنا للتحكم المباشر به.</div>';return;}
  el.innerHTML=devs.map(d=>{
    const ipEnc=encodeURIComponent(d.client_ip);
    const chips=[];
    chips.push(`<span class="chip ${d.active_connections>0?'ok':''}">نشط: ${d.active_connections}/${d.total_connections}</span>`);
    if(d.blocked)chips.push('<span class="chip danger">محظور</span>');
    if(d.frozen)chips.push('<span class="chip warn">مجمّد</span>');
    if(d.strict_keep_alive)chips.push('<span class="chip info">اتصال صارم</span>');
    if(d.download_bps!=null)chips.push(`<span class="chip info">⬇ ${esc(fmtRate(d.download_bps))}</span>`);
    if(d.upload_bps!=null)chips.push(`<span class="chip info">⬆ ${esc(fmtRate(d.upload_bps))}</span>`);
    return `<div class="dev-card">
      <div class="dev-head">
        <div>
          <strong class="mono" style="font-size:14px">${esc(d.client_ip)}</strong>
          <span class="sub" style="margin-right:8px">${esc(d.label)}</span>
          <div class="sub">⬇ ${fmtBytes(d.bytes_down)} • ⬆ ${fmtBytes(d.bytes_up)}</div>
        </div>
        <div class="chips">${chips.join('')}</div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap">
        <button class="sm" data-ip="${ipEnc}" data-dl="${d.download_bps??''}" data-ul="${d.upload_bps??''}" data-st="${d.strict_keep_alive?1:0}" onclick="openDeviceModal(this)">⚡ تحديد السرعة</button>
        <button class="sec sm" data-ip="${ipEnc}" onclick="devAct(decodeURIComponent(this.dataset.ip),'strict')">${d.strict_keep_alive?'إلغاء الصارم':'اتصال صارم'}</button>
        <button class="warn sm" data-ip="${ipEnc}" onclick="devAct(decodeURIComponent(this.dataset.ip),'toggle_freeze')">${d.frozen?'إلغاء التجميد':'تجميد'}</button>
        <button class="danger sm" data-ip="${ipEnc}" onclick="devAct(decodeURIComponent(this.dataset.ip),'kill')">قطع الاتصالات</button>
        <button class="danger sm" data-ip="${ipEnc}" onclick="devAct(decodeURIComponent(this.dataset.ip),'toggle_block')">${d.blocked?'فك الحظر':'حظر الجهاز'}</button>
        <button class="sec sm" data-ip="${ipEnc}" onclick="devAct(decodeURIComponent(this.dataset.ip),'clear')">تصفير</button>
      </div>
    </div>`;
  }).join('');
}

function renderConnections(){
  const tbody=document.getElementById('connBody');
  const q=(document.getElementById('connSearch').value||'').trim().toLowerCase();
  const onlyAct=document.getElementById('connOnlyActive').checked;
  const list=(lastSnap?.connections||[]).filter(c=>{
    if(onlyAct&&!c.active)return false;
    if(!q)return true;
    return [c.client_ip,c.target_host,c.target_ip,c.gateway,c.mode,c.geo?.org,c.geo?.country_ar].some(x=>String(x||'').toLowerCase().includes(q));
  }).slice(0,60);
  if(!list.length){tbody.innerHTML='<tr><td colspan="6" class="sub" style="text-align:center;padding:16px">لا توجد اتصالات مطابقة.</td></tr>';return;}
  tbody.innerHTML=list.map(c=>{
    const feat=(c.features_applied||[]).map(f=>`<span class="chip">${esc(f)}</span>`).join('');
    const lim=`${c.download_bps!=null?'⬇ '+fmtRate(c.download_bps):''} ${c.upload_bps!=null?'⬆ '+fmtRate(c.upload_bps):''}`.trim()||'مفتوح';
    return `<tr>
      <td><div class="mono">${esc(c.client_ip)}</div><div class="sub mono">${esc(c.gateway||c.mode)}</div></td>
      <td><div class="mono" style="font-weight:700">${esc(c.target_host||c.target_ip)}:${c.target_port}</div><div class="chips" style="margin-top:4px">${c.strict_keep_alive?'<span class="chip info">صارم</span>':''}${c.frozen?'<span class="chip warn">مجمّد</span>':''}${feat}</div></td>
      <td>${esc(c.geo.country_ar)}<div class="sub">${esc(c.geo.org)}</div></td>
      <td class="mono" style="font-size:11.5px">${esc(lim)}</td>
      <td><div>⬇ ${fmtBytes(c.bytes_down)}</div><div class="sub">⬆ ${fmtBytes(c.bytes_up)} • ${c.srtt_ms?c.srtt_ms+'ms':'-'}</div></td>
      <td>${c.active?`<div style="display:flex;gap:4px;flex-wrap:wrap">
        <button class="sm" onclick="openConnModal(${c.id},'${esc(c.target_host||c.target_ip)}:${c.target_port}',${c.download_bps??'null'},${c.upload_bps??'null'},${c.strict_keep_alive?'true':'false'})">سرعة</button>
        <button class="sec sm" onclick="connAct(${c.id},'strict')">${c.strict_keep_alive?'إلغاء صارم':'صارم'}</button>
        <button class="warn sm" onclick="connAct(${c.id},'freeze')">${c.frozen?'فك':'تجميد'}</button>
        <button class="danger sm" onclick="connAct(${c.id},'kill')">قطع</button>
      </div>`:'<span class="sub">مغلق</span>'}</td>
    </tr>`;
  }).join('');
}

function renderRules(rules){
  const el=document.getElementById('rulesList');const keys=Object.keys(rules).sort();
  document.getElementById('cntRules').textContent=keys.length;
  if(!keys.length){el.innerHTML='<div class="sub">لا توجد قواعد مخصصة حالياً.</div>';return;}
  el.innerHTML=keys.map(k=>{
    const r=rules[k];const tags=[];
    if(r.blocked)tags.push('محظور');
    if(r.download_bps!=null)tags.push('⬇ '+fmtRate(r.download_bps));
    if(r.upload_bps!=null)tags.push('⬆ '+fmtRate(r.upload_bps));
    if(r.download_jitter_ms)tags.push('J⬇ '+r.download_jitter_ms+'ms');
    if(r.upload_jitter_ms)tags.push('J⬆ '+r.upload_jitter_ms+'ms');
    if(r.pinned_ip)tags.push('IP: '+r.pinned_ip);
    if(r.strict_keep_alive)tags.push('اتصال صارم');
    if(r.strip_aaaa)tags.push('No-AAAA');
    if(r.bypass_antidpi)tags.push('No-DPI');
    return `<div class="row"><div><strong class="mono">${esc(k)}</strong><div class="sub">${esc(tags.join(' • ')||'قاعدة مراقبة')}</div></div><button class="danger sm" data-target="${encodeURIComponent(k)}" onclick="delRule(decodeURIComponent(this.dataset.target))">حذف</button></div>`;
  }).join('');
}

function renderLogs(){
  const el=document.getElementById('logsList');
  const lvl=document.getElementById('logLevel').value;
  const cat=document.getElementById('logCat').value;
  const q=(document.getElementById('logSearch').value||'').trim().toLowerCase();
  const list=(lastSnap?.logs||[]).filter(l=>{
    if(lvl!=='all'&&l.level!==lvl)return false;
    if(cat!=='all'&&l.category!==cat)return false;
    if(q&&!(`${l.title} ${l.details} ${l.gateway} ${l.category}`.toLowerCase().includes(q)))return false;
    return true;
  });
  if(!list.length){el.innerHTML='<div class="sub">لا توجد سجلات مطابقة للفلتر الحالي.</div>';return;}
  el.innerHTML=list.map(l=>`
    <div class="log-row ${esc(l.level)}">
      <div class="log-head">
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
          <span class="chip ${l.level==='error'?'danger':l.level==='warn'?'warn':'info'}">${esc(l.level.toUpperCase())}</span>
          <span class="chip">${esc(l.category)}</span>
          <span class="chip mono">${esc(l.gateway)}</span>
          <strong>${esc(l.title)}</strong>
        </div>
        <span class="sub mono">#${l.seq} • ${fmtTime(l.timestamp_unix)}</span>
      </div>
      <div class="sub">${esc(l.details)}</div>
    </div>
  `).join('');
}

function openConnModal(id,label,dl,ul,strict){
  modalTarget={type:'conn',id};
  document.getElementById('modalTitle').textContent=`تحديد سرعة الرابط #${id}`;
  document.getElementById('modalSub').textContent=`الوجهة: ${label} • يتم التطبيق حياً بدون قطع الاتصال.`;
  fillSpeedInput('m_dl','m_dl_u',dl);
  fillSpeedInput('m_ul','m_ul_u',ul);
  document.getElementById('m_strict').checked=!!strict;
  document.getElementById('limitModal').classList.add('open');
}
function openDeviceModal(btn){
  const ip=decodeURIComponent(btn.dataset.ip);
  const dl=btn.dataset.dl!==''?parseInt(btn.dataset.dl,10):null;
  const ul=btn.dataset.ul!==''?parseInt(btn.dataset.ul,10):null;
  const st=btn.dataset.st==='1';
  modalTarget={type:'device',ip};
  document.getElementById('modalTitle').textContent=`تحديد سرعة الجهاز ${ip}`;
  document.getElementById('modalSub').textContent='تُطبّق السرعة فوراً على جميع اتصالات الجهاز الحالية والجديدة وتُحفظ تلقائياً.';
  fillSpeedInput('m_dl','m_dl_u',dl);
  fillSpeedInput('m_ul','m_ul_u',ul);
  document.getElementById('m_strict').checked=st;
  document.getElementById('limitModal').classList.add('open');
}
function setModalPreset(val,unit){
  document.getElementById('m_dl').value=val;document.getElementById('m_dl_u').value=String(unit);
  document.getElementById('m_ul').value=val;document.getElementById('m_ul_u').value=String(unit);
}
function closeLimitModal(){document.getElementById('limitModal').classList.remove('open');modalTarget=null;}
async function submitLimitModal(){
  if(!modalTarget)return;
  const dl=parseSpeedInput('m_dl','m_dl_u');
  const ul=parseSpeedInput('m_ul','m_ul_u');
  const strict=document.getElementById('m_strict').checked;
  if(modalTarget.type==='conn'){
    await api('/api/conn','POST',{id:modalTarget.id,action:'throttle',download_bps:dl,upload_bps:ul,strict_keep_alive:strict});
    toast('تم تحديث سرعة الاتصال حياً');
  }else{
    await api('/api/device','POST',{client_ip:modalTarget.ip,action:'throttle',download_bps:dl,upload_bps:ul,strict_keep_alive:strict});
    toast(`تم تحديث سرعة الجهاز ${modalTarget.ip}`);
  }
  closeLimitModal();
  await refresh(false);
}

async function refresh(syncForm=false){
  try{
    const d=await api('/api/status');
    lastSnap=d;
    if(!currentCfg||syncForm){currentCfg=d.config;hydrateForm(currentCfg);}
    document.getElementById('verBadge').textContent='v'+(d.version||'2.6.2');
    const us=d.utun_status||{};
    const ub=document.getElementById('utunBadge');
    if(ub){ub.className='pill '+(us.active?'ok':(us.last_error?'danger':'warn'));ub.textContent=us.active?(us.ifname||'نشط'):(us.last_error?'خطأ':'متوقف');}
    renderGameServers(d);
    const ust=document.getElementById('utunStats');
    const lcd=d.local_cdn_dns||{};
    const sf=d.smoltcp_flows||{};
    const lcs=document.getElementById('localCdnStats');
    if(lcs){const tops=(sf.top_flows||[]).slice(0,4).map(f=>`${f.client}→${f.domain||f.remote} ${Math.round((f.recent_kbps||0)/8)}KB/s rtt:${f.rtt_ms||0}ms flight:${Math.round((f.in_flight_bytes||0)/1024)}KB retr:${f.retransmits||0} buf:${f.tx_buf_kb}K`).join(' | ');lcs.textContent=`${lcd.enabled?'مفعّل':'معطّل'} • DNS المشغّل: ${(lcd.carrier_dns_servers||[]).join(', ')||'غير موجود'} (${lcd.carrier_dns_source||''}) • محلي:${lcd.local_resolved_queries||0} • رجوع:${lcd.fallback_upstream_queries||0} • جلسات smoltcp:${sf.total_sessions||0} (نشطة كبيرة:${sf.bulk_sessions||0}) • المخزن التالي:${sf.next_tx_buf_kb||0}K/${sf.next_rx_buf_kb||0}K${tops?' • '+tops:''}`;}
    if(ust){ust.textContent=us.active?`${us.ifname} (${us.tunnel_ip}) • RX:${us.packets_rx||0} TX:${us.packets_tx||0} DNS:${us.dns_intercepted||0} TCP:${us.tcp_sessions||0} UDP:${us.udp_sessions||0} • راوتر الهوتسبوت:${us.hotspot_router_active?'نشط':'متوقف'} (عملاء:${us.hotspot_clients_learned||0} HS:${us.hotspot_packets_rx||0}/${us.hotspot_packets_tx||0})`:(us.last_error||'متوقف');}
    document.getElementById('sysInfo').textContent=`${d.capabilities.hw_machine||d.capabilities.target_os} • Uplink: ${d.capabilities.detected_uplink} • ${d.last_pf_message}`;
    const b=document.getElementById('statusBadge');
    if(d.config.safe_standby){b.className='pill warn';b.textContent='Safe-Standby';}else{b.className='pill ok';b.textContent='نشط (Active)';}
    document.getElementById('stActive').textContent=d.active_connections;
    document.getElementById('cntActive').textContent=d.active_connections;
    document.getElementById('stDevices').textContent=`${(d.devices||[]).length} جهاز`;
    document.getElementById('stDown').textContent=fmtBytes(d.total_bytes_down);
    document.getElementById('stUp').textContent=fmtBytes(d.total_bytes_up);
    document.getElementById('stUptime').textContent=fmtUptime(d.uptime_secs)+' تشغيل';
    document.getElementById('stUplink').textContent=d.capabilities.detected_uplink;
    document.getElementById('stSc').textContent=`SC: ${d.capabilities.sc_ok?'OK':'NO'}/${d.capabilities.sc_write_ok?'W':'RO'}`;
    document.getElementById('stErrs').textContent=(d.error_log_count||0)+' أخطاء';
    document.getElementById('stTotalLogs').textContent=(d.total_log_count||0)+' حدث';
    document.getElementById('cntLogs').textContent=d.total_log_count||0;
    const dm=document.getElementById('deadmanBar');
    if(d.deadman&&d.deadman.pending){dm.style.display='flex';document.getElementById('deadmanText').textContent=`مؤقت الأمان نشط: سيتم التراجع تلقائياً خلال ${d.deadman.remaining_secs} ثانية ما لم تؤكد.`;}else{dm.style.display='none';}
    document.getElementById('lintBox').innerHTML=(d.lint_warnings||[]).map(w=>`<div class="alert ${w.severity==='critical'?'danger':'warn'}"><span>⚠ ${esc(w.message)}</span></div>`).join('');
    if(d.last_speedtest){
      const s=d.last_speedtest;
      const rows=s.probes.map(p=>`<div class="row"><strong>${esc(p.label)}</strong><span>${p.ok?(p.throughput_mbps.toFixed(2)+' Mbps — RTT '+p.connect_ms.toFixed(0)+'ms'):('فشل: '+esc(p.error||''))}</span></div>`).join('');
      document.getElementById('speedResult').innerHTML=`<div class="sub" style="margin-bottom:8px">تنشيط الراديو: ${s.radio_warmup_streams} مسارات (${s.radio_warmup_ms.toFixed(0)}ms) • سقف محرك Cellular Curse المحلي: <strong style="color:#fff">${s.loopback_engine_mbps.toFixed(0)} Mbps</strong></div>${rows}<div style="color:#38bdf8;margin-top:8px;font-weight:700">${esc(s.throttle_hint_ar)}</div>`;
    }
    if(d.ipv6_status){
      const v6=d.ipv6_status;
      const box=document.getElementById('ipv6LiveBox');
      if(box){
        const p1=v6.iphone_blocked_effective?'<span class="pill ok">آيفون: محظور فعلياً</span>':'<span class="pill warn">آيفون: مسموح</span>';
        const p2=v6.clients_blocked_effective?'<span class="pill ok">العملاء: محظور فعلياً</span>':'<span class="pill warn">العملاء: مسموح</span>';
        const p3=v6.pf_anchor_loaded?`<span class="pill info">PF: ${esc(v6.pf_active_anchor||'active')}</span>`:'<span class="pill danger">PF: غير محمّل</span>';
        const p4=v6.nat64_guard_holding?'<span class="pill warn">NAT64 Guard مفعّل</span>':'';
        const addrs=[...(v6.uplink_global_v6_addrs||[]),...(v6.hotspot_global_v6_addrs||[])];
        const addrLine=addrs.length?`<div class="mono" style="margin-top:6px;font-size:11px;color:#94a3b8">Global IPv6: ${esc(addrs.join(' , '))}</div>`:'<div style="margin-top:6px;font-size:11px;color:#4ade80">لا توجد عناوين Global IPv6 نشطة على الواجهات.</div>';
        box.innerHTML=`<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">${p1}${p2}${p3}${p4}</div><div style="color:#e2e8f0;font-weight:600">${esc(v6.summary_ar||'')}</div>${addrLine}`;
      }
    }
    renderAdBlock(d.adblock||null, d.utun_status||null);
    renderGateways(d.gateways||[]);
    renderDevices(d.devices||[]);
    renderConnections();
    renderLogs();
  }catch(e){const b=document.getElementById('statusBadge');b.className='pill danger';b.textContent='غير متصل';}
}

async function applyConfig(){
  if(!currentCfg)return;
  currentCfg.safe_standby=document.getElementById('safe_standby').checked;
  currentCfg.deadman_switch_secs=parseInt(document.getElementById('deadman_secs').value||'0',10);
  currentCfg.proxy.strict_proxy_enabled=document.getElementById('strict_proxy_enabled').checked;
  currentCfg.proxy.system_proxy_enabled=document.getElementById('system_proxy_enabled').checked;
  currentCfg.proxy.hotspot_interface=document.getElementById('hotspot_if').value.trim()||'bridge100';
  currentCfg.proxy.uplink_interface=document.getElementById('uplink_if').value.trim()||'auto';
  currentCfg.proxy.client_isolation=document.getElementById('client_isolation').checked;
  currentCfg.proxy.block_quic_udp443=document.getElementById('block_quic_udp443').checked;
  currentCfg.proxy.block_metered_updates=document.getElementById('block_metered_updates').checked;
  currentCfg.utun={
    enabled:document.getElementById('utun_enabled').checked,
    tunnel_ip:document.getElementById('utun_ip').value.trim()||'198.18.0.1',
    peer_ip:document.getElementById('utun_peer').value.trim()||'198.18.0.2',
    mtu:parseInt(document.getElementById('utun_mtu').value||'1420',10),
    capture_default_route:document.getElementById('utun_capture_route').checked,
    intercept_dns:document.getElementById('utun_intercept_dns').checked,
    relay_udp:document.getElementById('utun_relay_udp').checked,
    drop_ipv6_in_tunnel:document.getElementById('utun_drop_v6').checked,
    hotspot_router_enabled:document.getElementById('utun_hotspot_router').checked,
    hotspot_smoltcp_enabled:document.getElementById('utun_hotspot_smoltcp').checked,
    utun_smoltcp_enabled:document.getElementById('utun_iphone_smoltcp').checked,
    low_latency_while_downloading:document.getElementById('utun_low_latency').checked
  };
  currentCfg.dns=currentCfg.dns||{};
  currentCfg.dns.local_cdn_dns_enabled=document.getElementById('local_cdn_dns_enabled').checked;
  currentCfg.dns.local_dns_domains=document.getElementById('local_dns_domains').value.split(',').map(s=>s.trim()).filter(s=>s.length>0);
  currentCfg.antidpi.enabled_iphone=document.getElementById('dpi_iphone').checked;
  currentCfg.antidpi.enabled_clients=document.getElementById('dpi_clients').checked;
  currentCfg.antidpi.mode=document.getElementById('dpi_mode').value;
  currentCfg.antidpi.split_pos=parseInt(document.getElementById('dpi_split_pos').value||'2',10);
  currentCfg.antidpi.split_delay_ms=parseInt(document.getElementById('dpi_delay').value||'0',10);
  currentCfg.antidpi.http_host_split=document.getElementById('dpi_http_split').checked;
  currentCfg.antidpi.fake_ttl_enabled=document.getElementById('dpi_fake_ttl_en').checked;
  currentCfg.antidpi.fake_ttl_value=parseInt(document.getElementById('dpi_fake_ttl_val').value||'3',10);
  currentCfg.obfuscation={
    enabled:document.getElementById('obf_enabled').checked,
    profile:document.getElementById('obf_profile').value||'off',
    min_chunk_bytes:parseInt(document.getElementById('obf_min').value||'2',10),
    max_chunk_bytes:parseInt(document.getElementById('obf_max').value||'24',10),
    tcp_mss_clamp:parseInt(document.getElementById('obf_mss').value||'1280',10),
    randomize_http_headers:document.getElementById('obf_http_rand').checked,
    jitter_micros:parseInt(document.getElementById('obf_jitter').value||'0',10)
  };
  currentCfg.ttl.custom_iphone_ttl_enabled=document.getElementById('ttl_iphone_en').checked;
  currentCfg.ttl.iphone_ttl=parseInt(document.getElementById('ttl_iphone').value||'64',10);
  currentCfg.ttl.custom_clients_ttl_enabled=document.getElementById('ttl_clients_en').checked;
  currentCfg.ttl.clients_ttl=parseInt(document.getElementById('ttl_clients').value||'64',10);
  currentCfg.ttl.split_ttl_enabled=document.getElementById('ttl_split_en').checked;
  currentCfg.ttl.split_ttl_first_packet=parseInt(document.getElementById('ttl_split_val').value||'65',10);
  currentCfg.ipv6.iphone_ipv6_enabled=document.getElementById('ipv6_iphone').checked;
  currentCfg.ipv6.nat64_safety_guard=document.getElementById('nat64_guard').checked;
  currentCfg.ipv6.force_block_ipv6_override=document.getElementById('force_block_ipv6_override').checked;
  currentCfg.ipv6.clients_ipv6_enabled=document.getElementById('ipv6_clients').checked;
  currentCfg.ipv6.fast_reject=document.getElementById('fast_reject').checked;
  currentCfg.ipv6.strip_aaaa_globally=document.getElementById('strip_aaaa_globally').checked;
  currentCfg.performance.anti_lockscreen_throttle=document.getElementById('anti_lock').checked;
  currentCfg.performance.priority_qos=document.getElementById('priority_qos').checked;
  currentCfg.performance.tcp_nodelay=document.getElementById('tcp_nodelay').checked;
  currentCfg.performance.ack_priority=document.getElementById('ack_priority').checked;
  currentCfg.dns.enabled=document.getElementById('dns_enabled').checked;
  currentCfg.dns.upstream_mode=document.getElementById('dns_mode').value||'dot';
  currentCfg.dns.dot_primary=document.getElementById('dns_dot_primary').value.trim()||'1.1.1.1:853';
  currentCfg.dns.dot_sni=document.getElementById('dns_dot_sni').value.trim()||'cloudflare-dns.com';
  currentCfg.dns.doh_url=document.getElementById('dns_doh_url').value.trim()||'https://1.1.1.1/dns-query';
  currentCfg.dns.fallback_to_udp=document.getElementById('dns_fallback_udp').checked;
  currentCfg.dns.upstream_primary=document.getElementById('dns_primary').value.trim()||'1.1.1.1:53';
  currentCfg.dns.upstream_secondary=document.getElementById('dns_secondary').value.trim()||'8.8.8.8:53';
  currentCfg.dns.serve_stale=document.getElementById('dns_stale').checked;
  currentCfg.dns.block_hardcoded_doh=document.getElementById('dns_block_doh').checked;
  currentCfg.ui.allow_lan_dashboard=document.getElementById('ui_allow_lan').checked;
  currentCfg.ui.lan_password=document.getElementById('ui_lan_pass').value;
  await api('/api/config','POST',currentCfg);
  toast('تم حفظ وتطبيق الإعدادات');
  await refresh(true);
}

async function saveRule(){
  const target=document.getElementById('r_target').value.trim().toLowerCase();
  if(!target)return toast('أدخل النطاق أو IP أولاً');
  const dl=parseSpeedInput('r_dl','r_dl_u');
  const ul=parseSpeedInput('r_ul','r_ul_u');
  const pin=document.getElementById('r_pin').value.trim();
  await api('/api/rule','POST',{
    target,
    blocked:document.getElementById('r_block').checked,
    download_bps:dl,
    upload_bps:ul,
    download_jitter_ms:parseInt(document.getElementById('r_dj').value||'0',10),
    upload_jitter_ms:parseInt(document.getElementById('r_uj').value||'0',10),
    jitter_mode:document.getElementById('r_jmode').value,
    strict_keep_alive:document.getElementById('r_keep').checked,
    pinned_ip:pin?pin:null,
    strip_aaaa:document.getElementById('r_aaaa').checked,
    bypass_antidpi:document.getElementById('r_nodpi').checked
  });
  document.getElementById('r_target').value='';
  document.getElementById('r_dl').value='';
  document.getElementById('r_ul').value='';
  document.getElementById('r_pin').value='';
  toast('تم حفظ القاعدة بنجاح');
  await refresh(true);
}

async function delRule(target){await api('/api/rule/delete','POST',{target});toast('تم حذف القاعدة');await refresh(true);}
async function confirmDeadman(){await api('/api/confirm','POST',{});toast('تم تأكيد الإعدادات');await refresh(false);}
async function bypass(secs){await api('/api/bypass','POST',{seconds:secs});toast(`تم تفعيل التجاوز المؤقت (${secs}ث)`);await refresh(false);}
async function emergencyReset(){await api('/api/reset','POST',{});toast('تم تنفيذ استعادة الطوارئ');await refresh(true);}
async function connAct(id,action){await api('/api/conn','POST',{id,action});toast('تم تنفيذ الأمر على الاتصال');await refresh(false);}
async function devAct(client_ip,action){await api('/api/device','POST',{client_ip,action});toast('تم تنفيذ الأمر على الجهاز');await refresh(false);}
function renderActivePreset(p){
  const names={balanced:'⚖️ متوازن (Balanced)',stealth_antidpi:'🥷 تخفّي وكسر DPI',ipv4_lockdown:'🛡️ إغلاق IPv6 كامل',low_latency_gaming:'🎮 ألعاب وبنق منخفض',hotspot_shield:'📡 درع نقطة الاتصال',custom:'✏️ مخصص (Custom)'};
  const b=document.getElementById('activePresetBadge');
  if(b){b.textContent='الوضع النشط: '+(names[p]||names.custom);b.className='pill '+(p&&p!=='custom'?'ok':'info');}
  for(const k of ['balanced','stealth_antidpi','ipv4_lockdown','low_latency_gaming','hotspot_shield']){
    const btn=document.getElementById('pre_'+k);
    if(btn){btn.style.borderColor=(k===p)?'#38bdf8':'';btn.style.boxShadow=(k===p)?'0 0 0 1px #38bdf8':'';}
  }
}
async function applyPreset(preset){
  const r=await api('/api/preset','POST',{preset});
  if(r&&r.config){currentCfg=r.config;hydrateForm(currentCfg);}
  toast((r&&r.message)?r.message:'تم تفعيل الوضع');
  await refresh(true);
}
async function flushDnsCache(){const r=await api('/api/dns/flush','POST',{});toast('تم مسح كاش DNS (جيل #'+(r&&r.epoch?r.epoch:'')+')');await refresh(false);}
function renderAdBlock(ab, ut){
  if(ut){
    const us=ut.max_pkt_us_1m||0;
    document.getElementById('stMaxLat').textContent=us>=1000?(us/1000).toFixed(2)+' ms':us+' µs';
  }
  if(!ab)return;
  const cb=document.getElementById('ab_enabled');
  if(cb)cb.checked=!!ab.enabled;
  const lbl=document.getElementById('ab_status_lbl');
  if(lbl)lbl.textContent=ab.enabled?(ab.updating?'جارٍ التحديث...':'مفعّل تلقائياً'):'متوقف';
  document.getElementById('abAds').textContent=(ab.ads_blocked||0).toLocaleString();
  document.getElementById('abTrk').textContent=(ab.trackers_blocked||0).toLocaleString();
  document.getElementById('abPop').textContent=(ab.popups_threats_blocked||0).toLocaleString();
  document.getElementById('abDoms').textContent=(ab.total_domains_loaded||0).toLocaleString();
  const kb=ab.estimated_memory_kb||0;
  document.getElementById('abMem').textContent=kb>=1024?(kb/1024).toFixed(2)+' MB RAM':kb+' KB RAM';
  const devs=ab.per_device||[];
  const devEl=document.getElementById('abDevices');
  if(!devs.length){devEl.textContent='لا توجد نطاقات محجوبة مسجلة بعد.';}
  else{
    devEl.innerHTML=devs.map(x=>`<span class="chip" style="margin:2px">${esc(x.device)}${x.mac?' ('+esc(x.mac)+')':''}: إعلانات ${x.ads_blocked} • متتبعات ${x.trackers_blocked} • منبثقة ${x.popups_threats_blocked||0}</span>`).join('');
  }
  const rec=ab.recent||[];
  document.getElementById('abRecCnt').textContent=rec.length;
  const tb=document.getElementById('abRecentBody');
  tb.innerHTML=rec.slice(0,100).map(r=>{
    const cat=r.category==='trackers'?'<span class="chip info">متتبع</span>':(r.category==='popups_threats'?'<span class="chip warn">منبثقة/تهديد</span>':'<span class="chip">إعلان</span>');
    const t=r.ts_unix?new Date(r.ts_unix*1000).toLocaleTimeString():'-';
    return `<tr><td class="mono">${esc(t)}</td><td class="mono">${esc(r.device)}</td><td class="mono">${esc(r.domain)}</td><td>${cat}</td><td class="mono">${esc(r.list)}</td></tr>`;
  }).join('');
}
async function toggleAdBlock(en){await api('/api/adblock/toggle','POST',{enabled:!!en});toast(en?'تم تفعيل حجب الإعلانات والمتتبعات':'تم إيقاف حجب الإعلانات والمتتبعات');await refresh(true);}
async function resetAdBlockStats(){await api('/api/adblock/reset','POST',{});toast('تم تصفير إحصائيات حجب الإعلانات');await refresh(false);}
async function updateAdBlockLists(){await api('/api/adblock/update','POST',{});toast('بدأ تحديث قوائم الحجب في الخلفية...');await refresh(false);}
async function clearLogs(){await api('/api/logs/clear','POST',{});toast('تم مسح السجل');await refresh(false);}
async function runSpeedTest(){document.getElementById('speedResult').textContent='جارٍ تنشيط الراديو وقياس السرعة...';await api('/api/speedtest','POST',{streams:4});toast('اكتمل اختبار السرعة');await refresh(false);}
refresh(true);setInterval(()=>refresh(false),2000);

function gsFlag(cc){
  if(!cc || cc.length!==2) return '🌐';
  const A=0x1F1E6; const c=cc.toUpperCase();
  const a=c.charCodeAt(0), b=c.charCodeAt(1);
  if(a<65||a>90||b<65||b>90) return '🌐';
  return String.fromCodePoint(A+a-65, A+b-65);
}
function gsPingClass(ms){ if(ms==null) return 'n'; if(ms<50) return 'g'; if(ms<100) return 'y'; return 'r'; }
function gsToast(msg){ const el=document.getElementById('gsToast'); if(!el) return; el.textContent=msg; el.style.display='block'; clearTimeout(window.__gsToastT); window.__gsToastT=setTimeout(()=>el.style.display='none',2200); }
async function gsPost(body){
  const r=await api('/api/game-servers','POST',body);
  gsToast(r.ok?(r.message||'تم'):(r.error||'فشل'));
  refresh(false);
  return r;
}
function gsCardAction(ip, action){ return gsPost({action:action, kind:'ip', value:ip}); }
function gsToggleSheet(ip){ const el=document.getElementById('gs-sheet-'+ip.replace(/\./g,'-')); if(el) el.classList.toggle('open'); }
function gsNum(id){ const el=document.getElementById(id); return Math.max(0, parseInt((el&&el.value)||'0',10)||0); }
function gsApplyLimit(ip){ const k=ip.replace(/\./g,'-'); gsPost({action:'limit',kind:'ip',value:ip,download_bps:gsNum('gs-dl-'+k)*1024,upload_bps:gsNum('gs-ul-'+k)*1024}); }
function gsApplyDelay(ip){
  const k=ip.replace(/\./g,'-');
  gsPost({action:'delay',kind:'ip',value:ip,
    up_delay_ms:gsNum('gs-upd-'+k), up_jitter_ms:gsNum('gs-upj-'+k), up_jitter_mode:(document.getElementById('gs-upm-'+k)||{}).value||'uniform',
    down_delay_ms:gsNum('gs-dnd-'+k), down_jitter_ms:gsNum('gs-dnj-'+k), down_jitter_mode:(document.getElementById('gs-dnm-'+k)||{}).value||'uniform'});
}
function gsReset(ip, cc){
  if(!confirm('إعادة ضبط كل قواعد هذا السيرفر؟')) return;
  gsPost({action:'unblock',kind:'ip',value:ip});
  gsPost({action:'remove_limit',kind:'ip',value:ip});
  gsPost({action:'remove_delay',kind:'ip',value:ip});
  if(cc) gsPost({action:'unblock',kind:'country',value:cc});
}
function gsPreset(ip, dir, delay, jitter){
  const k=ip.replace(/\./g,'-');
  const d=document.getElementById((dir==='up'?'gs-upd-':'gs-dnd-')+k);
  const j=document.getElementById((dir==='up'?'gs-upj-':'gs-dnj-')+k);
  if(d) d.value=delay; if(j) j.value=jitter;
}
function gsPick(ip){ gsToggleSheet(ip); }
function renderGameServers(d){
  const gs=d.game_servers||{flows:[],blocks:[],limits:[],delays:[]};
  const box=document.getElementById('gameServersBox');
  if(!box)return;
  const open={};
  box.querySelectorAll('.gs-sheet.open').forEach(el=>open[el.id]=true);
  const flows=gs.flows||[];
  if(!flows.length){ box.innerHTML='<div class="sub">لا توجد اتصالات ألعاب UDP نشطة</div>'; }
  else {
    box.innerHTML=flows.map(f=>{
      const ip=String(f.server_ip);
      const k=ip.replace(/\./g,'-');
      const chips=[];
      (gs.blocks||[]).forEach(b=>{ if((b.kind==='ip'&&b.value===ip)||(b.kind==='country'&&b.value===f.country_code)||(b.kind==='cidr')) chips.push('حظر '+b.kind+' '+b.value); });
      (gs.limits||[]).forEach(l=>{ if(l.value===ip||l.kind==='cidr') chips.push('حد ↓'+Math.round((l.download_bps||0)/1024)+' ↑'+Math.round((l.upload_bps||0)/1024)+' KB/s'); });
      (gs.delays||[]).forEach(x=>{ if(x.value===ip||x.kind==='cidr') chips.push('رفع '+(x.up_delay_ms||0)+'±'+(x.up_jitter_ms||0)+' / تنزيل '+(x.down_delay_ms||0)+'±'+(x.down_jitter_ms||0)+' ms'); });
      const ping=f.latency_ms==null?'—':(Math.round(f.latency_ms)+' ms');
      const up=((f.bytes_up||0)/1024).toFixed(1), down=((f.bytes_down||0)/1024).toFixed(1);
      return '<div class="gs-card">'+
        '<div class="gs-top"><div style="display:flex;gap:10px;align-items:center"><span class="gs-flag">'+gsFlag(f.country_code)+'</span><div><div class="gs-ip">'+f.server+'</div><div class="gs-meta">'+(f.country_ar||'')+' ('+(f.country_code||'—')+') • '+f.device+'</div></div></div>'+
        '<span class="gs-ping '+gsPingClass(f.latency_ms)+'">'+ping+'</span></div>'+
        '<div class="gs-traffic"><span>↑ '+up+' KB</span><span>↓ '+down+' KB</span><span>حزم '+f.packets+'</span>'+(f.blocked?'<span>• محظور</span>':'')+'</div>'+
        '<div class="gs-chips">'+chips.map(c=>'<span class="gs-chip">'+c+'</span>').join('')+'</div>'+
        '<div class="gs-actions"><button class="btn" onclick="gsToggleSheet(\''+ip+'\')">التحكم</button><button class="btn" onclick="gsReset(\''+ip+'\',\''+f.country_code+'\')">إعادة ضبط</button></div>'+
        '<div class="gs-sheet '+(open['gs-sheet-'+k]?'open':'')+'" id="gs-sheet-'+k+'">'+
          '<div class="gs-group"><h3>الحظر</h3><div class="gs-line">'+
            '<button class="btn" onclick="gsCardAction(\''+ip+'\',\'block\')">حظر هذا السيرفر</button>'+
            '<button class="btn" onclick="gsPost({action:\'block\',kind:\'country\',value:\''+f.country_code+'\'})">حظر الدولة '+f.country_code+'</button>'+
            '<button class="btn" onclick="gsCardAction(\''+ip+'\',\'unblock\')">إلغاء حظر السيرفر</button>'+
            '<button class="btn" onclick="gsPost({action:\'unblock\',kind:\'country\',value:\''+f.country_code+'\'})">إلغاء حظر الدولة</button>'+
          '</div></div>'+
          '<div class="gs-group"><h3>حدود السرعة (KB/s)</h3><div class="gs-line">تنزيل <input type="number" id="gs-dl-'+k+'" min="0" value="0"> رفع <input type="number" id="gs-ul-'+k+'" min="0" value="0">'+
            '<button class="btn" onclick="gsApplyLimit(\''+ip+'\')">تطبيق</button>'+
            '<button class="btn" onclick="gsCardAction(\''+ip+'\',\'remove_limit\')">إزالة الحد</button></div></div>'+
          '<div class="gs-group"><h3>التأخير والتذبذب — رفع</h3>'+
            '<div class="gs-line"><button class="btn" onclick="gsPreset(\''+ip+'\',\'up\',0,0)">بدون</button><button class="btn" onclick="gsPreset(\''+ip+'\',\'up\',30,5)">خفيف</button><button class="btn" onclick="gsPreset(\''+ip+'\',\'up\',80,15)">متوسط</button><button class="btn" onclick="gsPreset(\''+ip+'\',\'up\',150,40)">عالٍ</button></div>'+
            '<div class="gs-line">تأخير <input type="range" min="0" max="500" value="0" oninput="document.getElementById(\'gs-upd-'+k+'\').value=this.value"><input type="number" id="gs-upd-'+k+'" min="0" max="500" value="0"> ms '+
            'تذبذب <input type="range" min="0" max="500" value="0" oninput="document.getElementById(\'gs-upj-'+k+'\').value=this.value"><input type="number" id="gs-upj-'+k+'" min="0" max="500" value="0"> ms '+
            '<select id="gs-upm-'+k+'"><option value="uniform">منتظم</option><option value="gaussian">غاوسي</option><option value="burst">دفعات</option></select></div></div>'+
          '<div class="gs-group"><h3>التأخير والتذبذب — تنزيل</h3>'+
            '<div class="gs-line"><button class="btn" onclick="gsPreset(\''+ip+'\',\'down\',0,0)">بدون</button><button class="btn" onclick="gsPreset(\''+ip+'\',\'down\',30,5)">خفيف</button><button class="btn" onclick="gsPreset(\''+ip+'\',\'down\',80,15)">متوسط</button><button class="btn" onclick="gsPreset(\''+ip+'\',\'down\',150,40)">عالٍ</button></div>'+
            '<div class="gs-line">تأخير <input type="range" min="0" max="500" value="0" oninput="document.getElementById(\'gs-dnd-'+k+'\').value=this.value"><input type="number" id="gs-dnd-'+k+'" min="0" max="500" value="0"> ms '+
            'تذبذب <input type="range" min="0" max="500" value="0" oninput="document.getElementById(\'gs-dnj-'+k+'\').value=this.value"><input type="number" id="gs-dnj-'+k+'" min="0" max="500" value="0"> ms '+
            '<select id="gs-dnm-'+k+'"><option value="uniform">منتظم</option><option value="gaussian">غاوسي</option><option value="burst">دفعات</option></select></div>'+
            '<div class="gs-line"><button class="btn" onclick="gsApplyDelay(\''+ip+'\')">تطبيق التأخير</button><button class="btn" onclick="gsCardAction(\''+ip+'\',\'remove_delay\')">إزالة التأخير</button></div></div>'+
        '</div></div>';
    }).join('');
  }
  const rules=document.getElementById('gameServersRules');
  if(rules){rules.textContent='القواعد المحفوظة — محظور: '+((gs.blocks||[]).map(b=>b.kind+':'+b.value).join('، ')||'—')+' | حدود: '+((gs.limits||[]).map(l=>l.value+' ↓'+Math.round((l.download_bps||0)/1024)+' ↑'+Math.round((l.upload_bps||0)/1024)+'KB/s').join('، ')||'—')+' | تأخير: '+((gs.delays||[]).map(x=>x.value+' رفع '+(x.up_delay_ms||0)+'/'+(x.up_jitter_ms||0)+' تنزيل '+(x.down_delay_ms||0)+'/'+(x.down_jitter_ms||0)).join('، ')||'—');}
}

function localDnsList(){return document.getElementById('local_dns_domains').value.split(',').map(s=>s.trim()).filter(s=>s.length>0);}
function addLocalDnsDomain(){const v=document.getElementById('local_dns_new').value.trim().toLowerCase();if(!v)return;const l=localDnsList();if(!l.includes(v))l.push(v);document.getElementById('local_dns_domains').value=l.join(', ');document.getElementById('local_dns_new').value='';}
function removeLocalDnsDomain(){const v=document.getElementById('local_dns_new').value.trim().toLowerCase();if(!v)return;document.getElementById('local_dns_domains').value=localDnsList().filter(s=>s.toLowerCase()!==v).join(', ');document.getElementById('local_dns_new').value='';}
</script>
</body>
</html>
"#;
