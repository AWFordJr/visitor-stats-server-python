#!/usr/bin/env python3
# =============================================================================
# Visitor Stats Server v1.0
# By Anthony W. Ford, Jr. (Tony Ford) & AI Team
#
# NOT OPEN SOURCE - free to use, not open source.
#
# License: Anyone, including businesses, may use and share this free.
# No selling or making money or profit of any kind. No changing or modifying.
# No open source use. No sharing with or inside paid content.
#
# Provided as-is with no promises or warranty. Use it or don't; I'm not
# responsible for how it is used or misused.
#
# Settings live in data/settings.txt (a plain text file), not in this code.
# Privacy: addresses are masked and never stored, no names or emails are
# saved, nothing is ever sent to another site.
# =============================================================================
"""A small visitor counter with a private stats panel. Standard library only.
Visits are kept in a local SQLite file inside the data folder."""

from __future__ import annotations

import argparse
import base64
import collections
import datetime as dt
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

APP_TITLE = "Visitor Stats Server v1.0"
DEFAULTS = {
    "retention_days": "90",
    "honor_dnt": "on",
    "use_cookie": "on",
    "show_total": "on",
    "record_bots": "on",
    "trust_proxy": "off",
    "max_log_mb": "20",
    "throttle_per_hour": "300",
    "start_count": "0",
    "allowed_origins": "",
}
PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
MAX_BODY = 8000
PBKDF2_ROUNDS = 200000
BOT_RE = re.compile(r"(googlebot|bingbot|duckduckbot|baiduspider|yandex|slurp|facebookexternalhit|twitterbot|linkedinbot|semrush|ahrefs|mj12bot|petalbot|bytespider|ccbot|applebot|curl|wget|python-requests|python-urllib|go-http-client|okhttp|headlesschrome|phantomjs|selenium|puppeteer|playwright|spider|crawler|crawl|bot)", re.I)

DATA = Path(__file__).resolve().parent / "data"
_cache = {"mtime": None, "values": dict(DEFAULTS)}
_geo_cache = {"mtime": None, "rows": []}
_admin_sessions: dict[str, float] = {}
_throttle: dict[str, list] = {}
_lock = threading.Lock()


def esc(value) -> str:
    return html.escape(str(value), quote=True)


# ---------- data folder, settings ----------

def ensure_data() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    key = DATA / "secret.key"
    if not key.exists():
        key.write_text(secrets.token_hex(32), encoding="utf-8")
        try:
            os.chmod(key, 0o600)
        except OSError:
            pass


def secret() -> bytes:
    return (DATA / "secret.key").read_text(encoding="utf-8").strip().encode()


def sign(*parts: str) -> str:
    return hmac.new(secret(), "|".join(parts).encode(), hashlib.sha256).hexdigest()


def tag(text: str, length: int) -> str:
    return sign("tag", text)[:length]


def settings() -> dict:
    path = DATA / "settings.txt"
    mtime = path.stat().st_mtime if path.exists() else None
    if mtime != _cache["mtime"]:
        values = dict(DEFAULTS)
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                if key.strip().lower() in values:
                    values[key.strip().lower()] = val.strip()
        _cache["mtime"] = mtime
        _cache["values"] = values
    return _cache["values"]


def s_int(key: str, low: int, high: int) -> int:
    try:
        value = int(settings()[key])
    except ValueError:
        value = int(DEFAULTS[key])
    return max(low, min(high, value))


def s_on(key: str) -> bool:
    return settings()[key].strip().lower() != "off"


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DATA / "stats.db", timeout=10)
    conn.execute("CREATE TABLE IF NOT EXISTS hits (t INTEGER, k TEXT, v TEXT, s TEXT, bot INTEGER, p TEXT, r TEXT, b TEXT, o TEXT, d TEXT, w INTEGER, x INTEGER, l TEXT, z TEXT, c TEXT, bn TEXT)")
    conn.execute("CREATE INDEX IF NOT EXISTS hits_t ON hits (t)")
    conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS logins (tag TEXT, t INTEGER)")
    return conn


def read_total(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT value FROM meta WHERE key = 'total'").fetchone()
    return (row[0] if row else 0) + s_int("start_count", 0, 10**12)


def bump_total(conn: sqlite3.Connection) -> None:
    conn.execute("INSERT INTO meta VALUES ('total', 1) ON CONFLICT(key) DO UPDATE SET value = value + 1")


# ---------- privacy: the real address is masked and never stored ----------

def mask_ip(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.version == 4:
        parts = ip.split(".")
        parts[3] = "0"
        return ".".join(parts)
    return str(ipaddress.ip_network(f"{ip}/48", strict=False).network_address)


# ---------- reading the browser: bot, browser, system, device, country ----------

def bot_name(ua: str) -> str:
    if ua == "":
        return "no-user-agent"
    m = BOT_RE.search(ua)
    return m.group(1).lower() if m else ""


def parse_ua(ua: str) -> tuple[str, str, str]:
    browser = "Other"
    if re.search(r"Edg(e|A|iOS)?/", ua):
        browser = "Edge"
    elif re.search(r"OPR/|Opera", ua):
        browser = "Opera"
    elif "SamsungBrowser" in ua:
        browser = "Samsung Internet"
    elif re.search(r"Firefox/|FxiOS", ua):
        browser = "Firefox"
    elif re.search(r"Chrome/|CriOS", ua):
        browser = "Chrome"
    elif "Safari/" in ua and "Version/" in ua:
        browser = "Safari"
    elif re.search(r"MSIE |Trident/", ua):
        browser = "Internet Explorer"
    system = "Other"
    if re.search(r"iPhone|iPad|iPod", ua):
        system = "iOS"
    elif "Android" in ua:
        system = "Android"
    elif "Windows" in ua:
        system = "Windows"
    elif "CrOS" in ua:
        system = "ChromeOS"
    elif re.search(r"Mac OS X|Macintosh", ua):
        system = "macOS"
    elif "Linux" in ua or "X11" in ua:
        system = "Linux"
    device = "Desktop"
    if re.search(r"iPad|Tablet", ua) or ("Android" in ua and "Mobile" not in ua):
        device = "Tablet"
    elif re.search(r"Mobi|iPhone|iPod", ua):
        device = "Mobile"
    return browser, system, device


def clean_lang(text: str) -> tuple[str, str]:
    m = re.match(r"^([A-Za-z]{2,3})(?:[-_]([A-Za-z0-9]{2,8}))?", (text or "").strip())
    if not m:
        return "", ""
    region = m.group(2) or ""
    return m.group(1).lower(), (region.upper() if re.fullmatch(r"[A-Za-z]{2}", region) else "")


def geo_country(ip: str) -> str:
    path = DATA / "ip-country.csv"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.version != 4 or not path.exists() or path.stat().st_size > 3145728:
        return ""
    mtime = path.stat().st_mtime
    if _geo_cache["mtime"] != mtime:
        rows = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "," not in line:
                continue
            cidr, code = [x.strip() for x in line.split(",", 1)]
            if "/" not in cidr or not re.fullmatch(r"[A-Za-z]{2}", code):
                continue
            try:
                rows.append((ipaddress.ip_network(cidr, strict=False), code.upper()))
            except ValueError:
                continue
        _geo_cache["mtime"], _geo_cache["rows"] = mtime, rows
    for net, code in _geo_cache["rows"]:
        if net.version == 4 and addr in net:
            return code
    return ""


# ---------- owner password: file -> PBKDF2 hash, then plain text is removed ----------

def admin_bootstrap() -> str:
    plain = DATA / "admin-password.txt"
    if not plain.exists():
        return ""
    password = plain.read_text(encoding="utf-8", errors="replace").strip()
    if len(password) < 8:
        return "The password in admin-password.txt is too short. Use at least 8 characters."
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ROUNDS).hex()
    (DATA / "admin.json").write_text(json.dumps({"salt": salt, "iter": PBKDF2_ROUNDS, "hash": digest}), encoding="utf-8")
    try:
        os.chmod(DATA / "admin.json", 0o600)
    except OSError:
        pass
    try:
        plain.unlink()
    except OSError:
        plain.write_text("", encoding="utf-8")
        return "The password was saved as a hash. Please delete admin-password.txt yourself."
    return ""


def admin_record() -> dict | None:
    path = DATA / "admin.json"
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    except ValueError:
        return None


def check_password(password: str, record: dict) -> bool:
    try:
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(record["salt"]), int(record["iter"])).hex()
        return hmac.compare_digest(digest, record["hash"])
    except (KeyError, ValueError, TypeError):
        return False


def login_token() -> str:
    ts = str(int(time.time()))
    return ts + "." + sign("login", ts)


def login_token_ok(token: str) -> bool:
    ts, _, sig = (token or "").partition(".")
    return ts.isdigit() and hmac.compare_digest(sig, sign("login", ts)) and time.time() - int(ts) < 7200


# ---------- recording a visit ----------

def new_session_id(vid: str) -> str:
    slot = int(time.time()) // 1800
    return tag(f"s|{vid}|{slot}", 16)


def throttle_ok(vid: str) -> bool:
    now = time.time()
    limit = s_int("throttle_per_hour", 10, 100000)
    with _lock:
        if len(_throttle) > 5000:
            _throttle.clear()
        for key in [k for k, row in _throttle.items() if now - row[0] > 7200]:
            _throttle.pop(key, None)
        row = _throttle.get(vid)
        if row is None or now - row[0] > 3600:
            row = _throttle[vid] = [now, 0]
        if row[1] >= limit:
            return False
        row[1] += 1
        return True


def maybe_cleanup(conn: sqlite3.Connection) -> None:
    now = int(time.time())
    row = conn.execute("SELECT value FROM meta WHERE key = 'cleanup'").fetchone()
    if row and now - row[0] < 21600:
        return
    cut = now - s_int("retention_days", 1, 3650) * 86400
    conn.execute("DELETE FROM hits WHERE t < ?", (cut,))
    conn.execute("INSERT INTO meta VALUES ('cleanup', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (now,))
    conn.commit()


# ---------- reading the numbers ----------

def fmt_duration(sec: int) -> str:
    sec = int(sec)
    return f"{sec} sec" if sec < 60 else f"{sec // 60} min {sec % 60} sec"


def compute_stats(rows: list) -> dict:
    now = time.time()
    today = dt.date.fromtimestamp(now)
    week0 = today - dt.timedelta(days=6)
    month0 = today - dt.timedelta(days=29)
    s = {"views": 0, "bot_views": 0, "u_all": set(), "u_today": set(), "u_week": set(), "u_month": set(),
         "v_today": 0, "v_week": 0, "v_month": 0, "hour24": [0] * 24,
         "days": collections.OrderedDict(), "pages": collections.Counter(), "entries": collections.Counter(),
         "refs": collections.Counter(), "browsers": collections.Counter(), "systems": collections.Counter(),
         "devices": collections.Counter(), "screens": collections.Counter(), "widths": collections.Counter(),
         "langs": collections.Counter(), "zones": collections.Counter(), "countries": collections.Counter(),
         "bots": collections.Counter()}
    for i in range(29, -1, -1):
        s["days"][today - dt.timedelta(days=i)] = 0
    sessions: dict = {}
    visitor_sessions: dict = collections.defaultdict(set)
    for (t, k, v, sid, bot, p, r, b, o, d, w, x, lang, z, c, bn) in rows:
        if bot:
            if k == "h":
                s["bot_views"] += 1
                s["bots"][bn or "bot"] += 1
            continue
        ses = sessions.setdefault(sid, {"first": t, "last": t, "entry": None, "entry_t": 1 << 60})
        ses["first"], ses["last"] = min(ses["first"], t), max(ses["last"], t)
        if k != "h":
            continue
        s["views"] += 1
        s["u_all"].add(v)
        visitor_sessions[v].add(sid)
        day = dt.date.fromtimestamp(t)
        if day >= today:
            s["v_today"] += 1
            s["u_today"].add(v)
        if day >= week0:
            s["v_week"] += 1
            s["u_week"].add(v)
        if day >= month0:
            s["v_month"] += 1
            s["u_month"].add(v)
        age = int((now - t) // 3600)
        if 0 <= age < 24:
            s["hour24"][23 - age] += 1
        if day in s["days"]:
            s["days"][day] += 1
        s["pages"][p or "/"] += 1
        if t < ses["entry_t"]:
            ses["entry_t"] = t
            ses["entry"] = (p, r, b, o, d, w, x, lang, z, c)
    buckets = collections.OrderedDict([("Under 30 seconds", 0), ("30 seconds to 2 minutes", 0), ("2 to 10 minutes", 0), ("Over 10 minutes", 0)])
    durations = []
    for ses in sessions.values():
        d = ses["last"] - ses["first"]
        key = "Under 30 seconds" if d < 30 else "30 seconds to 2 minutes" if d < 120 else "2 to 10 minutes" if d < 600 else "Over 10 minutes"
        buckets[key] += 1
        if d > 0:
            durations.append(d)
        e = ses["entry"]
        if not e:
            continue
        p, r, b, o, dev, w, x, lang, z, c = e
        s["entries"][p or "/"] += 1
        s["refs"][r or "Direct or unknown"] += 1
        s["browsers"][b or "Other"] += 1
        s["systems"][o or "Other"] += 1
        s["devices"][dev or "Desktop"] += 1
        if w and x:
            s["screens"][f"{w} x {x}"] += 1
            label = ("Under 480 wide" if w < 480 else "480 to 767 wide" if w < 768 else "768 to 1023 wide" if w < 1024
                     else "1024 to 1439 wide" if w < 1440 else "1440 to 1919 wide" if w < 1920 else "1920 or wider")
            s["widths"][label] += 1
        else:
            s["widths"]["Not reported"] += 1
        s["langs"][lang or "Unknown"] += 1
        s["zones"][z or "Unknown"] += 1
        s["countries"][c or "??"] += 1
    returning = sum(1 for sids in visitor_sessions.values() if len(sids) >= 2)
    s["sessions"] = len(sessions)
    s["visitors"] = len(s["u_all"])
    s["returning"] = returning
    s["new"] = max(0, s["visitors"] - returning)
    s["avg_duration"] = int(round(sum(durations) / len(durations))) if durations else 0
    s["dur_buckets"] = buckets
    return s


def svg_bars(values: list, labels: list, every: int) -> str:
    w, hgt, pl, pb, pt = 640, 170, 34, 24, 10
    n = max(1, len(values))
    top = max(1, max(values) if values else 1)
    cw, ch = w - pl - 6, hgt - pb - pt
    bw = cw / n
    svg = [f'<svg viewBox="0 0 {w} {hgt}" width="100%" role="img" aria-label="Bar chart">',
           f'<line x1="{pl}" y1="{pt + ch}" x2="{w - 4}" y2="{pt + ch}" stroke="#3d354d"/>',
           f'<text x="2" y="{pt + 8}" fill="#b0a6c0" font-size="10">{top}</text>',
           f'<text x="2" y="{pt + ch}" fill="#b0a6c0" font-size="10">0</text>']
    for i, val in enumerate(values):
        bh = val / top * ch
        x = pl + i * bw
        svg.append(f'<rect x="{x + 1:.1f}" y="{pt + ch - bh:.1f}" width="{max(1, bw - 2):.1f}" height="{bh:.1f}" fill="#c4a6e8" rx="2"><title>{esc(labels[i])}: {int(val)}</title></rect>')
        if i % every == 0:
            svg.append(f'<text x="{x + bw / 2:.1f}" y="{hgt - 8}" fill="#b0a6c0" font-size="10" text-anchor="middle">{esc(labels[i])}</text>')
    svg.append("</svg>")
    return "".join(svg)


def top_table(title: str, data, limit: int = 10) -> str:
    out = [f'<section class="card"><h3>{esc(title)}</h3>']
    items = sorted(data.items(), key=lambda kv: -kv[1]) if not isinstance(data, collections.OrderedDict) else list(data.items())
    total = sum(v for _, v in items)
    if not items or total == 0:
        return out[0] + '<p class="meta">No data yet.</p></section>'
    out.append("<table>")
    for label, count in items[:limit]:
        pct = round(count / total * 100) if total else 0
        out.append(f'<tr><td class="lab">{esc(label)}</td><td class="num">{int(count)}</td><td class="barcell"><div class="bar"><span style="width:{pct}%"></span></div></td><td class="num">{pct}%</td></tr>')
    out.append("</table></section>")
    return "".join(out)


def fmt_clock(ts: float) -> str:
    t = time.localtime(ts)
    return (f"{time.strftime('%A', t)}, {time.strftime('%B', t)} {t.tm_mday}, {t.tm_year}, "
            f"{t.tm_hour % 12 or 12}:{t.tm_min:02d}:{t.tm_sec:02d} {'AM' if t.tm_hour < 12 else 'PM'}")


def hour_label(ts: float) -> str:
    t = time.localtime(ts)
    return f"{t.tm_hour % 12 or 12}{'am' if t.tm_hour < 12 else 'pm'}"


BADGE_JS = r'''(function () {
  var me = document.currentScript;
  if (!me || !me.src) { return; }
  var base = me.src.split('?')[0];
  var dnt = navigator.doNotTrack === '1' || window.doNotTrack === '1' || navigator.msDoNotTrack === '1' || navigator.globalPrivacyControl === true;
  var badge = document.createElement('button');
  badge.type = 'button';
  badge.title = 'Visits. Click for details (admin only).';
  badge.setAttribute('aria-label', 'Visitor counter');
  badge.setAttribute('style', 'font:600 13px Segoe UI,Tahoma,sans-serif;background:#241f33;color:#f0eaf8;border:1px solid #3d354d;border-radius:999px;padding:5px 12px;cursor:pointer;margin:4px');
  badge.textContent = 'Visits: ...';
  function mount() {
    if (me.parentNode && me.parentNode.tagName !== 'HEAD') { me.parentNode.insertBefore(badge, me.nextSibling); }
    else { document.body.appendChild(badge); }
  }
  if (document.body) { mount(); } else { document.addEventListener('DOMContentLoaded', mount); }
  function show(total) { if (typeof total === 'number') { badge.textContent = 'Visits: ' + total.toLocaleString(); } else { badge.textContent = 'Visits'; } }
  var sid;
  try { sid = sessionStorage.getItem('vs_sid'); } catch (e) { sid = null; }
  if (!sid) {
    var a = new Uint8Array(8); (window.crypto || window.msCrypto).getRandomValues(a);
    sid = Array.prototype.map.call(a, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
    try { sessionStorage.setItem('vs_sid', sid); } catch (e) {}
  }
  function payload(kind) {
    var d = new URLSearchParams();
    d.set('k', kind); d.set('sid', sid);
    if (kind === 'h') {
      d.set('p', location.pathname.slice(0, 160));
      try { if (document.referrer) { d.set('ref', new URL(document.referrer).host); } } catch (e) {}
      d.set('w', String(screen.width || 0)); d.set('x', String(screen.height || 0));
      d.set('l', navigator.language || '');
      try { d.set('z', Intl.DateTimeFormat().resolvedOptions().timeZone || ''); } catch (e) {}
      if (navigator.webdriver) { d.set('wd', '1'); }
    }
    return d;
  }
  if (dnt) {
    fetch(base + '?count=1', { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (j) { show(j.total); }).catch(function () { show(null); });
  } else {
    fetch(base + '?hit=1', { method: 'POST', body: payload('h'), credentials: 'same-origin', keepalive: true })
      .then(function (r) { return r.json(); }).then(function (j) { show(j.total); }).catch(function () { show(null); });
    var ping = function () { if (navigator.sendBeacon) { navigator.sendBeacon(base + '?hit=1', payload('p')); } };
    setInterval(function () { if (document.visibilityState === 'visible') { ping(); } }, 30000);
    document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'hidden') { ping(); } });
  }
  badge.addEventListener('click', function () {
    var url = base + '?panel=1';
    var same = false;
    try { same = new URL(base).origin === location.origin; } catch (e) {}
    if (!same) { window.open(url, '_blank', 'noopener'); return; }
    var wrap = document.createElement('div');
    wrap.setAttribute('style', 'position:fixed;inset:0;z-index:99999;background:rgba(10,8,16,.82);display:flex;flex-direction:column;align-items:center;padding:12px');
    var bar = document.createElement('div');
    bar.setAttribute('style', 'width:min(980px,100%);display:flex;justify-content:space-between;margin-bottom:8px;font:14px Segoe UI,sans-serif');
    var open = document.createElement('a'); open.href = url; open.target = '_blank'; open.rel = 'noopener'; open.textContent = 'Open in a new tab'; open.setAttribute('style', 'color:#c4a6e8');
    var close = document.createElement('button'); close.type = 'button'; close.textContent = 'Close'; close.setAttribute('style', 'background:#c4a6e8;border:0;border-radius:999px;padding:4px 14px;cursor:pointer;font-weight:600');
    bar.appendChild(open); bar.appendChild(close);
    var frame = document.createElement('iframe'); frame.src = url; frame.title = 'Visitor stats';
    frame.setAttribute('style', 'width:min(980px,100%);flex:1;border:0;border-radius:12px;background:#14121c');
    wrap.appendChild(bar); wrap.appendChild(frame); document.body.appendChild(wrap);
    function shut() { if (wrap.parentNode) { wrap.parentNode.removeChild(wrap); } document.removeEventListener('keydown', esc); }
    function esc(e) { if (e.key === 'Escape') { shut(); } }
    close.addEventListener('click', shut); document.addEventListener('keydown', esc);
  });
})();'''

CSS = """
:root { --bg:#14121c; --card:#241f33; --text:#f0eaf8; --muted:#b0a6c0; --accent:#c4a6e8; --line:#3d354d; --bad:#e88a8a; --good:#8ee0b0; }
* { box-sizing: border-box; }
body { margin:0; min-height:100vh; display:flex; flex-direction:column; font-family:"Segoe UI", Tahoma, Geneva, Verdana, sans-serif; background:radial-gradient(circle at top,#241e32 0%,var(--bg) 55%); color:var(--text); line-height:1.5; }
header, main, footer { width:min(980px, calc(100% - 28px)); margin:0 auto; }
header { padding:22px 0 8px; }
h1 { margin:0 0 6px; font-size:1.6rem; } h2 { margin:18px 0 8px; font-size:1.2rem; } h3 { margin:0 0 8px; font-size:1.02rem; }
.lead, footer, .meta { color:var(--muted); } a { color:var(--accent); }
.card, .note { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:14px 16px; margin:0 0 12px; }
.note.err { border-color:var(--bad); } .note.good { border-color:var(--good); }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; margin-bottom:12px; }
.stat { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:10px 12px; }
.stat b { display:block; font-size:1.45rem; color:var(--accent); }
.cols { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:12px; }
table { width:100%; border-collapse:collapse; }
td { padding:3px 4px; vertical-align:middle; font-size:0.93rem; }
td.lab { overflow-wrap:anywhere; } td.num { text-align:right; white-space:nowrap; color:var(--muted); } td.barcell { width:30%; }
.bar { background:#1a1626; border-radius:6px; height:9px; overflow:hidden; } .bar span { display:block; height:100%; background:var(--accent); }
label { display:block; margin:10px 0 4px; }
input[type=password] { width:100%; padding:9px 11px; border-radius:10px; border:1px solid var(--line); background:#1a1626; color:var(--text); font:inherit; }
button { background:var(--accent); color:#1b1424; border:0; border-radius:999px; padding:7px 15px; cursor:pointer; font:inherit; font-weight:600; }
button.ghost { background:transparent; color:var(--accent); border:1px solid var(--line); }
pre { background:#1a1626; border:1px solid var(--line); border-radius:10px; padding:10px; overflow:auto; }
footer { margin-top:auto; padding:16px 0 24px; font-size:0.9rem; border-top:1px solid var(--line); }
"""

CLOCK_JS = """(function () {
  var el = document.getElementById('clock');
  if (!el || !window.Intl) { return; }
  var shift = Number(el.getAttribute('data-ts')) - Date.now() + Number(el.getAttribute('data-off')) * 1000;
  try {
    var fmt = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', weekday: 'long', year: 'numeric', month: 'long', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' });
    setInterval(function () { el.textContent = fmt.format(new Date(Date.now() + shift)); }, 1000);
  } catch (e) {}
})();"""


def page(body: str, panel: bool, base_url: str) -> bytes:
    now = time.time()
    lead = ("Private details. Addresses are masked and never stored. Only the owner can open this page." if panel
            else "A small visit counter. Click the badge below to open the private details (sign-in needed).")
    off = time.localtime(now).tm_gmtoff or 0
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Visitor Stats</title><style>{CSS}</style></head><body>
<header><h1>Visitor Stats</h1><p class="lead">{esc(lead)}</p></header>
<main>{body}</main>
<footer><p><span id="clock" data-ts="{int(now * 1000)}" data-off="{off}">{esc(fmt_clock(now))}</span> (server time)</p>
<p>&copy; {time.localtime(now).tm_year} Anthony W. Ford, Jr. (Tony Ford). All rights reserved.</p>
<p>By Anthony W. Ford, Jr. (Tony Ford) &amp; AI Team</p></footer>
<script>{CLOCK_JS}</script></body></html>""".encode("utf-8")


def note(text: str, kind: str = "") -> str:
    return f'<p class="note {kind}">{esc(text)}</p>'


# ---------- the web handler ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "VisitorStats/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # quiet, and no addresses on the console
        pass

    def client_ip(self) -> str:
        ip = self.client_address[0]
        if settings()["trust_proxy"].strip().lower() == "on":
            fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            try:
                ipaddress.ip_address(fwd)
                ip = fwd
            except ValueError:
                pass
        return ip

    def host(self) -> str:
        return (self.headers.get("Host") or "").lower()

    def origin_value(self) -> str:
        return (self.headers.get("Origin") or "").strip()

    def origin_ok(self) -> bool:
        origin = self.origin_value()
        if origin == "":
            return True
        if origin == "null":
            return False
        netloc = (urlparse(origin).netloc or "").lower()
        if not netloc:
            return False
        if netloc == self.host():
            return True
        for entry in settings()["allowed_origins"].split(","):
            if entry.strip() and entry.strip().rstrip("/").lower() == origin.lower():
                return True
        return False

    def cross_origin(self) -> bool:
        origin = self.origin_value()
        return bool(origin) and (urlparse(origin).netloc or "").lower() != self.host()

    def dnt_on(self) -> bool:
        if not s_on("honor_dnt"):
            return False
        return self.headers.get("DNT") == "1" or self.headers.get("Sec-GPC") == "1"

    def send(self, status: int, body: bytes, ctype: str, extra: list | None = None, html_page: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if html_page:
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'self'")
        for key, val in extra or []:
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, payload: dict, extra: list | None = None) -> None:
        headers = list(extra or [])
        if self.cross_origin() and self.origin_ok():
            headers += [("Access-Control-Allow-Origin", self.origin_value()), ("Vary", "Origin")]
        self.send(status, json.dumps(payload).encode(), "application/json", headers)

    def redirect(self, location: str, extra: list | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for key, val in extra or []:
            self.send_header(key, val)
        self.end_headers()

    def read_form(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def admin_session(self) -> str:
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        token = jar["vs_admin"].value if "vs_admin" in jar else ""
        return token if token and _admin_sessions.get(token, 0) > time.time() else ""

    # --- recording ---
    def record_event(self, src: dict, conn: sqlite3.Connection) -> tuple[bool, str]:
        """Returns (recorded, new_cookie_value). The real address is never stored."""
        ip = self.client_ip()
        ipm = mask_ip(ip)
        ua = (self.headers.get("User-Agent") or "")[:400]
        bn = bot_name(ua)
        if src.get("wd"):
            bn = bn or "webdriver"
        is_bot = bn != ""
        if is_bot and not s_on("record_bots"):
            return False, ""
        kind = "p" if src.get("k") == "p" else "h"
        new_cookie = ""
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        cookie_val = jar["vs_v"].value if "vs_v" in jar else ""
        if s_on("use_cookie") and not self.cross_origin():
            if not re.fullmatch(r"[a-f0-9]{32}", cookie_val):
                cookie_val = new_cookie = secrets.token_hex(16)
            vid = tag("c|" + cookie_val, 16)
        else:
            vid = tag(f"d|{ipm}|{ua}|{dt.date.today().isoformat()}", 16)
        if not throttle_ok(vid):
            return False, new_cookie
        db_file = DATA / "stats.db"
        if db_file.exists() and db_file.stat().st_size > s_int("max_log_mb", 1, 2000) * 1048576:
            return False, new_cookie
        sid = src.get("sid", "")
        if not re.fullmatch(r"[a-f0-9]{8,32}", sid):
            sid = new_session_id(vid)
        row = {"t": int(time.time()), "k": kind, "v": vid, "s": sid, "bot": 1 if is_bot else 0,
               "p": "", "r": "", "b": "", "o": "", "d": "", "w": 0, "x": 0, "l": "", "z": "", "c": "", "bn": ""}
        if kind == "h":
            path = re.sub(r"[?#].*$", "", src.get("p", "/") or "/")
            path = re.sub(r"[^\x20-\x7E]", "", path)
            row["p"] = (path or "/")[:160]
            ref = (src.get("ref", "") or "").strip().lower()
            ref = ref if re.fullmatch(r"[a-z0-9.\-:]{1,100}", ref) else ""
            row["r"] = "" if ref == self.host() else ref
            row["b"], row["o"], row["d"] = parse_ua(ua)
            if is_bot:
                row["d"] = "Bot"
            for key in ("w", "x"):
                try:
                    num = int(src.get(key, "0"))
                except ValueError:
                    num = 0
                row[key] = num if 0 < num < 20000 else 0
            cl = clean_lang(src.get("l", ""))
            hl = clean_lang(self.headers.get("Accept-Language", ""))
            lang = cl if cl[0] else hl
            row["l"] = lang[0] + ("-" + lang[1] if lang[1] else "")
            zone = src.get("z", "")
            row["z"] = zone if re.fullmatch(r"[A-Za-z0-9_/+\-]{1,40}", zone) else ""
            country = geo_country(ip) or cl[1] or hl[1]
            row["c"] = country or "??"
            if is_bot:
                row["bn"] = bn[:24]
        conn.execute("INSERT INTO hits VALUES (:t,:k,:v,:s,:bot,:p,:r,:b,:o,:d,:w,:x,:l,:z,:c,:bn)", row)
        if kind == "h" and not is_bot:
            bump_total(conn)
        conn.commit()
        return True, new_cookie

    # --- GET ---
    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if url.path != "/":
            self.send(404, b"Not found", "text/plain; charset=UTF-8")
            return
        if "js" in query:
            self.send(200, BADGE_JS.encode(), "application/javascript; charset=UTF-8", [("Cache-Control", "no-cache")])
            return
        conn = db()
        try:
            if "count" in query:
                total = read_total(conn) if s_on("show_total") else None
                self.send_json(200, {"total": total})
            elif "px" in query:
                if not self.dnt_on():
                    src = {"k": "h", "p": query.get("p", ["/"])[0], "ref": query.get("ref", [""])[0]}
                    _ok, cookie = self.record_event(src, conn)
                    maybe_cleanup(conn)
                    extra = [("Set-Cookie", f"vs_v={cookie}; Max-Age=15552000; Path=/; HttpOnly; SameSite=Lax")] if cookie else []
                else:
                    extra = []
                self.send(200, PIXEL, "image/gif", extra)
            elif "panel" in query:
                self.show_panel(conn, [], "erased" in query)
            else:
                self.show_demo(conn)
        finally:
            conn.close()

    def show_demo(self, conn: sqlite3.Connection) -> None:
        body = """<section class="card"><h2>The badge</h2>
<p>The counter badge shows the total number of visits. It is added to a page by one line:</p>
<pre>&lt;script src="http://YOUR-ADDRESS/?js=1" defer&gt;&lt;/script&gt;</pre>
<p class="meta">Replace YOUR-ADDRESS with the address you use to reach this program. If your pages are on a different website than this program, add that website to allowed_origins in data/settings.txt. If a visitor has Do Not Track turned on, nothing about them is recorded. If scripts are turned off, you can use a tiny picture instead: <code>&lt;img src="http://YOUR-ADDRESS/?px=1&amp;p=/page" width="1" height="1" alt=""&gt;</code></p>
<p><script src="/?js=1" defer></script></p></section>
<section class="card"><h2>What is stored</h2><ul>
<li>The page visited, the site you came from (name only), browser, system, device kind, screen size, language, and time zone.</li>
<li>A random code in a cookie, so repeat visits can be told apart. It holds no name or email. You may switch the cookie off in settings.</li>
<li>Your internet address is masked (the last part is zeroed) and never saved. Old records are deleted automatically.</li>
<li>Nothing is ever sent to another website.</li></ul>
<p><a href="/?panel=1">Owner sign in</a></p></section>"""
        self.send(200, page(body, False, ""), "text/html; charset=UTF-8", html_page=True)

    def show_panel(self, conn: sqlite3.Connection, errors: list, erased: bool = False) -> None:
        boot = admin_bootstrap()
        record = admin_record()
        session = self.admin_session()
        out = [note(boot, "err")] if boot else []
        if erased:
            out.append(note("All saved visit records were erased.", "good"))
        err_html = "".join(note(e, "err") for e in errors)
        if record is None:
            out.append("""<section class="card"><h2>Set an owner password</h2><ol>
<li>Open the data folder next to this program.</li>
<li>Make a text file named <strong>admin-password.txt</strong> with your password as the only text (at least 8 characters).</li>
<li>Reload this page. The program turns the password into a hash and removes the plain text file.</li></ol></section>""")
        elif not session:
            out.append(f"""<section class="card"><h2>Owner sign in</h2>{err_html}
<form method="post" action="/?panel=1"><input type="hidden" name="action" value="login">
<input type="hidden" name="csrf" value="{esc(login_token())}">
<label for="password">Password</label><input type="password" id="password" name="password" autocomplete="current-password" required>
<p><button type="submit">Sign in</button></p></form></section>""")
        else:
            csrf = sign("admin-csrf", session)
            rows = conn.execute("SELECT t,k,v,s,bot,p,r,b,o,d,w,x,l,z,c,bn FROM hits ORDER BY t").fetchall()
            S = compute_stats(rows)
            now = time.time()
            hl = [hour_label(now - i * 3600) for i in range(23, -1, -1)]
            dl = [f"{d.strftime('%b')} {d.day}" for d in S["days"].keys()]
            n = lambda v: f"{v:,}"
            out.append(err_html)
            out.append(f"""<div class="grid">
<div class="stat"><b>{n(read_total(conn))}</b>All-time visits (people)</div>
<div class="stat"><b>{n(S['views'])}</b>Page views kept</div>
<div class="stat"><b>{n(S['visitors'])}</b>Unique visitors</div>
<div class="stat"><b>{n(S['sessions'])}</b>Visits (sessions)</div>
<div class="stat"><b>{esc(fmt_duration(S['avg_duration']))}</b>Average time on site</div>
<div class="stat"><b>{n(S['bot_views'])}</b>Robot visits</div></div>
<div class="grid">
<div class="stat"><b>{n(S['v_today'])} / {n(len(S['u_today']))}</b>Today: views / unique</div>
<div class="stat"><b>{n(S['v_week'])} / {n(len(S['u_week']))}</b>Last 7 days</div>
<div class="stat"><b>{n(S['v_month'])} / {n(len(S['u_month']))}</b>Last 30 days</div>
<div class="stat"><b>{n(S['new'])} / {n(S['returning'])}</b>New / returning</div></div>
<section class="card"><h3>Last 24 hours (page views per hour, server time)</h3>{svg_bars(S['hour24'], hl, 3)}</section>
<section class="card"><h3>Last 30 days (page views per day)</h3>{svg_bars(list(S['days'].values()), dl, 5)}</section>
<div class="cols">""")
            out.append(top_table("Top pages", S["pages"]))
            out.append(top_table("Entry pages (first page of a visit)", S["entries"]))
            out.append(top_table("Where visitors came from", S["refs"]))
            out.append(top_table("Browsers", S["browsers"]))
            out.append(top_table("Operating systems", S["systems"]))
            out.append(top_table("Device types", S["devices"]))
            out.append(top_table("Screen widths", S["widths"]))
            out.append(top_table("Common screen sizes", S["screens"]))
            out.append(top_table("Languages", S["langs"]))
            out.append(top_table("Time zones", S["zones"]))
            out.append(top_table("Approximate country (from language or an optional offline list)", S["countries"]))
            out.append(top_table("Time on site per visit", S["dur_buckets"], 4))
            out.append(top_table("Robots seen", S["bots"]))
            out.append(f"""</div><section class="card"><h3>Settings in effect</h3>
<p class="meta">Keep records {s_int('retention_days', 1, 3650)} days. Do Not Track {'is honored' if s_on('honor_dnt') else 'is not honored'}. Cookie {'is on' if s_on('use_cookie') else 'is off (a daily masked fingerprint is used instead)'}. Change these in data/settings.txt.</p>
<form method="post" action="/?panel=1" onsubmit="return confirm('Erase every saved visit record?');"><input type="hidden" name="action" value="erase">
<input type="hidden" name="csrf" value="{esc(csrf)}"><label><input type="checkbox" name="sure" value="1"> Yes, erase all saved records</label>
<p><button type="submit" class="ghost">Erase all records</button></p></form>
<form method="post" action="/?panel=1"><input type="hidden" name="action" value="logout"><input type="hidden" name="csrf" value="{esc(csrf)}">
<button type="submit" class="ghost">Sign out</button></form></section>""")
        self.send(200, page("".join(out), True, ""), "text/html; charset=UTF-8", html_page=True)

    # --- POST ---
    def do_POST(self):
        url = urlparse(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if url.path != "/":
            self.send(404, b"Not found", "text/plain; charset=UTF-8")
            return
        if not self.origin_ok():
            self.send_json(403, {"recorded": False}) if "hit" in query else self.send(403, b"Not allowed", "text/plain; charset=UTF-8")
            return
        form = self.read_form()
        conn = db()
        try:
            if "hit" in query:
                recorded, cookie = False, ""
                if not self.dnt_on():
                    recorded, cookie = self.record_event(form, conn)
                    maybe_cleanup(conn)
                extra = [("Set-Cookie", f"vs_v={cookie}; Max-Age=15552000; Path=/; HttpOnly; SameSite=Lax")] if cookie else []
                self.send_json(200, {"recorded": recorded, "total": read_total(conn) if s_on("show_total") else None}, extra)
            elif "panel" in query:
                self.panel_action(conn, form)
            else:
                self.send(404, b"Not found", "text/plain; charset=UTF-8")
        finally:
            conn.close()

    def panel_action(self, conn: sqlite3.Connection, form: dict) -> None:
        action = form.get("action", "")
        session = self.admin_session()
        tagged = tag("login|" + mask_ip(self.client_ip()), 20)
        if action == "login":
            now = int(time.time())
            conn.execute("DELETE FROM logins WHERE t < ?", (now - 900,))
            fails = conn.execute("SELECT COUNT(*) FROM logins WHERE tag = ?", (tagged,)).fetchone()[0]
            record = admin_record()
            if not login_token_ok(form.get("csrf", "")):
                errors = ["The form expired. Please try again."]
            elif record is None:
                errors = ["No admin password is set yet."]
            elif fails >= 5:
                errors = ["Too many tries. Please wait 15 minutes."]
            elif form.get("password") and check_password(form["password"], record):
                token = secrets.token_urlsafe(32)
                _admin_sessions[token] = time.time() + 3600
                conn.commit()
                self.redirect("/?panel=1", [("Set-Cookie", f"vs_admin={token}; Max-Age=3600; Path=/; HttpOnly; SameSite=Strict")])
                return
            else:
                conn.execute("INSERT INTO logins VALUES (?, ?)", (tagged, now))
                errors = ["That password was not right."]
            conn.commit()
            self.show_panel(conn, errors)
        elif action == "logout":
            if session and hmac.compare_digest(form.get("csrf", ""), sign("admin-csrf", session)):
                _admin_sessions.pop(session, None)
            self.redirect("/?panel=1", [("Set-Cookie", "vs_admin=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict")])
        elif action == "erase":
            if session and hmac.compare_digest(form.get("csrf", ""), sign("admin-csrf", session)) and form.get("sure"):
                conn.execute("DELETE FROM hits")
                conn.execute("DELETE FROM meta WHERE key = 'total'")
                conn.commit()
                with _lock:
                    _throttle.clear()
                self.redirect("/?panel=1&erased=1")
                return
            self.show_panel(conn, ["Tick the box to confirm before erasing."] if session else ["Not allowed."])
        else:
            self.redirect("/?panel=1")


def main() -> None:
    global DATA
    parser = argparse.ArgumentParser(description=APP_TITLE)
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1, this computer only)")
    parser.add_argument("--port", type=int, default=8090, help="port to listen on (default 8090)")
    parser.add_argument("--data", default=None, help="folder for saved files (default: a folder named data next to this program)")
    args = parser.parse_args()
    if args.data:
        DATA = Path(args.data).resolve()
    ensure_data()
    conn = db()
    maybe_cleanup(conn)
    conn.close()
    admin_bootstrap()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"{APP_TITLE} is running. Open http://{args.host}:{args.port}/ in a browser. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
