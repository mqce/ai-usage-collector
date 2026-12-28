#!/usr/bin/env python3
"""AI usage collector for Windows.

Collects Cursor usage (Cursor Models / Other Models / On-Demand / Grok Bot)
and Typeless weekly word usage, and appends a snapshot to
C:/ProgramData/ai-usage/snapshots.jsonl for Muse to pull over SSH.

Usage:
  python collect.py              collect + append a snapshot
  python collect.py --dry-run    print the snapshot, do not write anything
  python collect.py --probe-typeless-cdp [--launch]
      read weekly word usage via Typeless's own DevTools port (CDP).
      Typeless must be running with --remote-debugging-port=9333;
      --launch starts it that way if it is not running yet.
  python collect.py --debug-cursor   print safe Cursor diagnostics
  python collect.py --self-test  run the built-in tests (no network)

Cursor token: read locally from Cursor's own state.vscdb. It is sent only
to cursor.com / api2.cursor.sh and never leaves this PC otherwise.
"""
import base64
import json
import os
import re
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

JST = timezone(timedelta(hours=9))

HERE = os.path.dirname(os.path.abspath(__file__))
EXPORT_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ai-usage")
SNAPSHOTS_PATH = os.path.join(EXPORT_DIR, "snapshots.jsonl")
SNAPSHOT_RETENTION = timedelta(days=7)


def now_iso():
    return datetime.now(JST).isoformat(timespec="seconds")


def ssl_context():
    """Task Scheduler does not inherit conda's SSL_CERT_FILE, so load a
    CA bundle explicitly when one is available."""
    candidates = []
    try:
        import certifi
        candidates.append(certifi.where())
    except ImportError:
        pass
    candidates.append(os.path.join(sys.prefix, "Library", "ssl", "cacert.pem"))
    for cafile in candidates:
        if os.path.isfile(cafile):
            return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


SSL_CONTEXT = ssl_context()


def http_json(method, url, headers=None, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if data:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CONTEXT) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ---------------------------------------------------------------- Cursor ---

def cursor_db_path():
    appdata = os.environ.get("APPDATA")
    if not appdata:
        raise RuntimeError("APPDATA is not set")
    return os.path.join(appdata, "Cursor", "User", "globalStorage", "state.vscdb")


def db_get(key):
    db = cursor_db_path()
    if not os.path.exists(db):
        raise RuntimeError(f"Cursor state DB not found: {db}")
    uri = Path(db).as_uri()
    try:
        con = sqlite3.connect(f"{uri}?mode=ro", uri=True, timeout=10)
        try:
            row = con.execute("SELECT value FROM ItemTable WHERE key=?", (key,)).fetchone()
        finally:
            con.close()
    except sqlite3.OperationalError:
        con = sqlite3.connect(f"{uri}?immutable=1", uri=True)
        try:
            row = con.execute("SELECT value FROM ItemTable WHERE key=?", (key,)).fetchone()
        finally:
            con.close()
    if not row:
        return None
    value = row[0]
    if isinstance(value, bytes):
        # BLOB rows have been seen as BOM-less UTF-16LE
        if b"\x00" in value[:20]:
            return value.decode("utf-16le", errors="replace")
        return value.decode("utf-8", errors="replace")
    return value


SEALED_PREFIX = "cursor-safe-storage:v1:"


def dpapi_unprotect(data):
    """Windows DPAPI decrypt via ctypes (stdlib only)."""
    import ctypes
    import ctypes.wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise RuntimeError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def unseal_cursor_token(sealed):
    """Decrypt a cursor-safe-storage:v1: token (Electron safeStorage).

    Needs the `cryptography` package for AES-GCM:
        pip install cryptography
    The key comes from Cursor's Local State, DPAPI-unprotected locally.
    """
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise RuntimeError(
            "Token is sealed (safeStorage). Install the one dependency and retry: "
            "pip install cryptography -- or use the manual cookie fallback "
            "(see README)."
        )
    appdata = os.environ.get("APPDATA")
    with open(os.path.join(appdata, "Cursor", "Local State"), encoding="utf-8") as f:
        local_state = json.load(f)
    enc_key = base64.b64decode(local_state["os_crypt"]["encrypted_key"])
    if enc_key[:5] != b"DPAPI":
        raise RuntimeError("Local State key is not DPAPI-wrapped")
    aes_key = dpapi_unprotect(enc_key[5:])
    raw = base64.b64decode(sealed[len(SEALED_PREFIX):])
    if raw[:3] not in (b"v10", b"v11"):
        raise RuntimeError(f"Unknown sealed token version: {raw[:3]!r}")
    nonce, ciphertext = raw[3:15], raw[15:]
    return AESGCM(aes_key).decrypt(nonce, ciphertext, None).decode("utf-8")


def read_cursor_token():
    """Return (token, user_id_hint). Tries, in order:
    1. state.vscdb cursorAuth/accessToken (plaintext JWT or sealed)
    2. ~/.cursor/auth.json from the cursor-agent CLI (plaintext JWT)
    """
    raw = db_get("cursorAuth/accessToken")
    user_hint = db_get("cursorAuth/stripeMembershipAuthId") or db_get("cursorAuth/userId")
    if raw:
        if raw.startswith(SEALED_PREFIX):
            return unseal_cursor_token(raw), user_hint
        if raw.count(".") == 2:
            return raw, user_hint
        print(f"WARN: accessToken has an unknown format (len={len(raw)}); "
              "trying the CLI auth file")
    cli_auth = os.path.join(os.path.expanduser("~"), ".cursor", "auth.json")
    if os.path.exists(cli_auth):
        with open(cli_auth, encoding="utf-8") as f:
            data = json.load(f)
        token = data.get("accessToken") or data.get("access_token")
        if token and token.count(".") == 2:
            return token, user_hint
    raise RuntimeError(
        "No usable Cursor token found. Options: pip install cryptography "
        "(for the sealed editor token), sign in with the cursor-agent CLI, "
        "or use the manual cookie fallback (cursor-cookie.txt, see README)."
    )


def read_manual_cookie():
    path = os.path.join(HERE, "cursor-cookie.txt")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        value = f.read().strip()
    if value.startswith("WorkosCursorSessionToken="):
        value = value.split("=", 1)[1]
    return value or None


def jwt_sub(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise RuntimeError(
            f"accessToken is not a 3-part JWT (parts={len(parts)}, len={len(token)}). "
            "Newer Cursor versions may store a different token format."
        )
    payload = parts[1]
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))
    if "sub" not in claims:
        raise RuntimeError(f"JWT has no sub claim (claims: {sorted(claims.keys())})")
    return claims["sub"]


BROWSER_HEADERS = {
    "Accept": "application/json",
    "Origin": "https://cursor.com",
    "Referer": "https://cursor.com/dashboard",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/126.0 Safari/537.36",
}


def fetch_usage_summary_with_cookie(cookie_value):
    return http_json(
        "GET",
        "https://www.cursor.com/api/usage-summary",
        headers={**BROWSER_HEADERS,
                 "Cookie": f"WorkosCursorSessionToken={cookie_value}"},
    )


def fetch_usage_summary(token, user_hint=None):
    """Cookie user id is the JWT sub tail after the last '|'.
    The '::' separator is percent-encoded, as the dashboard sends it."""
    try:
        user_id = jwt_sub(token).rsplit("|", 1)[-1]
    except Exception:
        user_id = None
    candidates = []
    if user_id:
        candidates.append(f"{user_id}%3A%3A{token}")
        candidates.append(f"{user_id}::{token}")
    if user_hint:
        candidates.append(f"{user_hint}%3A%3A{token}")
    candidates.append(token)
    last_err = None
    for cookie in candidates:
        try:
            return fetch_usage_summary_with_cookie(cookie)
        except Exception as e:
            last_err = e
    raise RuntimeError(f"usage-summary failed for all cookie forms: {last_err}")


def debug_cursor():
    """Print safe diagnostics (never the token itself)."""
    raw = None
    try:
        raw = db_get("cursorAuth/accessToken")
    except Exception as e:
        print(f"db read FAILED: {e}")
    if raw is not None:
        print(f"accessToken row: len={len(raw)}, "
              f"sealed={raw.startswith(SEALED_PREFIX)}, "
              f"dot_parts={len(raw.split('.'))}, "
              f"starts_with_eyJ={raw.startswith('eyJ')}")
    print(f"userId hint present: {bool(db_get('cursorAuth/stripeMembershipAuthId') or db_get('cursorAuth/userId'))}")
    cli_auth = os.path.join(os.path.expanduser("~"), ".cursor", "auth.json")
    print(f"CLI auth.json exists: {os.path.exists(cli_auth)}")
    print(f"manual cookie file exists: {read_manual_cookie() is not None}")
    try:
        summary, via = collect_usage_summary()
        print(f"usage-summary OK via {via}: keys={sorted(summary.keys())}")
        print(json.dumps(parse_usage_summary(summary, now_iso()),
                         ensure_ascii=False, indent=2))
    except Exception as e:
        print(f"usage-summary FAILED: {type(e).__name__}: {e}")


def collect_usage_summary():
    """Return (summary_json, via_description). Manual cookie wins."""
    manual = read_manual_cookie()
    if manual:
        return fetch_usage_summary_with_cookie(manual), "manual cookie"
    token, hint = read_cursor_token()
    return fetch_usage_summary(token, hint), "editor/cli token"


def parse_usage_summary(data, fetched_at):
    """Map /api/usage-summary to our metric list.

    autoPercentUsed / apiPercentUsed are already percentages (5.219 = 5.219%).
    Money fields are cents. Verified against documented samples 2026-12-04.
    """
    plan = (data.get("individualUsage") or {}).get("plan") or {}
    on_demand = (data.get("individualUsage") or {}).get("onDemand") or {}
    start = data.get("billingCycleStart")
    end = data.get("billingCycleEnd")
    metrics = []
    if plan.get("autoPercentUsed") is not None:
        metrics.append({
            "id": "cursor_models", "label": "Cursor Models",
            "percent_used": round(float(plan["autoPercentUsed"]), 1),
            "period_start": start, "period_end": end,
            "fetched_at": fetched_at, "source": "cursor usage-summary",
        })
    if plan.get("apiPercentUsed") is not None:
        metrics.append({
            "id": "other_models", "label": "Other Models",
            "percent_used": round(float(plan["apiPercentUsed"]), 1),
            "period_start": start, "period_end": end,
            "fetched_at": fetched_at, "source": "cursor usage-summary",
        })
    if on_demand.get("used") is not None and on_demand.get("limit"):
        metrics.append({
            "id": "on_demand", "label": "On-Demand",
            "used_usd": round(on_demand["used"] / 100.0, 2),
            "limit_usd": round(on_demand["limit"] / 100.0, 2),
            "period_start": start, "period_end": end,
            "fetched_at": fetched_at, "source": "cursor usage-summary",
        })
    return metrics


def fetch_grok_bot(token):
    """EXPERIMENTAL: Grok Bot weekly usage via Cursor's Connect RPC.

    Field names follow community documentation of GetSandUsageStatus and may
    change without notice. Any failure is reported in the provider status.
    """
    req = urllib.request.Request(
        "https://api2.cursor.sh/aiserver.v1.DashboardService/GetSandUsageStatus",
        data=b"{}",
        method="POST",
    )
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    req.add_header("Connect-Protocol-Version", "1")
    with urllib.request.urlopen(req, timeout=30, context=SSL_CONTEXT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_grok_bot(data, fetched_at):
    pct = data.get("usagePercent")
    if pct is None:
        return None
    metric = {
        "id": "grok_bot_weekly", "label": "Grok Bot（週間）",
        "percent_used": round(float(pct), 1),
        "period_start": data.get("currentPeriodStart"), "period_end": None,
        "fetched_at": fetched_at, "source": "cursor GetSandUsageStatus",
    }
    # Reset timestamps have appeared under several names; take what exists.
    for key in ("nextResetTimestampUtc", "resetTimestampUtc", "nextResetAt"):
        if data.get(key):
            metric["period_end"] = data[key]
            break
    # Grok Bot is a weekly pool: if only the reset is known, the period
    # started exactly 7 days before it.
    if metric["period_end"] and not metric["period_start"]:
        try:
            end = datetime.fromisoformat(metric["period_end"].replace("Z", "+00:00"))
            start = end - timedelta(days=7)
            metric["period_start"] = start.astimezone(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z")
        except ValueError:
            pass
    return metric


def collect_cursor():
    fetched_at = now_iso()
    summary, via = collect_usage_summary()
    print(f"Cursor auth via: {via}")
    metrics = parse_usage_summary(summary, fetched_at)
    if not metrics:
        raise RuntimeError("usage-summary had no known metrics")
    status = "ok"
    try:
        token, _hint = read_cursor_token()
        grok = parse_grok_bot(fetch_grok_bot(token), fetched_at)
        if grok:
            metrics.append(grok)
        else:
            status = "partial: Grok Bot response had no usagePercent"
    except Exception as e:  # experimental endpoint: never fail the whole run
        status = f"partial: Grok Bot fetch failed ({describe_error(e)})"
    return {"id": "cursor", "label": "Cursor", "status": status, "metrics": metrics}


# --------------------------------------------------------------- Typeless ---
# Typeless weekly quota lives only on the server, and /user/usage_stats
# rejects non-official clients. The working route, documented by the macOS
# project fufu1209/Typeless (docs/CDP-QUOTA.md), is to launch Typeless with
# --remote-debugging-port and, over CDP, ask its own renderer-side API
# client to make the call. Only usage numbers are read; no token leaves
# the renderer.

TYPELESS_CDP_PORT = 9333
TYPELESS_CDP_FLAG = f"--remote-debugging-port={TYPELESS_CDP_PORT}"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
TYPELESS_RUN_VALUE = "Typeless.exe"

TYPELESS_CDP_JS = r"""
(async () => {
  const fromPreload = [...document.querySelectorAll('link[rel=modulepreload]')]
    .map(l => l.href);
  const fromScripts = [...document.querySelectorAll('script[src]')]
    .map(s => s.src);
  const fromPerf = performance.getEntriesByType('resource')
    .map(e => e.name).filter(n => n.split('?')[0].endsWith('.js'));
  const urls = [...new Set([...fromPreload, ...fromScripts, ...fromPerf])]
    .filter(u => u.startsWith('file://'));
  let client = null, chunk = null;
  for (const u of urls) {
    try {
      const m = await import(u);
      for (const k of Object.keys(m)) {
        const c = m[k];
        if (c && typeof c.post === 'function' &&
            typeof c.buildUrl === 'function') {
          client = c; chunk = u.split('/').pop() + ':' + k; break;
        }
      }
    } catch (e) {}
    if (client) break;
  }
  if (!client)
    return JSON.stringify({ok: false, error: 'no-client', tried: urls.length});
  try {
    const r = await client.post('/user/usage_stats', {params: {}});
    const body = r && r.data;
    const vt = (body && body.data && body.data.voice_transcription) ||
               (body && body.voice_transcription) ||
               (r && r.voice_transcription);
    if (!vt)
      return JSON.stringify({ok: false, error: 'no-quota', chunk,
        keys: body ? Object.keys(body) : null});
    return JSON.stringify({ok: true, chunk,
      week_word_usage_value: vt.week_word_usage_value,
      week_word_usage_limit: vt.week_word_usage_limit,
      total_words: vt.total_words});
  } catch (e) {
    return JSON.stringify({ok: false, error: 'post-failed', chunk,
      message: String((e && e.message) || e).slice(0, 200)});
  }
})()
"""


def with_cdp_flag(command):
    if "--remote-debugging-port" in command:
        return command
    return f"{command.rstrip()} {TYPELESS_CDP_FLAG}"


def ensure_typeless_autostart():
    """Add the CDP flag to Typeless's existing autostart entry.
    Returns True when the entry was changed. Never creates a new entry."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                        winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
        try:
            command, kind = winreg.QueryValueEx(key, TYPELESS_RUN_VALUE)
        except FileNotFoundError:
            return False
        updated = with_cdp_flag(command)
        if updated == command:
            return False
        winreg.SetValueEx(key, TYPELESS_RUN_VALUE, 0, kind, updated)
        return True


def typeless_autostart_enabled():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.QueryValueEx(key, TYPELESS_RUN_VALUE)
    except OSError:
        return False
    approved = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, approved) as key:
            state, _ = winreg.QueryValueEx(key, TYPELESS_RUN_VALUE)
        return not (state and state[0] & 1)
    except OSError:
        return True


class CdpTimeout(RuntimeError):
    pass


TYPELESS_RETRY_DELAY = 10


def cdp_browser_url(port=TYPELESS_CDP_PORT):
    """Return the browser WebSocket URL, or None when the port is closed.
    /json/list can hang when Typeless starts silently, so /json/version is used."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/json/version", timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))["webSocketDebuggerUrl"]
    except urllib.error.URLError as e:
        if isinstance(e.reason, ConnectionRefusedError):
            return None
        if isinstance(e.reason, TimeoutError):
            raise CdpTimeout(f"CDP port {port} timed out") from e
        raise RuntimeError(f"CDP port {port} did not respond ({e.reason})") from e
    except TimeoutError as e:
        raise CdpTimeout(f"CDP port {port} timed out") from e


def session_age_seconds():
    """Seconds since the desktop shell of this session started."""
    import ctypes
    import ctypes.wintypes as wt
    user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
    user32.GetShellWindow.restype = wt.HWND
    kernel32.OpenProcess.restype = wt.HANDLE
    hwnd = user32.GetShellWindow()
    if not hwnd:
        return 0.0
    pid = wt.DWORD()
    user32.GetWindowThreadProcessId(wt.HWND(hwnd), ctypes.byref(pid))
    handle = kernel32.OpenProcess(0x1000, False, pid.value)
    if not handle:
        return float("inf")
    try:
        times = [ctypes.c_uint64() for _ in range(4)]
        if not kernel32.GetProcessTimes(wt.HANDLE(handle), *[ctypes.byref(t) for t in times]):
            return float("inf")
        created = times[0].value / 1e7 - 11644473600
        return max(0.0, time.time() - created)
    finally:
        kernel32.CloseHandle(wt.HANDLE(handle))


def wait_for_typeless_startup(timeout=120, logon_window=600):
    """The logon task can run before Typeless autostarts."""
    if session_age_seconds() > logon_window or not typeless_autostart_enabled():
        return False
    deadline = time.monotonic() + timeout
    waited = False
    while time.monotonic() < deadline:
        try:
            url = cdp_browser_url()
            if url:
                with CdpSession(url) as cdp:
                    if typeless_pages(cdp):
                        break
        except (OSError, RuntimeError, KeyError, ValueError):
            break
        waited = True
        time.sleep(5)
    if waited:
        time.sleep(10)
    return waited


def typeless_running():
    try:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq Typeless.exe", "/NH"],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
        return "Typeless.exe" in out
    except Exception:
        return False


def typeless_exe():
    candidates = []
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("ProgramFiles")):
        if base:
            candidates.append(os.path.join(base, "Programs", "Typeless",
                                           "Typeless.exe"))
            candidates.append(os.path.join(base, "Typeless", "Typeless.exe"))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def ws_connect(url, timeout=10):
    """Minimal RFC 6455 client: enough for one CDP request/response."""
    parts = urllib.parse.urlparse(url)
    if parts.hostname not in ("127.0.0.1", "localhost"):
        raise RuntimeError("CDP WebSocket is not on localhost")
    sock = socket.create_connection((parts.hostname, parts.port or 80),
                                    timeout=timeout)
    key = base64.b64encode(os.urandom(16)).decode()
    path = parts.path + ("?" + parts.query if parts.query else "")
    sock.sendall((
        f"GET {path} HTTP/1.1\r\nHost: {parts.hostname}:{parts.port}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("WebSocket handshake: connection closed")
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    if b" 101" not in head.split(b"\r\n", 1)[0]:
        raise RuntimeError("WebSocket handshake failed: " +
                           head.split(b"\r\n", 1)[0].decode("utf-8", "replace"))
    return sock, rest


def ws_send_text(sock, text):
    payload = text.encode("utf-8")
    mask = os.urandom(4)
    header = bytearray([0x81])
    if len(payload) < 126:
        header.append(0x80 | len(payload))
    elif len(payload) < 65536:
        header.append(0x80 | 126)
        header += struct.pack(">H", len(payload))
    else:
        header.append(0x80 | 127)
        header += struct.pack(">Q", len(payload))
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + mask + masked)


def ws_fill(sock, buf, size):
    while len(buf) < size:
        chunk = sock.recv(65536)
        if not chunk:
            raise RuntimeError("WebSocket closed by peer")
        buf += chunk
    return buf


def ws_recv_message(sock, buf):
    """Read one complete message; returns (text, leftover_buffer)."""
    fragments = []
    while True:
        buf = ws_fill(sock, buf, 2)
        fin, opcode = buf[0] & 0x80, buf[0] & 0x0F
        masked, length = buf[1] & 0x80, buf[1] & 0x7F
        pos = 2
        if length == 126:
            buf = ws_fill(sock, buf, pos + 2)
            length = struct.unpack(">H", buf[pos:pos + 2])[0]
            pos += 2
        elif length == 127:
            buf = ws_fill(sock, buf, pos + 8)
            length = struct.unpack(">Q", buf[pos:pos + 8])[0]
            pos += 8
        mask = None
        if masked:
            buf = ws_fill(sock, buf, pos + 4)
            mask = buf[pos:pos + 4]
            pos += 4
        buf = ws_fill(sock, buf, pos + length)
        payload = buf[pos:pos + length]
        buf = buf[pos + length:]
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        if opcode == 0x9:  # ping -> pong
            sock.sendall(bytes([0x8A, 0x80]) + os.urandom(4))
            continue
        if opcode == 0x8:
            raise RuntimeError("WebSocket close frame received")
        fragments.append(payload)
        if fin:
            return b"".join(fragments).decode("utf-8"), buf


class CdpSession:
    def __init__(self, url):
        try:
            self.sock, self.buf = ws_connect(url)
        except TimeoutError as e:
            raise CdpTimeout("CDP WebSocket connection timed out") from e
        self.next_id = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        try:
            self.sock.settimeout(1)
            self.sock.sendall(bytes([0x88, 0x80]) + os.urandom(4))
        except OSError:
            pass
        self.sock.close()

    def call(self, method, params=None, session_id=None, timeout=10):
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params or {}}
        if session_id:
            message["sessionId"] = session_id
        ws_send_text(self.sock, json.dumps(message))
        self.sock.settimeout(timeout)
        deadline = time.monotonic() + timeout
        while True:
            if time.monotonic() > deadline:
                raise CdpTimeout(f"CDP {method} timed out")
            try:
                text, self.buf = ws_recv_message(self.sock, self.buf)
            except TimeoutError as e:
                raise CdpTimeout(f"CDP {method} timed out") from e
            reply = json.loads(text)
            if reply.get("id") == self.next_id:
                break
        if "error" in reply:
            raise RuntimeError(f"CDP {method} failed: {reply['error'].get('message')}")
        return reply.get("result", {})


def typeless_pages(cdp):
    def rank(t):
        url = t.get("url", "")
        return 0 if "floating-bar" in url else 1 if "hub" in url else 2
    infos = cdp.call("Target.getTargets").get("targetInfos", [])
    pages = [t for t in infos
             if t.get("type") == "page" and "/Typeless/" in t.get("url", "")]
    return sorted(pages, key=rank)


def cdp_evaluate(cdp, page, expression):
    session_id = cdp.call("Target.attachToTarget",
                          {"targetId": page["targetId"], "flatten": True})["sessionId"]
    try:
        result = cdp.call("Runtime.evaluate",
                          {"expression": expression, "awaitPromise": True,
                           "returnByValue": True, "timeout": 20000},
                          session_id=session_id, timeout=30)
    finally:
        try:
            cdp.call("Target.detachFromTarget", {"sessionId": session_id}, timeout=3)
        except (OSError, RuntimeError):
            pass
    if "exceptionDetails" in result:
        raise RuntimeError("JS exception: " +
                           json.dumps(result["exceptionDetails"])[:300])
    value = result.get("result", {}).get("value")
    if not isinstance(value, str):
        raise RuntimeError("Unexpected evaluate result: " + json.dumps(result)[:300])
    return json.loads(value)


def fetch_typeless_usage(browser_url, verbose=False):
    with CdpSession(browser_url) as cdp:
        return fetch_typeless_usage_in(cdp, verbose)


def fetch_typeless_usage_in(cdp, verbose):
    pages = typeless_pages(cdp)
    if not pages:
        raise RuntimeError("no Typeless renderer page on the CDP port")
    last_error = "unknown"
    for page in pages:
        if verbose:
            print(f"Trying page: {page.get('url', '')[:100]}")
        try:
            data = cdp_evaluate(cdp, page, TYPELESS_CDP_JS)
        except CdpTimeout:
            raise
        except Exception as e:
            last_error = describe_error(e)
            if verbose:
                print(f"  {last_error}")
            continue
        if verbose:
            print(f"  Probe result: {json.dumps(data)}")
        if data.get("ok"):
            return data
        last_error = data.get("error", "unknown")
        if data.get("message"):
            last_error += f": {data['message']}"
    raise RuntimeError(f"Typeless usage unavailable ({last_error})")


def probe_typeless_cdp(launch=False):
    try:
        browser_url = cdp_browser_url()
    except RuntimeError as e:
        print(e)
        return
    if browser_url is None:
        if typeless_running():
            print("Typeless is running, but nothing listens on port "
                  f"{TYPELESS_CDP_PORT}: it was started without the "
                  "debugging flag.")
            print("Quit Typeless completely (tray icon -> quit), then run:")
            print("  python collect.py --probe-typeless-cdp --launch")
            return
        if not launch:
            print("Typeless is not running. Run with --launch to start it "
                  "with the debugging port:")
            print("  python collect.py --probe-typeless-cdp --launch")
            return
        exe = typeless_exe()
        if not exe:
            print("Typeless.exe not found in the usual install locations.")
            return
        print(f"Launching {exe} with {TYPELESS_CDP_FLAG} ...")
        subprocess.Popen([exe, TYPELESS_CDP_FLAG], close_fds=True)
        for _ in range(30):
            time.sleep(0.5)
            browser_url = cdp_browser_url()
            if browser_url:
                with CdpSession(browser_url) as cdp:
                    if typeless_pages(cdp):
                        break
        if not browser_url:
            print("DevTools port never came up. Wait a few seconds and run "
                  "the probe again.")
            return

    try:
        data = fetch_typeless_usage(browser_url, verbose=True)
    except RuntimeError as e:
        print(e)
        return
    used = data["week_word_usage_value"]
    limit = data["week_word_usage_limit"]
    print(f"Typeless weekly words: {used} / {limit} "
          f"({used / limit * 100:.1f}% used, {limit - used} left)")


def typeless_provider(used, limit, source, fetched_at,
                      period_start=None, period_end=None):
    used, limit = float(used), float(limit)
    return {"id": "typeless", "label": "Typeless", "status": "ok", "metrics": [{
        "id": "weekly_words", "label": "週間単語数（無料枠）",
        "percent_used": round(used / limit * 100, 1) if limit else None,
        "used_words": used, "limit_words": limit,
        "period_start": period_start, "period_end": period_end,
        "fetched_at": fetched_at, "source": source,
    }]}


def read_typeless_manual():
    path = os.path.join(HERE, "typeless-manual.json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        m = json.load(f)
    return typeless_provider(m["used_words"], m["limit_words"],
                             "manual (typeless-manual.json)", now_iso(),
                             m.get("period_start"), m.get("period_end"))


def read_typeless_usage():
    browser_url = cdp_browser_url()
    if browser_url is None:
        if typeless_running():
            raise RuntimeError("Typeless is running without the CDP port")
        raise RuntimeError("Typeless is not running")
    return fetch_typeless_usage(browser_url)


def retry_once_on_timeout(func, delay=TYPELESS_RETRY_DELAY, on_retry=None):
    try:
        return func()
    except CdpTimeout as e:
        if on_retry:
            on_retry(f"Typeless: {e}; retrying in {delay}s")
        time.sleep(delay)
        return func()


def report_retry(msg):
    print(f"WARN: {msg}")
    if "--dry-run" not in sys.argv[1:]:
        log_line(msg)


def collect_typeless():
    try:
        data = retry_once_on_timeout(read_typeless_usage, on_retry=report_retry)
        return typeless_provider(data["week_word_usage_value"],
                                 data["week_word_usage_limit"],
                                 "typeless usage_stats (CDP)", now_iso())
    except Exception as e:
        manual = read_typeless_manual()
        if manual:
            manual["status"] = f"manual: {describe_error(e)}"
            return manual
        raise


# -------------------------------------------------------------- Snapshots ---

def describe_error(e):
    text = f"{type(e).__name__}: {e}"
    text = re.sub(r"[A-Za-z0-9_\-\.]{40,}", "<redacted>", text)
    return text[:200]


def read_snapshots(path):
    snapshots = []
    if not os.path.exists(path):
        return snapshots
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                snapshots.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return snapshots


def append_snapshot(path, snapshot, now=None):
    now = now or datetime.now(JST)
    cutoff = now - SNAPSHOT_RETENTION
    kept = []
    for old in read_snapshots(path):
        try:
            if datetime.fromisoformat(old["updated_at"]) >= cutoff:
                kept.append(old)
        except (KeyError, TypeError, ValueError):
            continue
    kept.append(snapshot)

    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".snapshots-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            for item in kept:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.5)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return len(kept)


def collect_all():
    providers = []
    for pid, label, collector in (("cursor", "Cursor", collect_cursor),
                                  ("typeless", "Typeless", collect_typeless)):
        try:
            provider = collector()
        except Exception as e:
            provider = {"id": pid, "label": label,
                        "status": f"error: {describe_error(e)}", "metrics": []}
        providers.append(provider)
    return {"schema": 1, "updated_at": now_iso(), "providers": providers}


# ------------------------------------------------------------------- main ---

def self_test():
    sample = {
        "billingCycleStart": "2026-07-25T13:40:53.000Z",
        "billingCycleEnd": "2026-08-25T13:40:53.000Z",
        "membershipType": "pro",
        "individualUsage": {
            "plan": {"enabled": True, "used": 31210, "limit": 40000,
                     "autoPercentUsed": 39.0, "apiPercentUsed": 73.0,
                     "totalPercentUsed": 56.0},
            "onDemand": {"enabled": True, "used": 1479, "limit": 4000},
        },
    }
    stamp = "2026-12-04T00:00:00+09:00"
    metrics = parse_usage_summary(sample, stamp)
    by_id = {m["id"]: m for m in metrics}
    assert by_id["cursor_models"]["percent_used"] == 39.0, by_id
    assert by_id["other_models"]["percent_used"] == 73.0, by_id
    assert by_id["on_demand"]["used_usd"] == 14.79, by_id
    assert by_id["on_demand"]["limit_usd"] == 40.0, by_id
    assert by_id["cursor_models"]["period_end"] == "2026-08-25T13:40:53.000Z"
    grok = parse_grok_bot({"usagePercent": 23.4,
                           "currentPeriodStart": "2030-01-01T00:00:00.000Z",
                           "nextResetTimestampUtc": "2030-01-08T00:00:00.000Z"}, stamp)
    assert grok["percent_used"] == 23.4
    assert grok["period_start"] == "2030-01-01T00:00:00.000Z"

    typeless = typeless_provider(500, 2000, "test", stamp)
    words = typeless["metrics"][0]
    assert words["id"] == "weekly_words" and words["percent_used"] == 25.0, words

    command = '"C:\\Typeless\\Typeless.exe" --system-startup-silent-launch'
    flagged = with_cdp_flag(command)
    assert flagged.endswith(TYPELESS_CDP_FLAG)
    assert with_cdp_flag(flagged) == flagged

    assert "<redacted>" in describe_error(RuntimeError("x" * 60))

    attempts = []

    def flaky():
        attempts.append(1)
        if len(attempts) == 1:
            raise CdpTimeout("test timeout")
        return "ok"

    assert retry_once_on_timeout(flaky, delay=0) == "ok" and len(attempts) == 2

    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "snapshots.jsonl")
        now = datetime(2026, 12, 28, 12, tzinfo=JST)
        for days in (8, 1, 0):
            when = now - timedelta(days=days)
            append_snapshot(path, {"schema": 1, "updated_at": when.isoformat(),
                                   "providers": [typeless]}, now=when)
        assert len(read_snapshots(path)) == 2

    print("self-test OK")


def log_line(msg):
    """Append a timestamped line to collector.log (the scheduled run uses
    pythonw.exe with no console, so this file is the only trace)."""
    try:
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        with open(os.path.join(HERE, "collector.log"), "a", encoding="utf-8") as f:
            f.write(f"{stamp} {msg}\n")
    except OSError:
        pass


def main():
    args = sys.argv[1:]
    if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if "--self-test" in args:
        self_test()
        return
    if "--probe-typeless-cdp" in args:
        probe_typeless_cdp(launch="--launch" in args)
        return
    if "--debug-cursor" in args:
        debug_cursor()
        return

    dry_run = "--dry-run" in args
    if not dry_run and wait_for_typeless_startup():
        log_line("Waited for Typeless startup")

    snapshot = collect_all()
    if not dry_run:
        # Typeless rewrites its autostart entry on launch, so reapply afterwards.
        try:
            if ensure_typeless_autostart():
                log_line(f"Typeless autostart: added {TYPELESS_CDP_FLAG}")
        except OSError as e:
            log_line(f"Typeless autostart FAILED: {describe_error(e)}")
    if dry_run:
        print(json.dumps(snapshot, ensure_ascii=False, indent=2))
        print("(dry-run: nothing written)")
        return

    for provider in snapshot["providers"]:
        msg = f"{provider['label']}: {provider['status']}"
        print(msg)
        log_line(msg)
    count = append_snapshot(SNAPSHOTS_PATH, snapshot)
    msg = f"Snapshot written ({count} kept): {SNAPSHOTS_PATH}"
    print(msg)
    log_line(msg)
    if not any(p["metrics"] for p in snapshot["providers"]):
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        log_line("Unexpected failure: " + traceback.format_exc().replace("\n", " | "))
        raise
