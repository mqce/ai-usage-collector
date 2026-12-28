#!/usr/bin/env python3
"""AI usage history for Muse (stdlib only).

Place this file in ~/workspace/ai-usage/. All data lives next to it.

  python3 usage.py pull
  python3 usage.py record-muse --percent 20 --reset-at 2030-01-08T09:00:00+09:00 [--note "..."]
  python3 usage.py report [--days 7] [--json]

config.json:
  {
    "host": "<windows-tailscale-ip>",
    "user": "aiusage",
    "port": 22,
    "identity_file": "id_ed25519",
    "known_hosts": "known_hosts",
    "proxy": "auto"
  }
proxy: "auto" tunnels through the HTTPS_PROXY of the Muse VM when set,
"none" connects directly.
"""
import argparse
import base64
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
import urllib.parse
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "config.json")
HISTORY_PATH = os.path.join(HERE, "history.jsonl")
LATEST_PATH = os.path.join(HERE, "latest.json")
JST = timezone(timedelta(hours=9))
PROVIDER_ORDER = ["muse", "cursor", "typeless"]
STALE_AFTER = timedelta(hours=3)


def now():
    return datetime.now(JST).replace(microsecond=0)


def parse_time(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=JST)


def local_path(name):
    return name if os.path.isabs(name) else os.path.join(HERE, name)


def load_config():
    if not os.path.exists(CONFIG_PATH):
        sys.exit(f"config.json not found: {CONFIG_PATH}")
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------- history ---

def read_history():
    records = []
    if not os.path.exists(HISTORY_PATH):
        return records
    with open(HISTORY_PATH, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def append_history(records):
    if not records:
        return
    with open(HISTORY_PATH, "a", encoding="utf-8", newline="\n") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def record_key(record):
    return (record.get("type"), record.get("source"), record.get("at"))


# -------------------------------------------------------------------- ssh ---

def proxy_url(config):
    mode = config.get("proxy", "auto")
    if mode == "none":
        return None
    if mode != "auto":
        return mode
    return os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")


def ssh_command(config):
    host = config["host"]
    port = int(config.get("port", 22))
    known_hosts = local_path(config.get("known_hosts", "known_hosts"))
    cmd = [
        "ssh", "-T",
        "-i", local_path(config.get("identity_file", "id_ed25519")),
        "-p", str(port),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "ConnectTimeout=15",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "StrictHostKeyChecking=" + ("yes" if os.path.exists(known_hosts) else "accept-new"),
    ]
    if proxy_url(config):
        helper = " ".join(shlex.quote(p) for p in
                          (sys.executable, os.path.abspath(__file__), "_proxy", "%h", "%p"))
        cmd += ["-o", f"ProxyCommand={helper}"]
    cmd.append(f"{config.get('user', 'aiusage')}@{host}")
    return cmd


def run_proxy(host, port):
    """HTTP CONNECT tunnel used as ssh ProxyCommand."""
    proxy = urllib.parse.urlparse(proxy_url(load_config()))
    sock = socket.create_connection((proxy.hostname, proxy.port or 80), timeout=15)
    target = f"{host}:{port}"
    request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
    if proxy.username:
        creds = f"{urllib.parse.unquote(proxy.username)}:{urllib.parse.unquote(proxy.password or '')}"
        request += "Proxy-Authorization: Basic " + base64.b64encode(creds.encode()).decode() + "\r\n"
    sock.sendall((request + "\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            sys.exit("proxy closed the connection")
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    status = head.split(b"\r\n", 1)[0].decode("latin-1")
    if " 200" not in status:
        sys.exit(f"proxy refused CONNECT: {status}")
    sock.settimeout(None)

    out = sys.stdout.buffer
    if rest:
        out.write(rest)
        out.flush()

    def upstream():
        fd = sys.stdin.fileno()
        try:
            while True:
                data = os.read(fd, 65536)
                if not data:
                    break
                sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    threading.Thread(target=upstream, daemon=True).start()
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                break
            out.write(data)
            out.flush()
    except OSError:
        pass


def fetch_snapshots(config):
    result = subprocess.run(ssh_command(config), stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=60)
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError(err[-1] if err else f"ssh exited with {result.returncode}")
    snapshots = []
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if item.get("schema") != 1 or not parse_time(item.get("updated_at")) \
                or not isinstance(item.get("providers"), list):
            raise RuntimeError("unexpected snapshot format")
        snapshots.append(item)
    return snapshots


def import_snapshots(snapshots, history):
    seen = {record_key(r) for r in history}
    new = []
    for snap in snapshots:
        record = {"type": "snapshot", "source": "windows",
                  "at": snap["updated_at"], "providers": snap["providers"]}
        key = record_key(record)
        if key not in seen:
            seen.add(key)
            new.append(record)
    return new


def cmd_pull(_args):
    config = load_config()
    history = read_history()
    try:
        snapshots = fetch_snapshots(config)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        error = str(e)[:200] or type(e).__name__
        append_history([{"type": "pull", "source": "windows", "at": now().isoformat(),
                         "ok": False, "error": error}])
        write_latest()
        print(f"pull failed: {error}")
        return 1
    new = import_snapshots(snapshots, history)
    append_history(new + [{"type": "pull", "source": "windows", "at": now().isoformat(),
                           "ok": True, "imported": len(new)}])
    write_latest()
    print(f"pull ok: {len(new)} new snapshot(s)")
    return 0


# ------------------------------------------------------------------- muse ---

def cmd_record_muse(args):
    if not 0 <= args.percent <= 1000:
        sys.exit("--percent is out of range")
    reset = parse_time(args.reset_at)
    if args.reset_at and not reset:
        sys.exit("--reset-at must be an ISO 8601 datetime")
    start = parse_time(args.start_at) if args.start_at else (reset - timedelta(days=7) if reset else None)
    if args.start_at and not start:
        sys.exit("--start-at must be an ISO 8601 datetime")
    stamp = now().isoformat()
    metric = {
        "id": "weekly_free", "label": args.label,
        "percent_used": round(args.percent, 1),
        "period_start": start.isoformat() if start else None,
        "period_end": reset.isoformat() if reset else None,
        "fetched_at": stamp, "source": "muse subscription-status",
    }
    if args.note:
        metric["note"] = args.note[:200]
    provider = {"id": "muse", "label": "Muse", "status": "ok", "metrics": [metric]}
    append_history([{"type": "snapshot", "source": "muse", "at": stamp, "providers": [provider]}])
    write_latest()
    print("muse usage recorded")
    return 0


# ----------------------------------------------------------------- report ---

def build_state(history):
    providers = {}
    last_pull = None
    snapshots = sorted((r for r in history if r.get("type") == "snapshot"),
                       key=lambda r: parse_time(r.get("at")) or datetime.min.replace(tzinfo=JST))
    for record in history:
        if record.get("type") == "pull":
            last_pull = record
    for record in snapshots:
        for p in record.get("providers", []):
            state = providers.setdefault(p["id"], {"id": p["id"], "label": p.get("label", p["id"]),
                                                   "metrics": {}})
            state["status"] = p.get("status", "ok")
            state["checked_at"] = record["at"]
            for m in p.get("metrics", []):
                state["metrics"][m["id"]] = m
    ordered = [providers[i] for i in PROVIDER_ORDER if i in providers]
    ordered += [p for i, p in providers.items() if i not in PROVIDER_ORDER]
    return {
        "generated_at": now().isoformat(),
        "last_pull": last_pull,
        "providers": [{**p, "metrics": list(p["metrics"].values())} for p in ordered],
    }


def write_latest():
    state = build_state(read_history())
    tmp = LATEST_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, LATEST_PATH)


def metric_value(m):
    if m.get("percent_used") is not None:
        return m["percent_used"]
    return m.get("used_usd")


def build_series(history, days):
    cutoff = now() - timedelta(days=days)
    series = {}
    for record in history:
        if record.get("type") != "snapshot":
            continue
        at = parse_time(record.get("at"))
        if not at or at < cutoff:
            continue
        for p in record.get("providers", []):
            for m in p.get("metrics", []):
                value = metric_value(m)
                if value is None:
                    continue
                key = f"{p['id']}.{m['id']}"
                entry = series.setdefault(key, {"provider": p["id"], "metric": m["id"],
                                                "label": m.get("label", m["id"]),
                                                "unit": "%" if m.get("percent_used") is not None else "USD",
                                                "points": []})
                entry["points"].append({"at": record["at"], "value": value,
                                        "period_end": m.get("period_end")})
    for entry in series.values():
        entry["points"].sort(key=lambda pt: parse_time(pt["at"]))
    return series


def fmt_time(value):
    dt = parse_time(value)
    return dt.astimezone(JST).strftime("%m/%d %H:%M") if dt else "不明"


def fmt_remaining(value):
    dt = parse_time(value)
    if not dt:
        return None
    seconds = int((dt - now()).total_seconds())
    if seconds <= 0:
        return "リセット時刻を過ぎています"
    days, rem = divmod(seconds, 86400)
    hours = rem // 3600
    return f"あと{days}日{hours}時間" if days else f"あと{hours}時間{(rem % 3600) // 60}分"


def fmt_metric(m):
    if m.get("used_words") is not None:
        return f"{m['used_words']:.0f} / {m['limit_words']:.0f} 語（{m.get('percent_used')}%）"
    if m.get("used_usd") is not None:
        return f"${m['used_usd']:.2f} / ${m.get('limit_usd', 0):.2f}"
    return f"{m.get('percent_used')}%"


def trend(entry):
    points = entry["points"] if entry else []
    if len(points) < 2:
        return None
    last = points[-1]
    start = len(points) - 1
    while start > 0:
        prev = points[start - 1]
        if prev.get("period_end") != last.get("period_end") or prev["value"] > points[start]["value"]:
            break
        start -= 1
    if start == len(points) - 1:
        return None
    first = points[start]
    delta = round(last["value"] - first["value"], 2)
    unit = "pt" if entry["unit"] == "%" else " USD"
    return f"{fmt_time(first['at'])} から {delta:+g}{unit}"


def render_report(state, series, days):
    lines = [f"AI 使用量（{fmt_time(state['generated_at'])} 時点）"]
    pull = state.get("last_pull")
    if pull:
        result = "成功" if pull.get("ok") else f"失敗: {pull.get('error')}"
        lines.append(f"Windows からの取得: {fmt_time(pull['at'])} {result}")
    if not state["providers"]:
        lines.append("まだ記録がありません。")
    for p in state["providers"]:
        lines.append("")
        lines.append(f"■ {p['label']}")
        if p.get("status") != "ok":
            lines.append(f"  状態: {p.get('status')}（{fmt_time(p.get('checked_at'))}）")
        if not p["metrics"]:
            lines.append("  取得できた値がありません")
        for m in p["metrics"]:
            lines.append(f"  {m.get('label', m['id'])}: {fmt_metric(m)}")
            remaining = fmt_remaining(m.get("period_end"))
            if remaining:
                lines.append(f"    リセット: {fmt_time(m['period_end'])}（{remaining}）")
            change = trend(series.get(f"{p['id']}.{m['id']}"))
            if change:
                lines.append(f"    推移（直近{days}日）: {change}")
            fetched = parse_time(m.get("fetched_at"))
            stale = "  ※古い値" if fetched and now() - fetched > STALE_AFTER and p["id"] != "muse" else ""
            lines.append(f"    計測: {fmt_time(m.get('fetched_at'))}{stale}")
            if m.get("note"):
                lines.append(f"    {m['note']}")
    return "\n".join(lines)


def cmd_report(args):
    history = read_history()
    state = build_state(history)
    series = build_series(history, args.days)
    if args.json:
        print(json.dumps({**state, "days": args.days, "series": list(series.values())},
                         ensure_ascii=False, indent=2))
    else:
        print(render_report(state, series, args.days))
    return 0


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "_proxy":
        run_proxy(sys.argv[2], sys.argv[3])
        return 0
    parser = argparse.ArgumentParser(description="AI usage history for Muse")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("pull").set_defaults(func=cmd_pull)
    rec = sub.add_parser("record-muse")
    rec.add_argument("--percent", type=float, required=True)
    rec.add_argument("--reset-at")
    rec.add_argument("--start-at")
    rec.add_argument("--note")
    rec.add_argument("--label", default="週間（無料枠）")
    rec.set_defaults(func=cmd_record_muse)
    rep = sub.add_parser("report")
    rep.add_argument("--days", type=int, default=7)
    rep.add_argument("--json", action="store_true")
    rep.set_defaults(func=cmd_report)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
