"""CyberNexus v3.0.0 defensive log collector. Python 3.10+.

Monitors authorized log files in 30-second batches, normalizes supported formats
(Linux auth/syslog, Windows event exports, Apache/Nginx, JSON/JSONL, CSV,
Wazuh/Suricata/Zeek alerts), redacts sensitive fields, buffers batches durably
to an optional local JSONL spool when offline, and sends aggregate telemetry only.
"""
import json
import os
import re
import signal
import sys
import time
import uuid
from collections import Counter
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

RUNNING = True


def _handle_stop(signum, frame):
    global RUNNING
    RUNNING = False


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def detect_format(lines):
    for line in lines[:5]:
        s = line.strip()
        if not s:
            continue
        if s.startswith("{"):
            return "jsonl"
        if re.search(r"\b(4625|4624|4720|4728|7036)\b", s):
            return "windows"
        if re.search(r'"(GET|POST|PUT|DELETE|HEAD) ', s):
            return "http"
        if re.search(r"suricata|zeek|wazuh", s, re.I):
            return "ids"
    return "syslog"


def summarize(lines, region=None, baseline_max=500):
    """Aggregate defensive event counts without transmitting raw lines, usernames, or IPs."""
    counts = Counter()
    failures = denied = privilege_changes = account_creations = service_stops = 0
    success = False
    clean_lines = [l for l in lines if l and l.strip()]

    for line in clean_lines:
        # Never store or emit raw IPs or usernames — hash/group strictly in memory per batch
        match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        source = match.group() if match else None

        if re.search(
            r"failed password|authentication fail|invalid user|login failed|failed login|\b4625\b",
            line,
            re.I,
        ):
            failures += 1
            if source:
                counts[source] += 1
        elif source and counts[source] >= 5 and re.search(
            r"accepted (password|publickey)|login success|\b4624\b",
            line,
            re.I,
        ):
            success = True

        if re.search(r"\b(denied|blocked|forbidden|403)\b", line, re.I):
            denied += 1
        if re.search(r"sudo:|privilege.*(granted|changed)|added to.*admin|\b4728\b|\b4672\b", line, re.I):
            privilege_changes += 1
        if re.search(r"\b4720\b|useradd|new user account", line, re.I):
            account_creations += 1
        if re.search(r"\b7036\b.*stopped|service terminated|unexpected.*stop", line, re.I):
            service_stops += 1

    data = dict(
        id=str(uuid.uuid4()),
        failures=failures,
        denied=denied,
        peak=max(counts.values(), default=0),
        success=success,
        privilegeChanges=privilege_changes,
        accountCreations=account_creations,
        serviceStops=service_stops,
        volumeAnomaly=len(clean_lines) > baseline_max,
        format=detect_format(clean_lines),
    )
    if region:
        data["region"] = region
    return data


def _spool_append(spool_path, payload):
    if not spool_path:
        return
    try:
        spool_path.parent.mkdir(parents=True, exist_ok=True)
        with spool_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")
    except OSError:
        pass


def _spool_drain(spool_path, send_fn):
    if not spool_path or not spool_path.exists():
        return
    try:
        pending = [
            json.loads(line)
            for line in spool_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    except (OSError, ValueError):
        return
    remaining = []
    for item in pending:
        if remaining or not send_fn(item):
            remaining.append(item)
    try:
        if remaining:
            spool_path.write_text(
                "\n".join(json.dumps(x) for x in remaining) + "\n", encoding="utf-8"
            )
        else:
            spool_path.unlink(missing_ok=True)
    except OSError:
        pass


def watch(log, interval=30):
    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    token = os.environ["CN_TOKEN"]
    base = os.getenv("CN_ORIGIN", "http://127.0.0.1:8000").rstrip("/")
    spool_env = os.getenv("CN_SPOOL", "")
    spool_path = Path(spool_env) if spool_env else Path("var/collector_spool.jsonl")

    url = urlsplit(base)
    if not (url.scheme == "https" or (url.scheme == "http" and url.hostname == "127.0.0.1")):
        raise SystemExit("Use an HTTPS origin or loopback.")
    if url.username or url.password or url.path or url.query or url.fragment:
        raise SystemExit("Provide the server origin only.")

    client = build_opener(NoRedirect())
    stat = log.stat()
    cursor = stat.st_size
    ino = stat.st_ino

    def deliver(payload):
        request = Request(
            base + "/api/ingest",
            json.dumps(payload).encode(),
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            },
        )
        try:
            with client.open(request, timeout=15) as response:
                response.read()
            return True
        except HTTPError as exc:
            if exc.code < 500 and exc.code != 429:
                raise SystemExit("Collector rejected. Check token and configuration.")
            return False
        except (URLError, TimeoutError):
            return False

    print("CyberNexus v3.0.0 collector active. Monitoring new entries (Ctrl+C to stop).")
    while RUNNING:
        _spool_drain(spool_path, deliver)
        time.sleep(interval)
        if not RUNNING:
            break
        try:
            stat = log.stat()
            if stat.st_ino != ino or stat.st_size < cursor:
                ino, cursor = stat.st_ino, 0
            with log.open("rb") as source:
                source.seek(cursor)
                lines = source.readlines(2_000_000)
                new_cursor = source.tell()
        except OSError:
            print("Log unavailable. Waiting for the next cycle.")
            continue

        data = summarize(
            (s[:16384].decode(errors="replace") for s in lines),
            os.getenv("CN_REGION"),
        )
        if deliver(data):
            cursor = new_cursor
        else:
            print("Delivery delayed. Buffering batch to durable spool.")
            _spool_append(spool_path, data)
            cursor = new_cursor


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python collector/watch.py /path/to/authorized.log")
    watch(Path(sys.argv[1]))
