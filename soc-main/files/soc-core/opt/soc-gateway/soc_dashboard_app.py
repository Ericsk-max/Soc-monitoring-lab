#!/usr/bin/env python3
"""
Group5 SOC alert gateway and case dashboard.

Every monitoring tool posts its alerts here. The gateway stores them, notifies the
admin by email, SMS (Africa's Talking) and phone push (ntfy), and gives the team a
web dashboard where the admin assigns each alert to a member who investigates it.

The notification design follows the Ulinzi HIDS repo (hids_engine.py): a minimum
level per channel, an in-memory queue so ingestion never waits on the network, a
background worker that drains the queue every 2 seconds, the "[LEVEL] Rule Name"
title, and the same level-to-ntfy-priority table.

Runs as the soc-gateway systemd service (see the project documentation).
"""
import ipaddress
import json
import os
import re
import secrets
import smtplib
import socket
import sqlite3
import threading
import time
from email.message import EmailMessage
from email.utils import formataddr
from functools import wraps

import requests
from flask import (Flask, abort, g, jsonify, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

DATA_DIR = os.environ.get("SOC_GW_DATA", "/var/lib/soc-gateway")
CONFIG_PATH = os.environ.get("SOC_GW_CONFIG", "/etc/soc-gateway/config.json")
DB_PATH = os.path.join(DATA_DIR, "soc.db")

LEVELS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]          # same order as the repo
LEVEL_PUSH_PRIORITY = {"CRITICAL": "urgent", "HIGH": "high", "MEDIUM": "default",
                       "LOW": "low", "INFO": "min"}             # same table as the repo
STATUSES = ["New", "Assigned", "Investigating", "Resolved"]
TRUSTED_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "192.168.32.0/24")]

DEFAULT_CFG = {
    "secret_key": "",
    "dashboard_url": "http://dashboard.group5.soc:5000",
    "email_enabled": True, "email_min_level": "MEDIUM",
    "smtp_host": "192.168.32.131", "smtp_port": 25,
    "email_from": "alerts@group5.soc", "email_from_name": "SOC System",
    "email_extra_to": "alerts@group5.soc",
    "sms_enabled": False, "sms_min_level": "HIGH",
    "at_username": "sandbox", "at_api_key": "", "at_sandbox": True, "at_sender": "",
    "ntfy_enabled": False, "ntfy_min_level": "MEDIUM",
    "ntfy_server": "https://ntfy.sh", "ntfy_topic": "", "ntfy_token": "",
}
CFG = dict(DEFAULT_CFG)
_cfg_lock = threading.Lock()


def load_config():
    with _cfg_lock:
        CFG.clear()
        CFG.update(DEFAULT_CFG)
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH) as fh:
                CFG.update(json.load(fh))
        if CFG.get("email_from_name") in (None, "", "Group5 SOC"):
            CFG["email_from_name"] = "SOC System"
        if not CFG["secret_key"]:
            CFG["secret_key"] = secrets.token_hex(32)
            _save_config_locked()


def _save_config_locked():
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(CFG, fh, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def save_config(changes):
    with _cfg_lock:
        CFG.update(changes)
        _save_config_locked()


# ---------------------------------------------------------------- database ---
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, fullname TEXT NOT NULL,
  role TEXT NOT NULL, pw_hash TEXT NOT NULL, email TEXT DEFAULT '', phone TEXT DEFAULT '',
  ntfy_topic TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, source TEXT NOT NULL, host TEXT NOT NULL,
  name TEXT NOT NULL, level TEXT NOT NULL, summary TEXT NOT NULL, detail TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'New', assigned_to INTEGER, cleared INTEGER NOT NULL DEFAULT 0,
  count INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL, updated TEXT NOT NULL, resolved_at TEXT,
  src_ip TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS alerts_fp ON alerts(fingerprint, status);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL, ts TEXT NOT NULL, author TEXT NOT NULL,
  kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deliveries (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, alert_id INTEGER, event TEXT NOT NULL,
  channel TEXT NOT NULL, target TEXT NOT NULL, ok INTEGER NOT NULL, error TEXT DEFAULT '');
"""


def connect():
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    return db


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    db = connect()
    db.executescript(SCHEMA)
    if "ntfy_topic" not in [r[1] for r in db.execute("PRAGMA table_info(users)")]:
        db.execute("ALTER TABLE users ADD COLUMN ntfy_topic TEXT DEFAULT ''")      # upgrade older installs
    if "src_ip" not in [r[1] for r in db.execute("PRAGMA table_info(alerts)")]:
        db.execute("ALTER TABLE alerts ADD COLUMN src_ip TEXT DEFAULT ''")
    db.commit()
    db.close()


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def add_note(db, alert_id, author, kind, text):
    db.execute("INSERT INTO notes (alert_id, ts, author, kind, text) VALUES (?,?,?,?,?)",
               (alert_id, now(), author, kind, text))


# ------------------------------------------------------------ alert brief ---
HOST_IPS = {"soc-core": "192.168.32.132", "soc-mon": "192.168.32.133", "infra": "192.168.32.131",
            "lb-db": "192.168.32.134", "web1": "192.168.32.135", "web2": "192.168.32.136",
            "client1": "192.168.32.137"}
LEVEL_SCORE = {"CRITICAL": 9, "HIGH": 7, "MEDIUM": 5, "LOW": 3, "INFO": 1}
LOKI = "http://127.0.0.1:3100"

# (pattern on "name summary", alert type, is it an attack with a source?, score bonus, mitigation steps)
# First match wins, so the specific security types come before the general availability ones.
PLAYBOOK = [
    (r"file.?(integrity|tamper)|\bfim\b", "File integrity violation", True, 0, [
        "Identify which file changed and when: check the alert detail, then 'stat <file>' on the host.",
        "Find who was logged in at that time: 'last', and the auth log for that host in Grafana.",
        "Compare the file with a known-good copy and restore it if the change was not authorised.",
        "If /etc/passwd, /etc/shadow or /etc/sudoers changed, look for new accounts and reset affected passwords.",
        "If the change cannot be explained, isolate the host and block the source address."]),
    (r"brute|failed (ssh )?(login|password)|sshbruteforce|auth(entication)? fail", "Brute-force login attempt", True, 1, [
        "Block the source address on the targeted host (automation: block#<address>#<host>).",
        "Check whether any login succeeded after the failures: search 'Accepted' in that host's auth log.",
        "If one did, treat the account as compromised: reset its password and review what it did.",
        "Reduce exposure: key-only SSH or stronger passwords for the targeted account."]),
    (r"priv.?escalation|sudo", "Privilege escalation attempt", True, 1, [
        "Identify the account and the command from the auth log on that host.",
        "Confirm with the account owner whether the sudo attempts were theirs.",
        "If not, lock the account ('passwd -l <user>') and review its recent activity.",
        "Check /etc/sudoers and /etc/sudoers.d for changes."]),
    (r"port.?scan|\bscan\b|reconnaissance", "Port scan (reconnaissance)", True, 0, [
        "Block the scanning address on the targeted host (automation: block#<address>#<host>).",
        "List what the scan could see: 'sudo ss -tulpn' on the host, and close services that are not needed.",
        "Watch for follow-up activity from the same address: brute force or exploit attempts."]),
    (r"flood|\bdos\b|denial", "Denial of service (flood)", True, 1, [
        "Block the flooding address on the targeted host (automation: block#<address>#<host>).",
        "Check the service is still answering: the service checks in Grafana and HAProxy stats.",
        "If several sources are involved, rate-limit at the load balancer or firewall."]),
    (r"dns.?tunnel", "DNS tunnelling (possible data exfiltration)", True, 1, [
        "Identify the process making the DNS queries on the host and the domain being queried.",
        "Block the destination and isolate the host until the process is explained.",
        "Review what data that host can reach."]),
    (r"arp.?spoof", "ARP spoofing (man-in-the-middle)", True, 1, [
        "Identify the device whose MAC address now claims that IP (the alert detail has both MACs).",
        "Disconnect or block that device.",
        "Assume traffic on that segment was readable: change passwords used in clear text over it."]),
    (r"susp(icious)?.?process|proc(ess)?.?anomaly|process spawn", "Suspicious process activity", True, 0, [
        "Identify the process: 'ps -ef --forest' on the host, and which account started it.",
        "If it is not expected, stop it and look for persistence: crontabs, systemd units, shell profiles.",
        "Check the host's network connections ('sudo ss -tulpn') for something listening or calling out."]),
    (r"automation command refused", "Unauthorised automation command", True, 0, [
        "Check who sent it and from where (the summary has the sender and the reason).",
        "If the PIN was wrong repeatedly, assume someone is guessing: issue a new PIN on infra.",
        "If the sender was outside group5.soc, review the mail server's relay settings."]),
    (r"hostdown|host status|not reporting|unreachable|host down", "Availability: host down", False, 0, [
        "Check the VM is powered on and its network adapters are connected.",
        "Try its console; if it boots, check 'ip a' for the 192.168.32.x address.",
        "Look at the last log lines it sent before going quiet (central logs on soc-core)."]),
    (r"replication|slave", "Database replication failure", False, 0, [
        "On the slave: sudo mariadb -e 'SHOW SLAVE STATUS\\G' and read Last_IO_Error and Last_SQL_Error.",
        "Check the master (lb-db) is up and reachable on port 3306.",
        "Restart replication: sudo mariadb -e 'STOP SLAVE; START SLAVE'.",
        "Until it is fixed the website shows stale data on reads."]),
    (r"disk|space|filesystem|/srv/share", "Capacity: disk space", False, 0, [
        "Free space automatically: email cleanup#<host> to netcommander (disk alerts also trigger this).",
        "Find what is using the space: 'sudo du -xh / | sort -h | tail' on the host.",
        "If it keeps filling, find the writer (an attacker filling a share is a denial of service) or enlarge the disk."]),
    (r"cpu|memory|\bload\b|swap|processes", "Performance: resource exhaustion", False, 0, [
        "Find the process responsible: 'top' on the host.",
        "Decide whether it is legitimate load, a runaway service (restart it) or abuse (see suspicious process).",
        "Compare with the same host's graph in Grafana to see when it started."]),
    (r"mariadb|mysql|database", "Database service problem", False, 0, [
        "Check the service: 'sudo systemctl status mariadb' on the host.",
        "Read its log: 'sudo journalctl -u mariadb -n 50'.",
        "Restart it if it stopped, then confirm replication is still running."]),
    (r"website|apache|http|webmail|load balancer|backend|haproxy", "Availability: web service down", False, 0, [
        "Check the service: 'sudo systemctl status apache2' (or haproxy) on the host.",
        "Test the configuration before restarting: 'sudo apache2ctl configtest'.",
        "Restart it and confirm in HAProxy stats that the server is back in rotation."]),
    (r"dns|smtp|imap|samba|nfs|ssh|port|service|refused|zabbix|grafana|prometheus|gateway", "Availability: service down", False, 0, [
        "Check the service on the host: 'sudo systemctl status <service>'.",
        "Read why it stopped: 'sudo journalctl -u <service> -n 50'.",
        "Restart it; if it was stopped on purpose by someone, find out who (auth log)."]),
]
GENERIC_STEPS = ["Open the host's logs for the time of the alert (link on the case page).",
                 "Check the related service and recent changes on that host.",
                 "Record what you find in the case notes before resolving."]
IP_RE = r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])"


def find_source_ip(a):
    """The address responsible, taken from the alert text. Never the alerting host itself."""
    text = f"{a['summary']} {a['detail']}"
    own = {HOST_IPS.get(a["host"], ""), "127.0.0.1", "0.0.0.0"}
    for pattern in (r"(?:top_)?src=" + IP_RE, r"\bfrom " + IP_RE, r"rhost=" + IP_RE, IP_RE):
        for ip in re.findall(pattern, text):
            if ip not in own and all(p.isdigit() and int(p) < 256 for p in ip.split(".")):
                return ip
    return ""


def loki_source_ip(host):
    """For log-based login alerts the rule only knows the host; ask Loki which address failed most."""
    try:
        q = requests.get(LOKI + "/loki/api/v1/query_range", timeout=4, params={
            "query": '{host="%s"} |~ "Failed password|authentication failure"' % host,
            "start": str(int((time.time() - 900) * 1e9)), "end": str(int(time.time() * 1e9)), "limit": "300"})
        counts = {}
        for stream in q.json()["data"]["result"]:
            for _ts, line in stream["values"]:
                for ip in re.findall(r"(?:from |rhost=)" + IP_RE, line):
                    counts[ip] = counts.get(ip, 0) + 1
        return max(counts, key=counts.get) if counts else ""
    except Exception:
        return ""


def loki_last_login(host):
    """For changes made on the host itself (a tampered file, a strange process) the alert has no
    network source. The best lead is who last logged in remotely, so look that up."""
    try:
        q = requests.get(LOKI + "/loki/api/v1/query_range", timeout=4, params={
            "query": '{host="%s"} |= "Accepted"' % host, "direction": "backward", "limit": "20",
            "start": str(int((time.time() - 3600) * 1e9)), "end": str(int(time.time() * 1e9))})
        found = []
        for stream in q.json()["data"]["result"]:
            for ts, line in stream["values"]:
                m = re.search(r"Accepted \S+ for (\S+) from " + IP_RE, line)
                if m:
                    found.append((int(ts), m.group(2)))
        return max(found)[1] if found else ""
    except Exception:
        return ""


LOCAL_TYPES = ("File integrity", "Suspicious process", "Privilege escalation")


def brief(a, lookup=False):
    """Alert type, severity, score out of 10, source address and mitigation steps for one alert."""
    text = f"{a['name']} {a['summary']}".lower()
    kind, attack, bonus, steps = "General alert", False, 0, GENERIC_STEPS
    for pattern, k, is_attack, b, st in PLAYBOOK:
        if re.search(pattern, text):
            kind, attack, bonus, steps = k, is_attack, b, st
            break
    src = (a["src_ip"] if "src_ip" in a.keys() else "") or (find_source_ip(a) if attack else "")
    if attack and not src and lookup:
        if kind.startswith("Brute"):
            src = loki_source_ip(a["host"])
        elif kind.startswith(LOCAL_TYPES):
            src = loki_last_login(a["host"])
    score = max(1, min(10, LEVEL_SCORE.get(a["level"], 5) + bonus))
    if src:
        steps = [st.replace("<address>", src) for st in steps]
    steps = [st.replace("<host>", a["host"]) for st in steps]
    if src and kind.startswith(LOCAL_TYPES) and src not in f"{a['summary']} {a['detail']}":
        src_text = f"{src} (most recent remote login to {a['host']}; a lead, not proof)"
    else:
        src_text = src or ("not identified (no remote login to the host in the last hour)"
                           if kind.startswith(LOCAL_TYPES) else
                           "not identified in the alert" if attack else "not applicable (not an attack)")
    return {"type": kind, "level": a["level"], "score": score, "attack": attack, "src": src,
            "src_text": src_text,
            "steps": steps}


HEADINGS = {"new": "SOC ALERT", "assigned": "SOC CASE ASSIGNED", "unassigned": "SOC CASE ASSIGNMENT REMOVED",
            "test": "SOC TEST MESSAGE"}
CLOSING = {"new": "Assign the case to a team member in the SOC dashboard.",
           "assigned": "Open the case, investigate, and update its status.",
           "unassigned": "None. You no longer need to work on this case.",
           "test": "None. This confirms the channel works."}


def case_message(event, a, b, extra, steps=5):
    """The one message layout used for email and ntfy."""
    status = a["status"] if "status" in a.keys() else "Test"
    if event == "assigned":
        status = "Assigned"
    lines = [f"{HEADINGS[event]} \u2013 {a['level']} PRIORITY",
             f"Case: {a['name']} \u2013 {a['host']}",
             f"Severity: {a['level']} ({b['score']}/10)",
             f"Alert Type: {b['type']}",
             f"Source: {str(a['source']).capitalize()}"]
    if b["attack"]:
        lines.append(f"Source IP: {b['src_text']}")
    lines.append(f"Status: {status}")
    if event == "assigned":
        lines.append(f"Assigned By: {extra.get('by') or 'SOC admin'}")
    if event == "unassigned":
        lines.append(f"Removed By: {extra.get('by') or 'SOC admin'}")
        if extra.get("to"):
            lines.append(f"Now Assigned To: {extra['to']}")
        if extra.get("reason"):
            lines.append(f"Reason: {extra['reason']}")
    more = a["detail"][len(a["summary"]):].strip() if a["detail"].startswith(a["summary"]) else a["detail"]
    lines += ["Incident Summary:", f" {a['summary']}"] + [f" {l}" for l in more.splitlines() if l.strip()]
    if event in ("new", "assigned"):
        lines += ["Required Action:"] + [f" {i}. {st}" for i, st in enumerate(b["steps"][:steps], 1)]
    lines += [f"Time: {time.strftime('%d %b %Y | %H:%M %Z').strip()}", f"Action Required: {CLOSING[event]}"]
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------- notifications ---
_notify_queue = []
_notify_lock = threading.Lock()


def level_at_least(level, minimum):
    return LEVELS.index(level) >= LEVELS.index(minimum if minimum in LEVELS else "MEDIUM")


def queue_notification(event, alert_id, extra=None):
    """event: 'new' (to admins), 'assigned' / 'unassigned' (to that member only), 'test' (one target)."""
    with _notify_lock:
        _notify_queue.append({"event": event, "alert_id": alert_id, "extra": extra or {}})


def alert_title(a):
    return f"[{a['level']}] {a['name']} on {a['host']}"


def send_email(to_addrs, subject, body):
    msg = EmailMessage()
    msg["From"] = formataddr((CFG.get("email_from_name") or "SOC System", CFG["email_from"]))
    msg["To"] = ", ".join(to_addrs)
    msg["Subject"] = subject
    msg.set_content(body)
    # local_hostname avoids smtplib's own slow name lookup; the timeout allows a slow greeting
    with smtplib.SMTP(CFG["smtp_host"], int(CFG["smtp_port"]),
                      local_hostname=socket.gethostname(), timeout=60) as s:
        s.send_message(msg)


def send_sms(numbers, message):
    """Africa's Talking bulk SMS API. In sandbox mode messages show up in the simulator."""
    base = "https://api.sandbox.africastalking.com" if CFG["at_sandbox"] else "https://api.africastalking.com"
    data = {"username": CFG["at_username"], "to": ",".join(numbers), "message": message[:300]}
    if CFG.get("at_sender"):
        data["from"] = CFG["at_sender"]
    r = requests.post(base + "/version1/messaging", data=data, timeout=12,
                      headers={"apiKey": CFG["at_api_key"], "Accept": "application/json"})
    if r.status_code not in (200, 201):
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")
    recipients = r.json().get("SMSMessageData", {}).get("Recipients", [])
    bad = [f"{x.get('number')}: {x.get('status')}" for x in recipients if x.get("status") != "Success"]
    if bad or not recipients:
        raise RuntimeError("; ".join(bad) or r.text[:200])


def send_ntfy(level, title, message, tags, topic=None):
    """Same request the repo's _send_ntfy makes. topic defaults to the shared admin topic."""
    url = f"{CFG['ntfy_server'].rstrip('/')}/{topic or CFG['ntfy_topic']}"
    headers = {"Title": title, "Priority": LEVEL_PUSH_PRIORITY.get(level, "default"), "Tags": tags}
    if CFG.get("ntfy_token"):
        headers["Authorization"] = f"Bearer {CFG['ntfy_token']}"
    r = requests.post(url, data=message.encode(), headers=headers, timeout=8)
    if r.status_code not in (200, 201):
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")


def _deliver(db, item):
    event, extra = item["event"], item["extra"]
    a = db.execute("SELECT * FROM alerts WHERE id=?", (item["alert_id"],)).fetchone() if item["alert_id"] else None
    if event == "test":
        a = {"id": None, "level": "HIGH", "name": "Test Alert", "host": "soc-core", "source": "gateway",
             "summary": "This is a test from the SOC dashboard settings page.", "detail": "", "src_ip": ""}
    if a is None:
        return
    title = alert_title(a)
    emails, phones, use = [], [], {"email", "sms", "ntfy"}
    headline, intro, topic = title, "", CFG["ntfy_topic"]
    if event == "new":
        admins = db.execute("SELECT * FROM users WHERE role='admin'").fetchall()
        emails = [u["email"] for u in admins if u["email"]]
        emails += [e.strip() for e in CFG["email_extra_to"].split(",") if e.strip()]
        phones = [u["phone"] for u in admins if u["phone"]]
        use = {c for c in use if level_at_least(a["level"], CFG[f"{c}_min_level"])}
    elif event == "assigned":
        u = db.execute("SELECT * FROM users WHERE id=?", (extra["user_id"],)).fetchone()
        if not u:
            return
        # an assignment goes to that member only: their email, their phone, their own ntfy topic
        emails, phones = ([u["email"]] if u["email"] else []), ([u["phone"]] if u["phone"] else [])
        topic = u["ntfy_topic"]
        headline = f"SOC assignment: {title}"
        intro = f"Assigned to you by {extra.get('by') or 'the SOC admin'}."
    elif event == "unassigned":
        u = db.execute("SELECT * FROM users WHERE id=?", (extra["user_id"],)).fetchone()
        if not u:
            return
        # like an assignment, this goes only to the member concerned
        emails, phones = ([u["email"]] if u["email"] else []), ([u["phone"]] if u["phone"] else [])
        topic = u["ntfy_topic"]
        headline = f"SOC assignment removed: {title}"
        intro = f"You were removed from this case by {extra.get('by') or 'the SOC admin'}."
    elif event == "test":
        use = {extra["channel"]}
        emails, phones = [extra.get("target")] if extra.get("target") else [], \
                         [extra.get("target")] if extra.get("target") else []
        if extra["channel"] == "ntfy" and extra.get("target"):
            topic = extra["target"]                      # test one member's personal topic
    b = brief(a, lookup=(event == "new"))
    if a["id"] and b["src"] and not a["src_ip"]:
        db.execute("UPDATE alerts SET src_ip=? WHERE id=?", (b["src"], a["id"]))     # remember it for the case page
        db.commit()
    body = case_message(event, a, b, extra)
    short = f"{b['type']}, score {b['score']}/10" + (f", source {b['src']}" if b["src"] else "")
    push = body[:3800]                    # same layout as the email; ntfy accepts up to 4096 bytes
    jobs = []
    if "email" in use and CFG["email_enabled"] and emails:
        jobs.append(("email", ", ".join(sorted(set(emails))),
                     lambda: send_email(sorted(set(emails)), headline, body)))
    if "sms" in use and CFG["sms_enabled"] and CFG["at_api_key"] and phones:
        jobs.append(("sms", ", ".join(sorted(set(phones))),
                     lambda: send_sms(sorted(set(phones)), f"{headline}. {intro.strip()} {short}. {a['summary']}".replace("  ", " "))))
    if "ntfy" in use and CFG["ntfy_enabled"] and topic:
        jobs.append(("ntfy", topic,
                     lambda: send_ntfy(a["level"], headline, push, f"group5soc,{a['source']}", topic)))
    for channel, target, fn in jobs:
        ok, err = 1, ""
        try:
            fn()
        except Exception as e:                     # a failing channel must not stop the others
            ok, err = 0, str(e)[:300]
        db.execute("INSERT INTO deliveries (ts, alert_id, event, channel, target, ok, error) "
                   "VALUES (?,?,?,?,?,?,?)", (now(), a["id"], event, channel, target, ok, err))
    db.commit()


class NotificationWorker(threading.Thread):
    """Drains the queue every 2 seconds, like the repo's NotificationWorker."""

    def __init__(self):
        super().__init__(daemon=True, name="notify_worker")
        self._halt = threading.Event()

    def run(self):
        while not self._halt.wait(2.0):
            self.drain()

    @staticmethod
    def drain():
        with _notify_lock:
            batch = list(_notify_queue)
            _notify_queue.clear()
        if not batch:
            return
        db = connect()
        try:
            for item in batch:
                try:
                    _deliver(db, item)
                except Exception as e:
                    print("notify error:", e, flush=True)
        finally:
            db.close()

    def stop(self):
        self._halt.set()


# ----------------------------------------------------------------- ingest ---
SEVERITY_MAP = {
    "critical": "CRITICAL", "disaster": "CRITICAL", "down": "CRITICAL", "unreachable": "CRITICAL",
    "high": "HIGH", "error": "HIGH",
    "warning": "MEDIUM", "average": "MEDIUM", "medium": "MEDIUM", "unknown": "MEDIUM",
    "low": "LOW", "information": "LOW", "info": "LOW", "not classified": "LOW",
}
OK_WORDS = {"ok", "up", "resolved", "recovery", "recovered"}


def normalise_level(value):
    v = str(value or "").strip()
    if v.upper() in LEVELS:
        return v.upper()
    return SEVERITY_MAP.get(v.lower(), "MEDIUM")


def clean(text, limit):
    return re.sub(r"[\x00-\x08\x0b-\x1f]", " ", str(text or "")).strip()[:limit]


def ingest(db, source, host, name, level, summary, detail="", resolved=False):
    """Store one event. Repeats of an open alert are counted, not duplicated."""
    source, host, name = clean(source, 30) or "unknown", clean(host, 80) or "unknown", clean(name, 120) or "Alert"
    summary, detail = clean(summary, 300) or name, clean(detail, 2000)
    fp = f"{source}|{host}|{name}".lower()
    open_row = db.execute("SELECT * FROM alerts WHERE fingerprint=? AND status!='Resolved' "
                          "ORDER BY id DESC LIMIT 1", (fp,)).fetchone()
    if resolved:
        if open_row and not open_row["cleared"]:
            if open_row["status"] == "New":          # nobody had picked it up: close it
                db.execute("UPDATE alerts SET cleared=1, status='Resolved', resolved_at=?, updated=? WHERE id=?",
                           (now(), now(), open_row["id"]))
                add_note(db, open_row["id"], source, "system", "Condition cleared at the source; case closed automatically.")
            else:
                db.execute("UPDATE alerts SET cleared=1, updated=? WHERE id=?", (now(), open_row["id"]))
                add_note(db, open_row["id"], source, "system", "Condition cleared at the source; awaiting the analyst's write-up.")
            db.commit()
        return None
    if open_row:
        escalated = LEVELS.index(level) > LEVELS.index(open_row["level"])
        db.execute("UPDATE alerts SET count=count+1, updated=?, cleared=0, summary=?, detail=?, level=? WHERE id=?",
                   (now(), summary, detail, level if escalated else open_row["level"], open_row["id"]))
        if escalated:
            add_note(db, open_row["id"], source, "system", f"Severity raised from {open_row['level']} to {level}.")
        db.commit()
        if escalated:
            queue_notification("new", open_row["id"])
        return open_row["id"]
    cur = db.execute("INSERT INTO alerts (fingerprint, source, host, name, level, summary, detail, created, updated) "
                     "VALUES (?,?,?,?,?,?,?,?,?)", (fp, source, host, name, level, summary, detail, now(), now()))
    add_note(db, cur.lastrowid, source, "system", f"Alert received from {source}.")
    db.commit()
    queue_notification("new", cur.lastrowid)
    return cur.lastrowid


# -------------------------------------------------------------------- web ---
app = Flask(__name__)


def get_db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def current_user():
    if "uid" not in session:
        return None
    if "user" not in g:
        g.user = get_db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
    return g.user


def login_required(admin=False):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            u = current_user()
            if not u:
                return redirect(url_for("login", next=request.path))
            if admin and u["role"] != "admin":
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def from_trusted_net():
    try:
        ip = ipaddress.ip_address(request.remote_addr)
    except ValueError:
        return False
    return any(ip in n for n in TRUSTED_NETS)


@app.before_request
def protect():
    if request.path.startswith("/hook/"):
        if not from_trusted_net():
            abort(403)
        return
    if request.method == "POST":
        if not session.get("csrf") or request.form.get("csrf") != session["csrf"]:
            abort(400, "Form expired; go back and reload the page.")


@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"me": current_user(), "csrf": session["csrf"], "LEVELS": LEVELS, "STATUSES": STATUSES}


def host_of(ip):
    for name, addr in HOST_IPS.items():
        if addr == ip:
            return name
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except OSError:
        return ip


# hooks -----------------------------------------------------------------------
@app.post("/hook/alertmanager")
def hook_alertmanager():
    """Prometheus Alertmanager webhook; Loki's ruler and Grafana use the same format."""
    data = request.get_json(force=True, silent=True) or {}
    db, n = get_db(), 0
    for al in data.get("alerts", []):
        labels, ann = al.get("labels", {}), al.get("annotations", {})
        host = labels.get("host") or labels.get("service") or labels.get("instance") or "unknown"
        ingest(db, request.args.get("source") or labels.get("source") or "prometheus", host,
               labels.get("alertname", "Alert"), normalise_level(labels.get("severity")),
               ann.get("summary") or labels.get("alertname", "Alert"), ann.get("description", ""),
               resolved=al.get("status") == "resolved")
        n += 1
    return jsonify(ok=True, received=n)


@app.post("/hook/generic")
def hook_generic():
    """Simple JSON for Nagios, Zabbix and scripts:
    {"source","host","name","severity","summary","detail","state"}  state "ok" clears the alert."""
    d = request.get_json(force=True, silent=True) or request.form.to_dict()
    sev = str(d.get("severity") or d.get("level") or "")
    resolved = str(d.get("state", "")).lower() in OK_WORDS or sev.lower() in OK_WORDS
    aid = ingest(get_db(), d.get("source", "generic"), d.get("host") or host_of(request.remote_addr),
                 d.get("name", "Alert"), normalise_level(sev), d.get("summary", ""), d.get("detail", ""),
                 resolved=resolved)
    return jsonify(ok=True, alert_id=aid)


@app.post("/hook/ntfy/<topic>")
def hook_ntfy(topic):
    """ntfy-compatible endpoint: point the Ulinzi HIDS 'ntfy_server' at
    http://<soc-core>:5000/hook/ntfy and its alerts arrive here unchanged."""
    title = request.headers.get("Title", "Alert")
    m = re.match(r"\[(\w+)\]\s*(.*)", title)
    level, name = (m.group(1).upper(), m.group(2)) if m else ("MEDIUM", title)
    body = request.get_data(as_text=True)
    if re.fullmatch(IP_RE, name.strip()):
        name, body = "Port Scan", (body if "src=" in body else f"src={name.strip()} {body}")
    aid = ingest(get_db(), "ulinzi", host_of(request.remote_addr), name or "HIDS alert",
                 level if level in LEVELS else "MEDIUM", body.split("\n")[0], body)
    return jsonify(ok=True, alert_id=aid, topic=topic)


# pages -----------------------------------------------------------------------
BASE = """<!doctype html><html><head><meta charset="utf-8"><title>{{ title }} - Group5 SOC</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{--bg:#0f1720;--card:#18232f;--line:#2a3948;--txt:#e6edf3;--mut:#8b9bab;--acc:#3b82f6}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--txt)}
a{color:#7ab7ff;text-decoration:none}a:hover{text-decoration:underline}
nav{display:flex;gap:18px;align-items:center;padding:10px 22px;background:#0b1118;border-bottom:1px solid var(--line)}
nav b{font-size:16px;margin-right:10px}nav .sp{flex:1}nav span{color:var(--mut)}
main{max-width:1250px;margin:20px auto;padding:0 22px}
h1{font-size:20px;margin:0 0 14px}h2{font-size:15px;margin:22px 0 8px;color:var(--mut);text-transform:uppercase;letter-spacing:.05em}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card .n{font-size:26px;font-weight:700}.card .l{color:var(--mut);font-size:12px;text-transform:uppercase}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase}tr:last-child td{border-bottom:0}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:700;white-space:nowrap}
.CRITICAL{background:#7f1d1d;color:#fecaca}.HIGH{background:#9a3412;color:#fed7aa}.MEDIUM{background:#854d0e;color:#fef08a}
.LOW{background:#1e3a5f;color:#bfdbfe}.INFO{background:#334155;color:#cbd5e1}
.New{background:#be123c;color:#fff}.Assigned{background:#6d28d9;color:#fff}.Investigating{background:#0369a1;color:#fff}
.Resolved{background:#166534;color:#dcfce7}.ok{background:#166534;color:#dcfce7}.fail{background:#7f1d1d;color:#fecaca}
.cl{background:#134e4a;color:#99f6e4}
input,select,textarea,button{font:inherit;color:var(--txt);background:#0b1118;border:1px solid var(--line);border-radius:6px;padding:6px 9px}
textarea{width:100%;min-height:80px}button{background:var(--acc);border-color:var(--acc);color:#fff;cursor:pointer;font-weight:600}
button.g{background:transparent;color:var(--txt);border-color:var(--line)}button.d{background:#9f1239;border-color:#9f1239}
form.in{display:inline}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:end;margin:8px 0}
.row label{display:flex;flex-direction:column;gap:3px;font-size:12px;color:var(--mut)}
.flash{background:#1e3a5f;border:1px solid #2f5d94;padding:9px 12px;border-radius:6px;margin-bottom:14px}
.mut{color:var(--mut)}.grid2{display:grid;grid-template-columns:2fr 1fr;gap:18px}@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.note{border-left:3px solid var(--line);padding:4px 10px;margin:8px 0}.note.system{border-color:#475569}.note.note{border-color:var(--acc)}
.note.status{border-color:#0d9488}.note.assign{border-color:#7c3aed}pre{white-space:pre-wrap;margin:0;font:13px ui-monospace,monospace}
fieldset{border:1px solid var(--line);border-radius:8px;margin:0 0 16px;padding:10px 14px}legend{color:var(--mut);padding:0 6px}
</style>{% if refresh %}<meta http-equiv="refresh" content="{{ refresh }}">{% endif %}</head><body>
{% if me %}<nav><b>Group5 SOC</b><a href="{{ url_for('index') }}">Alerts</a>
{% if me.role == 'admin' %}<a href="{{ url_for('users') }}">Team</a><a href="{{ url_for('deliveries') }}">Notifications</a>
<a href="{{ url_for('settings') }}">Settings</a>{% endif %}
<a href="http://grafana.group5.soc:3000" target="_blank">Grafana</a>
<a href="http://zabbix.group5.soc/zabbix" target="_blank">Zabbix</a><a href="http://nagios.group5.soc/nagios4" target="_blank">Nagios</a>
<div class="sp"></div><span>{{ me.fullname }} ({{ me.role }})</span>
<form class="in" method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="g">Log out</button></form>
</nav>{% endif %}<main>{% if flash %}<div class="flash">{{ flash }}</div>{% endif %}
"""
FOOT = "</main></body></html>"


def page(body, **ctx):
    ctx.setdefault("flash", session.pop("flash", None))
    return render_template_string(BASE + body + FOOT, **ctx)


def flash(msg):
    session["flash"] = msg


LOGIN = """<div style="max-width:340px;margin:12vh auto" class="card"><h1>Group5 SOC</h1>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label style="width:100%">Username<input name="username" autofocus required></label></div>
<div class="row"><label style="width:100%">Password<input name="password" type="password" required></label></div>
<button>Log in</button></form></div>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = get_db().execute("SELECT * FROM users WHERE username=?",
                             (request.form.get("username", "").strip().lower(),)).fetchone()
        if u and check_password_hash(u["pw_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = u["id"]
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("index"))
        time.sleep(1)
        flash("Wrong username or password.")
        return redirect(url_for("login"))
    return page(LOGIN, title="Log in")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


INDEX = """<h1>Alerts</h1>
<div class="cards">
<div class="card"><div class="n">{{ c.open }}</div><div class="l">Open</div></div>
<div class="card"><div class="n">{{ c.unassigned }}</div><div class="l">Unassigned</div></div>
<div class="card"><div class="n">{{ c.critical }}</div><div class="l">Open critical / high</div></div>
<div class="card"><div class="n">{{ c.mine }}</div><div class="l">Assigned to me</div></div>
<div class="card"><div class="n">{{ c.resolved_today }}</div><div class="l">Resolved today</div></div></div>
<form class="row" method="get">
<label>Show<select name="view">{% for v, t in views %}<option value="{{ v }}" {{ 'selected' if v == view }}>{{ t }}</option>{% endfor %}</select></label>
<label>Severity<select name="level"><option value="">Any</option>{% for l in LEVELS|reverse %}<option {{ 'selected' if l == level }}>{{ l }}</option>{% endfor %}</select></label>
<button class="g">Filter</button><span class="mut">refreshes every 20 s</span></form>
<table><tr><th>#</th><th>Severity</th><th>Alert</th><th>Host</th><th>Source</th><th>Status</th><th>Assigned to</th><th>Last seen</th></tr>
{% for a in alerts %}<tr><td>{{ a.id }}</td><td><span class="b {{ a.level }}">{{ a.level }}</span></td>
<td><a href="{{ url_for('alert', aid=a.id) }}">{{ a.name }}</a>{% if a.count > 1 %} <span class="mut">&times;{{ a.count }}</span>{% endif %}
<div class="mut">{{ a.summary }}</div></td><td>{{ a.host }}</td><td>{{ a.source }}</td>
<td><span class="b {{ a.status }}">{{ a.status }}</span>{% if a.cleared and a.status != 'Resolved' %} <span class="b cl">cleared</span>{% endif %}</td>
<td>{{ a.assignee or '-' }}</td><td>{{ a.updated }}</td></tr>
{% else %}<tr><td colspan="8" class="mut">No alerts in this view.</td></tr>{% endfor %}</table>"""


@app.route("/")
@login_required()
def index():
    db, me = get_db(), current_user()
    view = request.args.get("view", "open" if me["role"] == "admin" else "mine")
    level = request.args.get("level", "")
    where, args = [], []
    if view == "open":
        where.append("a.status!='Resolved'")
    elif view == "unassigned":
        where.append("a.status='New'")
    elif view == "mine":
        where.append("a.assigned_to=? AND a.status!='Resolved'")
        args.append(me["id"])
    elif view == "resolved":
        where.append("a.status='Resolved'")
    if level in LEVELS:
        where.append("a.level=?")
        args.append(level)
    sql = ("SELECT a.*, u.fullname AS assignee FROM alerts a LEFT JOIN users u ON u.id=a.assigned_to "
           + ("WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY (a.status='Resolved'), CASE a.level WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 "
             "WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, a.updated DESC LIMIT 300")
    one = lambda q, *p: db.execute(q, p).fetchone()[0]
    c = {"open": one("SELECT COUNT(*) FROM alerts WHERE status!='Resolved'"),
         "unassigned": one("SELECT COUNT(*) FROM alerts WHERE status='New'"),
         "critical": one("SELECT COUNT(*) FROM alerts WHERE status!='Resolved' AND level IN ('CRITICAL','HIGH')"),
         "mine": one("SELECT COUNT(*) FROM alerts WHERE status!='Resolved' AND assigned_to=?", me["id"]),
         "resolved_today": one("SELECT COUNT(*) FROM alerts WHERE status='Resolved' AND resolved_at LIKE ?",
                               time.strftime("%Y-%m-%d") + "%")}
    views = [("open", "Open alerts"), ("unassigned", "Unassigned"), ("mine", "Assigned to me"),
             ("resolved", "Resolved"), ("all", "Everything")]
    return page(INDEX, title="Alerts", alerts=db.execute(sql, args).fetchall(), c=c, view=view,
                level=level, views=views, refresh=20)


ALERT = """<p><a href="{{ url_for('index') }}">&larr; All alerts</a></p>
<h1><span class="b {{ a.level }}">{{ a.level }}</span> {{ a.name }} on {{ a.host }}
 <span class="b {{ a.status }}">{{ a.status }}</span>{% if a.cleared and a.status != 'Resolved' %} <span class="b cl">cleared at source</span>{% endif %}</h1>
<div class="grid2"><div>
<div class="card"><table style="border:0;background:transparent;margin-bottom:10px">
<tr><th style="width:140px">Alert type</th><td>{{ b.type }}</td></tr>
<tr><th>Severity</th><td><span class="b {{ a.level }}">{{ a.level }}</span></td></tr>
<tr><th>Severity score</th><td><b>{{ b.score }}</b> / 10</td></tr>
<tr><th>Source IP</th><td>{{ b.src_text }}</td></tr></table>
<p><b>{{ a.summary }}</b></p><pre>{{ a.detail }}</pre>
<p class="mut">Case #{{ a.id }} &middot; source {{ a.source }} &middot; first seen {{ a.created }} &middot; last seen {{ a.updated }}
 &middot; seen {{ a.count }} time(s){% if a.resolved_at %} &middot; resolved {{ a.resolved_at }}{% endif %}</p></div>
<h2>Suggested mitigation</h2>
<div class="card"><ol style="margin:0;padding-left:20px">{% for st in b.steps %}<li>{{ st }}</li>{% endfor %}</ol></div>
<h2>Timeline</h2>
{% for n in notes %}<div class="note {{ n.kind }}"><span class="mut">{{ n.ts }} &middot; {{ n.author }}</span><pre>{{ n.text }}</pre></div>{% endfor %}
{% if can_work %}<form method="post" action="{{ url_for('alert_note', aid=a.id) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<textarea name="text" placeholder="Investigation note: what you checked, what you found" required></textarea>
<div class="row"><button>Add note</button></div></form>{% endif %}
</div><div>
<div class="card"><h2 style="margin-top:0">Assignment</h2>
<p>{{ assignee.fullname if assignee else 'Nobody yet' }}</p>
{% if me.role == 'admin' %}<form class="row" method="post" action="{{ url_for('alert_assign', aid=a.id) }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
<label>Assign to<select name="user_id">{% for u in team %}<option value="{{ u.id }}" {{ 'selected' if u.id == a.assigned_to }}>{{ u.fullname }} ({{ u.role }})</option>{% endfor %}</select></label>
<button>Assign</button></form><p class="mut">Only that member is told: by email, SMS and their own ntfy topic.</p>
{% if assignee %}<form class="row" method="post" action="{{ url_for('alert_unassign', aid=a.id) }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
<label>Reason (optional, sent to them)<input name="reason" size="26" maxlength="300"></label>
<button class="d" onclick="return confirm('Remove {{ assignee.fullname }} from this case?')">Remove {{ assignee.fullname }}</button></form>
<p class="mut">The case returns to the unassigned queue and {{ assignee.fullname }} is notified.</p>{% endif %}{% endif %}</div>
{% if can_work %}<div class="card" style="margin-top:14px"><h2 style="margin-top:0">Status</h2>
<form method="post" action="{{ url_for('alert_status', aid=a.id) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label>Set to<select name="status">{% for s in STATUSES %}{% if s != 'New' %}<option {{ 'selected' if s == a.status }}>{{ s }}</option>{% endif %}{% endfor %}</select></label></div>
<textarea name="text" placeholder="Required when resolving: cause and what was done"></textarea>
<div class="row"><button>Update status</button></div></form></div>{% endif %}
<div class="card" style="margin-top:14px"><h2 style="margin-top:0">Investigate</h2>
<p><a target="_blank" href="http://grafana.group5.soc:3000/explore?left={{ loki_q|urlencode }}">Logs for {{ a.host }} in Grafana</a></p>
<p><a target="_blank" href="http://prometheus.group5.soc:9090/alerts">Prometheus alerts</a></p></div>
</div></div>"""


def load_alert(aid):
    a = get_db().execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    return a


def can_work(a, me):
    return me["role"] == "admin" or a["assigned_to"] == me["id"]


@app.route("/alert/<int:aid>")
@login_required()
def alert(aid):
    db, me, a = get_db(), current_user(), load_alert(aid)
    loki_q = json.dumps({"datasource": "loki", "queries": [{"refId": "A", "expr": '{host="%s"}' % a["host"]}],
                         "range": {"from": "now-1h", "to": "now"}})
    return page(ALERT, title=f"Case {aid}", a=a, b=brief(a), can_work=can_work(a, me), loki_q=loki_q,
                notes=db.execute("SELECT * FROM notes WHERE alert_id=? ORDER BY id", (aid,)).fetchall(),
                team=db.execute("SELECT * FROM users ORDER BY fullname").fetchall(),
                assignee=db.execute("SELECT * FROM users WHERE id=?", (a["assigned_to"],)).fetchone())


@app.post("/alert/<int:aid>/assign")
@login_required(admin=True)
def alert_assign(aid):
    db, me, a = get_db(), current_user(), load_alert(aid)
    u = db.execute("SELECT * FROM users WHERE id=?", (request.form.get("user_id"),)).fetchone()
    if not u:
        abort(400)
    if a["assigned_to"] == u["id"] and a["status"] != "Resolved":
        flash(f"{u['fullname']} already has this case.")
        return redirect(url_for("alert", aid=aid))
    previous = a["assigned_to"]
    status = "Assigned" if a["status"] in ("New", "Resolved") else a["status"]
    db.execute("UPDATE alerts SET assigned_to=?, status=?, resolved_at=NULL, updated=? WHERE id=?",
               (u["id"], status, now(), aid))
    add_note(db, aid, me["fullname"], "assign", f"Assigned to {u['fullname']}.")
    db.commit()
    queue_notification("assigned", aid, {"user_id": u["id"], "by": me["fullname"]})
    if previous and previous != u["id"]:          # the member it was taken from is told too
        queue_notification("unassigned", aid, {"user_id": previous, "by": me["fullname"], "to": u["fullname"]})
    flash(f"Assigned to {u['fullname']}; they are being notified.")
    return redirect(url_for("alert", aid=aid))


@app.post("/alert/<int:aid>/unassign")
@login_required(admin=True)
def alert_unassign(aid):
    db, me, a = get_db(), current_user(), load_alert(aid)
    u = db.execute("SELECT * FROM users WHERE id=?", (a["assigned_to"],)).fetchone()
    if not u:
        flash("Nobody is assigned to this case.")
        return redirect(url_for("alert", aid=aid))
    reason = clean(request.form.get("reason", ""), 300)
    status = a["status"] if a["status"] == "Resolved" else "New"      # back to the unassigned queue
    db.execute("UPDATE alerts SET assigned_to=NULL, status=?, updated=? WHERE id=?", (status, now(), aid))
    add_note(db, aid, me["fullname"], "assign",
             f"{u['fullname']} removed from the case." + (f"\nReason: {reason}" if reason else ""))
    db.commit()
    queue_notification("unassigned", aid, {"user_id": u["id"], "by": me["fullname"], "reason": reason})
    flash(f"{u['fullname']} was removed from the case and is being notified.")
    return redirect(url_for("alert", aid=aid))


@app.post("/alert/<int:aid>/status")
@login_required()
def alert_status(aid):
    db, me, a = get_db(), current_user(), load_alert(aid)
    if not can_work(a, me):
        abort(403)
    status, text = request.form.get("status"), request.form.get("text", "").strip()
    if status not in STATUSES[1:]:
        abort(400)
    if status == "Resolved" and not text:
        flash("Write what the cause was and what you did before resolving.")
        return redirect(url_for("alert", aid=aid))
    if status in ("Assigned", "Investigating") and not a["assigned_to"]:
        db.execute("UPDATE alerts SET assigned_to=? WHERE id=?", (me["id"], aid))
    db.execute("UPDATE alerts SET status=?, updated=?, resolved_at=? WHERE id=?",
               (status, now(), now() if status == "Resolved" else None, aid))
    add_note(db, aid, me["fullname"], "status", f"Status set to {status}." + (f"\n{text}" if text else ""))
    db.commit()
    return redirect(url_for("alert", aid=aid))


@app.post("/alert/<int:aid>/note")
@login_required()
def alert_note(aid):
    db, me, a = get_db(), current_user(), load_alert(aid)
    if not can_work(a, me):
        abort(403)
    text = request.form.get("text", "").strip()
    if text:
        add_note(db, aid, me["fullname"], "note", text[:4000])
        db.execute("UPDATE alerts SET updated=? WHERE id=?", (now(), aid))
        db.commit()
    return redirect(url_for("alert", aid=aid))


USERS = """<h1>Team</h1>
<table><tr><th>Username</th><th>Name</th><th>Role</th><th>Email</th><th>Phone</th><th>Own ntfy topic</th><th>Open cases</th><th></th></tr>
{% for u in team %}<tr><form method="post" action="{{ url_for('user_update', uid=u.id) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<td>{{ u.username }}</td><td><input name="fullname" value="{{ u.fullname }}" required></td>
<td><select name="role"><option {{ 'selected' if u.role == 'analyst' }}>analyst</option><option {{ 'selected' if u.role == 'admin' }}>admin</option></select></td>
<td><input name="email" value="{{ u.email }}" size="22"></td><td><input name="phone" value="{{ u.phone }}" size="13" placeholder="+2547..."></td>
<td><input name="ntfy_topic" value="{{ u.ntfy_topic or '' }}" size="20"></td>
<td>{{ u.open_cases }}</td><td><input name="password" type="password" placeholder="new password" size="13">
<button class="g">Save</button> {% if u.id != me.id %}<button class="d" name="delete" value="1" onclick="return confirm('Remove {{ u.username }}?')">Remove</button>{% endif %}</td>
</form></tr>{% endfor %}</table>
<h2>Add a member</h2>
<form class="row" method="post" action="{{ url_for('user_add') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<label>Username<input name="username" required pattern="[a-z][a-z0-9_.-]{1,30}"></label>
<label>Full name<input name="fullname" required></label>
<label>Role<select name="role"><option>analyst</option><option>admin</option></select></label>
<label>Email<input name="email" size="26" placeholder="name@group5.soc"></label>
<label>Phone<input name="phone" size="14" placeholder="+2547..."></label>
<label>Own ntfy topic<input name="ntfy_topic" size="20"></label>
<label>Password<input name="password" type="password" required minlength="8"></label><button>Add</button></form>
<p class="mut">Admins receive every new alert on the shared topic in Settings. When a case is assigned, only that member is notified:
by their email, phone and own ntfy topic, which they subscribe to in the ntfy app. Give each member a different, long, random topic. Phone numbers need the +254 form.</p>"""


@app.route("/users")
@login_required(admin=True)
def users():
    team = get_db().execute(
        "SELECT u.*, (SELECT COUNT(*) FROM alerts a WHERE a.assigned_to=u.id AND a.status!='Resolved') AS open_cases "
        "FROM users u ORDER BY u.role, u.fullname").fetchall()
    return page(USERS, title="Team", team=team)


def valid_contact(email, phone, topic=""):
    if topic and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", topic):
        return "An ntfy topic may only contain letters, digits, - and _."
    if email and not re.fullmatch(r"[^@\s,]+@[^@\s,]+", email):
        return "That email address does not look right."
    if phone and not re.fullmatch(r"\+\d{9,15}", phone):
        return "Phone numbers must look like +254712345678."
    return None


@app.post("/users/add")
@login_required(admin=True)
def user_add():
    f = {k: request.form.get(k, "").strip() for k in ("username", "fullname", "role", "email", "phone",
                                                       "ntfy_topic", "password")}
    f["username"] = f["username"].lower()
    err = valid_contact(f["email"], f["phone"], f["ntfy_topic"])
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,30}", f["username"]) or f["role"] not in ("admin", "analyst") or not f["fullname"]:
        err = "Check the username, name and role."
    elif len(f["password"]) < 8:
        err = "The password needs at least 8 characters."
    if not err:
        try:
            get_db().execute("INSERT INTO users (username, fullname, role, pw_hash, email, phone, ntfy_topic) "
                             "VALUES (?,?,?,?,?,?,?)",
                             (f["username"], f["fullname"], f["role"], generate_password_hash(f["password"]),
                              f["email"], f["phone"], f["ntfy_topic"]))
            get_db().commit()
        except sqlite3.IntegrityError:
            err = "That username is taken."
    flash(err or f"Added {f['fullname']}.")
    return redirect(url_for("users"))


@app.post("/users/<int:uid>")
@login_required(admin=True)
def user_update(uid):
    db, me = get_db(), current_user()
    if request.form.get("delete"):
        if uid == me["id"]:
            abort(400)
        db.execute("UPDATE alerts SET assigned_to=NULL, status='New' WHERE assigned_to=? AND status!='Resolved'", (uid,))
        db.execute("DELETE FROM users WHERE id=?", (uid,))
        db.commit()
        flash("Member removed; their open cases are unassigned again.")
        return redirect(url_for("users"))
    f = {k: request.form.get(k, "").strip() for k in ("fullname", "role", "email", "phone", "ntfy_topic", "password")}
    err = valid_contact(f["email"], f["phone"], f["ntfy_topic"])
    if f["role"] not in ("admin", "analyst") or not f["fullname"]:
        err = "Check the name and role."
    if uid == me["id"] and f["role"] != "admin":
        err = "You cannot remove your own admin role."
    if f["password"] and len(f["password"]) < 8:
        err = "The password needs at least 8 characters."
    if not err:
        db.execute("UPDATE users SET fullname=?, role=?, email=?, phone=?, ntfy_topic=? WHERE id=?",
                   (f["fullname"], f["role"], f["email"], f["phone"], f["ntfy_topic"], uid))
        if f["password"]:
            db.execute("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(f["password"]), uid))
        db.commit()
    flash(err or "Saved.")
    return redirect(url_for("users"))


SETTINGS = """<h1>Notification settings</h1>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf }}">
<fieldset><legend>Email (through the group5.soc mail server)</legend><div class="row">
<label>Enabled<select name="email_enabled"><option value="1" {{ 'selected' if c.email_enabled }}>yes</option><option value="0" {{ 'selected' if not c.email_enabled }}>no</option></select></label>
<label>Minimum level<select name="email_min_level">{% for l in LEVELS %}<option {{ 'selected' if l == c.email_min_level }}>{{ l }}</option>{% endfor %}</select></label>
<label>SMTP server<input name="smtp_host" value="{{ c.smtp_host }}"></label>
<label>Sender name<input name="email_from_name" value="{{ c.email_from_name }}" size="16"></label>
<label>From address<input name="email_from" value="{{ c.email_from }}" size="24"></label>
<label>Always also send to<input name="email_extra_to" value="{{ c.email_extra_to }}" size="34"></label></div></fieldset>
<fieldset><legend>SMS (Africa's Talking)</legend><div class="row">
<label>Enabled<select name="sms_enabled"><option value="1" {{ 'selected' if c.sms_enabled }}>yes</option><option value="0" {{ 'selected' if not c.sms_enabled }}>no</option></select></label>
<label>Minimum level<select name="sms_min_level">{% for l in LEVELS %}<option {{ 'selected' if l == c.sms_min_level }}>{{ l }}</option>{% endfor %}</select></label>
<label>Mode<select name="at_sandbox"><option value="1" {{ 'selected' if c.at_sandbox }}>sandbox (simulator)</option><option value="0" {{ 'selected' if not c.at_sandbox }}>live</option></select></label>
<label>Username<input name="at_username" value="{{ c.at_username }}" size="12"></label>
<label>API key<input name="at_api_key" type="password" size="30" placeholder="{{ 'saved - leave blank to keep' if c.at_api_key else 'paste the sandbox API key' }}"></label></div>
<p class="mut">In sandbox mode the username is "sandbox" and messages appear in the Africa's Talking simulator, not on a real phone.</p></fieldset>
<fieldset><legend>Phone push (ntfy)</legend><div class="row">
<label>Enabled<select name="ntfy_enabled"><option value="1" {{ 'selected' if c.ntfy_enabled }}>yes</option><option value="0" {{ 'selected' if not c.ntfy_enabled }}>no</option></select></label>
<label>Minimum level<select name="ntfy_min_level">{% for l in LEVELS %}<option {{ 'selected' if l == c.ntfy_min_level }}>{{ l }}</option>{% endfor %}</select></label>
<label>Server<input name="ntfy_server" value="{{ c.ntfy_server }}"></label>
<label>Topic<input name="ntfy_topic" value="{{ c.ntfy_topic }}" size="28"></label>
<label>Access token (optional)<input name="ntfy_token" type="password" size="18" placeholder="{{ 'saved' if c.ntfy_token else '' }}"></label></div>
<p class="mut">On the public ntfy.sh server the topic name is the only protection: use a long random one, and subscribe to it in the ntfy phone app.</p></fieldset>
<button>Save settings</button></form>
<h2>Send a test</h2>
<form class="row" method="post" action="{{ url_for('settings_test') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<label>Channel<select name="channel"><option>email</option><option>sms</option><option>ntfy</option></select></label>
<label>To (email address, +254 number, or a member's ntfy topic; blank ntfy = shared topic)<input name="target" size="34"></label>
<button class="g">Send test</button><span class="mut">Save first. The result appears under Notifications within a few seconds.</span></form>"""


@app.route("/settings", methods=["GET", "POST"])
@login_required(admin=True)
def settings():
    if request.method == "POST":
        f = request.form
        ch = {k: f.get(k) == "1" for k in ("email_enabled", "sms_enabled", "ntfy_enabled", "at_sandbox")}
        for k in ("email_min_level", "sms_min_level", "ntfy_min_level"):
            if f.get(k) in LEVELS:
                ch[k] = f[k]
        for k in ("smtp_host", "email_from", "email_from_name", "email_extra_to", "at_username",
                  "ntfy_server", "ntfy_topic"):
            ch[k] = f.get(k, "").strip()
        for k in ("at_api_key", "ntfy_token"):                # blank keeps the stored secret
            if f.get(k, "").strip():
                ch[k] = f[k].strip()
        if ch["ntfy_topic"] and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ch["ntfy_topic"]):
            flash("The ntfy topic may only contain letters, digits, - and _.")
        elif not re.match(r"https?://", ch["ntfy_server"]):
            flash("The ntfy server must start with http:// or https://.")
        else:
            save_config(ch)
            flash("Settings saved.")
        return redirect(url_for("settings"))
    return page(SETTINGS, title="Settings", c=CFG)


@app.post("/settings/test")
@login_required(admin=True)
def settings_test():
    channel, target = request.form.get("channel"), request.form.get("target", "").strip()
    if channel not in ("email", "sms", "ntfy") or (channel != "ntfy" and not target):
        flash("Choose a channel and give an address or number.")
        return redirect(url_for("settings"))
    queue_notification("test", None, {"channel": channel, "target": target})
    flash("Test queued. Check the Notifications page in a few seconds.")
    return redirect(url_for("deliveries"))


DELIVERIES = """<h1>Notifications sent</h1>
<table><tr><th>Time</th><th>Case</th><th>Event</th><th>Channel</th><th>To</th><th>Result</th></tr>
{% for d in rows %}<tr><td>{{ d.ts }}</td><td>{% if d.alert_id %}<a href="{{ url_for('alert', aid=d.alert_id) }}">#{{ d.alert_id }}</a>{% else %}-{% endif %}</td>
<td>{{ d.event }}</td><td>{{ d.channel }}</td><td>{{ d.target }}</td>
<td><span class="b {{ 'ok' if d.ok else 'fail' }}">{{ 'sent' if d.ok else 'failed' }}</span> <span class="mut">{{ d.error }}</span></td></tr>
{% else %}<tr><td colspan="6" class="mut">Nothing sent yet.</td></tr>{% endfor %}</table>"""


@app.route("/notifications")
@login_required(admin=True)
def deliveries():
    rows = get_db().execute("SELECT * FROM deliveries ORDER BY id DESC LIMIT 200").fetchall()
    return page(DELIVERIES, title="Notifications", rows=rows, refresh=10)


@app.route("/healthz")
def healthz():
    return jsonify(ok=True, queued=len(_notify_queue))


@app.errorhandler(403)
def forbidden(_e):
    return page("<h1>Not allowed</h1><p>Your account cannot do that.</p>", title="Not allowed"), 403


@app.errorhandler(404)
def missing(_e):
    return page("<h1>Not found</h1>", title="Not found"), 404


def create_admin(username, fullname, password, email="", phone=""):
    """Used by the installer: create or update the first admin."""
    init_db()
    db = connect()
    db.execute("INSERT INTO users (username, fullname, role, pw_hash, email, phone) VALUES (?,?,?,?,?,?) "
               "ON CONFLICT(username) DO UPDATE SET pw_hash=excluded.pw_hash, role='admin', fullname=excluded.fullname",
               (username, fullname, "admin", generate_password_hash(password), email, phone))
    db.commit()
    db.close()


def setup():
    load_config()
    init_db()
    app.secret_key = CFG["secret_key"]
    app.jinja_env.autoescape = True
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      MAX_CONTENT_LENGTH=2 * 1024 * 1024)


if __name__ == "__main__":
    setup()
    NotificationWorker().start()
    host, port = os.environ.get("SOC_GW_HOST", "0.0.0.0"), int(os.environ.get("SOC_GW_PORT", "5000"))
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        app.run(host=host, port=port, threaded=True)
