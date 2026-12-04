"""Settings, allowlist and statistics, all kept under DATA_DIR."""
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time

DATA_DIR = os.environ.get("DATA_DIR", "/var/lib/mikrokat")
ALLOWLIST_FILE = os.path.join(DATA_DIR, "allowlist.json")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
BLOCKS_FILE = os.path.join(DATA_DIR, "blocks.json")
SCHEDULE_FILE = os.path.join(DATA_DIR, "schedule.json")
DATABASE = os.path.join(DATA_DIR, "stats.db")
TLS_DIR = os.environ.get("TLS_DIR", "/var/lib/mikrokat-tls")
# HTTPS inspection is a compose profile. The tlsproxy container only exists when COMPOSE_PROFILES holds "https".
tls_available = "https" in [name.strip() for name in os.environ.get("COMPOSE_PROFILES", "").split(",")]
TLS_PORTS_TAKEN = (8088, 5636, 37008, 8443)
STATS_DAYS = 30

FIXED_ALLOWLIST = [ipaddress.ip_network(n.strip(), strict=False) for n in os.environ.get(
    "ALLOWLIST", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,fe80::/10,1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9").split(",") if n.strip()]

settings = {
    "mode": os.environ.get("MODE", "monitor").lower(),
    "severities": [s.strip() for s in os.environ.get("SEVERITIES", "1,2").split(",") if s.strip()],
    "ignore_sids": [s.strip() for s in os.environ.get("IGNORE_SIDS", "").split(",") if s.strip()],
    "dedupe_seconds": int(os.environ.get("DEDUPE_SECONDS", "300")),
    "retention_days": int(os.environ.get("RETENTION_DAYS", "7")),
    "block_timeout": os.environ.get("BLOCK_TIMEOUT", "1d"),
    "block_ipv6": os.environ.get("BLOCK_IPV6", "false").lower() == "true",
    "progressive": False,
    "block_steps": "1d 7d 30d",
    "health_minutes": 5,
    "rules_auto": "daily",
    "rules_hour": 4,
    "digest_enabled": False,
    "digest_hour": 8,
    "ai_enabled": False,
    "ai_url": "",
    "ai_model": "",
    "ai_key": "",
    "ai_language": "English",
    "tls_enabled": False,
    "tls_socks": True,
    "tls_socks_port": 1080,
    "tls_devices": [],
    "tls_bypass": [],
    "tls_bypass_saved": False,  # True once a save made the list on the page the whole list
    "tls_ca_generation": 0,
    "tls_ca_request": 0,
    "tls_ca_request_name": "Mikrokat Inspection CA",
    "tls_ca_request_cancel": 0,
    "tls_auto_remove": [],
    "tls_bank_list": True,  # skip the names of the bank list the proxy downloads
    "tls_log": True,  # keep the proxy's log of connections, and read it for the HTTPS proxy page
    "router_host": os.environ.get("ROUTER_HOST", ""),
    "router_user": os.environ.get("ROUTER_USER", "mikrokat"),
    "router_password": os.environ.get("ROUTER_PASSWORD", ""),
    "router_tls": os.environ.get("ROUTER_TLS", "false").lower() == "true",
    "router_tls_insecure": os.environ.get("ROUTER_TLS_INSECURE", "false").lower() == "true",
    "router_port": int(os.environ.get("ROUTER_PORT", "8729" if os.environ.get("ROUTER_TLS", "").lower() == "true" else "8728")),
    "address_list": os.environ.get("ADDRESS_LIST", "mikrokat"),
    "telegram_enabled": bool(os.environ.get("TELEGRAM_TOKEN", "")),
    "telegram_token": os.environ.get("TELEGRAM_TOKEN", ""),
    "telegram_chat": os.environ.get("TELEGRAM_CHATID", ""),
    "telegram_proxy": os.environ.get("TELEGRAM_PROXY", ""),
    "email_enabled": False,
    "email_host": "",
    "email_port": 587,
    "email_security": "starttls",
    "email_user": "",
    "email_password": "",
    "email_from": "",
    "email_to": "",
    "webhook_enabled": False,
    "webhook_url": "",
    "webhook_format": "json",
    "webhook_secret": "",
    "alert_file_enabled": False,
    "syslog_enabled": False,
    "syslog_host": "",
    "syslog_port": 514,
    "syslog_protocol": "udp",
    "password_hash": "",
    "builtin_off": [],
    "oidc_enabled": False,
    "oidc_label": "SSO",
    "oidc_issuer": "",
    "oidc_client_id": "",
    "oidc_client_secret": "",
    "oidc_group": "",
    "oidc_scopes": "openid profile email",
}
custom = []
networks = list(FIXED_ALLOWLIST)
blocks = {}
strikes = {}
router_uptime = 0
names = {}
problems = {}
schedule = {}
pending_hosts = {}
pending_peers = {}
pending_decrypted = {}
pending_decrypted_alerts = {}
HOST_DAYS = 7
CONN_DAYS = 7
CONN_SITES_PER_HOUR = 200
CONN_ACTIONS = ("inspected", "relayed", "refused")
STRIKE_DAYS = 90
lock = threading.Lock()
pending_alerts = {}
pending_addresses = {}
pending_countries = {}
activity = collections.deque(maxlen=300)
activity_changed = threading.Condition()
activity_last = 0


def activity_add(kind, text, **details):
    """Add a line to the live feed."""
    global activity_last
    with activity_changed:
        activity_last += 1
        activity.append({"id": activity_last, "time": time.strftime("%H:%M:%S"), "kind": kind, "text": text, **details})
        activity_changed.notify_all()


def activity_since(last, timeout):
    """Wait up to timeout seconds and return the feed entries newer than last."""
    with activity_changed:
        activity_changed.wait_for(lambda: activity_last > last, timeout)
        return [entry for entry in activity if entry["id"] > last]


def write_json(path, value):
    temp = path + ".tmp"
    with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as target:
        json.dump(value, target, indent=1)
    os.replace(temp, path)


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as source:
            return json.load(source)
    except (FileNotFoundError, ValueError):
        return default


def database():
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.execute("PRAGMA journal_mode=WAL")
    # The container's root filesystem is read-only: sorts and GROUP BY must not spill to a temporary file,
    # or they fail with "disk I/O error" once a table outgrows the page cache.
    connection.execute("PRAGMA temp_store=MEMORY")
    return connection


def load():
    global custom, router_uptime
    os.makedirs(DATA_DIR, exist_ok=True)
    settings.update(read_json(SETTINGS_FILE, {}))
    custom = read_json(ALLOWLIST_FILE, [])
    saved = read_json(BLOCKS_FILE, {})
    blocks.update(saved.get("blocks", {}))
    strikes.update(saved.get("strikes", {}))
    router_uptime = saved.get("router_uptime", 0)
    schedule.update(read_json(SCHEDULE_FILE, {}))
    rebuild_networks()
    write_tls_control()
    create_tables()


def create_tables():
    with database() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS hourly_alerts (hour TEXT, severity INT, sid INT, signature TEXT, count INT, PRIMARY KEY (hour, sid));
            CREATE TABLE IF NOT EXISTS hourly_addresses (hour TEXT, address TEXT, count INT, PRIMARY KEY (hour, address));
            CREATE TABLE IF NOT EXISTS hourly_countries (hour TEXT, country TEXT, count INT, PRIMARY KEY (hour, country));
            CREATE TABLE IF NOT EXISTS hourly_hosts (hour TEXT, address TEXT, sid INT, severity INT, signature TEXT, count INT, PRIMARY KEY (hour, address, sid));
            CREATE TABLE IF NOT EXISTS hourly_peers (hour TEXT, address TEXT, peer TEXT, count INT, PRIMARY KEY (hour, address, peer));
            CREATE TABLE IF NOT EXISTS hourly_decrypted (hour TEXT, address TEXT, count INT, PRIMARY KEY (hour, address));
            CREATE TABLE IF NOT EXISTS hourly_decrypted_alerts (hour TEXT PRIMARY KEY, count INT);
            CREATE TABLE IF NOT EXISTS hourly_conn (hour TEXT, device TEXT, action TEXT, reason TEXT, count INT, bytes INT, PRIMARY KEY (hour, device, action, reason));
            CREATE TABLE IF NOT EXISTS hourly_sites (hour TEXT, device TEXT, name TEXT, count INT, bytes INT, PRIMARY KEY (hour, device, name));
            CREATE TABLE IF NOT EXISTS conn_cursor (id INT PRIMARY KEY, inode INT, offset INT, head TEXT, prev TEXT);
            CREATE TABLE IF NOT EXISTS explanations (sid INT PRIMARY KEY, text TEXT, at TEXT);
            CREATE TABLE IF NOT EXISTS actions (at TEXT, address TEXT, severity INT, sid INT, signature TEXT, action TEXT, outbound INT);
        """)


def write_tls_control():
    """Write the control file the TLS proxy reads. Return an error message, or None when it worked.

    It holds no secret, so the proxy container can read it whoever owns it. The caller decides about the lock.
    """
    # Compose leaves a running proxy alone when the profile goes, and the tab to stop it goes too. The saved switch stays.
    config = {"enabled": tls_available and settings["tls_enabled"], "socks": settings["tls_socks"], "socks_port": settings["tls_socks_port"],
              "devices": list(settings["tls_devices"]), "bypass": list(settings["tls_bypass"]),
              "bypass_custom": settings["tls_bypass_saved"],
              "ca_generation": settings["tls_ca_generation"], "auto_remove": list(settings["tls_auto_remove"]),
              "ca_request": settings["tls_ca_request"], "ca_request_name": settings["tls_ca_request_name"],
              "ca_request_cancel": settings["tls_ca_request_cancel"], "log_connections": bool(settings["tls_log"]),
              "bank_list": bool(settings["tls_bank_list"])}
    path = os.path.join(TLS_DIR, "control", "config.json")
    temp = path + ".tmp"
    try:
        with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644), "w", encoding="utf-8") as target:
            json.dump(config, target)
        os.replace(temp, path)
    except OSError as failure:
        print(f"[mikrokat] cannot write the TLS control file: {failure}", flush=True)
        return "Saved, but the HTTPS inspection control file could not be written."
    return None


DECRYPTED_VLAN = 3900  # the TLS proxy rebuilds traffic on this VLAN, see the TLS inspection design


def is_decrypted(event):
    """True when the alert came from traffic the TLS proxy decrypted."""
    vlan = event.get("vlan")
    return DECRYPTED_VLAN in (vlan if isinstance(vlan, list) else [vlan])


TLS_SILENCE = 60  # seconds without a stats.json write before the proxy counts as stopped


def tls_running(status=None):
    """True when the proxy wrote its stats lately. It writes them every 10 seconds, even with the feature off."""
    at = (tls_status() if status is None else status).get("at")
    return isinstance(at, (int, float)) and not isinstance(at, bool) and time.time() - at <= TLS_SILENCE


def tls_status():
    """Return the counters the TLS proxy wrote, or {} when there are none yet or the file is not valid."""
    value = read_json(os.path.join(TLS_DIR, "state", "stats.json"), {})
    return value if isinstance(value, dict) else {}


def regenerate_ca():
    """Ask the TLS proxy for a new CA. Every device has to import the new certificate."""
    with lock:
        settings["tls_ca_generation"] += 1
        write_json(SETTINGS_FILE, settings)
    return write_tls_control()


CA_NAME_MAX = 64


def ca_name_error(name):
    """Return why a CA name is not acceptable, or None. Printable ASCII, no quotes or angle brackets."""
    if not 1 <= len(name) <= CA_NAME_MAX:
        return f"The CA name must have 1 to {CA_NAME_MAX} characters."
    if name != name.strip() or not all(" " <= c <= "~" for c in name) or any(c in name for c in "\"'<>"):
        return "The CA name may hold only printable ASCII characters, without quotes or angle brackets, and no space at either end."
    return None


def request_ca(name):
    """Ask the TLS proxy for a new key and signing request. Return an error message, or None when it worked.

    A counter, because the proxy acts when it changes. The key is made there and never leaves it.
    """
    error = ca_name_error(name)
    if error:
        return error
    with lock:
        settings["tls_ca_request"] += 1
        settings["tls_ca_request_name"] = name
        write_json(SETTINGS_FILE, settings)
    return write_tls_control()


def cancel_ca_request():
    """Ask the TLS proxy to delete the pending key and signing request. Return an error message, or None."""
    with lock:
        settings["tls_ca_request_cancel"] += 1
        write_json(SETTINGS_FILE, settings)
    return write_tls_control()


def upload_ca(chain, key):
    """Leave an uploaded CA for the TLS proxy. Return an error message, or None when it worked.

    With no key the certificate answers a pending request, and only it is left.

    Only the proxy can check it, and it deletes both files either way. The key goes first and the
    certificate last, each through a rename, so the proxy sees a pair only when it is whole.
    """
    paths = [os.path.join(TLS_DIR, "incoming", name) for name in ("own-ca.key", "own-ca.pem")]
    parts = list(zip(paths, (key, chain)))
    if not key:
        parts, paths = parts[1:], paths[1:]
    with lock:
        try:
            for path, data in parts:
                with open(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as target:
                    target.write(data)
                os.replace(path + ".tmp", path)
        except OSError as failure:
            print(f"[mikrokat] cannot store the uploaded CA: {failure}", flush=True)
            for path in paths + [path + ".tmp" for path in paths]:
                try:
                    os.remove(path)
                except OSError:
                    pass
            return "The upload could not be stored, so nothing has changed."
    return None


def remove_own_ca():
    """Ask the TLS proxy to stop using the uploaded CA. Return an error message, or None when it worked.

    A file, because an entry in the control file would stay there and take the next upload too.
    """
    try:
        with open(os.open(os.path.join(TLS_DIR, "incoming", "remove-own-ca"), os.O_WRONLY | os.O_CREAT, 0o600)):
            pass
    except OSError as failure:
        print(f"[mikrokat] cannot ask the proxy to remove the CA: {failure}", flush=True)
        return "The request could not be stored, so nothing has changed."
    return None


def remove_auto_bypass(device, name):
    """Ask the TLS proxy to drop one automatic bypass. Only the last 50 requests are kept."""
    with lock:
        settings["tls_auto_remove"] = (settings["tls_auto_remove"] + [{"device": device, "name": name, "at": int(time.time())}])[-50:]
        write_json(SETTINGS_FILE, settings)
    return write_tls_control()


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}:{digest.hex()}"


def has_password():
    return bool(settings["password_hash"] or os.environ.get("WEB_PASSWORD", ""))


def check_password(password):
    """Check against the password set on the page, or WEB_PASSWORD until one is set."""
    stored = settings["password_hash"]
    if stored:
        salt, digest = stored.split(":")
        return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex(), digest)
    expected = os.environ.get("WEB_PASSWORD", "")
    return bool(expected) and hmac.compare_digest(password.encode(), expected.encode())


def seconds(text):
    """Turn a RouterOS time like 1d2h3m4s into seconds."""
    units = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(value) * units[unit] for value, unit in re.findall(r"(\d+)([wdhms])", str(text)))


def save_blocks():
    write_json(BLOCKS_FILE, {"blocks": blocks, "strikes": strikes, "router_uptime": router_uptime})


def remember_block(address, comment, timeout):
    with lock:
        blocks[address] = {"comment": comment, "until": time.time() + seconds(timeout)}
        save_blocks()


def block_time_for(address):
    """Return how long to block: longer each time an address comes back, if that is turned on."""
    if not settings["progressive"]:
        return settings["block_timeout"]
    steps = settings["block_steps"].split()
    strike = strikes.get(address, {})
    count = strike.get("count", 0) if strike.get("last", 0) > time.time() - STRIKE_DAYS * 86400 else 0
    return steps[min(count, len(steps) - 1)]


def note_strike(address):
    with lock:
        now = time.time()
        old = strikes.get(address, {})
        count = old.get("count", 0) if old.get("last", 0) > now - STRIKE_DAYS * 86400 else 0
        strikes[address] = {"count": count + 1, "last": now}
        for key in [k for k, v in strikes.items() if v["last"] < now - STRIKE_DAYS * 86400]:
            del strikes[key]
        save_blocks()


def mark_schedule(key, value):
    schedule[key] = value
    write_json(SCHEDULE_FILE, schedule)


def name_of(ip):
    return names.get(ip, "")


def forget_block(address):
    with lock:
        if blocks.pop(address, None) is not None:
            save_blocks()


def active_blocks():
    """Return {address: entry} for blocks that have not run out yet."""
    now = time.time()
    with lock:
        for address in [a for a, e in blocks.items() if e["until"] <= now]:
            del blocks[address]
        return dict(blocks)


def note_router_uptime(value):
    """Store the uptime. Return True when it went backwards, which means the router restarted."""
    global router_uptime
    with lock:
        restarted = 0 < value < router_uptime
        router_uptime = value
        save_blocks()
    return restarted


def router_ready():
    return bool(settings["router_host"] and settings["router_password"])


def save_settings(form):
    """Validate and store the settings page. Return an error message, or None when it worked.

    Empty secret fields keep the stored value, so the page never has to show them.
    """
    mode = form.get("mode", "monitor")
    host = form.get("router_host", "").strip()
    user = form.get("router_user", "").strip()
    password = form.get("router_password", "") or settings["router_password"]
    address_list = form.get("address_list", "").strip()
    token = form.get("telegram_token", "").strip() or settings["telegram_token"]
    chat = form.get("telegram_chat", "").strip()
    notify = bool(form.get("telegram_enabled"))
    proxy = form.get("telegram_proxy", "").strip()
    if proxy.lower() == "none":
        proxy_value = ""
    elif proxy and not re.fullmatch(r"https?://\S{1,200}", proxy):
        return "The Telegram proxy looks like http://user:pass@host:port."
    else:
        proxy_value = proxy or settings["telegram_proxy"]
    email = bool(form.get("email_enabled"))
    email_host = form.get("email_host", "").strip()
    email_from = form.get("email_from", "").strip()
    email_to = form.get("email_to", "").strip()
    email_security = form.get("email_security", "starttls")
    webhook = bool(form.get("webhook_enabled"))
    webhook_url = form.get("webhook_url", "").strip() or settings["webhook_url"]
    if webhook_url.lower() == "none":
        webhook_url = ""
    webhook_format = form.get("webhook_format", "json")
    if email_security not in ("starttls", "tls", "none"):
        return "Unknown mail security."
    if email and not (email_host and email_from and email_to):
        return "Mail notifications need a server, a sender and a recipient."
    if any(address and not re.fullmatch(r"[^@\s]+@[^@\s]+", address) for address in [email_from] + re.split(r"[\s,]+", email_to)):
        return "Mail addresses look like name@example.com."
    syslog = bool(form.get("syslog_enabled"))
    syslog_host = form.get("syslog_host", "").strip()
    syslog_protocol = form.get("syslog_protocol", "udp")
    if syslog_protocol not in ("udp", "tcp"):
        return "Syslog uses UDP or TCP."
    if syslog and not syslog_host:
        return "Syslog needs a server address."
    if syslog_host and not re.fullmatch(r"[A-Za-z0-9.:-]{1,100}", syslog_host):
        return "The syslog address does not look right."
    if webhook_format not in ("json", "slack", "discord", "teams", "splunk"):
        return "Unknown webhook format."
    if webhook and not webhook_url:
        return "Webhook notifications need a URL."
    if webhook_url and not re.fullmatch(r"https?://\S{1,500}", webhook_url):
        return "The webhook URL starts with http:// or https://."
    steps = form.get("block_steps", "").split()
    if not steps or not all(re.fullmatch(r"\d+[smhdw]", step) for step in steps):
        return "Block steps look like 1d 7d 30d."
    rules_auto = form.get("rules_auto", "daily")
    if rules_auto not in ("off", "daily", "weekly"):
        return "Unknown rule update schedule."
    ai = bool(form.get("ai_enabled"))
    ai_url = form.get("ai_url", "").strip().rstrip("/")
    ai_model = form.get("ai_model", "").strip()
    if ai_url and not re.fullmatch(r"https?://\S{1,300}", ai_url):
        return "The AI address starts with http:// or https://."
    if ai and not (ai_url and ai_model):
        return "Explain needs an address and a model."
    oidc = bool(form.get("oidc_enabled"))
    oidc_issuer = form.get("oidc_issuer", "").strip()
    oidc_client = form.get("oidc_client_id", "").strip()
    oidc_secret = form.get("oidc_client_secret", "") or settings["oidc_client_secret"]
    oidc_group = form.get("oidc_group", "").strip()
    if oidc_issuer and not re.fullmatch(r"https?://\S{1,300}", oidc_issuer):
        return "The issuer URL starts with https://."
    if oidc and not (oidc_issuer and oidc_client and oidc_secret and oidc_group):
        return "Single sign-on needs the issuer, client ID, client secret and an allowed group."
    new_password = form.get("new_password", "")
    if new_password and len(new_password) < 12:
        return "The new password needs at least 12 characters."
    if new_password != form.get("new_password2", ""):
        return "The two passwords do not match."
    severities = [s for s in ("1", "2", "3") if form.get(f"severity{s}")]
    sids = [s for s in re.split(r"[\s,]+", form.get("ignore_sids", "")) if s]
    timeout = form.get("block_timeout", "").strip()
    if mode not in ("monitor", "block"):
        return "Unknown mode."
    if mode == "block" and not (host and password):
        return "Automatic blocking needs the router address and password."
    if host and not re.fullmatch(r"[A-Za-z0-9.:-]{1,100}", host):
        return "The router address does not look right."
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,50}", address_list):
        return "The address list name can use letters, numbers, - and _."
    if chat and not re.fullmatch(r"-?\d{1,20}|@\w{1,64}", chat):
        return "The chat ID is a number or an @channel name."
    if notify and not (token and chat):
        return "Telegram notifications need a bot token and a chat ID."
    if not severities:
        return "Pick at least one severity."
    if not all(s.isdigit() for s in sids):
        return "Ignored rules must be numbers."
    if not re.fullmatch(r"\d+[smhdw]", timeout):
        return "The block time looks like 12h or 1d."
    try:
        dedupe, retention, port = int(form.get("dedupe_seconds", "")), int(form.get("retention_days", "")), int(form.get("router_port", ""))
        email_port = int(form.get("email_port") or 587)
        rules_hour, digest_hour = int(form.get("rules_hour") or 4), int(form.get("digest_hour") or 8)
        health_minutes = int(form.get("health_minutes") or 5)
        syslog_port = int(form.get("syslog_port") or 514)
    except ValueError:
        return "Repeat time, log days and router port must be numbers."
    if not (0 <= rules_hour <= 23 and 0 <= digest_hour <= 23):
        return "Hours go from 0 to 23."
    if not 1 <= health_minutes <= 1440:
        return "The traffic alarm goes from 1 to 1440 minutes."
    if not 0 <= dedupe <= 86400 or not 1 <= retention <= 90:
        return "Repeat time goes from 0 to 86400 seconds, log days from 1 to 90."
    tls = tls_available and bool(form.get("tls_enabled"))
    tls_devices, tls_bypass, tls_port = [], [], 1080
    if tls_available:
        for line in form.get("tls_devices", "").splitlines():
            if line.strip():
                try:
                    address = str(ipaddress.ip_address(line.strip()))
                except ValueError:
                    return f"Not a valid device address: {line.strip()[:60]}"
                if address not in tls_devices:
                    tls_devices.append(address)
        if len(tls_devices) > 64:
            return "HTTPS inspection takes at most 64 devices."
        for line in form.get("tls_bypass", "").splitlines():
            name = line.strip().lower()
            if name:
                if not re.fullmatch(r"(\*\.)?[a-z0-9._-]{1,253}", name):
                    return f"Not a valid name to skip: {line.strip()[:60]}. Use example.com or *.example.com."
                if name not in tls_bypass:
                    tls_bypass.append(name)
        if len(tls_bypass) > 500:
            return "HTTPS inspection skips at most 500 names."
        try:
            tls_port = int(form.get("tls_socks_port") or 1080)
        except ValueError:
            return "The SOCKS port must be a number."
        if not 1024 <= tls_port <= 65535 or tls_port in TLS_PORTS_TAKEN:
            return "The SOCKS port goes from 1024 to 65535, and not 8088, 5636, 37008 or 8443."
        if tls and not tls_devices:
            return "HTTPS inspection needs at least one device."
    with lock:
        settings.update(mode=mode, severities=severities, ignore_sids=sids, dedupe_seconds=dedupe, retention_days=retention,
                        block_timeout=timeout, block_ipv6=bool(form.get("block_ipv6")), telegram_proxy=proxy_value, router_host=host, router_user=user, router_password=password, router_port=port,
                        router_tls=bool(form.get("router_tls")), router_tls_insecure=bool(form.get("router_tls_insecure")),
                        address_list=address_list, telegram_enabled=notify, telegram_token=token, telegram_chat=chat)
        settings.update(alert_file_enabled=bool(form.get("alert_file_enabled")), syslog_enabled=syslog, syslog_host=syslog_host, syslog_port=syslog_port,
                        syslog_protocol=syslog_protocol, email_enabled=email, email_host=email_host, email_port=email_port, email_security=email_security,
                        email_user=form.get("email_user", "").strip(), email_password=form.get("email_password", "") or settings["email_password"],
                        email_from=email_from, email_to=email_to, webhook_enabled=webhook, webhook_url=webhook_url, webhook_format=webhook_format,
                        webhook_secret=form.get("webhook_secret", "").strip() or settings["webhook_secret"])
        settings.update(progressive=bool(form.get("progressive")), block_steps=" ".join(steps), rules_auto=rules_auto, rules_hour=rules_hour,
                        health_minutes=health_minutes, digest_enabled=bool(form.get("digest_enabled")), digest_hour=digest_hour, ai_enabled=ai, ai_url=ai_url,
                        ai_model=ai_model, ai_key=form.get("ai_key", "") or settings["ai_key"], ai_language=form.get("ai_language", "").strip()[:30] or "English")
        settings.update(oidc_enabled=oidc, oidc_issuer=oidc_issuer, oidc_client_id=oidc_client, oidc_client_secret=oidc_secret, oidc_group=oidc_group,
                        oidc_label=form.get("oidc_label", "").strip()[:30] or "SSO", oidc_scopes=form.get("oidc_scopes", "").strip() or "openid profile email")
        if tls_available:  # without the profile the tab is not on the page, and the saved values stay as they are
            settings.update(tls_log=bool(form.get("tls_log")), tls_bank_list=bool(form.get("tls_bank_list")))
            settings.update(tls_enabled=tls, tls_socks=bool(form.get("tls_socks")), tls_socks_port=tls_port, tls_devices=tls_devices)
            if "tls_bypass" in form:
                # The field holds the whole list, defaults included, unless the page could not read them.
                settings.update(tls_bypass=tls_bypass, tls_bypass_saved=settings["tls_bypass_saved"] or not form.get("tls_bypass_partial"))
        if new_password:
            settings["password_hash"] = hash_password(new_password)
        write_json(SETTINGS_FILE, settings)
    return write_tls_control()


def ignore_sid(sid):
    with lock:
        if str(sid) not in settings["ignore_sids"]:
            settings["ignore_sids"].append(str(sid))
            write_json(SETTINGS_FILE, settings)


def rebuild_networks():
    global networks
    active = [n for n in FIXED_ALLOWLIST if str(n) not in settings["builtin_off"]]
    networks = active + [ipaddress.ip_network(e["network"]) for e in custom]


def allowed(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks if addr.version == net.version)


def add_allowed(value, note):
    """Add an address or network. Return an error message, or None when it worked."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return f"Not a valid address or network: {value}"
    if network.prefixlen == 0:
        return "A network that covers everything would turn detection off."
    with lock:
        if any(e["network"] == str(network) for e in custom):
            return f"{network} is already on the list."
        custom.append({"network": str(network), "note": note.strip()[:120], "added": time.strftime("%Y-%m-%d %H:%M")})
        write_json(ALLOWLIST_FILE, custom)
        rebuild_networks()
    return None


def set_builtin(value, enabled):
    """Turn one built-in allowlist entry on or off."""
    if value not in [str(n) for n in FIXED_ALLOWLIST]:
        return
    with lock:
        off = [n for n in settings["builtin_off"] if n != value]
        settings["builtin_off"] = off if enabled else off + [value]
        write_json(SETTINGS_FILE, settings)
        rebuild_networks()


def remove_allowed(value):
    with lock:
        custom[:] = [e for e in custom if e["network"] != value]
        write_json(ALLOWLIST_FILE, custom)
        rebuild_networks()


def count_alert(event, address, country=""):
    """Count an alert in memory. flush() writes the counters out in one go."""
    alert = event.get("alert") or {}
    hour = time.strftime("%Y-%m-%d %H")
    key = (hour, alert.get("severity", 3), alert.get("signature_id", 0), str(alert.get("signature", ""))[:200])
    pending_alerts[key] = pending_alerts.get(key, 0) + 1
    if address:
        key = (hour, address)
        pending_addresses[key] = pending_addresses.get(key, 0) + 1
    if country:
        key = (hour, country)
        pending_countries[key] = pending_countries.get(key, 0) + 1
    if is_decrypted(event):
        pending_decrypted_alerts[hour] = pending_decrypted_alerts.get(hour, 0) + 1
    source, destination = event.get("src_ip"), event.get("dest_ip")
    for side, peer in ((source, destination), (destination, source)):
        if side and peer:
            key = (hour, side, alert.get("signature_id", 0), alert.get("severity", 3), str(alert.get("signature", ""))[:200])
            pending_hosts[key] = pending_hosts.get(key, 0) + 1
            key = (hour, side, peer)
            pending_peers[key] = pending_peers.get(key, 0) + 1
            if is_decrypted(event):
                key = (hour, side)
                pending_decrypted[key] = pending_decrypted.get(key, 0) + 1


def flush():
    if not (pending_alerts or pending_addresses or pending_countries):
        return
    alerts, addresses, countries = dict(pending_alerts), dict(pending_addresses), dict(pending_countries)
    hosts, peers, decrypted = dict(pending_hosts), dict(pending_peers), dict(pending_decrypted)
    decrypted_alerts = dict(pending_decrypted_alerts)
    pending_decrypted_alerts.clear()
    pending_alerts.clear()
    pending_addresses.clear()
    pending_countries.clear()
    pending_hosts.clear()
    pending_peers.clear()
    pending_decrypted.clear()
    with database() as db:
        db.executemany("""INSERT INTO hourly_alerts VALUES (?, ?, ?, ?, ?)
                          ON CONFLICT (hour, sid) DO UPDATE SET count = count + excluded.count""",
                       [(*k, v) for k, v in alerts.items()])
        db.executemany("""INSERT INTO hourly_addresses VALUES (?, ?, ?)
                          ON CONFLICT (hour, address) DO UPDATE SET count = count + excluded.count""",
                       [(*k, v) for k, v in addresses.items()])
        db.executemany("""INSERT INTO hourly_countries VALUES (?, ?, ?)
                          ON CONFLICT (hour, country) DO UPDATE SET count = count + excluded.count""",
                       [(*k, v) for k, v in countries.items()])
        db.executemany("""INSERT INTO hourly_hosts VALUES (?, ?, ?, ?, ?, ?)
                          ON CONFLICT (hour, address, sid) DO UPDATE SET count = count + excluded.count""",
                       [(*k, v) for k, v in hosts.items()])
        db.executemany("""INSERT INTO hourly_peers VALUES (?, ?, ?, ?)
                          ON CONFLICT (hour, address, peer) DO UPDATE SET count = count + excluded.count""",
                       [(*k, v) for k, v in peers.items()])
        db.executemany("""INSERT INTO hourly_decrypted VALUES (?, ?, ?)
                          ON CONFLICT (hour, address) DO UPDATE SET count = count + excluded.count""",
                       [(*k, v) for k, v in decrypted.items()])
        db.executemany("""INSERT INTO hourly_decrypted_alerts VALUES (?, ?)
                          ON CONFLICT (hour) DO UPDATE SET count = count + excluded.count""", list(decrypted_alerts.items()))


def record_action(address, alert, action, outbound):
    with database() as db:
        db.execute("INSERT INTO actions VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (time.strftime("%Y-%m-%d %H:%M:%S"), address, alert.get("severity"), alert.get("signature_id"),
                    str(alert.get("signature", ""))[:200], action, int(outbound)))


def prune():
    limit = time.strftime("%Y-%m-%d %H", time.localtime(time.time() - STATS_DAYS * 86400))
    recent = time.strftime("%Y-%m-%d %H", time.localtime(time.time() - HOST_DAYS * 86400))
    with database() as db:
        db.execute("DELETE FROM hourly_hosts WHERE hour < ?", (recent,))
        db.execute("DELETE FROM hourly_peers WHERE hour < ?", (recent,))
        db.execute("DELETE FROM hourly_decrypted WHERE hour < ?", (recent,))
        db.execute("DELETE FROM hourly_decrypted_alerts WHERE hour < ?", (recent,))
        conn_limit = time.strftime("%Y-%m-%d %H", time.localtime(time.time() - CONN_DAYS * 86400))
        db.execute("DELETE FROM hourly_conn WHERE hour < ?", (conn_limit,))
        db.execute("DELETE FROM hourly_sites WHERE hour < ?", (conn_limit,))
        db.execute("DELETE FROM hourly_alerts WHERE hour < ?", (limit,))
        db.execute("DELETE FROM hourly_addresses WHERE hour < ?", (limit,))
        db.execute("DELETE FROM hourly_countries WHERE hour < ?", (limit,))
        db.execute("DELETE FROM actions WHERE rowid NOT IN (SELECT rowid FROM actions ORDER BY at DESC LIMIT 2000)")


def since_yesterday():
    return time.strftime("%Y-%m-%d %H", time.localtime(time.time() - 23 * 3600))


def hourly_series():
    """Return 24 (label, important, informational) rows, oldest first, including empty hours."""
    hours = [time.strftime("%Y-%m-%d %H", time.localtime(time.time() - i * 3600)) for i in range(23, -1, -1)]
    with database() as db:
        rows = db.execute("""SELECT hour, SUM(CASE WHEN severity <= 2 THEN count ELSE 0 END), SUM(CASE WHEN severity > 2 THEN count ELSE 0 END)
                             FROM hourly_alerts WHERE hour >= ? GROUP BY hour""", (hours[0],)).fetchall()
    found = {r[0]: r[1:] for r in rows}
    return [(h[-2:] + ":00", *found.get(h, (0, 0))) for h in hours]


def top_rules(limit=8):
    with database() as db:
        return db.execute("""SELECT sid, MIN(severity), signature, SUM(count) AS total FROM hourly_alerts WHERE hour >= ?
                             GROUP BY sid ORDER BY MIN(severity) <= 2 DESC, total DESC LIMIT ?""", (since_yesterday(), limit)).fetchall()


def top_addresses(limit=8):
    with database() as db:
        return db.execute("""SELECT address, SUM(count) AS total FROM hourly_addresses WHERE hour >= ?
                             GROUP BY address ORDER BY total DESC LIMIT ?""", (since_yesterday(), limit)).fetchall()


def countries_today():
    with database() as db:
        return db.execute("""SELECT country, SUM(count) AS total FROM hourly_countries WHERE hour >= ?
                             GROUP BY country ORDER BY total DESC""", (since_yesterday(),)).fetchall()


def top_hosts(limit=8):
    """Internal hosts with the most alerts in the last 24 hours, important ones first."""
    with database() as db:
        rows = db.execute("""SELECT address, SUM(CASE WHEN severity <= 2 THEN count ELSE 0 END) AS important, SUM(count) AS total
                             FROM hourly_hosts WHERE hour >= ? GROUP BY address ORDER BY important DESC, total DESC LIMIT 200""", (since_yesterday(),)).fetchall()
    return [r for r in rows if allowed(r[0])][:limit]


def host_summary(address):
    """Return (rules, peers, actions, first seen, last seen) for one address, from the last 7 days."""
    with database() as db:
        rules = db.execute("""SELECT sid, MIN(severity), signature, SUM(count) AS total, MAX(hour) FROM hourly_hosts WHERE address = ?
                              GROUP BY sid ORDER BY MIN(severity), total DESC LIMIT 30""", (address,)).fetchall()
        peers = db.execute("""SELECT peer, SUM(count) AS total FROM hourly_peers WHERE address = ?
                              GROUP BY peer ORDER BY total DESC LIMIT 15""", (address,)).fetchall()
        taken = db.execute("SELECT at, severity, sid, signature, action FROM actions WHERE address = ? ORDER BY at DESC LIMIT 15", (address,)).fetchall()
        first, last = db.execute("SELECT MIN(hour), MAX(hour) FROM hourly_hosts WHERE address = ?", (address,)).fetchone()
    return rules, peers, taken, first, last


def decrypted_count(address, days=7):
    """Return how many alerts on decrypted traffic involved this address in the last days."""
    since = time.strftime("%Y-%m-%d %H", time.localtime(time.time() - days * 86400))
    with database() as db:
        return db.execute("SELECT COALESCE(SUM(count), 0) FROM hourly_decrypted WHERE address = ? AND hour >= ?", (address, since)).fetchone()[0]


def rule_facts(sid):
    """Return (signature, severity, alerts in the last 24 hours) for a rule."""
    with database() as db:
        return db.execute("SELECT MAX(signature), MIN(severity), SUM(CASE WHEN hour >= ? THEN count ELSE 0 END) FROM hourly_alerts WHERE sid = ?",
                          (since_yesterday(), sid)).fetchone()


def saved_explanation(sid):
    with database() as db:
        row = db.execute("SELECT text FROM explanations WHERE sid = ?", (sid,)).fetchone()
    return row[0] if row else None


def save_explanation(sid, text):
    with database() as db:
        db.execute("INSERT OR REPLACE INTO explanations VALUES (?, ?, ?)", (sid, text, time.strftime("%Y-%m-%d %H:%M")))


def recent_actions(limit=10):
    with database() as db:
        return db.execute("SELECT at, address, severity, sid, signature, action, outbound FROM actions ORDER BY at DESC LIMIT ?", (limit,)).fetchall()


def actions_today():
    with database() as db:
        return db.execute("SELECT COUNT(*) FROM actions WHERE at >= ? AND (action LIKE 'Blocked%' OR action LIKE 'Would block%')", (since_yesterday(),)).fetchone()[0]


def rule_names():
    with database() as db:
        return dict(db.execute("SELECT sid, MAX(signature) FROM hourly_alerts GROUP BY sid").fetchall())


def decrypted_alerts(days=1):
    """Return how many alerts came from decrypted traffic in the last days. Each alert counts once."""
    with database() as db:
        return db.execute("SELECT COALESCE(SUM(count), 0) FROM hourly_decrypted_alerts WHERE hour >= ?", (conn_since(days),)).fetchone()[0]


# The connection log of the TLS proxy. It holds what the proxy did with each connection and never any content.
CONN_CHUNK = 4 * 2**20
CONN_TAIL = 2 * 2**20
CONN_RECENT = 200
CONN_REFUSED_DEVICE = "(refused)"
CONN_DEVICES_SEEN = 100


def conn_path():
    return os.path.join(TLS_DIR, "state", "connections.jsonl")


def conn_record(text):
    """Return a log line as a clean dict, or None when it is not a record we understand."""
    try:
        r = json.loads(text)
    except ValueError:
        return None
    if not isinstance(r, dict):
        return None

    def count(value):
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None

    at, up, down = r.get("at"), count(r.get("up")), count(r.get("down"))
    if not isinstance(at, int) or isinstance(at, bool) or at <= 0 or up is None or down is None or r.get("action") not in CONN_ACTIONS:
        return None
    text_fields = {key: r.get(key, "") for key in ("device", "name", "ip", "reason")}
    if not all(isinstance(v, str) for v in text_fields.values()) or not text_fields["device"]:
        return None
    return {"at": at, "up": up, "down": down, "action": r["action"], "port": count(r.get("port")) or 0, "ms": count(r.get("ms")) or 0,
            **{k: v[:253] for k, v in text_fields.items()}}


def conn_read(path, offset):
    """Return the records after offset and the offset after the last whole line. A half-written line waits."""
    try:
        with open(path, "rb") as source:
            source.seek(offset)
            data = source.read(CONN_CHUNK)
    except OSError:
        return [], offset
    end = data.rfind(b"\n") + 1
    if end == 0 and len(data) >= CONN_CHUNK:
        end = len(data)  # one line longer than any record: skip it
    records = [conn_record(line) for line in data[:end].decode("utf-8", "replace").splitlines()]
    return [r for r in records if r], offset + end


def conn_head(path):
    """The first bytes of a file, which tell it from another file that got the same inode."""
    try:
        with open(path, "rb") as source:
            return source.read(256).hex()
    except OSError:
        return ""


def conn_same(inode, head, other_inode, other_head):
    """True when two looks at a file are of the same file. A file only grows, so one head starts with the other."""
    return inode == other_inode and (head.startswith(other_head) or other_head.startswith(head))


def prev_identity(text):
    inode, _, head = text.partition(":")
    return (int(inode) if inode.isdigit() else None), head


def read_connections():
    """Add the new lines of the proxy's log to the hourly tables. Return how many records it took.

    The place it stopped is kept in the database, in the same transaction as the counts, so a restart neither
    loses nor repeats a line. A rotation is told by the inode: the rest of the old file, now .1, comes first.
    """
    path = conn_path()
    try:
        current = os.stat(path)
    except OSError:
        return 0
    with database() as db:
        saved = db.execute("SELECT inode, offset, head, prev FROM conn_cursor WHERE id = 1").fetchone()
    head = conn_head(path)
    inode, offset, old_head, prev = saved if saved else (None, 0, "", "")
    if inode is None:
        steps = [(path + ".1", 0), (path, 0)]
    elif not conn_same(inode, old_head, current.st_ino, head):
        # Rotated, or replaced. An inode can be reused, so the first bytes are compared too.
        steps = [(path, 0)]
        try:
            backup = os.stat(path + ".1").st_ino, conn_head(path + ".1")
            if conn_same(inode, old_head, *backup):
                steps.insert(0, (path + ".1", offset))
            elif not conn_same(*prev_identity(prev), *backup):  # a file we never followed, born after our place in the old one
                steps.insert(0, (path + ".1", 0))
        except OSError:
            pass
        prev = f"{inode}:{old_head}"
    else:
        steps = [(path, offset if offset <= current.st_size else 0)]
    records, new_offset = [], offset
    for step_path, step_offset in steps:
        while True:
            found, after = conn_read(step_path, step_offset)
            records += found
            progress = after > step_offset
            step_offset = after
            if step_path == path:
                new_offset = after
            try:
                done = after >= os.path.getsize(step_path)
            except OSError:
                done = True
            if not progress or done:
                break
    cutoff = time.time() - CONN_DAYS * 86400
    records = [r for r in records if r["at"] >= cutoff]
    counts, sites = {}, {}
    for r in records:
        hour = time.strftime("%Y-%m-%d %H", time.localtime(r["at"]))
        size = r["up"] + r["down"]
        # A scan from many addresses would add a row for each one, so refused sources share a row.
        device = CONN_REFUSED_DEVICE if r["action"] == "refused" else r["device"]
        c = counts.setdefault((hour, device, r["action"], r["reason"]), [0, 0])
        c[0] += 1
        c[1] += size
        if r["action"] != "refused" and r["name"]:
            c = sites.setdefault((hour, r["device"], r["name"]), [0, 0])
            c[0] += 1
            c[1] += size
    with database() as db:
        db.executemany("""INSERT INTO hourly_conn VALUES (?, ?, ?, ?, ?, ?)
                          ON CONFLICT (hour, device, action, reason) DO UPDATE SET count = count + excluded.count, bytes = bytes + excluded.bytes""",
                       [(*k, *v) for k, v in counts.items()])
        db.executemany("""INSERT INTO hourly_sites VALUES (?, ?, ?, ?, ?)
                          ON CONFLICT (hour, device, name) DO UPDATE SET count = count + excluded.count, bytes = bytes + excluded.bytes""",
                       [(*k, *v) for k, v in sites.items()])
        for hour in {k[0] for k in sites}:
            db.execute("""DELETE FROM hourly_sites WHERE hour = ? AND rowid NOT IN
                          (SELECT rowid FROM hourly_sites WHERE hour = ? ORDER BY bytes DESC, count DESC, name LIMIT ?)""", (hour, hour, CONN_SITES_PER_HOUR))
        db.execute("INSERT OR REPLACE INTO conn_cursor VALUES (1, ?, ?, ?, ?)", (current.st_ino, new_offset, head, prev))
    return len(records)


def conn_since(days):
    return since_yesterday() if days == 1 else time.strftime("%Y-%m-%d %H", time.localtime(time.time() - days * 86400))


def conn_hourly():
    """Return 24 (label, inspected, passed) rows, oldest first, including empty hours."""
    hours = [time.strftime("%Y-%m-%d %H", time.localtime(time.time() - i * 3600)) for i in range(23, -1, -1)]
    with database() as db:
        rows = db.execute("""SELECT hour, SUM(CASE WHEN action = 'inspected' THEN count ELSE 0 END), SUM(CASE WHEN action = 'relayed' THEN count ELSE 0 END)
                             FROM hourly_conn WHERE hour >= ? GROUP BY hour""", (hours[0],)).fetchall()
    found = {r[0]: r[1:] for r in rows}
    return [(h[-2:] + ":00", *found.get(h, (0, 0))) for h in hours]


def conn_totals(days=1):
    """Return the connections by action and the bytes through the proxy. Refused connections carry none."""
    with database() as db:
        rows = db.execute("SELECT action, SUM(count), SUM(bytes) FROM hourly_conn WHERE hour >= ? GROUP BY action", (conn_since(days),)).fetchall()
    out = {"inspected": 0, "relayed": 0, "refused": 0, "bytes": 0}
    for action, count, size in rows:
        out[action] = int(count)
        out["bytes"] += int(size)
    return out


def conn_reasons():
    """Return (action, reason, connections, bytes) for the last 24 hours, relayed and refused, biggest first."""
    with database() as db:
        return db.execute("""SELECT action, reason, SUM(count) AS total, SUM(bytes) FROM hourly_conn WHERE hour >= ? AND action != 'inspected'
                             GROUP BY action, reason ORDER BY total DESC, action DESC, reason""", (conn_since(1),)).fetchall()


def conn_sites(by="count", limit=10):
    """Return (name, connections, bytes) for the last 24 hours, biggest first."""
    order = "SUM(bytes) DESC, SUM(count) DESC" if by == "bytes" else "SUM(count) DESC, SUM(bytes) DESC"
    with database() as db:
        return db.execute(f"SELECT name, SUM(count), SUM(bytes) FROM hourly_sites WHERE hour >= ? GROUP BY name ORDER BY {order}, name LIMIT ?",
                          (conn_since(1), limit)).fetchall()


def conn_devices(limit=20):
    """Return (device, bytes, connections) for the last 24 hours, the biggest first. Refused sources are left out."""
    with database() as db:
        return db.execute("""SELECT device, SUM(bytes) AS size, SUM(count) FROM hourly_conn WHERE hour >= ? AND action != 'refused'
                             GROUP BY device ORDER BY size DESC, device LIMIT ?""", (conn_since(1), limit)).fetchall()


def conn_devices_seen():
    """Return the devices with a connection in the last 24 hours, for the filter, at most 100. Refused sources are left out."""
    with database() as db:
        return [r[0] for r in db.execute("SELECT DISTINCT device FROM hourly_conn WHERE hour >= ? AND action != 'refused' ORDER BY device LIMIT ?",
                                         (conn_since(1), CONN_DEVICES_SEEN))]


def delete_connection_log():
    """Ask the TLS proxy to delete the log and its backup, and empty the tables made from it. Return an error message, or None.

    The place read so far is kept, so lines still in the file before the proxy removes it are not counted again.
    """
    try:
        with open(os.open(os.path.join(TLS_DIR, "incoming", "delete-conn-log"), os.O_WRONLY | os.O_CREAT, 0o600)):
            pass
    except OSError as failure:
        print(f"[mikrokat] cannot ask the proxy to delete the connection log: {failure}", flush=True)
        return "The request could not be stored, so nothing has changed."
    with database() as db:
        db.execute("DELETE FROM hourly_conn")
        db.execute("DELETE FROM hourly_sites")
    return None


def conn_tail(path, size):
    """Return the last size bytes of path as whole lines, or [] if it cannot be read."""
    try:
        with open(path, "rb") as source:
            length = source.seek(0, os.SEEK_END)
            start = max(0, length - size)
            source.seek(start)
            data = source.read()
    except OSError:
        return []
    lines = data.decode("utf-8", "replace").splitlines()
    return lines[1:] if start and lines else lines


def conn_recent(device="", site="", limit=CONN_RECENT):
    """Return the latest records from the log itself, newest first, optionally of one device and with a part of the site name."""
    lines = conn_tail(conn_path(), CONN_TAIL)
    if len(lines) < 4000:
        lines = conn_tail(conn_path() + ".1", CONN_TAIL) + lines
    site = site.lower()
    out = []
    for text in reversed(lines):
        r = conn_record(text)
        if r and (not device or r["device"] == device) and (not site or site in r["name"].lower()):
            out.append(r)
            if len(out) >= limit:
                break
    return out
