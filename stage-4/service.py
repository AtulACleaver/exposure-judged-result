import base64
import hmac
import hashlib
import itertools
import json
import os
import re
import secrets
import sqlite3
import threading
from collections import OrderedDict
from functools import cmp_to_key
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


DB_PATH = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3")
EXPORT_FORMAT = "exposure-stage2-v1"
SIGNED_EXPORT_FORMAT = "exposure-stage2-v2"
STAGE1_EXPORT_FORMAT = "exposure-stage1-v1"
STAGE1_SIGNED_EXPORT_FORMAT = "exposure-stage1-v2"
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
PLAIN_VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
WREN_VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")
HERON_VERSION_RE = re.compile(r"^(?:(0|[1-9][0-9]{0,8})!)?((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})(?:(a|b|rc)(0|[1-9][0-9]{0,8})|\.(post|dev)(0|[1-9][0-9]{0,8}))?$")
CRANE_VERSION_RE = re.compile(r"^(?:(0|[1-9][0-9]{0,8}):)?([0-9A-Za-z.+~]+)(?:-([0-9A-Za-z.+~]+))?$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
LOCK = threading.RLock()
PROJECTION_CACHE = OrderedDict()
PROJECTION_CACHE_VERSION = 0


def invalidate_projection_cache():
    global PROJECTION_CACHE_VERSION
    PROJECTION_CACHE_VERSION += 1
    PROJECTION_CACHE.clear()


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


class RawBody:
    def __init__(self, data):
        self.data = data


def fail(status, code, message):
    raise ApiError(status, code, message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def state_json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def response_bytes(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def restore_cached_response_order(value):
    orders = {
        frozenset(("code", "message")): ("code", "message"),
        frozenset(("role", "day")): ("role", "day"),
        frozenset(("team_id", "day")): ("team_id", "day"),
        frozenset(("introduced", "fixed")): ("introduced", "fixed"),
        frozenset(("ecosystem", "package", "version", "day")): ("ecosystem", "package", "version", "day"),
        frozenset(("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day")): (
            "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"),
        frozenset(("deployment_id", "from", "until", "day")): ("deployment_id", "from", "until", "day"),
        frozenset(("deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day")): (
            "deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"),
        frozenset(("day", "slots", "upgrades")): ("day", "slots", "upgrades"),
        frozenset(("ecosystem", "package", "version")): ("ecosystem", "package", "version"),
        frozenset(("deployment_id", "ecosystem", "package", "version")): (
            "deployment_id", "ecosystem", "package", "version"),
    }
    if isinstance(value, list):
        return [restore_cached_response_order(item) for item in value]
    if not isinstance(value, dict):
        return value
    order = orders.get(frozenset(value))
    keys = order if order is not None else tuple(value)
    return {key: restore_cached_response_order(value[key]) for key in keys}


def cached_response_bytes(entry):
    encoded = entry.get("body_bytes")
    if isinstance(encoded, str):
        return base64.b64decode(encoded, validate=True)
    return response_bytes(restore_cached_response_order(entry["body"]))


def valid_cached_entry(entry):
    allowed = ({"fingerprint", "status", "body"}, {"fingerprint", "status", "body", "body_bytes"})
    if not isinstance(entry, dict) or set(entry) not in allowed:
        return False
    if not isinstance(entry["fingerprint"], str) or not is_int(entry["status"]) or not 100 <= entry["status"] <= 599:
        return False
    if not isinstance(entry["body"], dict):
        return False
    if "body_bytes" in entry:
        try:
            raw = base64.b64decode(entry["body_bytes"], validate=True)
            return json.loads(raw.decode("utf-8")) == entry["body"]
        except (ValueError, UnicodeDecodeError, TypeError):
            return False
    return True


def empty_state():
    return {"schema": 4, "teams": {}, "deployments": {}, "roles": {}, "token_history": {},
            "releases": {}, "advisories": {}, "exposures": [], "plans": {},
            "freezes": [], "yanks": {}, "high_day": 0, "history_floor": 0, "idempotency": {},
            "acceptance_seq": 0, "acceptance_log": [], "history_events": [],
            "acceptances": [], "timeline_base": None}


def timeline_seed(state):
    """Immutable Stage 4 projection baseline; later facts are replayed from history_events."""
    seed = json.loads(canonical(state))
    seed["history_events"] = []
    seed["acceptance_log"] = []
    seed["acceptance_seq"] = 0
    seed["timeline_base"] = None
    return seed


def diff_patch(before, after, path=()):
    if path and path[0] in {"exposures", "acceptances", "history_events", "acceptance_log", "timeline_base", "idempotency"}:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        patches = []
        for key in sorted(set(before) | set(after)):
            if key not in after:
                patches.append({"path": list(path + (key,)), "delete": True})
            elif key not in before:
                patches.append({"path": list(path + (key,)), "value": after[key]})
            else:
                patches.extend(diff_patch(before[key], after[key], path + (key,)))
        return patches
    if before != after:
        return [{"path": list(path), "value": after}]
    return []


def apply_patch(target, patch):
    for change in patch:
        node = target
        keys = change["path"]
        for key in keys[:-1]:
            node = node.setdefault(key, {})
        if not keys:
            continue
        if change.get("delete"):
            node.pop(keys[-1], None)
        else:
            node[keys[-1]] = json.loads(canonical(change["value"]))


def project_state(state, day, cutoff, deployment_id=None):
    cache_key = (PROJECTION_CACHE_VERSION, state.get("acceptance_seq", 0), day, cutoff, deployment_id)
    cached = PROJECTION_CACHE.get(cache_key)
    if cached is not None:
        PROJECTION_CACHE.move_to_end(cache_key)
        return json.loads(cached)
    projected = _project_state_uncached(state, day, cutoff, deployment_id)
    PROJECTION_CACHE[cache_key] = state_json(projected)
    PROJECTION_CACHE.move_to_end(cache_key)
    while len(PROJECTION_CACHE) > 12:
        PROJECTION_CACHE.popitem(last=False)
    return json.loads(PROJECTION_CACHE[cache_key])


def _project_state_uncached(state, day, cutoff, deployment_id=None):
    base = state.get("timeline_base") or timeline_seed(state)
    view = json.loads(canonical(base))
    events = [event for event in state.get("history_events", [])
              if event["seq"] <= cutoff and event["effective_day"] <= day]
    events.sort(key=lambda event: (event["effective_day"], event["seq"]))
    for event in events:
        data = (json.loads(canonical(event["data"])) if event.get("data") is not None else None)
        if "patch" in event:
            # Read legacy Stage 4 snapshots written by the first candidate while a
            # deployment is rolling forward to typed event facts.
            apply_patch(view, event["patch"])
        else:
            # Projection must not mutate the append-only event payload. Several
            # facts are assigned into the projected view and later reconciliation
            # mutates those records in place.
            kind = event["kind"]
            if kind == "release":
                view["releases"].setdefault(data["key"], {})[data["version"]] = data["record"]
            elif kind == "advisory":
                view["advisories"][data["advisory_id"]] = data["advisory"]
            elif kind == "amendment":
                advisory = view["advisories"][data["advisory_id"]]
                advisory.update(data["changes"])
                advisory["amended_day"] = data["day"]
            elif kind == "withdrawal":
                view["advisories"][data["advisory_id"]]["withdrawn_day"] = data["day"]
            elif kind == "exploit":
                view["advisories"][data["advisory_id"]]["exploited_day"] = data["since"]
            elif kind == "change":
                view["deployments"][data["deployment_id"]]["changes"].append(data["change"])
            elif kind == "token":
                view["token_history"][data["token"]] = data["entry"]
                if data["role"] == "team":
                    view["teams"][data["team_id"]]["token"] = data["token"]
                else:
                    view["roles"][data["role"]] = data["token"]
            elif kind == "yank":
                view["yanks"].setdefault(data["key"], {})[data["version"]] = data["day"]
            elif kind == "freeze":
                view["freezes"].append(data["freeze"])
            elif kind == "plan":
                view["plans"][str(data["day"])] = data["plan"]
        if event.get("kind") == "scan":
            scan_data = data
            if deployment_id is None or scan_data["deployment_id"] == deployment_id:
                dep = view["deployments"][scan_data["deployment_id"]]
                if not any(item.get("seq") == scan_data["scan"].get("seq") for item in dep["scans"]):
                    dep["scans"].append(scan_data["scan"])
        if event.get("kind") == "acceptance":
            view.setdefault("acceptances", []).append(data)
        if event.get("kind") == "scan":
            if deployment_id is None or scan_data["deployment_id"] == deployment_id:
                scans = [scan for scan in dep.get("scans", [])
                         if scan.get("day", 0) <= event["effective_day"] and
                         scan.get("seq", 0) <= event["seq"]]
                if scans:
                    latest = max(scans, key=lambda scan: (scan["day"], scan.get("seq", 0)))
                    dep["packages"] = {package_key(item.get("ecosystem", "plain"), item["package"]): item["version"]
                                        for item in latest["packages"]}
                    dep["last_scan_day"] = max(scan["day"] for scan in scans)
                else:
                    dep["packages"] = {}
                    dep["last_scan_day"] = None
                reconcile_deployment(view, dep, event["effective_day"])
        elif event.get("kind") in {"advisory", "amendment", "withdrawal"}:
            if deployment_id is None:
                reconcile_advisory(view, data["advisory_id"], event["effective_day"])
            else:
                reconcile_one_advisory(view, data["advisory_id"], deployment_id, event["effective_day"])
    view["high_day"] = day
    view["acceptance_seq"] = cutoff
    view["history_events"] = []
    view["acceptance_log"] = []
    view["timeline_base"] = None
    return view


def reconcile_all(state, day):
    for dep in state["deployments"].values():
        reconcile_deployment(state, dep, day)
    for exposure in state["exposures"]:
        advisory = state["advisories"].get(exposure["advisory_id"])
        if advisory is not None:
            exposure["fix_by"] = exposure["opened_day"] + fix_after(advisory["severity"])


def reconcile_advisory(state, advisory_id, day):
    advisory = state["advisories"].get(advisory_id)
    if advisory is None:
        return
    key = package_key(advisory.get("ecosystem", "plain"), advisory["package"])
    affected = {exposure["deployment_id"] for exposure in state["exposures"]
                if exposure["advisory_id"] == advisory_id}
    affected.update(did for did, deployment in state["deployments"].items()
                    if key in deployment["packages"])
    for did in affected:
        reconcile_one_advisory(state, advisory_id, did, day)


def reconcile_one_advisory(state, advisory_id, deployment_id, day):
    advisory = state["advisories"].get(advisory_id)
    deployment = state["deployments"][deployment_id]
    key = package_key(advisory.get("ecosystem", "plain"), advisory["package"])
    running = deployment["packages"].get(key)
    covered = (running is not None and day >= advisory["published_day"] and
               not (advisory.get("withdrawn_day") is not None and day >= advisory["withdrawn_day"]) and
               in_ranges(running, advisory["ranges"], advisory.get("ecosystem", "plain")))
    for exposure in state["exposures"]:
        if (exposure["deployment_id"] != deployment_id or exposure["advisory_id"] != advisory_id or
                exposure["closed_day"] is not None):
            continue
        if not covered:
            exposure["closed_day"] = day
        else:
            via = via_for(state, deployment, key)
            exposure["version"] = running
            exposure["via"] = via
            snapshot = {"day": day, "version": running, "via": via}
            if (not exposure.get("snapshots") or exposure["snapshots"][-1]["version"] != running or
                    exposure["snapshots"][-1]["via"] != via):
                exposure.setdefault("snapshots", []).append(snapshot)
    if covered:
        open_for(state, deployment_id, advisory, advisory.get("ecosystem", "plain"),
                 advisory["package"], running, day)
    if advisory_id in {exposure["advisory_id"] for exposure in state["exposures"]}:
        for exposure in state["exposures"]:
            if exposure["advisory_id"] == advisory_id:
                exposure["fix_by"] = exposure["opened_day"] + fix_after(advisory["severity"])


def db_connect():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=FULL")
    con.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS export_auth (id INTEGER PRIMARY KEY CHECK(id=1), secret BLOB NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS history_snapshots (seq INTEGER PRIMARY KEY AUTOINCREMENT, day INTEGER NOT NULL, request_day INTEGER NOT NULL DEFAULT 0, acceptance_seq INTEGER NOT NULL DEFAULT 0, value TEXT NOT NULL)")
    columns = {row[1] for row in con.execute("PRAGMA table_info(history_snapshots)")}
    if "request_day" not in columns:
        con.execute("ALTER TABLE history_snapshots ADD COLUMN request_day INTEGER NOT NULL DEFAULT 0")
    if "acceptance_seq" not in columns:
        con.execute("ALTER TABLE history_snapshots ADD COLUMN acceptance_seq INTEGER NOT NULL DEFAULT 0")
    con.execute("INSERT OR IGNORE INTO export_auth(id,secret) VALUES(1,?)", (secrets.token_bytes(32),))
    row = con.execute("SELECT value FROM state WHERE id=1").fetchone()
    if row is None:
        initial = empty_state()
        con.execute("INSERT INTO state(id,value) VALUES(1,?)", (canonical(initial),))
        initial["timeline_base"] = timeline_seed(initial)
        con.execute("UPDATE state SET value=? WHERE id=1", (canonical(initial),))
        con.execute("INSERT INTO history_snapshots(day,request_day,acceptance_seq,value) VALUES(?,?,?,?)", (0, 0, 0, canonical(initial)))
        con.commit()
    else:
        count = con.execute("SELECT COUNT(*) FROM history_snapshots").fetchone()[0]
        if count == 0:
            current = json.loads(row[0])
            con.execute("INSERT INTO history_snapshots(day,request_day,acceptance_seq,value) VALUES(?,?,?,?)",
                        (current.get("history_floor", 0), current.get("high_day", 0), current.get("acceptance_seq", 0), canonical(current)))
        con.commit()
    return con


def load_state(con):
    return json.loads(con.execute("SELECT value FROM state WHERE id=1").fetchone()[0])


def save_state(con, state):
    con.execute("UPDATE state SET value=? WHERE id=1", (state_json(state),))


def save_snapshot(con, state, request_day=None):
    request_day = state["high_day"] if request_day is None else request_day
    con.execute("INSERT INTO history_snapshots(day,request_day,acceptance_seq,value) VALUES(?,?,?,?)",
                (state["high_day"], request_day, state.get("acceptance_seq", 0), state_json(state)))


def state_at(con, state, day, known=None):
    if day < state.get("history_floor", 0) or day > state["high_day"]:
        fail(422, "validation_failed", "Invalid as_of day")
    cutoff = state.get("acceptance_seq", 0)
    if known is not None:
        if known < day or known > state["high_day"] or known < state.get("history_floor", 0):
            fail(422, "validation_failed", "Invalid known day")
        boundary = next((x["seq"] for x in state.get("acceptance_log", []) if x["request_day"] > known), None)
        if boundary is not None:
            cutoff = boundary - 1
    return project_state(state, day, cutoff)


def export_mac(secret, state, export_format=EXPORT_FORMAT):
    payload = export_format.encode() + b"\0" + canonical(state).encode()
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def trusted_stage1_public_key():
    path = os.environ.get("EXPOSURE_TRUSTED_STAGE1_PUBLIC_KEY_FILE")
    if not path:
        fail(422, "validation_failed", "Invalid export document")
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        fail(422, "validation_failed", "Invalid export document")
    if not isinstance(key, Ed25519PublicKey):
        fail(422, "validation_failed", "Invalid export document")
    return key


def trusted_stage2_public_key():
    path = os.environ.get("EXPOSURE_TRUSTED_STAGE2_PUBLIC_KEY_FILE")
    if not path:
        fail(422, "validation_failed", "Invalid export document")
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        fail(422, "validation_failed", "Invalid export document")
    if not isinstance(key, Ed25519PublicKey):
        fail(422, "validation_failed", "Invalid export document")
    return key


def stage1_public_key_id(key):
    public_der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(public_der).hexdigest()


def stage1_v2_payload(state, state_sha256, signing_key_id):
    document = {"format": STAGE1_SIGNED_EXPORT_FORMAT, "state": state,
                "sha256": state_sha256, "signing_key_id": signing_key_id}
    return b"exposure-stage1-v2\0" + canonical(document).encode("utf-8")


def stage2_public_key_id(key):
    public_der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(public_der).hexdigest()


def stage2_v2_payload(state, state_sha256, signing_key_id):
    document = {"format": SIGNED_EXPORT_FORMAT, "state": state,
                "sha256": state_sha256, "signing_key_id": signing_key_id}
    return b"exposure-stage2-v2\0" + canonical(document).encode("utf-8")


def is_int(v):
    return type(v) is int


def obj(v):
    if not isinstance(v, dict):
        fail(422, "validation_failed", "Body must be a JSON object")
    return v


def fields(v, required, optional=()):
    if not isinstance(v, dict) or set(v) - set(required) - set(optional) or set(required) - set(v):
        fail(422, "validation_failed", "Body has missing or unknown fields")


def string(v, pattern=None, nonempty=False):
    if not isinstance(v, str) or (nonempty and not v) or (pattern and not pattern.fullmatch(v)):
        fail(422, "validation_failed", "Invalid string value")
    return v


def integer(v, minimum=0, maximum=None):
    if not is_int(v) or v < minimum or (maximum is not None and v > maximum):
        fail(422, "validation_failed", "Invalid integer value")
    return v


def ecosystem_value(v):
    if not isinstance(v, str) or v not in ECOSYSTEMS:
        fail(422, "validation_failed", "Invalid ecosystem")
    return v


def package_key(ecosystem, package):
    return ecosystem + "/" + package


def parse_version(ecosystem, text):
    if not isinstance(text, str) or len(text) > 64:
        fail(422, "validation_failed", "Invalid version")
    if ecosystem == "plain":
        m = PLAIN_VERSION_RE.fullmatch(text)
        if not m: fail(422, "validation_failed", "Invalid version")
        return tuple(int(x) for x in m.groups())
    if ecosystem == "wren":
        m = WREN_VERSION_RE.fullmatch(text)
        if not m: fail(422, "validation_failed", "Invalid version")
        pre = m.group(4)
        if pre:
            for ident in pre.split("."):
                if ident.isdigit() and (len(ident) > 9 or (len(ident) > 1 and ident[0] == "0")):
                    fail(422, "validation_failed", "Invalid version")
        return (tuple(int(x) for x in m.groups()[:3]), pre.split(".") if pre else None)
    if ecosystem == "heron":
        m = HERON_VERSION_RE.fullmatch(text)
        if not m: fail(422, "validation_failed", "Invalid version")
        epoch = int(m.group(1) or 0)
        release = tuple(int(x) for x in m.group(2).split("."))
        if m.group(3): suffix = (m.group(3), int(m.group(4)))
        elif m.group(5): suffix = ("." + m.group(5), int(m.group(6)))
        else: suffix = None
        return epoch, release, suffix
    if ecosystem == "crane":
        m = CRANE_VERSION_RE.fullmatch(text)
        if not m: fail(422, "validation_failed", "Invalid version")
        epoch = int(m.group(1) or 0)
        upstream, revision = m.group(2), m.group(3) or "0"
        if not upstream or not upstream[0].isdigit(): fail(422, "validation_failed", "Invalid version")
        for part in (upstream, revision):
            if any(len(x) > 9 for x in re.findall(r"[0-9]+", part)):
                fail(422, "validation_failed", "Invalid version")
        return epoch, upstream, revision
    fail(422, "validation_failed", "Invalid ecosystem")


def _wren_pre_compare(a, b):
    for left, right in zip(a, b):
        if left == right: continue
        ln, rn = left.isdigit(), right.isdigit()
        if ln and rn: return (int(left) > int(right)) - (int(left) < int(right))
        if ln != rn: return 1 if ln else -1
        return (left > right) - (left < right)
    return (len(a) > len(b)) - (len(a) < len(b))


def _crane_char_order(ch):
    if ch == "~": return -1
    if not ch: return 0
    if ch.isalpha(): return ord(ch)
    if ch == ".": return 1000
    if ch == "+": return 1001
    return 0


def _crane_part_compare(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        ai, bj = i, j
        while i < len(a) and not a[i].isdigit(): i += 1
        while j < len(b) and not b[j].isdigit(): j += 1
        aa, bb = a[ai:i], b[bj:j]
        for k in range(max(len(aa), len(bb))):
            av = _crane_char_order(aa[k] if k < len(aa) else "")
            bv = _crane_char_order(bb[k] if k < len(bb) else "")
            if av != bv: return (av > bv) - (av < bv)
        ai, bj = i, j
        while i < len(a) and a[i].isdigit(): i += 1
        while j < len(b) and b[j].isdigit(): j += 1
        an = int(a[ai:i] or "0")
        bn = int(b[bj:j] or "0")
        if an != bn: return (an > bn) - (an < bn)
    return 0


def compare_versions(ecosystem, left, right):
    a, b = parse_version(ecosystem, left), parse_version(ecosystem, right)
    if ecosystem == "plain": return (a > b) - (a < b)
    if ecosystem == "wren":
        if a[0] != b[0]: return (a[0] > b[0]) - (a[0] < b[0])
        if a[1] is None or b[1] is None:
            return 0 if a[1] is b[1] else (1 if a[1] is None else -1)
        return _wren_pre_compare(a[1], b[1])
    if ecosystem == "heron":
        if a[0] != b[0]: return (a[0] > b[0]) - (a[0] < b[0])
        length = max(len(a[1]), len(b[1]))
        ar, br = a[1] + (0,) * (length-len(a[1])), b[1] + (0,) * (length-len(b[1]))
        if ar != br: return (ar > br) - (ar < br)
        rank = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
        ak, bk = a[2][0] if a[2] else None, b[2][0] if b[2] else None
        if rank[ak] != rank[bk]: return (rank[ak] > rank[bk]) - (rank[ak] < rank[bk])
        if a[2] is None or b[2] is None: return 0
        return (a[2][1] > b[2][1]) - (a[2][1] < b[2][1])
    if a[0] != b[0]: return (a[0] > b[0]) - (a[0] < b[0])
    upstream = _crane_part_compare(a[1], b[1])
    return upstream if upstream else _crane_part_compare(a[2], b[2])


def version(v):
    return parse_version("plain", v)


def package_name(v):
    return string(v, PACKAGE_RE)


def id_value(v):
    return string(v, ID_RE)


def windows(v):
    if not isinstance(v, list) or not v or any(not is_int(x) or x < 0 or x > 6 for x in v) or len(set(v)) != len(v):
        fail(422, "validation_failed", "windows must contain distinct days from 0 to 6")
    return v


def parse_ranges(v, ecosystem="plain"):
    if not isinstance(v, list) or not 1 <= len(v) <= 10:
        fail(422, "validation_failed", "ranges must contain 1 to 10 entries")
    out = []
    for r in v:
        fields(r, {"introduced", "fixed"})
        intro, fixed = r["introduced"], r["fixed"]
        if intro is not None:
            parse_version(ecosystem, intro)
        if fixed is not None:
            parse_version(ecosystem, fixed)
        if intro is not None and fixed is not None and compare_versions(ecosystem, intro, fixed) >= 0:
            fail(422, "validation_failed", "introduced must be older than fixed")
        out.append({"introduced": intro, "fixed": fixed})
    return out


def in_ranges(v, ranges, ecosystem="plain"):
    return any((r["introduced"] is None or compare_versions(ecosystem, v, r["introduced"]) >= 0) and
               (r["fixed"] is None or compare_versions(ecosystem, v, r["fixed"]) < 0) for r in ranges)


def err_body(e):
    return {"error": {"code": e.code, "message": e.message}}


def current_token_roles(s):
    mapping = {}
    for role, token in s["roles"].items():
        if token is not None:
            mapping[token] = {"role": role, "team_id": None}
    for tid, team in s["teams"].items():
        mapping[team["token"]] = {"role": "team", "team_id": tid}
    return mapping


def auth(s, headers):
    h = headers.get("Authorization", "")
    if not h.startswith("Bearer ") or not h[7:]:
        fail(401, "unauthenticated", "A valid bearer token is required")
    caller = current_token_roles(s).get(h[7:])
    if caller is None:
        fail(401, "unauthenticated", "A valid bearer token is required")
    return caller


def allowed(caller, roles):
    if caller["role"] not in roles:
        fail(403, "forbidden", "Caller is not allowed to make this request")


def deployment_access(s, caller, did):
    dep = s["deployments"].get(did)
    if dep is None or (caller["role"] == "team" and dep["team_id"] != caller["team_id"]):
        fail(404, "not_found", "Deployment not found")
    return dep


def effective(dep, day):
    criticality, win = dep["criticality"], dep["windows"]
    for ch in dep["changes"]:
        if ch["day"] <= day:
            if "criticality" in ch:
                criticality = ch["criticality"]
            if "windows" in ch:
                win = ch["windows"]
    return criticality, win


def fix_after(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def open_for(s, did, adv, ecosystem, pkg, ver, day):
    if (day < adv["published_day"] or adv.get("withdrawn_day") is not None and day >= adv["withdrawn_day"] or
            not in_ranges(ver, adv["ranges"], ecosystem)):
        return
    active = next((x for x in reversed(s["exposures"]) if x["deployment_id"] == did and
                   x["advisory_id"] == adv["advisory_id"] and x["closed_day"] is None), None)
    if active is None:
        key = package_key(ecosystem, pkg)
        via = via_for(s, s["deployments"][did], key)
        s["exposures"].append({"deployment_id": did, "advisory_id": adv["advisory_id"],
            "ecosystem": ecosystem, "package": pkg, "version": ver, "opened_day": day,
            "via": via, "snapshots": [{"day": day, "version": ver, "via": via}],
            "fix_by": day + fix_after(adv["severity"]), "closed_day": None})


def release_record(s, key, eco, text):
    released = next((v for v in s["releases"].get(key, {}) if compare_versions(eco, text, v) == 0), None)
    return s["releases"].get(key, {}).get(released) if released is not None else None


def via_for(s, dep, target_key):
    packages = dep["packages"]
    incoming = {key: set() for key in packages}
    edges = {key: set() for key in packages}
    for key, running_version in packages.items():
        eco, _ = key.split("/", 1)
        record = release_record(s, key, eco, running_version)
        for requirement in (record or {}).get("requires", []):
            required_key = package_key(eco, requirement["package"])
            if required_key in packages:
                edges[key].add(required_key)
                incoming[required_key].add(key)
    roots = sorted(key for key in packages if not incoming[key])
    found = []
    for root in roots:
        seen, stack = set(), [root]
        while stack:
            current = stack.pop()
            if current in seen: continue
            seen.add(current)
            stack.extend(edges[current] - seen)
        if target_key in seen:
            found.append(root.split("/", 1)[1])
    return sorted(set(found))


def reconcile_deployment(s, dep, day):
    did = dep["deployment_id"]
    advisories_by_key = {}
    for advisory in s["advisories"].values():
        key = package_key(advisory.get("ecosystem", "plain"), advisory["package"])
        advisories_by_key.setdefault(key, []).append(advisory)
    for exposure in s["exposures"]:
        if exposure["deployment_id"] == did and exposure["closed_day"] is None:
            key = package_key(exposure.get("ecosystem", "plain"), exposure["package"])
            running = dep["packages"].get(key)
            adv = s["advisories"].get(exposure["advisory_id"])
            if (running is None or adv is None or adv.get("withdrawn_day") is not None and day >= adv["withdrawn_day"] or
                    day < adv["published_day"] or not in_ranges(running, adv["ranges"], exposure.get("ecosystem", "plain"))):
                exposure["closed_day"] = day
            else:
                key = package_key(exposure.get("ecosystem", "plain"), exposure["package"])
                via = via_for(s, dep, key)
                exposure["version"] = running
                exposure["via"] = via
                snapshot = {"day": day, "version": running, "via": via}
                if not exposure.get("snapshots") or exposure["snapshots"][-1]["version"] != running or exposure["snapshots"][-1]["via"] != via:
                    exposure.setdefault("snapshots", []).append(snapshot)
    for key, ver in dep["packages"].items():
        for adv in advisories_by_key.get(key, ()):
            open_for(s, did, adv, adv.get("ecosystem", "plain"), adv["package"], ver, day)


def deployment_json(s, dep):
    return deployment_json_at(s, dep, s["high_day"])


def deployment_json_at(s, dep, day):
    criticality, win = effective(dep, day)
    scans = [scan for scan in dep["scans"] if scan["day"] <= day]
    scan = max(scans, key=lambda item: (item["day"], item.get("seq", 0))) if scans else None
    packages = scan["packages"] if scan else []
    return {"deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
            "criticality": criticality, "windows": win,
            "packages": packages, "last_scan_day": max(x["day"] for x in scans) if scans else None}


def advisory_json(a):
    return {"advisory_id": a["advisory_id"], "ecosystem": a.get("ecosystem", "plain"),
            "package": a["package"], "ranges": a["ranges"], "severity": a["severity"],
            "likelihood": a["likelihood"], "published_day": a["published_day"], "exploited_day": a["exploited_day"],
            "amended_day": a.get("amended_day"), "withdrawn_day": a.get("withdrawn_day")}


def exposure_json(s, x, day=None):
    adv = s["advisories"][x["advisory_id"]]
    day = s["high_day"] if day is None else day
    snapshot = next((item for item in reversed(x.get("snapshots", [])) if item["day"] <= day), None)
    version = snapshot["version"] if snapshot else x["version"]
    via = snapshot["via"] if snapshot else x.get("via", [])
    accepted = [a["until"] for a in s.get("acceptances", [])
                if a["deployment_id"] == x["deployment_id"] and a["advisory_id"] == x["advisory_id"]
                and a["from"] <= day <= a["until"]]
    fix_by = x["opened_day"] + fix_after(adv["severity"])
    return {"deployment_id": x["deployment_id"], "advisory_id": x["advisory_id"],
            "ecosystem": x.get("ecosystem", "plain"), "package": x["package"], "version": version, "via": via, "opened_day": x["opened_day"],
            "fix_by": fix_by, "exploited": adv["exploited_day"] is not None and adv["exploited_day"] <= day,
            "overdue": day > fix_by and not accepted, "accepted_until": max(accepted) if accepted else None}


def check_day(s, d):
    integer(d)
    if d < s["high_day"]:
        fail(409, "stale_time", "Request day is lower than the highest accepted day")


def fingerprint(method, path, body):
    return hashlib.sha256(canonical([method, path, body]).encode()).hexdigest()


def key_value(headers):
    k = headers.get("Idempotency-Key")
    if not isinstance(k, str) or not 1 <= len(k) <= 200:
        fail(422, "validation_failed", "Idempotency-Key must contain 1 to 200 characters")
    return k


def caller_key(c):
    return c["role"] + (":" + c["team_id"] if c["role"] == "team" else "")


def validate_reset(body):
    fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        fail(422, "validation_failed", "teams and deployments must be lists")
    s = empty_state()
    seen_tokens, seen_ids = set(), set()
    for role in ("feed", "scanner", "ops"):
        t = string(body[role + "_token"], nonempty=True)
        if t in seen_tokens:
            fail(422, "validation_failed", "Tokens must be unique")
        seen_tokens.add(t); s["roles"][role] = t; s["token_history"][t] = {"role": role, "team_id": None, "day": 0}
    for team in body["teams"]:
        fields(team, {"team_id", "token"})
        tid = id_value(team["team_id"]); token = string(team["token"], nonempty=True)
        if tid in s["teams"] or token in seen_tokens:
            fail(422, "validation_failed", "Team ids and tokens must be unique")
        s["teams"][tid] = {"team_id": tid, "token": token}; seen_tokens.add(token)
        s["token_history"][token] = {"role": "team", "team_id": tid, "day": 0}
    for d in body["deployments"]:
        fields(d, {"deployment_id", "team_id", "criticality", "windows"})
        did, tid = id_value(d["deployment_id"]), id_value(d["team_id"])
        if did in s["deployments"] or tid not in s["teams"]:
            fail(422, "validation_failed", "Deployment ids must be unique and team_id must exist")
        s["deployments"][did] = {"deployment_id": did, "team_id": tid,
            "criticality": integer(d["criticality"], 1, 5), "windows": windows(d["windows"]),
            "packages": {}, "last_scan_day": None, "scans": [], "changes": []}
    return s


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def send(self, status, body=None):
        is_html = isinstance(body, str)
        data = b"" if body is None else (body.encode() if is_html else body.data if isinstance(body, RawBody) else response_bytes(body))
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "text/html; charset=utf-8" if is_html else "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def read_body(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n < 0 or n > 5_000_000:
                raise ValueError()
            return obj(json.loads(self.rfile.read(n)))
        except ApiError:
            raise
        except Exception:
            fail(422, "validation_failed", "Body must be a valid JSON object")

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        try:
            with LOCK:
                con = db_connect()
                try:
                    state = load_state(con)
                    status, body = self.route(con, state)
                    self.send(status, body)
                finally:
                    con.close()
        except ApiError as e:
            self.send(e.status, err_body(e))
        except Exception:
            self.send(500, {"error": {"code": "internal_error", "message": "Internal server error"}})

    def route(self, con, s):
        parsed = urlsplit(self.path)
        path, method = parsed.path, self.command
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if method == "GET" and path == "/dashboard":
            return 200, Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
        if path == "/_test/reset" and method == "POST":
            b = self.read_body(); replacement = validate_reset(b)
            replacement["timeline_base"] = timeline_seed(replacement)
            invalidate_projection_cache()
            con.execute("DELETE FROM history_snapshots")
            save_state(con, replacement); save_snapshot(con, replacement); con.commit(); return 204, None
        if path == "/_test/export" and method == "GET":
            raw = canonical(s)
            secret = con.execute("SELECT secret FROM export_auth WHERE id=1").fetchone()[0]
            return 200, {"format": EXPORT_FORMAT, "state": s,
                         "sha256": hashlib.sha256(raw.encode()).hexdigest(),
                         "hmac": export_mac(secret, s)}
        if path == "/_test/import" and method == "POST":
            b = self.read_body()
            if not isinstance(b, dict) or not isinstance(b.get("format"), str):
                fail(422, "validation_failed", "Invalid export document")
            if b["format"] != EXPORT_FORMAT:
                fail(422, "validation_failed", "Invalid export document")
            fields(b, {"format", "state", "sha256", "hmac"})
            if (not isinstance(b["state"], dict) or not isinstance(b["sha256"], str) or
                    not HASH_RE.fullmatch(b["sha256"]) or not isinstance(b["hmac"], str) or
                    not HASH_RE.fullmatch(b["hmac"])):
                fail(422, "validation_failed", "Invalid export document")
            secret = con.execute("SELECT secret FROM export_auth WHERE id=1").fetchone()[0]
            if not hmac.compare_digest(export_mac(secret, b["state"], b["format"]), b["hmac"]):
                fail(422, "validation_failed", "Invalid export document")
            valid = self.valid_state(b["state"], schema=3)
            if hashlib.sha256(canonical(b["state"]).encode("utf-8")).hexdigest() != b["sha256"] or not valid:
                fail(422, "validation_failed", "Invalid export document")
            try:
                imported = self.upgrade_stage3_state(b["state"])
                imported["timeline_base"] = timeline_seed(imported)
                if not self.valid_state(imported, schema=4):
                    fail(422, "validation_failed", "Invalid export document")
            except ApiError:
                raise
            except Exception:
                fail(422, "validation_failed", "Invalid export document")
            invalidate_projection_cache()
            con.execute("DELETE FROM history_snapshots")
            save_state(con, imported); save_snapshot(con, imported); con.commit(); return 204, None
        if method not in ("GET", "POST"):
            fail(404, "not_found", "Route not found")

        caller = auth(s, self.headers)
        q = parse_qs(parsed.query, keep_blank_values=True)
        if path == "/tokens" and method == "POST":
            allowed(caller, {"ops"}); b = self.read_body()
            target = self.token_target(b)
            token = string(b.get("token"), nonempty=True); day = integer(b.get("day"))
            return self.mutate(con, s, caller, method, path, b, lambda st: self.token_change(st, target, token, day))
        if path == "/releases" and method == "POST":
            allowed(caller, {"feed"}); b = self.read_body(); fields(b, {"package", "version", "day"}, {"ecosystem", "requires"})
            eco = ecosystem_value(b.get("ecosystem", "plain")); package_name(b["package"]); parse_version(eco, b["version"]); integer(b["day"])
            requires = b.get("requires", [])
            if not isinstance(requires, list) or len(requires) > 10:
                fail(422, "validation_failed", "requires must be a list of at most 10 entries")
            normalized_requires, seen_requires = [], set()
            for requirement in requires:
                fields(requirement, {"package", "range"})
                target = package_name(requirement["package"])
                if target == b["package"] or target in seen_requires:
                    fail(422, "validation_failed", "Invalid requirement target")
                seen_requires.add(target)
                fields(requirement["range"], {"introduced", "fixed"})
                parsed_range = parse_ranges([requirement["range"]], eco)[0]
                normalized_requires.append({"package": target, "range": parsed_range})
            normalized = dict(b, ecosystem=eco)
            normalized["requires"] = normalized_requires
            return self.mutate(con, s, caller, method, path, b, lambda st: self.release(st, normalized))
        if path == "/advisories" and method == "POST":
            allowed(caller, {"feed"}); b = self.read_body(); fields(b, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}, {"ecosystem"})
            eco = ecosystem_value(b.get("ecosystem", "plain")); id_value(b["advisory_id"]); package_name(b["package"]); parse_ranges(b["ranges"], eco)
            integer(b["severity"], 0, 100); integer(b["likelihood"], 0, 1000); integer(b["day"])
            normalized = dict(b, ecosystem=eco)
            return self.mutate(con, s, caller, method, path, b, lambda st: self.advisory(st, normalized))
        if path == "/yanks" and method == "POST":
            allowed(caller, {"feed"}); b = self.read_body(); fields(b, {"package", "version", "day"}, {"ecosystem"})
            eco = ecosystem_value(b.get("ecosystem", "plain")); package_name(b["package"])
            parse_version(eco, b["version"]); integer(b["day"])
            normalized = dict(b, ecosystem=eco)
            return self.mutate(con, s, caller, method, path, b, lambda st: self.yank(st, normalized))
        if path == "/freezes" and method == "POST":
            allowed(caller, {"team", "ops"}); b = self.read_body()
            fields(b, {"deployment_id", "from", "until", "day"}); did = id_value(b["deployment_id"])
            integer(b["day"]); integer(b["from"]); integer(b["until"])
            if b["from"] < b["day"] or b["until"] < b["from"]:
                fail(422, "validation_failed", "Freeze days must satisfy day <= from <= until")
            return self.mutate(con, s, caller, method, path, b, lambda st: self.freeze(st, caller, b))
        m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if m and method == "POST":
            allowed(caller, {"feed"}); aid = m.group(1)
            if aid not in s["advisories"]: fail(404, "not_found", "Advisory not found")
            b = self.read_body(); fields(b, {"day"}, {"since"}); integer(b["day"])
            since = integer(b["since"]) if "since" in b else b["day"]
            if since > b["day"]: fail(422, "validation_failed", "since cannot be after day")
            return self.mutate(con, s, caller, method, path, b, lambda st: self.exploit(st, aid, b["day"], since))
        m = re.fullmatch(r"/advisories/([^/]+)/amendments", path)
        if m and method == "POST":
            allowed(caller, {"feed"}); aid = m.group(1)
            if aid not in s["advisories"]: fail(404, "not_found", "Advisory not found")
            b = self.read_body(); fields(b, {"day"}, {"ranges", "severity"})
            if not ({"ranges", "severity"} & set(b)): fail(422, "validation_failed", "Amendment must change ranges or severity")
            integer(b["day"])
            if "ranges" in b: parse_ranges(b["ranges"], s["advisories"][aid]["ecosystem"])
            if "severity" in b: integer(b["severity"], 0, 100)
            return self.mutate(con, s, caller, method, path, b, lambda st: self.amend(st, aid, b))
        m = re.fullmatch(r"/advisories/([^/]+)/withdrawal", path)
        if m and method == "POST":
            allowed(caller, {"feed"}); aid = m.group(1)
            if aid not in s["advisories"]: fail(404, "not_found", "Advisory not found")
            b = self.read_body(); fields(b, {"day"}); integer(b["day"])
            return self.mutate(con, s, caller, method, path, b, lambda st: self.withdraw(st, aid, b["day"]))
        m = re.fullmatch(r"/advisories/([^/]+)", path)
        if m and method == "GET":
            allowed(caller, {"ops"}); aid = m.group(1)
            a = s["advisories"].get(aid)
            if a is None: fail(404, "not_found", "Advisory not found")
            return 200, {"advisory": advisory_json(a)}
        m = re.fullmatch(r"/deployments/([^/]+)/scans", path)
        if m and method == "POST":
            allowed(caller, {"scanner"}); did = m.group(1)
            if did not in s["deployments"]: fail(404, "not_found", "Deployment not found")
            b = self.read_body(); fields(b, {"day", "packages"}); integer(b["day"])
            if not isinstance(b["packages"], list): fail(422, "validation_failed", "packages must be a list")
            pack = {}
            for p in b["packages"]:
                fields(p, {"package", "version"}, {"ecosystem"}); eco = ecosystem_value(p.get("ecosystem", "plain"))
                name = package_name(p["package"]); parse_version(eco, p["version"]); key = package_key(eco, name)
                if key in pack: fail(422, "validation_failed", "Duplicate package")
                pack[key] = {"ecosystem": eco, "package": name, "version": p["version"]}
            return self.mutate(con, s, caller, method, path, b, lambda st: self.scan(st, did, pack, b["day"]))
        m = re.fullmatch(r"/deployments/([^/]+)/changes", path)
        if m and method == "POST":
            allowed(caller, {"ops"}); did = m.group(1)
            if did not in s["deployments"]: fail(404, "not_found", "Deployment not found")
            b = self.read_body()
            if not isinstance(b, dict) or set(b) - {"day", "criticality", "windows"} or "day" not in b or not ({"criticality", "windows"} & set(b)):
                fail(422, "validation_failed", "Invalid deployment change")
            integer(b["day"])
            if "criticality" in b: integer(b["criticality"], 1, 5)
            if "windows" in b: windows(b["windows"])
            return self.mutate(con, s, caller, method, path, b, lambda st: self.change(st, did, b))
        m = re.fullmatch(r"/deployments/([^/]+)", path)
        if m and method == "GET":
            did = m.group(1); allowed(caller, {"team", "ops"}); dep = deployment_access(s, caller, did)
            as_of_values = q.get("as_of")
            if as_of_values is None:
                return 200, {"deployment": deployment_json(s, dep)}
            if len(as_of_values) != 1 or not re.fullmatch(r"(?:0|[1-9][0-9]*)", as_of_values[0]):
                fail(422, "validation_failed", "Invalid as_of day")
            day = int(as_of_values[0]); historical = state_at(con, s, day)
            return 200, {"deployment": deployment_json_at(historical, historical["deployments"][did], day)}
        if path == "/exposures" and method == "GET":
            allowed(caller, {"team", "ops"})
            ecosystems = q.get("ecosystem")
            eco_filter = ecosystem_value(ecosystems[0]) if ecosystems else None
            dids = q.get("deployment_id")
            if dids:
                did = dids[0]
                if did not in s["deployments"] or (caller["role"] == "team" and s["deployments"][did]["team_id"] != caller["team_id"]):
                    fail(404, "not_found", "Deployment not found")
            try: limit = int(q.get("limit", ["100"])[0])
            except Exception: fail(422, "validation_failed", "Invalid limit")
            if not 1 <= limit <= 500: fail(422, "validation_failed", "Invalid limit")
            after = q.get("after", [None])[0]
            if after is not None and (after.count("/") != 1 or not all(ID_RE.fullmatch(x) for x in after.split("/"))):
                fail(422, "validation_failed", "Invalid after cursor")
            as_of_values = q.get("as_of")
            day = None; view = s
            if as_of_values is not None:
                if len(as_of_values) != 1 or not re.fullmatch(r"(?:0|[1-9][0-9]*)", as_of_values[0]):
                    fail(422, "validation_failed", "Invalid as_of day")
                day = int(as_of_values[0]); view = state_at(con, s, day)
            known_values = q.get("known")
            if known_values is not None:
                if as_of_values is None or len(known_values) != 1 or not re.fullmatch(r"(?:0|[1-9][0-9]*)", known_values[0]):
                    fail(422, "validation_failed", "Invalid known day")
                view = state_at(con, s, day, int(known_values[0]))
            items = [x for x in view["exposures"] if (x["closed_day"] is None or (day is not None and x["closed_day"] > day)) and
                     (day is None or x["opened_day"] <= day) and
                     (not dids or x["deployment_id"] == dids[0]) and
                     (eco_filter is None or x.get("ecosystem", "plain") == eco_filter) and
                     (caller["role"] != "team" or view["deployments"][x["deployment_id"]]["team_id"] == caller["team_id"])]
            items.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
            if after is not None:
                a, b = after.split("/"); items = [x for x in items if (x["deployment_id"], x["advisory_id"]) > (a, b)]
            page = items[:limit]
            return 200, {"exposures": [exposure_json(view, x, day) for x in page], "has_more": len(items) > limit}
        if path == "/summary" and method == "GET":
            allowed(caller, {"ops"})
            as_of_values = q.get("as_of")
            day = s["high_day"]; view = s
            if as_of_values is not None:
                if len(as_of_values) != 1 or not re.fullmatch(r"(?:0|[1-9][0-9]*)", as_of_values[0]):
                    fail(422, "validation_failed", "Invalid as_of day")
                day = int(as_of_values[0]); view = state_at(con, s, day)
            known_values = q.get("known")
            if known_values is not None:
                if as_of_values is None or len(known_values) != 1 or not re.fullmatch(r"(?:0|[1-9][0-9]*)", known_values[0]):
                    fail(422, "validation_failed", "Invalid known day")
                view = state_at(con, s, day, int(known_values[0]))
            opens = [x for x in view["exposures"] if (x["closed_day"] is None or x["closed_day"] > day) and x["opened_day"] <= day]
            risk = 0; overdue = exploited = 0
            for x in opens:
                adv = view["advisories"][x["advisory_id"]]; dep = view["deployments"][x["deployment_id"]]
                crit, _ = effective(dep, day); isex = adv["exploited_day"] is not None and adv["exploited_day"] <= day
                accepted_until = max((a["until"] for a in view.get("acceptances", [])
                                      if a["deployment_id"] == x["deployment_id"] and a["advisory_id"] == x["advisory_id"]
                                      and a["from"] <= day <= a["until"]), default=None)
                due = x["opened_day"] + fix_after(adv["severity"])
                od = day > due and accepted_until is None
                exploited += int(isex); overdue += int(od)
                risk += 0 if accepted_until is not None else crit * adv["severity"] * (10 if isex else 1) * (5 if od else 1)
            return 200, {"day": day, "open_exposures": len(opens), "overdue": overdue,
                         "exploited_open": exploited, "risk": risk}
        if path == "/acceptances" and method == "POST":
            allowed(caller, {"team", "ops"}); b = self.read_body()
            fields(b, {"deployment_id", "advisory_id", "until", "day"})
            did = id_value(b["deployment_id"]); aid = id_value(b["advisory_id"])
            integer(b["day"]); integer(b["until"])
            if b["until"] < b["day"]: fail(422, "validation_failed", "until must be at least day")
            deployment_access(s, caller, did)
            return self.mutate(con, s, caller, method, path, b, lambda st: self.accept(st, did, aid, b["day"], b["until"]))
        if path == "/plans" and method == "POST":
            allowed(caller, {"ops"}); b = self.read_body(); fields(b, {"day", "slots"})
            integer(b["day"]); integer(b["slots"], 0, 1000)
            return self.mutate(con, s, caller, method, path, b, lambda st: self.plan(st, b["day"], b["slots"]))
        fail(404, "not_found", "Route not found")

    def mutate(self, con, s, caller, method, path, body, operation):
        key = key_value(self.headers); scoped = caller_key(caller) + "\0" + key
        fp = fingerprint(method, path, body); previous = s["idempotency"].get(scoped)
        if previous:
            if previous["fingerprint"] != fp: fail(409, "idempotency_key_reuse", "Idempotency key was used for another request")
            return previous["status"], RawBody(cached_response_bytes(previous))
        previous_high_day = s["high_day"]
        try:
            status, result = operation(s)
        except ApiError as e:
            cached_body = err_body(e)
            s["idempotency"][scoped] = {"fingerprint": fp, "status": e.status, "body": cached_body,
                                         "body_bytes": base64.b64encode(response_bytes(cached_body)).decode("ascii")}
            save_state(con, s); con.commit(); raise
        request_day = body.get("day", s["high_day"]) if isinstance(body, dict) else s["high_day"]
        effective_day = body.get("since", request_day) if path.endswith("/exploited") and isinstance(body, dict) else request_day
        s["acceptance_seq"] = s.get("acceptance_seq", 0) + 1
        kind = ("scan" if path.endswith("/scans") else "advisory" if path == "/advisories" else
                "token" if path == "/tokens" else "yank" if path == "/yanks" else
                "freeze" if path == "/freezes" else "plan" if path == "/plans" else
                "release" if path == "/releases" else
                "amendment" if path.endswith("/amendments") else "withdrawal" if path.endswith("/withdrawal") else
                "exploit" if path.endswith("/exploited") else "acceptance" if path == "/acceptances" else
                "change" if path.endswith("/changes") else "other")
        if kind == "scan":
            did = path.split("/")[2]
            scan_data = next(item for item in s["deployments"][did]["scans"] if item.get("seq") == s["acceptance_seq"])
            event_data = {"deployment_id": did, "scan": scan_data}
        elif kind == "release":
            eco = body.get("ecosystem", "plain")
            key = package_key(eco, body["package"])
            event_data = {"key": key, "version": body["version"], "record": s["releases"][key][body["version"]]}
        elif kind == "acceptance":
            event_data = s["acceptances"][-1]
        elif kind == "advisory":
            event_data = {"advisory_id": body["advisory_id"], "advisory": s["advisories"][body["advisory_id"]]}
        elif kind == "amendment":
            event_data = {"advisory_id": path.split("/")[2], "day": body["day"],
                          "changes": {key: body[key] for key in ("ranges", "severity") if key in body}}
        elif kind == "withdrawal":
            event_data = {"advisory_id": path.split("/")[2], "day": body["day"]}
        elif kind == "exploit":
            event_data = {"advisory_id": path.split("/")[2], "since": effective_day}
        elif kind == "change":
            did = path.split("/")[2]
            event_data = {"deployment_id": did, "change": s["deployments"][did]["changes"][-1]}
        elif kind == "token":
            target = self.token_target(body)
            role, team_id = target
            event_data = {"role": role, "team_id": team_id, "token": body["token"],
                          "entry": s["token_history"][body["token"]]}
        elif kind == "yank":
            eco = body.get("ecosystem", "plain")
            key = package_key(eco, body["package"])
            event_data = {"key": key, "version": self._released_text(s, key, eco, body["version"]),
                          "day": body["day"]}
        elif kind == "freeze":
            event_data = {"freeze": s["freezes"][-1]}
        elif kind == "plan":
            event_data = {"day": body["day"], "plan": s["plans"][str(body["day"])]}
        else:
            event_data = {"noop": True}
        s["history_events"].append({"seq": s["acceptance_seq"], "request_day": request_day,
                                    "effective_day": effective_day, "kind": kind, "data": event_data})
        s["acceptance_log"].append({"seq": s["acceptance_seq"], "request_day": request_day})
        invalidate_projection_cache()
        if kind == "scan" and effective_day < previous_high_day:
            did = path.split("/")[2]
            projected = project_state(s, s["high_day"], s["acceptance_seq"], deployment_id=did)
            s["exposures"] = [exposure for exposure in s["exposures"] if exposure["deployment_id"] != did]
            s["exposures"].extend(exposure for exposure in projected["exposures"]
                                  if exposure["deployment_id"] == did)
            s["deployments"][did]["packages"] = projected["deployments"][did]["packages"]
            s["deployments"][did]["last_scan_day"] = projected["deployments"][did]["last_scan_day"]
        s["idempotency"][scoped] = {"fingerprint": fp, "status": status, "body": result,
                                     "body_bytes": base64.b64encode(response_bytes(result)).decode("ascii")}
        save_state(con, s)
        con.commit()
        return status, result

    def release(self, s, b):
        check_day(s, b["day"]); eco = b["ecosystem"]; key = package_key(eco, b["package"])
        versions = s["releases"].setdefault(key, {})
        if any(compare_versions(eco, b["version"], v) == 0 for v in versions):
            fail(409, "already_released", "Release already exists")
        requires = b.get("requires", [])
        versions[b["version"]] = {"day": b["day"], "requires": requires}; s["high_day"] = max(s["high_day"], b["day"])
        return 201, {"release": {"ecosystem": eco, "package": b["package"], "version": b["version"], "day": b["day"], "requires": requires}}

    def advisory(self, s, b):
        check_day(s, b["day"])
        if b["advisory_id"] in s["advisories"]: fail(409, "already_exists", "Advisory already exists")
        a = {"advisory_id": b["advisory_id"], "ecosystem": b["ecosystem"], "package": b["package"], "ranges": b["ranges"],
             "severity": b["severity"], "likelihood": b["likelihood"], "published_day": b["day"], "exploited_day": None,
             "amended_day": None, "withdrawn_day": None}
        s["advisories"][a["advisory_id"]] = a
        key = package_key(a["ecosystem"], a["package"])
        for dep in s["deployments"].values():
            version = dep["packages"].get(key)
            if version is not None:
                open_for(s, dep["deployment_id"], a, a["ecosystem"], a["package"], version, b["day"])
        s["high_day"] = max(s["high_day"], b["day"])
        return 201, {"advisory": advisory_json(a)}

    def exploit(self, s, aid, day, since=None):
        check_day(s, day); a = s["advisories"][aid]
        if a.get("withdrawn_day") is not None: fail(409, "withdrawn", "Advisory has been withdrawn")
        since = day if since is None else since
        if since < a["published_day"]: fail(409, "before_publication", "Exploitation predates publication")
        if a["exploited_day"] is not None: fail(409, "already_exploited", "Advisory already exploited")
        a["exploited_day"] = since; s["high_day"] = max(s["high_day"], day)
        return 200, {"advisory": advisory_json(a)}

    def scan(self, s, did, packages, day):
        integer(day)
        if day < s.get("history_floor", 0) or day < s["high_day"] - 14:
            fail(409, "stale_time", "Scan day is too old")
        for key, item in packages.items():
            eco, v = item["ecosystem"], item["version"]
            if not any(compare_versions(eco, v, rv) == 0 for rv in s["releases"].get(key, {})):
                fail(409, "unknown_release", "Package version has not been released")
        dep = s["deployments"][did]
        dep["scans"].append({"day": day, "seq": s.get("acceptance_seq", 0) + 1,
                              "packages": [packages[k] for k in sorted(packages)]})
        ordered = max(dep["scans"], key=lambda scan: (scan["day"], scan.get("seq", 0)))
        dep["packages"] = {package_key(item["ecosystem"], item["package"]): item["version"] for item in ordered["packages"]}
        dep["last_scan_day"] = max(scan["day"] for scan in dep["scans"])
        s["high_day"] = max(s["high_day"], day); reconcile_deployment(s, dep, day)
        return 200, {"deployment": deployment_json(s, dep)}

    def amend(self, s, aid, body):
        check_day(s, body["day"]); adv = s["advisories"][aid]
        if adv.get("withdrawn_day") is not None: fail(409, "withdrawn", "Advisory has been withdrawn")
        if "ranges" in body: adv["ranges"] = body["ranges"]
        if "severity" in body: adv["severity"] = body["severity"]
        adv["amended_day"] = body["day"]
        s["high_day"] = max(s["high_day"], body["day"])
        reconcile_advisory(s, aid, body["day"])
        return 200, {"advisory": advisory_json(adv)}

    def withdraw(self, s, aid, day):
        check_day(s, day); adv = s["advisories"][aid]
        if adv.get("withdrawn_day") is not None: fail(409, "withdrawn", "Advisory has been withdrawn")
        adv["withdrawn_day"] = day; s["high_day"] = max(s["high_day"], day)
        reconcile_advisory(s, aid, day)
        return 200, {"advisory": advisory_json(adv)}

    def accept(self, s, did, aid, day, until):
        check_day(s, day)
        if aid not in s["advisories"] or not any(
                x["deployment_id"] == did and x["advisory_id"] == aid and x["closed_day"] is None
                for x in s["exposures"]):
            fail(409, "not_exposed", "Deployment is not exposed to advisory")
        entry = {"deployment_id": did, "advisory_id": aid, "from": day, "until": until}
        s.setdefault("acceptances", []).append(entry); s["high_day"] = max(s["high_day"], day)
        return 201, {"acceptance": entry}

    def _released_text(self, s, key, eco, text):
        for released in s["releases"].get(key, {}):
            if compare_versions(eco, text, released) == 0:
                return released
        return None

    def _is_yanked(self, s, key, eco, text):
        return any(compare_versions(eco, text, y) == 0 for y in s.get("yanks", {}).get(key, {}))

    def yank(self, s, b):
        check_day(s, b["day"]); eco = b["ecosystem"]; key = package_key(eco, b["package"])
        released = self._released_text(s, key, eco, b["version"])
        if released is None: fail(409, "unknown_release", "Package version has not been released")
        yanks = s.setdefault("yanks", {}).setdefault(key, {})
        if any(compare_versions(eco, released, y) == 0 for y in yanks):
            fail(409, "already_yanked", "Release already yanked")
        yanks[released] = b["day"]; s["high_day"] = max(s["high_day"], b["day"])
        return 200, {"yank": {"ecosystem": eco, "package": b["package"], "version": released, "day": b["day"]}}

    def freeze(self, s, caller, b):
        check_day(s, b["day"])
        deployment_access(s, caller, b["deployment_id"])
        freeze = {k: b[k] for k in ("deployment_id", "from", "until", "day")}
        s["freezes"].append(freeze); s["high_day"] = max(s["high_day"], b["day"])
        return 201, {"freeze": freeze}

    def change(self, s, did, b):
        check_day(s, b["day"]); dep = s["deployments"][did]
        dep["changes"].append({k: b[k] for k in b}); s["high_day"] = max(s["high_day"], b["day"])
        return 200, {"deployment": deployment_json(s, dep)}

    def token_target(self, b):
        if not isinstance(b, dict) or set(b) - {"team_id", "role", "token", "day"} or not {"token", "day"} <= set(b):
            fail(422, "validation_failed", "Invalid token change")
        if ("team_id" in b) == ("role" in b): fail(422, "validation_failed", "Specify exactly one of team_id or role")
        if "team_id" in b: return ("team", id_value(b["team_id"]))
        role = string(b["role"])
        if role not in ("feed", "scanner"): fail(422, "validation_failed", "role must be feed or scanner")
        return (role, None)

    def token_change(self, s, target, token, day):
        check_day(s, day); role, tid = target
        if tid is not None and tid not in s["teams"]: fail(404, "not_found", "Team not found")
        if token in s["token_history"]: fail(409, "token_taken", "Token has already been held")
        if role == "team": s["teams"][tid]["token"] = token
        else: s["roles"][role] = token
        s["token_history"][token] = {"role": role, "team_id": tid, "day": day}
        s["high_day"] = max(s["high_day"], day)
        response = {"role": role, "day": day} if role != "team" else {"team_id": tid, "day": day}
        return 200, {"token": response}

    def plan(self, s, day, slots):
        check_day(s, day)
        if str(day) in s["plans"]: fail(409, "already_planned", "A plan already exists for this day")
        candidates = []
        for x in s["exposures"]:
            if x["closed_day"] is not None: continue
            dep = s["deployments"][x["deployment_id"]]; adv = s["advisories"][x["advisory_id"]]
            accepted = any(a["deployment_id"] == x["deployment_id"] and a["advisory_id"] == x["advisory_id"]
                           and a["from"] <= day <= a["until"] for a in s.get("acceptances", []))
            if accepted: continue
            crit, win = effective(dep, day)
            if day % 7 not in win: continue
            eco = x.get("ecosystem", "plain"); key = package_key(eco, x["package"])
            if any(f["deployment_id"] == x["deployment_id"] and f["from"] <= day <= f["until"] for f in s.get("freezes", [])):
                continue
            current = dep["packages"].get(key)
            if current is None: continue
            choices = [v for v in s["releases"].get(key, {})
                       if compare_versions(eco, v, current) > 0 and not self._is_yanked(s, key, eco, v)
                       and not in_ranges(v, adv["ranges"], eco)]
            if not choices: continue
            due = x["opened_day"] + fix_after(adv["severity"])
            weight = crit * adv["severity"] * (10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1) * (5 if day > due else 1)
            choices.sort(key=cmp_to_key(lambda a, b: compare_versions(eco, a, b)))
            candidates.append((-weight, x["deployment_id"], x["advisory_id"], eco, x["package"], choices))
        candidates.sort(key=lambda c: (c[0], c[1], c[2]))
        chosen, seen, shared = [], set(), set()

        def slot_for(entry):
            eco, did, pkg, ver = entry["ecosystem"], entry["deployment_id"], entry["package"], entry["version"]
            return ("plain", did, pkg, ver) if eco == "plain" else (eco, pkg, ver)

        def fits_slots(entries):
            groups = set(shared)
            groups.update(slot_for(entry) for entry in entries)
            return len(groups) <= slots

        def final_vector(did, entries):
            vector = dict(s["deployments"][did]["packages"])
            for entry in chosen + entries:
                if entry["deployment_id"] == did:
                    vector[package_key(entry["ecosystem"], entry["package"])] = entry["version"]
            return vector

        def feasible(did, entries):
            vector = final_vector(did, entries)
            changed = {package_key(entry["ecosystem"], entry["package"]) for entry in chosen + entries
                       if entry["deployment_id"] == did}
            for key in changed:
                eco, _ = key.split("/", 1)
                record = release_record(s, key, eco, vector[key])
                if record is None: return False
                for requirement in record.get("requires", []):
                    target = package_key(eco, requirement["package"])
                    if target not in vector or not in_ranges(vector[target], [requirement["range"]], eco):
                        return False
            for key, ver in vector.items():
                if key in changed: continue
                eco, _ = key.split("/", 1)
                record = release_record(s, key, eco, ver)
                for requirement in (record or {}).get("requires", []):
                    target = package_key(eco, requirement["package"])
                    if target in changed and (target not in vector or not in_ranges(vector[target], [requirement["range"]], eco)):
                        return False
            return True

        def tuple_compare(a, b):
            aa = sorted((e["ecosystem"], e["package"], e["version"]) for e in a)
            bb = sorted((e["ecosystem"], e["package"], e["version"]) for e in b)
            for left, right in zip(aa, bb):
                if left[0] != right[0]: return (left[0] > right[0]) - (left[0] < right[0])
                if left[1] != right[1]: return (left[1] > right[1]) - (left[1] < right[1])
                order = compare_versions(left[0], left[2], right[2])
                if order: return order
            return (len(aa) > len(bb)) - (len(aa) < len(bb))

        while True:
            added = False
            for _, did, aid, eco, pkg, choices in candidates:
                ident = (did, eco, pkg)
                if ident in seen: continue
                for option in choices:
                    entry = {"deployment_id": did, "ecosystem": eco, "package": pkg, "version": option}
                    if fits_slots([entry]) and feasible(did, [entry]):
                        chosen.append(entry); seen.add(ident); shared.add(slot_for(entry)); added = True; break
                if added: break
            if not added: break

        while True:
            added_set = False
            for _, did, aid, eco, pkg, target_choices in candidates:
                target_key = package_key(eco, pkg)
                if (did, eco, pkg) in seen: continue
                dep = s["deployments"][did]
                alternatives = {}
                for key, current in dep["packages"].items():
                    package_eco, package = key.split("/", 1)
                    if (did, package_eco, package) in seen: continue
                    versions = [v for v in s["releases"].get(key, {})
                                if compare_versions(package_eco, v, current) > 0 and not self._is_yanked(s, key, package_eco, v)]
                    if versions:
                        versions.sort(key=cmp_to_key(lambda a, b, e=package_eco: compare_versions(e, a, b)))
                        alternatives[key] = versions
                if target_key not in alternatives: continue
                others = [key for key in sorted(alternatives) if key != target_key]
                selected_set = None
                for size in range(1, len(alternatives) + 1):
                    options_found = []
                    for target_version in target_choices:
                        for extra_keys in itertools.combinations(others, size - 1):
                            keys = [target_key, *extra_keys]
                            version_lists = [[target_version] if key == target_key else alternatives[key] for key in keys]
                            for versions in itertools.product(*version_lists):
                                entries = [{"deployment_id": did, "ecosystem": key.split("/", 1)[0],
                                            "package": key.split("/", 1)[1], "version": version}
                                           for key, version in zip(keys, versions)]
                                if fits_slots(entries) and feasible(did, entries):
                                    options_found.append(entries)
                    if options_found:
                        selected_set = min(options_found, key=cmp_to_key(tuple_compare)); break
                if selected_set is not None:
                    chosen.extend(selected_set)
                    for entry in selected_set:
                        seen.add((entry["deployment_id"], entry["ecosystem"], entry["package"]))
                        shared.add(slot_for(entry))
                    added_set = True
                    break
            if not added_set: break
        s["plans"][str(day)] = {"day": day, "slots": slots, "upgrades": chosen}
        s["high_day"] = max(s["high_day"], day)
        return 201, {"plan": s["plans"][str(day)]}

    def upgrade_stage1_state(self, old):
        s = json.loads(canonical(old))
        for package, versions in list(s["releases"].items()):
            s["releases"][package_key("plain", package)] = versions
            del s["releases"][package]
        for a in s["advisories"].values(): a["ecosystem"] = "plain"
        for dep in s["deployments"].values():
            dep["packages"] = {package_key("plain", p): v for p, v in dep["packages"].items()}
            dep["scans"] = [{"day": scan["day"], "packages": [
                {"ecosystem": "plain", "package": p, "version": v} for p, v in sorted(scan["packages"].items())]}
                for scan in dep["scans"]]
        for x in s["exposures"]: x["ecosystem"] = "plain"
        for plan in s["plans"].values():
            for upgrade in plan["upgrades"]: upgrade["ecosystem"] = "plain"
        s["schema"] = 2; s["freezes"] = []; s["yanks"] = {}
        return s

    def upgrade_stage2_state(self, old):
        s = json.loads(canonical(old))
        s["schema"] = 3
        s["history_floor"] = s["high_day"]
        for entry in s["idempotency"].values():
            if isinstance(entry, dict) and "body" in entry:
                if "body_bytes" not in entry:
                    entry["body"] = restore_cached_response_order(entry["body"])
                    entry["body_bytes"] = base64.b64encode(response_bytes(entry["body"])).decode("ascii")
        for versions in s["releases"].values():
            for version, value in list(versions.items()):
                if isinstance(value, int):
                    versions[version] = {"day": value, "requires": []}
        for exposure in s["exposures"]:
            dep = s["deployments"][exposure["deployment_id"]]
            key = package_key(exposure.get("ecosystem", "plain"), exposure["package"])
            exposure["via"] = via_for(s, dep, key) if exposure["closed_day"] is None else []
            exposure["snapshots"] = [{"day": s["high_day"], "version": exposure["version"], "via": exposure["via"]}]
        return s

    def upgrade_stage3_state(self, old):
        s = json.loads(canonical(old))
        if s.get("schema") != 3:
            fail(422, "validation_failed", "Invalid Stage 3 state")
        s["schema"] = 4
        s["history_floor"] = s["high_day"]
        s["acceptance_seq"] = 0
        s["acceptance_log"] = []
        s["history_events"] = []
        s["acceptances"] = []
        for advisory in s["advisories"].values():
            advisory["amended_day"] = None
            advisory["withdrawn_day"] = None
        # Imported exposures are the Stage 4 baseline at history_floor.
        s["timeline_base"] = None
        return s

    def valid_state(self, s, schema=2):
        try:
            expected_v2 = {"schema", "teams", "deployments", "roles", "token_history", "releases", "advisories",
                "exposures", "plans", "freezes", "yanks", "high_day", "idempotency"}
            expected_v3 = expected_v2 | {"history_floor"}
            expected_v4 = expected_v3 | {"acceptance_seq", "acceptance_log", "history_events", "acceptances", "timeline_base"}
            expected = expected_v2 if schema == 2 else expected_v3 if schema == 3 else expected_v4 if schema == 4 else {
                "schema", "teams", "deployments", "roles", "token_history", "releases", "advisories",
                "exposures", "plans", "high_day", "idempotency"}
            if not isinstance(s, dict) or set(s) != expected or s["schema"] != schema: return False
            if schema == 1:
                return self.valid_state(self.upgrade_stage1_state(s), 2)
            if not all(isinstance(s[k], dict) for k in ("teams", "deployments", "roles", "token_history", "releases", "advisories", "plans", "yanks", "idempotency")): return False
            if not isinstance(s["exposures"], list) or not isinstance(s["freezes"], list) or not is_int(s["high_day"]) or s["high_day"] < 0: return False
            if schema in (3, 4) and (not is_int(s["history_floor"]) or not 0 <= s["history_floor"] <= s["high_day"]): return False
            if schema == 4:
                if not is_int(s["acceptance_seq"]) or s["acceptance_seq"] < 0: return False
                if not isinstance(s["acceptance_log"], list) or not isinstance(s["history_events"], list) or not isinstance(s["acceptances"], list): return False
                if s["acceptance_seq"] != len(s["acceptance_log"]): return False
                if s["timeline_base"] is not None and not isinstance(s["timeline_base"], dict): return False
            if set(s["roles"]) != {"feed", "scanner", "ops"}: return False
            if any(not isinstance(t, str) or not t for t in s["roles"].values()): return False
            live_tokens = list(s["roles"].values())
            live_tokens.extend(team.get("token") for team in s["teams"].values() if isinstance(team, dict))
            if len(live_tokens) != len(set(live_tokens)) or any(t not in s["token_history"] for t in live_tokens): return False
            for role, token in s["roles"].items():
                history = s["token_history"].get(token)
                if not isinstance(history, dict) or history.get("role") != role or history.get("team_id") is not None: return False
            for tid, team in s["teams"].items():
                if not isinstance(team, dict) or set(team) != {"team_id", "token"} or team["team_id"] != tid: return False
                id_value(tid); string(team["token"], nonempty=True)
                history = s["token_history"].get(team["token"])
                if not isinstance(history, dict) or history.get("role") != "team" or history.get("team_id") != tid: return False
            for did, dep in s["deployments"].items():
                fields(dep, {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day", "scans", "changes"})
                if dep["deployment_id"] != did or dep["team_id"] not in s["teams"]: return False
                id_value(did); integer(dep["criticality"], 1, 5); windows(dep["windows"])
                if dep["last_scan_day"] is not None: integer(dep["last_scan_day"])
                if not isinstance(dep["packages"], dict) or not isinstance(dep["scans"], list) or not isinstance(dep["changes"], list): return False
                for key, ver in dep["packages"].items():
                    eco, pkg = key.split("/", 1); ecosystem_value(eco); package_name(pkg); parse_version(eco, ver)
                    if self._released_text(s, key, eco, ver) is None: return False
                for scan in dep["scans"]:
                    fields(scan, {"day", "packages"}, {"seq"}); integer(scan["day"])
                    if "seq" in scan: integer(scan["seq"])
                    if scan["day"] > s["high_day"] or not isinstance(scan["packages"], list): return False
                    seen_scan = set()
                    for item in scan["packages"]:
                        fields(item, {"ecosystem", "package", "version"}); ecosystem_value(item["ecosystem"])
                        package_name(item["package"]); parse_version(item["ecosystem"], item["version"])
                        package_id = package_key(item["ecosystem"], item["package"])
                        if package_id in seen_scan or self._released_text(s, package_id, item["ecosystem"], item["version"]) is None: return False
                        seen_scan.add(package_id)
                for change in dep["changes"]:
                    if not isinstance(change, dict) or set(change) - {"day", "criticality", "windows"} or "day" not in change: return False
                    integer(change["day"])
                    if change["day"] > s["high_day"]: return False
                    if "criticality" in change: integer(change["criticality"], 1, 5)
                    if "windows" in change: windows(change["windows"])
                if dep["scans"] and dep["last_scan_day"] != max(scan["day"] for scan in dep["scans"]): return False
                if not dep["scans"] and dep["last_scan_day"] is not None: return False
            for key, versions in s["releases"].items():
                eco, pkg = key.split("/", 1); ecosystem_value(eco); package_name(pkg)
                if not isinstance(versions, dict): return False
                seen_versions = []
                for ver, record in versions.items():
                    parse_version(eco, ver)
                    if schema == 2:
                        integer(record); day = record
                    else:
                        fields(record, {"day", "requires"}); integer(record["day"]); day = record["day"]
                        if not isinstance(record["requires"], list) or len(record["requires"]) > 10: return False
                        seen_targets = set()
                        for requirement in record["requires"]:
                            fields(requirement, {"package", "range"})
                            target = package_name(requirement["package"])
                            if target == pkg or target in seen_targets: return False
                            seen_targets.add(target)
                            fields(requirement["range"], {"introduced", "fixed"})
                            parse_ranges([requirement["range"]], eco)
                    if day > s["high_day"] or any(compare_versions(eco, ver, prior) == 0 for prior in seen_versions): return False
                    seen_versions.append(ver)
            for aid, adv in s["advisories"].items():
                advisory_fields = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"}
                if schema == 4: advisory_fields |= {"amended_day", "withdrawn_day"}
                fields(adv, advisory_fields, set() if schema == 4 else {"amended_day", "withdrawn_day"})
                if adv["advisory_id"] != aid: return False
                id_value(aid); eco = ecosystem_value(adv["ecosystem"]); package_name(adv["package"])
                parse_ranges(adv["ranges"], eco); integer(adv["severity"], 0, 100); integer(adv["likelihood"], 0, 1000)
                integer(adv["published_day"])
                if adv["published_day"] > s["high_day"]: return False
                if adv.get("amended_day") is not None: integer(adv["amended_day"])
                if adv.get("withdrawn_day") is not None: integer(adv["withdrawn_day"])
                if adv.get("amended_day") is not None and not adv["published_day"] <= adv["amended_day"] <= s["high_day"]: return False
                if adv.get("withdrawn_day") is not None and not adv["published_day"] <= adv["withdrawn_day"] <= s["high_day"]: return False
                if adv["exploited_day"] is not None:
                    integer(adv["exploited_day"])
                    if adv["exploited_day"] > s["high_day"]: return False
            active = set()
            for x in s["exposures"]:
                required_exposure = {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by", "closed_day"}
                if schema in (3, 4): required_exposure |= {"via", "snapshots"}
                fields(x, required_exposure)
                if x["deployment_id"] not in s["deployments"] or x["advisory_id"] not in s["advisories"]: return False
                eco = ecosystem_value(x["ecosystem"]); package_name(x["package"]); parse_version(eco, x["version"])
                integer(x["opened_day"]); integer(x["fix_by"])
                adv = s["advisories"][x["advisory_id"]]
                if eco != adv["ecosystem"] or x["package"] != adv["package"] or x["fix_by"] != x["opened_day"] + fix_after(adv["severity"]): return False
                if x["opened_day"] > s["high_day"] or x["opened_day"] < adv["published_day"]: return False
                if schema in (3, 4):
                    if not isinstance(x["via"], list) or any(not isinstance(v, str) for v in x["via"]): return False
                    if x["via"] != sorted(set(x["via"])): return False
                    for root in x["via"]: package_name(root)
                    if not isinstance(x["snapshots"], list) or not x["snapshots"]: return False
                    prior_day = -1
                    for snapshot in x["snapshots"]:
                        fields(snapshot, {"day", "version", "via"}); integer(snapshot["day"])
                        parse_version(eco, snapshot["version"])
                        if snapshot["day"] < x["opened_day"] or snapshot["day"] < prior_day or snapshot["day"] > s["high_day"]: return False
                        if not isinstance(snapshot["via"], list) or any(not isinstance(v, str) for v in snapshot["via"]): return False
                        if snapshot["via"] != sorted(set(snapshot["via"])): return False
                        for root in snapshot["via"]: package_name(root)
                        prior_day = snapshot["day"]
                    if x["snapshots"][-1]["version"] != x["version"] or x["snapshots"][-1]["via"] != x["via"]: return False
                if x["closed_day"] is not None:
                    integer(x["closed_day"])
                    if x["closed_day"] > s["high_day"] or x["closed_day"] < x["opened_day"]: return False
                else:
                    ident = (x["deployment_id"], x["advisory_id"])
                    running = s["deployments"][x["deployment_id"]]["packages"].get(package_key(eco, x["package"]))
                    if ident in active or running != x["version"] or not in_ranges(running, adv["ranges"], eco): return False
                    active.add(ident)
            for key, plan in s["plans"].items():
                fields(plan, {"day", "slots", "upgrades"}); integer(plan["day"]); integer(plan["slots"], 0, 1000)
                if key != str(plan["day"]) or plan["day"] > s["high_day"] or not isinstance(plan["upgrades"], list): return False
                used_slots, seen_upgrades = set(), set()
                for u in plan["upgrades"]:
                    fields(u, {"deployment_id", "ecosystem", "package", "version"})
                    if u["deployment_id"] not in s["deployments"]: return False
                    eco = ecosystem_value(u["ecosystem"]); package_name(u["package"]); parse_version(eco, u["version"])
                    ident = (u["deployment_id"], eco, u["package"])
                    if ident in seen_upgrades: return False
                    seen_upgrades.add(ident)
                    release_key = package_key(eco, u["package"])
                    stored = self._released_text(s, release_key, eco, u["version"])
                    if stored != u["version"]: return False
                    used_slots.add((eco, u["package"], u["version"]) if eco != "plain" else (eco, u["deployment_id"], u["package"], u["version"]))
                if len(used_slots) > plan["slots"]: return False
            for f in s["freezes"]:
                fields(f, {"deployment_id", "from", "until", "day"})
                if f["deployment_id"] not in s["deployments"]: return False
                integer(f["day"]); integer(f["from"]); integer(f["until"])
                if f["day"] > s["high_day"] or f["from"] < f["day"] or f["until"] < f["from"]: return False
            for key, yanks in s["yanks"].items():
                eco, pkg = key.split("/", 1); ecosystem_value(eco); package_name(pkg)
                if not isinstance(yanks, dict): return False
                seen_yanks = []
                for ver, day in yanks.items():
                    parse_version(eco, ver); integer(day)
                    if day > s["high_day"] or self._released_text(s, key, eco, ver) is None or any(compare_versions(eco, ver, prior) == 0 for prior in seen_yanks): return False
                    seen_yanks.append(ver)
            for token, entry in s["token_history"].items():
                string(token, nonempty=True); fields(entry, {"role", "team_id", "day"})
                if entry["role"] not in ("feed", "scanner", "ops", "team"): return False
                if entry["team_id"] is not None: id_value(entry["team_id"])
                integer(entry["day"])
                if entry["day"] > s["high_day"]: return False
            for entry in s["idempotency"].values():
                if not valid_cached_entry(entry): return False
            if schema == 4:
                if s["timeline_base"] is None or len(s["history_events"]) != s["acceptance_seq"]: return False
                for index, entry in enumerate(s["acceptance_log"], 1):
                    fields(entry, {"seq", "request_day"})
                    if entry["seq"] != index: return False
                    integer(entry["request_day"])
                    if entry["request_day"] > s["high_day"]: return False
                for index, event in enumerate(s["history_events"], 1):
                    fields(event, {"seq", "request_day", "effective_day", "kind"}, {"patch", "data"})
                    if event["seq"] != index or not isinstance(event["kind"], str): return False
                    if "patch" in event and not isinstance(event["patch"], list): return False
                    if "data" not in event and "patch" not in event: return False
                    if "data" in event and not isinstance(event["data"], dict): return False
                    integer(event["request_day"]); integer(event["effective_day"])
                    if event["request_day"] > s["high_day"] or event["effective_day"] > event["request_day"]: return False
                for acceptance in s["acceptances"]:
                    fields(acceptance, {"deployment_id", "advisory_id", "from", "until"})
                    if acceptance["deployment_id"] not in s["deployments"] or acceptance["advisory_id"] not in s["advisories"]: return False
                    integer(acceptance["from"]); integer(acceptance["until"])
                    if acceptance["from"] > acceptance["until"]: return False
            return True
        except Exception:
            return False


def main():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    con = db_connect(); con.close()
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
