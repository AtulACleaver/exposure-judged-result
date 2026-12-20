import base64
import hmac
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


DB_PATH = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3")
EXPORT_FORMAT = "exposure-stage1-v2"
LEGACY_EXPORT_FORMAT = "exposure-stage1-v1"
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
LOCK = threading.RLock()


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


def fail(status, code, message):
    raise ApiError(status, code, message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def empty_state():
    return {"schema": 1, "teams": {}, "deployments": {}, "roles": {}, "token_history": {},
            "releases": {}, "advisories": {}, "exposures": [], "plans": {},
            "high_day": 0, "idempotency": {}}


def db_connect():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=FULL")
    con.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)")
    con.execute("CREATE TABLE IF NOT EXISTS export_auth (id INTEGER PRIMARY KEY CHECK(id=1), secret BLOB NOT NULL)")
    con.execute("INSERT OR IGNORE INTO export_auth(id,secret) VALUES(1,?)", (secrets.token_bytes(32),))
    row = con.execute("SELECT value FROM state WHERE id=1").fetchone()
    if row is None:
        con.execute("INSERT INTO state(id,value) VALUES(1,?)", (canonical(empty_state()),))
        con.commit()
    else:
        con.commit()
    return con


def load_state(con):
    return json.loads(con.execute("SELECT value FROM state WHERE id=1").fetchone()[0])


def save_state(con, state):
    con.execute("UPDATE state SET value=? WHERE id=1", (canonical(state),))


def export_mac(secret, state):
    payload = LEGACY_EXPORT_FORMAT.encode() + b"\0" + canonical(state).encode()
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def stage1_signing_key():
    path = os.environ.get("EXPOSURE_EXPORT_SIGNING_KEY_FILE")
    if not path:
        fail(503, "export_signing_unavailable", "Export signing key is not configured")
    try:
        with open(path, "rb") as key_file:
            key = serialization.load_pem_private_key(key_file.read(), password=None)
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        fail(503, "export_signing_unavailable", "Export signing key is unavailable")
    if not isinstance(key, Ed25519PrivateKey):
        fail(503, "export_signing_unavailable", "Export signing key must be Ed25519")
    return key


def stage1_public_key_id(key):
    public_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(public_der).hexdigest()


def stage1_v2_payload(state, state_sha256, signing_key_id):
    document = {"format": EXPORT_FORMAT, "state": state, "sha256": state_sha256,
                "signing_key_id": signing_key_id}
    return b"exposure-stage1-v2\0" + canonical(document).encode("utf-8")


def stage1_v2_signature(key, state, state_sha256, signing_key_id):
    return base64.b64encode(key.sign(
        stage1_v2_payload(state, state_sha256, signing_key_id))).decode("ascii")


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


def version(v):
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        fail(422, "validation_failed", "Invalid version")
    return tuple(int(x) for x in v.split("."))


def package_name(v):
    return string(v, PACKAGE_RE)


def id_value(v):
    return string(v, ID_RE)


def windows(v):
    if not isinstance(v, list) or not v or any(not is_int(x) or x < 0 or x > 6 for x in v) or len(set(v)) != len(v):
        fail(422, "validation_failed", "windows must contain distinct days from 0 to 6")
    return v


def parse_ranges(v):
    if not isinstance(v, list) or not 1 <= len(v) <= 10:
        fail(422, "validation_failed", "ranges must contain 1 to 10 entries")
    out = []
    for r in v:
        fields(r, {"introduced", "fixed"})
        intro, fixed = r["introduced"], r["fixed"]
        if intro is not None:
            version(intro)
        if fixed is not None:
            version(fixed)
        if intro is not None and fixed is not None and version(intro) >= version(fixed):
            fail(422, "validation_failed", "introduced must be older than fixed")
        out.append({"introduced": intro, "fixed": fixed})
    return out


def in_ranges(v, ranges):
    ver = version(v)
    return any((r["introduced"] is None or ver >= version(r["introduced"])) and
               (r["fixed"] is None or ver < version(r["fixed"])) for r in ranges)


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


def open_for(s, did, adv, pkg, ver, day):
    if not in_ranges(ver, adv["ranges"]):
        return
    active = next((x for x in reversed(s["exposures"]) if x["deployment_id"] == did and
                   x["advisory_id"] == adv["advisory_id"] and x["closed_day"] is None), None)
    if active is None:
        s["exposures"].append({"deployment_id": did, "advisory_id": adv["advisory_id"],
            "package": pkg, "version": ver, "opened_day": day,
            "fix_by": day + fix_after(adv["severity"]), "closed_day": None})


def reconcile_deployment(s, dep, day):
    did = dep["deployment_id"]
    for exposure in s["exposures"]:
        if exposure["deployment_id"] == did and exposure["closed_day"] is None:
            running = dep["packages"].get(exposure["package"])
            adv = s["advisories"].get(exposure["advisory_id"])
            if running is None or adv is None or not in_ranges(running, adv["ranges"]):
                exposure["closed_day"] = day
            else:
                exposure["version"] = running
    for package, ver in dep["packages"].items():
        for adv in s["advisories"].values():
            if adv["package"] == package:
                open_for(s, did, adv, package, ver, day)


def deployment_json(s, dep):
    criticality, win = effective(dep, max(s["high_day"], 0))
    return {"deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
            "criticality": criticality, "windows": win,
            "packages": [{"package": p, "version": v} for p, v in sorted(dep["packages"].items())],
            "last_scan_day": dep["last_scan_day"]}


def advisory_json(a):
    return {k: a[k] for k in ("advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day")}


def exposure_json(s, x):
    adv = s["advisories"][x["advisory_id"]]
    return {"deployment_id": x["deployment_id"], "advisory_id": x["advisory_id"],
            "package": x["package"], "version": x["version"], "opened_day": x["opened_day"],
            "fix_by": x["fix_by"], "exploited": adv["exploited_day"] is not None,
            "overdue": s["high_day"] > x["fix_by"]}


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
        data = b"" if body is None else json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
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
        if path == "/_test/reset" and method == "POST":
            b = self.read_body(); replacement = validate_reset(b)
            save_state(con, replacement); con.commit(); return 204, None
        if path == "/_test/export" and method == "GET":
            raw = canonical(s)
            state_sha256 = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            signing_key = stage1_signing_key()
            signing_key_id = stage1_public_key_id(signing_key)
            return 200, {"format": EXPORT_FORMAT, "state": s, "sha256": state_sha256,
                         "signing_key_id": signing_key_id,
                         "signature": stage1_v2_signature(signing_key, s, state_sha256, signing_key_id)}
        if path == "/_test/import" and method == "POST":
            b = self.read_body()
            if not isinstance(b, dict) or not isinstance(b.get("format"), str):
                fail(422, "validation_failed", "Invalid export document")
            if b["format"] == EXPORT_FORMAT:
                fields(b, {"format", "state", "sha256", "signing_key_id", "signature"})
                if (not isinstance(b["state"], dict) or not isinstance(b["sha256"], str) or
                        not re.fullmatch(r"[0-9a-f]{64}", b["sha256"]) or
                        not isinstance(b["signing_key_id"], str) or
                        not re.fullmatch(r"[0-9a-f]{64}", b["signing_key_id"]) or
                        not isinstance(b["signature"], str)):
                    fail(422, "validation_failed", "Invalid export document")
                signing_key = stage1_signing_key()
                signing_key_id = stage1_public_key_id(signing_key)
                try:
                    signature = base64.b64decode(b["signature"], validate=True)
                    if b["signing_key_id"] != signing_key_id:
                        fail(422, "validation_failed", "Invalid export document")
                    signing_key.public_key().verify(
                        signature, stage1_v2_payload(b["state"], b["sha256"], b["signing_key_id"]))
                except (InvalidSignature, ValueError, TypeError):
                    fail(422, "validation_failed", "Invalid export document")
            elif b["format"] == LEGACY_EXPORT_FORMAT:
                fields(b, {"format", "state", "sha256", "hmac"})
                if not isinstance(b["state"], dict) or not isinstance(b["sha256"], str) or not isinstance(b["hmac"], str):
                    fail(422, "validation_failed", "Invalid export document")
                secret = con.execute("SELECT secret FROM export_auth WHERE id=1").fetchone()[0]
                if not hmac.compare_digest(export_mac(secret, b["state"]), b["hmac"]):
                    fail(422, "validation_failed", "Invalid export document")
            else:
                fail(422, "validation_failed", "Invalid export document")
            if (not isinstance(b["state"], dict) or not isinstance(b["sha256"], str) or
                    hashlib.sha256(canonical(b["state"]).encode("utf-8")).hexdigest() != b["sha256"] or
                    not self.valid_state(b["state"])):
                fail(422, "validation_failed", "Invalid export document")
            save_state(con, b["state"]); con.commit(); return 204, None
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
            allowed(caller, {"feed"}); b = self.read_body(); fields(b, {"package", "version", "day"})
            package_name(b["package"]); version(b["version"]); integer(b["day"])
            return self.mutate(con, s, caller, method, path, b, lambda st: self.release(st, b))
        if path == "/advisories" and method == "POST":
            allowed(caller, {"feed"}); b = self.read_body(); fields(b, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
            id_value(b["advisory_id"]); package_name(b["package"]); parse_ranges(b["ranges"])
            integer(b["severity"], 0, 100); integer(b["likelihood"], 0, 1000); integer(b["day"])
            return self.mutate(con, s, caller, method, path, b, lambda st: self.advisory(st, b))
        m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if m and method == "POST":
            allowed(caller, {"feed"}); aid = m.group(1)
            if aid not in s["advisories"]: fail(404, "not_found", "Advisory not found")
            b = self.read_body(); fields(b, {"day"}); integer(b["day"])
            return self.mutate(con, s, caller, method, path, b, lambda st: self.exploit(st, aid, b["day"]))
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
                fields(p, {"package", "version"}); name = package_name(p["package"]); version(p["version"])
                if name in pack: fail(422, "validation_failed", "Duplicate package")
                pack[name] = p["version"]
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
            return 200, {"deployment": deployment_json(s, dep)}
        if path == "/exposures" and method == "GET":
            allowed(caller, {"team", "ops"})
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
            items = [x for x in s["exposures"] if x["closed_day"] is None and
                     (not dids or x["deployment_id"] == dids[0]) and
                     (caller["role"] != "team" or s["deployments"][x["deployment_id"]]["team_id"] == caller["team_id"])]
            items.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
            if after is not None:
                a, b = after.split("/"); items = [x for x in items if (x["deployment_id"], x["advisory_id"]) > (a, b)]
            page = items[:limit]
            return 200, {"exposures": [exposure_json(s, x) for x in page], "has_more": len(items) > limit}
        if path == "/summary" and method == "GET":
            allowed(caller, {"ops"}); opens = [x for x in s["exposures"] if x["closed_day"] is None]
            risk = 0; overdue = exploited = 0
            for x in opens:
                adv = s["advisories"][x["advisory_id"]]; dep = s["deployments"][x["deployment_id"]]
                crit, _ = effective(dep, s["high_day"]); isex = adv["exploited_day"] is not None
                od = s["high_day"] > x["fix_by"]
                exploited += int(isex); overdue += int(od)
                risk += crit * adv["severity"] * (10 if adv["exploited_day"] is not None and adv["exploited_day"] <= s["high_day"] else 1) * (5 if od else 1)
            return 200, {"day": s["high_day"], "open_exposures": len(opens), "overdue": overdue,
                         "exploited_open": exploited, "risk": risk}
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
            return previous["status"], previous["body"]
        try:
            status, result = operation(s)
        except ApiError as e:
            s["idempotency"][scoped] = {"fingerprint": fp, "status": e.status, "body": err_body(e)}
            save_state(con, s); con.commit(); raise
        s["idempotency"][scoped] = {"fingerprint": fp, "status": status, "body": result}
        save_state(con, s); con.commit()
        return status, result

    def release(self, s, b):
        check_day(s, b["day"]); versions = s["releases"].setdefault(b["package"], {})
        if b["version"] in versions: fail(409, "already_released", "Release already exists")
        versions[b["version"]] = b["day"]; s["high_day"] = max(s["high_day"], b["day"])
        return 201, {"release": {"package": b["package"], "version": b["version"], "day": b["day"]}}

    def advisory(self, s, b):
        check_day(s, b["day"])
        if b["advisory_id"] in s["advisories"]: fail(409, "already_exists", "Advisory already exists")
        a = {"advisory_id": b["advisory_id"], "package": b["package"], "ranges": b["ranges"],
             "severity": b["severity"], "likelihood": b["likelihood"], "published_day": b["day"], "exploited_day": None}
        s["advisories"][a["advisory_id"]] = a
        for dep in s["deployments"].values():
            if a["package"] in dep["packages"]: open_for(s, dep["deployment_id"], a, a["package"], dep["packages"][a["package"]], b["day"])
        s["high_day"] = max(s["high_day"], b["day"])
        return 201, {"advisory": advisory_json(a)}

    def exploit(self, s, aid, day):
        check_day(s, day); a = s["advisories"][aid]
        if a["exploited_day"] is not None: fail(409, "already_exploited", "Advisory already exploited")
        a["exploited_day"] = day; s["high_day"] = max(s["high_day"], day)
        return 200, {"advisory": advisory_json(a)}

    def scan(self, s, did, packages, day):
        check_day(s, day)
        for p, v in packages.items():
            if v not in s["releases"].get(p, {}): fail(409, "unknown_release", "Package version has not been released")
        dep = s["deployments"][did]; dep["packages"] = packages; dep["last_scan_day"] = day
        dep["scans"].append({"day": day, "packages": dict(sorted(packages.items()))})
        s["high_day"] = max(s["high_day"], day); reconcile_deployment(s, dep, day)
        return 200, {"deployment": deployment_json(s, dep)}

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
            crit, win = effective(dep, day)
            if day % 7 not in win: continue
            current = dep["packages"].get(x["package"])
            if current is None: continue
            choices = [v for v in s["releases"].get(x["package"], {}) if version(v) > version(current) and not in_ranges(v, adv["ranges"])]
            if not choices: continue
            weight = crit * adv["severity"] * (10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1) * (5 if day > x["fix_by"] else 1)
            candidates.append(( -weight, x["deployment_id"], x["advisory_id"], x["package"], min(choices, key=version), current))
        candidates.sort(key=lambda c: (c[0], c[1], c[2]))
        chosen, seen = [], set()
        for _, did, aid, pkg, ver, current in candidates:
            ident = (did, pkg)
            if ident in seen: continue
            if len(chosen) >= slots: break
            chosen.append({"deployment_id": did, "package": pkg, "version": ver}); seen.add(ident)
        s["plans"][str(day)] = {"day": day, "slots": slots, "upgrades": chosen}
        s["high_day"] = max(s["high_day"], day)
        return 201, {"plan": s["plans"][str(day)]}

    def valid_state(self, s):
        try:
            return (set(s) == set(empty_state()) and s["schema"] == 1 and isinstance(s["teams"], dict) and
                    isinstance(s["deployments"], dict) and isinstance(s["roles"], dict) and
                    isinstance(s["token_history"], dict) and isinstance(s["releases"], dict) and
                    isinstance(s["advisories"], dict) and isinstance(s["exposures"], list) and
                    isinstance(s["plans"], dict) and is_int(s["high_day"]) and isinstance(s["idempotency"], dict))
        except Exception:
            return False


def main():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    con = db_connect(); con.close()
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
