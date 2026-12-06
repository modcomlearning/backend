# SecureBank - DELIBERATELY VULNERABLE training API. Run on localhost only.
import base64, hashlib, hmac, html, json, math, re, time, traceback
from urllib.parse import urlparse
from urllib.request import urlopen
import mysql.connector
from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
CORS(app)
DB = dict(host="localhost", user="root", password="", database="securebank")  # edit password
SECRET = b"bank-lab-secret"
IDLE_LIMIT = 5          # seconds, for the session-timeout demo
last_seen = {}


# ---------- helpers ----------
def q(sql, params=None, one=False, commit=False):
    conn = mysql.connector.connect(**DB)
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute(sql, params)
        if commit:
            conn.commit()
            return cur.lastrowid
        rows = cur.fetchall()
        return (rows[0] if rows else None) if one else rows
    finally:
        cur.close()
        conn.close()


def fixed(name):
    row = q("SELECT fixed FROM settings WHERE name=%s", (name,), one=True)
    return bool(row and row["fixed"])


def log(event, detail=""):
    if fixed("logging"):
        q("INSERT INTO audit_log(event,detail) VALUES(%s,%s)", (event, detail[:250]), commit=True)


def fail(msg, code=400):
    return jsonify(error=msg), code


def strong(p):
    return (len(p) >= 8 and re.search(r"[A-Z]", p) and re.search(r"[a-z]", p)
            and re.search(r"\d", p) and re.search(r"[^A-Za-z0-9]", p))


def sign(payload):
    return hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()


def make_token(user):
    payload = base64.urlsafe_b64encode(json.dumps({"id": user["id"], "role": user["role"]}).encode()).decode()
    if fixed("integrity"):                      # A08 fix: signed token
        payload += "." + sign(payload)
    return payload


def current_user():
    raw = request.headers.get("Authorization", "")[7:]
    try:
        payload, _, sig = raw.partition(".")
        if fixed("integrity") and not (sig and hmac.compare_digest(sig, sign(payload))):
            return None
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if fixed("timeout"):                    # A07 fix: idle timeout
            now = time.time()
            if now - last_seen.get(data["id"], now) > IDLE_LIMIT:
                return None
            last_seen[data["id"]] = now
        return data                             # vulnerable mode trusts the role in the token
    except Exception:
        return None


@app.errorhandler(Exception)
def on_error(e):
    if isinstance(e, HTTPException):
        return jsonify(error=e.description), e.code
    if fixed("misconfig"):                      # A05 fix: generic errors
        return jsonify(error="Something went wrong"), 500
    return jsonify(error=str(e), trace=traceback.format_exc()), 500   # leaks internals


# ---------- auth ----------
@app.post("/api/signup")
def signup():
    d = request.json or {}
    name, pw = d.get("username", "").strip(), d.get("password", "")
    if not name or not pw:
        return fail("Username and password required")
    if fixed("password") and not strong(pw):   # A07 fix
        return fail("Password must be 8+ chars with upper, lower, digit and symbol")
    if q("SELECT id FROM users WHERE username=%s", (name,), one=True):
        return fail("Username taken")
    stored = generate_password_hash(pw) if fixed("crypto") else pw   # A02
    uid = q("INSERT INTO users(username,password) VALUES(%s,%s)", (name, stored), commit=True)
    q("INSERT INTO accounts(user_id,balance) VALUES(%s,1000)", (uid,), commit=True)
    return jsonify(ok=True)


@app.post("/api/login")
def login():
    d = request.json or {}
    u = q("SELECT * FROM users WHERE username=%s", (d.get("username", ""),), one=True)
    if not u:
        log("LOGIN_FAIL", f"unknown user {d.get('username')}")
        return fail("Invalid credentials", 401)
    if fixed("lockout") and u["locked"]:
        log("LOGIN_LOCKED", u["username"])
        return fail("Account locked after 3 failed attempts. Ask an admin to reset.", 423)
    stored, given = u["password"], d.get("password", "")
    ok = check_password_hash(stored, given) if stored.startswith(("scrypt:", "pbkdf2:")) else stored == given
    if not ok:
        n = u["failed_attempts"] + 1
        lock = 1 if (fixed("lockout") and n >= 3) else 0
        q("UPDATE users SET failed_attempts=%s, locked=%s WHERE id=%s", (n, lock, u["id"]), commit=True)
        log("LOGIN_FAIL", f"{u['username']} attempt {n}")
        return fail("Invalid credentials", 401)
    q("UPDATE users SET failed_attempts=0 WHERE id=%s", (u["id"],), commit=True)
    last_seen[u["id"]] = time.time()
    log("LOGIN_OK", u["username"])
    return jsonify(token=make_token(u))


@app.get("/api/me")
def me():
    u = current_user()
    if not u:
        return fail("Not logged in", 401)
    return jsonify(q("""SELECT u.id,u.username,u.role,a.id AS account_id,a.balance
                        FROM users u JOIN accounts a ON a.user_id=u.id WHERE u.id=%s""", (u["id"],), one=True))


# ---------- banking ----------
@app.get("/api/accounts/<int:aid>")
def account(aid):                                # A01 IDOR
    u = current_user()
    if not u:
        return fail("Not logged in", 401)
    acc = q("SELECT a.id,a.user_id,a.balance,u.username FROM accounts a JOIN users u ON u.id=a.user_id WHERE a.id=%s", (aid,), one=True)
    if not acc:
        return fail("No such account", 404)
    if fixed("idor") and acc["user_id"] != u["id"] and u["role"] != "admin":
        log("ACCESS_DENIED", f"user {u['id']} tried account {aid}")
        return fail("Not your account", 403)
    return jsonify(acc)


@app.get("/api/transactions/search")
def search():                                    # A03 SQL injection
    u = current_user()
    if not u:
        return fail("Not logged in", 401)
    term = request.args.get("q", "")
    if fixed("sqli"):
        rows = q("SELECT * FROM transactions WHERE user_id=%s AND description LIKE %s ORDER BY id DESC", (u["id"], f"%{term}%"))
    else:
        rows = q(f"SELECT * FROM transactions WHERE user_id={u['id']} AND description LIKE '%{term}%' ORDER BY id DESC")
    return jsonify(rows)


@app.post("/api/transfer")
def transfer():                                  # A04 insecure design + A03 stored XSS
    u = current_user()
    if not u:
        return fail("Not logged in", 401)
    d = request.json or {}
    try:
        amt = float(d.get("amount"))
    except (TypeError, ValueError):
        return fail("Invalid amount")
    to = q("SELECT id,username FROM users WHERE username=%s", (d.get("to", ""),), one=True)
    me_ = q("SELECT u.username,a.balance FROM users u JOIN accounts a ON a.user_id=u.id WHERE u.id=%s", (u["id"],), one=True)
    if not to:
        return fail("Recipient not found", 404)
    if fixed("design") and (not math.isfinite(amt) or amt <= 0 or float(me_["balance"]) < amt):
        log("BAD_TRANSFER", f"{me_['username']} amount {amt}")
        return fail("Amount must be positive and within your balance")
    note = d.get("note", "")
    if fixed("xss"):
        note = html.escape(note)
    q("UPDATE accounts SET balance=balance-%s WHERE user_id=%s", (amt, u["id"]), commit=True)
    q("UPDATE accounts SET balance=balance+%s WHERE user_id=%s", (amt, to["id"]), commit=True)
    q("INSERT INTO transactions(user_id,description,amount) VALUES(%s,%s,%s)", (u["id"], f"To {to['username']}: {note}", -amt), commit=True)
    q("INSERT INTO transactions(user_id,description,amount) VALUES(%s,%s,%s)", (to["id"], f"From {me_['username']}: {note}", amt), commit=True)
    log("TRANSFER", f"{me_['username']} -> {to['username']} {amt}")
    return jsonify(ok=True)


# ---------- admin & tools ----------
@app.get("/api/admin/users")
def admin_users():                               # A01 broken access control
    u = current_user()
    if not u:
        return fail("Not logged in", 401)
    if fixed("bac") and u["role"] != "admin":
        log("ACCESS_DENIED", f"user {u['id']} tried admin users")
        return fail("Admins only", 403)
    return jsonify(q("SELECT id,username,password,role,failed_attempts,locked FROM users"))


@app.get("/api/admin/logs")
def admin_logs():                                # A09 logging
    u = current_user()
    if not u:
        return fail("Not logged in", 401)
    if fixed("bac") and u["role"] != "admin":
        return fail("Admins only", 403)
    return jsonify(q("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50"))


@app.get("/api/debug")
def debug():                                     # A05 misconfiguration
    if fixed("misconfig"):
        return fail("Not found", 404)
    return jsonify(db=DB, secret=SECRET.decode(), note="debug endpoint left enabled")


@app.get("/api/components")
def components():                                # A06 (simulated)
    if fixed("components"):
        return jsonify([{"name": "jquery", "version": "3.7.1", "cve": "none known"},
                        {"name": "lodash", "version": "4.17.21", "cve": "none known"},
                        {"name": "flask", "version": "3.0.3", "cve": "none known"}])
    return jsonify([{"name": "jquery", "version": "1.6.1", "cve": "CVE-2012-6708 (XSS)"},
                    {"name": "lodash", "version": "4.17.4", "cve": "CVE-2019-10744 (prototype pollution)"},
                    {"name": "flask", "version": "0.12.2", "cve": "CVE-2018-1000656 (DoS)"}])


@app.get("/api/fetch")
def fetch_url():                                 # A10 SSRF
    if not current_user():
        return fail("Not logged in", 401)
    url = request.args.get("url", "")
    if fixed("ssrf"):
        p = urlparse(url)
        if p.scheme != "https" or p.hostname not in ("example.com", "www.example.com"):
            log("SSRF_BLOCKED", url)
            return fail("URL not allowed (https + allow-listed hosts only)", 403)
    return jsonify(content=urlopen(url, timeout=3).read(1500).decode(errors="replace"))


# ---------- lab controls ----------
@app.get("/api/settings")
def get_settings():
    return jsonify({r["name"]: bool(r["fixed"]) for r in q("SELECT * FROM settings")})


@app.post("/api/settings/<name>")
def set_setting(name):
    on = 1 if (request.json or {}).get("fixed") else 0
    q("UPDATE settings SET fixed=%s WHERE name=%s", (on, name), commit=True)
    if name == "crypto" and on:                  # hash existing plaintext passwords
        for r in q("SELECT id,password FROM users"):
            if not r["password"].startswith(("scrypt:", "pbkdf2:")):
                q("UPDATE users SET password=%s WHERE id=%s", (generate_password_hash(r["password"]), r["id"]), commit=True)
    if name == "crypto" and not on:              # undo: restore the demo plaintext passwords
        for uid, pw in [(1, "admin123"), (2, "alice123"), (3, "bob123")]:
            q("UPDATE users SET password=%s WHERE id=%s", (pw, uid), commit=True)
    if name == "lockout" and not on:             # undo: unlock everyone
        q("UPDATE users SET failed_attempts=0, locked=0", commit=True)
    return jsonify(ok=True)


@app.post("/api/reset")
def reset():
    q("UPDATE settings SET fixed=0", commit=True)
    q("DELETE FROM users WHERE id>3", commit=True)
    q("DELETE FROM transactions WHERE id>6", commit=True)
    q("DELETE FROM audit_log", commit=True)
    for uid, pw, bal in [(1, "admin123", 50000), (2, "alice123", 2500), (3, "bob123", 1800)]:
        q("UPDATE users SET password=%s, failed_attempts=0, locked=0 WHERE id=%s", (pw, uid), commit=True)
        q("UPDATE accounts SET balance=%s WHERE user_id=%s", (bal, uid), commit=True)
    last_seen.clear()
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
