"""Hər zəifliyin zəif versiyada mövcud, düzəldilmişdə bağlı olduğunu yoxlayır."""
import importlib.util
import re
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "secure"))
import limiter  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vuln = load("vuln_app", ROOT / "vulnerable" / "app.py")
safe = load("safe_app", ROOT / "secure" / "app.py")
SQLI = "admin' --"
XSS = '"><script>alert(1)</script>'
GOOD = "Demo-Admin-Pass-2026!"


@pytest.fixture
def v(tmp_path):
    vuln.DB = str(tmp_path / "v.db")
    vuln.init_db()
    return vuln.app.test_client()


@pytest.fixture
def s(tmp_path):
    safe.app.config["DB"] = str(tmp_path / "s.db")
    safe.init_db()
    return safe.app.test_client()


def post(client, user, pw, ip="127.0.0.1"):
    env = {"REMOTE_ADDR": ip}
    html = client.get("/", base_url="https://localhost").text
    token = re.search(r'name="csrf" value="([^"]+)"', html)
    data = {"username": user, "password": pw}
    if token:
        data["csrf"] = token.group(1)
    return client.post("/", data=data, base_url="https://localhost", environ_base=env)


def test_sqli(v, s):
    assert post(v, SQLI, "x").status_code == 302
    assert post(s, SQLI, "x").status_code == 401


def test_password_storage(v, s):
    q = "SELECT * FROM users WHERE username='admin'"
    assert sqlite3.connect(vuln.DB).execute(q).fetchone()[1] == "admin123"
    stored = sqlite3.connect(safe.app.config["DB"]).execute(q).fetchone()[1]
    assert stored.startswith("scrypt:") and GOOD not in stored


def test_brute_force(v, s):
    assert {post(v, "admin", f"x{i}").status_code for i in range(50)} == {200}
    codes = [post(s, "admin", f"x{i}").status_code for i in range(8)]
    assert codes == [401] * 5 + [429] * 3


def test_parallel_requests_cannot_exceed_limit(s):
    db = safe.app.config["DB"]
    with ThreadPoolExecutor(20) as pool:
        results = list(pool.map(
            lambda _: limiter.reserve(db, "admin", "10.0.0.1", ""), range(50)))
    assert sum(1 for attempt_id, _ in results if attempt_id) == limiter.PAIR_LIMIT


def test_distributed_attack_does_not_lock_out_owner(s):
    owner = safe.app.test_client()
    assert post(owner, "admin", GOOD).status_code == 302   # cihaz tanınır
    for i in range(limiter.ACCOUNT_LIMIT):
        post(safe.app.test_client(), "admin", "x", ip=f"10.0.{i}.1")
    stranger = safe.app.test_client()
    assert post(stranger, "admin", GOOD, ip="10.9.9.9").status_code == 429
    assert post(owner, "admin", GOOD).status_code == 302


def test_password_spraying_hits_ip_limit(s):
    codes = [post(s, f"user{i}", "x").status_code for i in range(25)]
    assert codes == [401] * 20 + [429] * 5


def test_limit_expires(s):
    db = safe.app.config["DB"]
    for _ in range(limiter.PAIR_LIMIT):
        limiter.reserve(db, "admin", "1.1.1.1", "", now=1000)
    assert limiter.reserve(db, "admin", "1.1.1.1", "", now=1001)[0] is None
    assert limiter.reserve(db, "admin", "1.1.1.1", "", now=1001 + limiter.WINDOW)[0]


def test_xss(v, s):
    assert XSS in post(v, XSS, "x").text
    assert XSS not in post(s, XSS, "x").text


def test_user_enumeration(v, s):
    assert "Şifrə yanlışdır" in post(v, "admin", "x").text
    assert "tapılmadı" in post(v, "yoxdur", "x").text
    for name in ("admin", "yoxdur"):
        assert "İstifadəçi adı və ya şifrə yanlışdır" in post(s, name, "x").text


def test_forged_session_cookie(v, s):
    from flask import Flask
    from flask.sessions import SecureCookieSessionInterface
    attacker = Flask("attacker")
    attacker.secret_key = "secret123"
    cookie = SecureCookieSessionInterface().get_signing_serializer(attacker).dumps(
        {"user": "admin"})
    v.set_cookie("session", cookie)
    assert v.get("/dashboard").status_code == 200
    s.set_cookie("session", cookie)
    assert s.get("/dashboard", base_url="https://localhost").status_code == 302


def test_csrf(v, s):
    data = {"username": "admin", "password": "admin123"}
    assert v.post("/", data=data).status_code == 302
    data["password"] = GOOD
    assert s.post("/", data=data).status_code == 400


def test_cookie_flags_and_headers(s):
    response = post(s, "admin", GOOD)
    cookies = response.headers.getlist("Set-Cookie")
    assert all("Secure" in c and "HttpOnly" in c and "SameSite=Lax" in c for c in cookies)
    assert "Content-Security-Policy" in response.headers
    assert "Strict-Transport-Security" in response.headers
