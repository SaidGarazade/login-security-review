"""Düzəldilmiş login tətbiqi."""
import os
import secrets
import sqlite3
from datetime import timedelta

from flask import (Flask, abort, make_response, redirect, render_template_string,
                   request, session)
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

import limiter

app = Flask(__name__)
app.config.update(
    # Açıq kodda deyil: mühit dəyişəni, yoxdursa təsadüfi
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=16 * 1024,
    DB=os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure.db"),
)
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))
DEVICE_AGE = 90 * 24 * 3600

PAGE = """<!doctype html><meta charset="utf-8"><title>Login (təhlükəsiz)</title>
<h2>Login (düzəldilmiş versiya)</h2>
<p>{{ message }}</p>
<form method="post">
  <input type="hidden" name="csrf" value="{{ csrf }}">
  <input name="username" placeholder="İstifadəçi adı" value="{{ username }}" maxlength="64" required>
  <input name="password" type="password" placeholder="Şifrə" maxlength="128" required>
  <button>Daxil ol</button>
</form>"""

DASHBOARD = """<!doctype html><meta charset="utf-8">
<h2>Xoş gəldin, {{ user }}!</h2>
<form method="post" action="/logout">
  <input type="hidden" name="csrf" value="{{ csrf }}"><button>Çıxış</button>
</form>"""


def init_db():
    with sqlite3.connect(app.config["DB"]) as con:
        con.executescript("""
            DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS attempts;
            CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT);
            CREATE TABLE attempts (id INTEGER PRIMARY KEY, username TEXT,
                                   ip TEXT, device TEXT, ts REAL);
        """)
        # Demo hesablar; real sistemdə güclü şifrə siyasəti tələb olunur
        for user, pw in [("admin", "Demo-Admin-Pass-2026!"),
                         ("aysel", "Demo-Aysel-Pass-2026!")]:
            con.execute("INSERT INTO users VALUES (?, ?)",
                        (user, generate_password_hash(pw)))   # scrypt + salt


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    sent = request.form.get("csrf", "").encode()
    expected = session.get("csrf", "").encode()
    if not expected or not secrets.compare_digest(sent, expected):
        abort(400)


def serializer():
    return URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="device")


def trusted_device(username):
    """Bu brauzerdən həmin hesaba əvvəl uğurlu giriş olubsa, cihaz ID-si."""
    try:
        data = serializer().loads(request.cookies.get("device", ""), max_age=DEVICE_AGE)
    except BadSignature:
        return ""
    return data["id"] if data["u"] == username else ""


def page(message="", username="", status=200):
    # render_template_string dəyişənləri avtomatik escape edir (XSS qorunması)
    return make_response(render_template_string(
        PAGE, message=message, username=username, csrf=csrf_token()), status)


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method != "POST":
        return page()
    check_csrf()
    username = request.form.get("username", "")[:64]
    password = request.form.get("password", "")[:128]
    ip = request.remote_addr or ""      # X-Forwarded-For-a kor-koranə etibar etmirik
    device = trusted_device(username)
    db = app.config["DB"]

    attempt_id, wait = limiter.reserve(db, username, ip, device)
    if wait:
        app.logger.warning("login blocked user=%r ip=%s", username, ip)
        response = page(f"Çox sayda cəhd. {wait} saniyə sonra yoxlayın.", username, 429)
        response.headers["Retry-After"] = str(wait)
        return response

    with sqlite3.connect(db) as con:     # parameterized query
        row = con.execute("SELECT password_hash FROM users WHERE username = ?",
                          (username,)).fetchone()
    # İstifadəçi yoxdursa da hash yoxlanılır ki, cavab vaxtı fərqlənməsin
    valid = check_password_hash(row[0] if row else DUMMY_HASH, password)
    if not (row and valid):
        app.logger.warning("login failed user=%r ip=%s", username, ip)
        return page("İstifadəçi adı və ya şifrə yanlışdır", username, 401)

    limiter.success(db, attempt_id, username, ip, device)
    session.clear()                      # session fixation qorunması
    session.permanent = True
    session["user"] = username
    response = redirect("/dashboard")
    response.set_cookie(
        "device",
        serializer().dumps({"u": username, "id": device or secrets.token_urlsafe(16)}),
        max_age=DEVICE_AGE, secure=True, httponly=True, samesite="Lax")
    return response


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")
    return render_template_string(DASHBOARD, user=session["user"], csrf=csrf_token())


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    session.clear()
    return redirect("/")


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


if __name__ == "__main__":
    init_db()
    # "adhoc" = lokal test üçün self-signed sertifikat. Production-da Let's Encrypt.
    app.run(host="127.0.0.1", port=5001, ssl_context="adhoc")
