"""QƏSDƏN ZƏİF login tətbiqi. Yalnız lokal lab üçün, internetə açmayın!"""
import os
import sqlite3

from flask import Flask, redirect, request, session

app = Flask(__name__)
app.secret_key = "secret123"                       # V6: kodda yazılmış zəif açar
DB = os.path.join(os.path.dirname(__file__), "vulnerable.db")


def init_db():
    with sqlite3.connect(DB) as con:
        con.execute("DROP TABLE IF EXISTS users")
        con.execute("CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT)")
        # V2: şifrələr açıq mətnlə saxlanılır
        con.executemany("INSERT INTO users VALUES (?, ?)",
                        [("admin", "admin123"), ("aysel", "qwerty")])


def page(message="", username=""):
    # V4: istifadəçi girişi escape edilmədən HTML-ə yazılır
    return f"""<!doctype html><meta charset="utf-8"><title>Login (zəif)</title>
<h2>Login (zəif versiya)</h2>
<p>{message}</p>
<form method="post">
  <input name="username" placeholder="İstifadəçi adı" value="{username}">
  <input name="password" type="password" placeholder="Şifrə">
  <button>Daxil ol</button>
</form>"""


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method != "POST":                   # V7: CSRF token yoxdur
        return page()
    u = request.form.get("username", "")
    p = request.form.get("password", "")
    con = sqlite3.connect(DB)
    # V1: SQL Injection - sorğu string birləşdirmə ilə qurulur
    row = con.execute(
        f"SELECT username FROM users WHERE username = '{u}' AND password = '{p}'"
    ).fetchone()
    if row:                                        # V3: cəhd limiti yoxdur
        session["user"] = row[0]
        return redirect("/dashboard")
    # V5: istifadəçinin mövcudluğunu açıqlayan fərqli mesajlar
    exists = con.execute("SELECT 1 FROM users WHERE username = ?", (u,)).fetchone()
    msg = "Şifrə yanlışdır" if exists else f"İstifadəçi tapılmadı: {u}"
    return page(msg, u)


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")
    return f"<meta charset='utf-8'><h2>Xoş gəldin, {session['user']}!</h2>"


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000)           # V8: yalnız HTTP
