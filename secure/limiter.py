"""Brute-force qorunması: sürüşən pəncərə + "tanış cihaz" yanaşması."""
import sqlite3
import time

WINDOW = 15 * 60       # saniyə
PAIR_LIMIT = 5         # naməlum cihaz: eyni (istifadəçi, IP) üçün
ACCOUNT_LIMIT = 30     # eyni hesaba bütün naməlum cihazlardan cəmi
DEVICE_LIMIT = 5       # tanış cihaz üçün ayrıca limit
IP_LIMIT, IP_WINDOW = 20, 60


def reserve(db, username, ip, device, now=None):
    """Cəhdi şifrə yoxlanmazdan ƏVVƏL qeyd edir.

    (attempt_id, 0) və ya (None, neçə saniyə gözləməli) qaytarır.
    BEGIN IMMEDIATE paralel sorğuların limiti keçməsinin qarşısını alır.
    """
    now = time.time() if now is None else now
    rules = [("ip = ?", (ip,), IP_LIMIT, IP_WINDOW)]
    if device:
        rules.append(("device = ?", (device,), DEVICE_LIMIT, WINDOW))
    else:
        rules.append(("username = ? AND ip = ? AND device = ''",
                      (username, ip), PAIR_LIMIT, WINDOW))
        rules.append(("username = ? AND device = ''",
                      (username,), ACCOUNT_LIMIT, WINDOW))

    con = sqlite3.connect(db, timeout=10, isolation_level=None)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM attempts WHERE ts <= ?", (now - WINDOW,))
        wait = 0
        for where, args, limit, window in rules:
            count, oldest = con.execute(
                f"SELECT COUNT(*), MIN(ts) FROM attempts WHERE {where} AND ts > ?",
                (*args, now - window)).fetchone()
            if count >= limit:
                wait = max(wait, int(oldest + window - now) + 1)
        attempt_id = None
        if not wait:
            attempt_id = con.execute(
                "INSERT INTO attempts (username, ip, device, ts) VALUES (?,?,?,?)",
                (username, ip, device, now)).lastrowid
        con.execute("COMMIT")
        return attempt_id, wait
    finally:
        con.close()


def success(db, attempt_id, username, ip, device):
    """Uğurlu girişdən sonra yalnız bu mənbənin sayğacını sıfırlayır."""
    with sqlite3.connect(db, timeout=10) as con:
        con.execute("DELETE FROM attempts WHERE id = ? OR "
                    "(username = ? AND ip = ? AND device = ?)",
                    (attempt_id, username, ip, device))
