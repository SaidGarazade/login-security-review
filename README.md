# Login Page Security Review

NV ProjectLab — Cybersecurity Interview Task

## 1. Layihə haqqında

Minimal login sistemi iki versiyada yazılıb: qəsdən zəif (`vulnerable/`) və düzəldilmiş (`secure/`).
Hər zəiflik izah olunub, risk səviyyəsi verilib və avtomatik testlə yoxlanılıb.

## 2. Test mühiti

Python 3, Flask, SQLite. Hər iki tətbiq yalnız `127.0.0.1` ünvanında işləyir.
Bütün testlər lokal mühitdə aparılıb; heç bir real sayta sorğu göndərilməyib.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python vulnerable/app.py    # http://127.0.0.1:5000
python secure/app.py        # https://127.0.0.1:5001 (self-signed sertifikat)
pytest -v                   # 12 test
```

| Versiya | İstifadəçi | Demo şifrə |
|---|---|---|
| Zəif | admin / aysel | admin123 / qwerty |
| Düzəldilmiş | admin / aysel | Demo-Admin-Pass-2026! / Demo-Aysel-Pass-2026! |

Diqqət: zəif versiyanı internetə və ya ortaq şəbəkəyə açmayın.

## 3. Tapılan zəifliklər

| # | Zəiflik | Risk |
|---|---|---|
| V1 | SQL Injection | Critical |
| V2 | Şifrələrin açıq saxlanması | High |
| V3 | Brute-force qorunmasının olmaması | High |
| V4 | Reflected XSS | High |
| V5 | User enumeration | Medium |
| V6 | Zəif, kodda yazılmış session açarı | Critical |
| V7 | CSRF qorunmasının olmaması (login CSRF) | Medium |
| V8 | HTTPS-in olmaması | High |

Risk səviyyəsi istismarın asanlığı və təsirinə görə keyfiyyət qiymətləndirməsidir (CVSS hesablanmayıb).

## 4. Zəifliklər və həll yolları

### V1. SQL Injection — Critical

**Nədir:** istifadəçi girişi SQL sorğusuna birbaşa birləşdirilir, ona görə giriş sorğunun məntiqini dəyişə bilir.

**Sübut:** istifadəçi adı `admin' --`, istənilən şifrə. `--` şifrə yoxlamasını şərhə çevirir və admin kimi giriş olur.

![SQL Injection ilə admin girişi](screenshots/1-sqli-vulnerable.png)

**Əvvəl:**

```python
f"SELECT username FROM users WHERE username = '{u}' AND password = '{p}'"
```

**Sonra (parameterized query):**

```python
con.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
```

![Eyni payload düzəldilmiş versiyada rədd edilir](screenshots/3-sqli-fixed.png)

### V2. Şifrələrin açıq saxlanması — High

**Nədir:** database sızarsa, bütün şifrələr dərhal oxunur və başqa saytlarda da sınana bilər.

**Sübut:** `sqlite3 vulnerable/vulnerable.db "SELECT * FROM users"`

**Həll:** salt-lı, yavaş hash alqoritmi (scrypt; Argon2id və bcrypt də uyğundur).

```python
generate_password_hash(password)          # qeydiyyatda
check_password_hash(stored_hash, password)  # girişdə
```

### V3. Brute-force qorunmasının olmaması — High

**Nədir:** limitsiz sayda şifrə sınamaq olur.

**Sübut:** testdə ardıcıl 50 yanlış cəhdin hamısı qəbul edilib (`test_brute_force`).

**Həll:** 6-cı bölməyə baxın.

### V4. Reflected XSS — High

**Nədir:** daxil edilən istifadəçi adı escape olunmadan HTML-ə qaytarılır və brauzerdə kod kimi icra olunur.

**Sübut:** istifadəçi adı `"><script>alert(1)</script>` yazıldıqda alert pəncərəsi açılır. Real hücumda belə skript istifadəçinin adından əməliyyat edə və ya saxta forma göstərə bilər.

**Həll:** avtomatik escaping edən template və əlavə müdafiə kimi Content-Security-Policy.

```python
render_template_string(PAGE, username=username)   # {{ username }} escape olunur
response.headers["Content-Security-Policy"] = "default-src 'none'; ..."
```

### V5. User enumeration — Medium

**Nədir:** "İstifadəçi tapılmadı" və "Şifrə yanlışdır" mesajları hansı hesabların mövcud olduğunu göstərir.

![Fərqli xəta mesajı](screenshots/2-enumeration-vulnerable.png)

**Həll:** hər iki halda eyni mesaj və eyni status kodu. Cavab vaxtı da yaxın olsun deyə, istifadəçi yoxdursa saxta hash yoxlanılır.

```python
valid = check_password_hash(row[0] if row else DUMMY_HASH, password)
```

### V6. Zəif session açarı — Critical

**Nədir:** Flask session cookie-ni `secret_key` ilə imzalayır. `secret123` kimi açar tapılarsa və ya koddan oxunarsa, hücumçu `{"user": "admin"}` cookie-sini özü yarada bilər və şifrəyə ehtiyac qalmır.

**Sübut:** `test_forged_session_cookie`.

**Həll:** açar təsadüfi olsun və kodda saxlanmasın.

```python
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
```

Əlavə olaraq: `HttpOnly`, `Secure`, `SameSite=Lax` cookie bayraqları, 30 dəqiqəlik session müddəti, girişdə `session.clear()`.

### V7. CSRF qorunmasının olmaması — Medium

**Nədir:** başqa sayt istifadəçinin brauzerindən login formasını göndərə bilər, məsələn onu hücumçunun hesabına daxil edə bilər.

**Sübut:** zəif versiya tokensiz POST sorğusunu qəbul edir (`test_csrf`).

**Həll:** session-a bağlı təsadüfi CSRF token və `SameSite` cookie.

```python
secrets.compare_digest(sent_token, session_token)
```

### V8. HTTPS-in olmaması — High

**Nədir:** şifrə və session cookie şəbəkədə açıq mətnlə gedir; eyni şəbəkədəki şəxs onları oxuya bilər.

**Sübut:** DevTools → Network → POST sorğusu, ünvan `http://`. Trafik dinləyicisi ilə loopback interfeysində form məlumatı açıq görünər.

**Həll:** TLS. Lokal testdə self-signed sertifikat (`ssl_context="adhoc"`), real mühitdə etibarlı sertifikat (məs. Let's Encrypt), HTTP → HTTPS redirect və HSTS.

## 5. Düzəldilmiş versiya

Tam kod: [`secure/app.py`](secure/app.py) və [`secure/limiter.py`](secure/limiter.py).

![Limitdən sonra bloklama](screenshots/4-bruteforce-blocked.png)

## 6. Düşünmə hissəsi: dəqiqədə 1000 şifrə cəhdi

Sadə həll "5 səhvdən sonra hesabı blokla" olardı. Amma onda hücumçu istənilən istifadəçini qəsdən hesabından kənarda saxlaya bilər. Ona görə hesabı tam bloklamıram, **mənbəni** məhdudlaşdırıram.

| Qat | Limit | Nəyin qarşısını alır |
|---|---|---|
| Hesab + IP | 15 dəqiqədə 5 cəhd | bir mənbədən brute-force |
| IP | 1 dəqiqədə 20 cəhd | password spraying (çox hesab, az şifrə) |
| Hesab, bütün naməlum cihazlar | 15 dəqiqədə 30 cəhd | çox IP-dən paylanmış hücum |
| Tanış cihaz | 15 dəqiqədə 5 cəhd | oğurlanmış cihaz cookie-si ilə sınaq |

**İstifadəçi təcrübəsi necə qorunur:**

- Uğurla daxil olmuş brauzerə imzalı "cihaz" cookie-si verilir. Hesab hücum altında olsa belə, sahibi öz brauzerindən daxil ola bilir.
- Blok müvəqqətidir və avtomatik açılır. Cavabda `429`, `Retry-After` və neçə saniyə gözləməli olduğu göstərilir.
- Normal istifadəçi 1–2 səhvdə heç bir maneə görmür.

Cəhd şifrə yoxlanmazdan **əvvəl** bir tranzaksiyada qeyd olunur, ona görə paralel göndərilən sorğular limiti keçə bilmir.

Nəticə: dəqiqədə 1000 cəhd göndərən hücumçunun naməlum cihazdan bir hesaba 15 dəqiqədə ən çox 30 şifrəsi yoxlanılır (bir IP-dən isə 5).

**Kompromis:** paylanmış hücum zamanı hesab sahibi *yeni* cihazdan müvəqqəti daxil ola bilməyə bilər. Real sistemdə bunun üçün əlavə edərdim:

- MFA (TOTP və ya passkey), ən güclü qoruma
- şübhəli cəhdlərdə CAPTCHA
- e-mail bildirişi və təhlükəsiz giriş linki
- sızmış şifrələrin qadağan edilməsi
- loglara əsasən alert

## 7. Məhdudiyyətlər

Bu demo layihədir, production üçün hazır deyil:

- Flask development server istifadə olunur (real mühitdə Gunicorn + Nginx).
- Session cookie client tərəfdədir: çıxışdan əvvəl kopyalanmış cookie müddəti bitənə qədər işləyir. Server tərəfli session bunu həll edər.
- Limiter SQLite-dadır; bir neçə server olarsa Redis kimi ortaq saxlanc lazımdır.
- Reverse proxy arxasında real IP yalnız etibarlı proxy konfiqurasiyası ilə götürülməlidir.
- `SECRET_KEY` verilməsə, restartdan sonra session və cihaz cookie-ləri etibarsız olur.
- MFA, qeydiyyat və şifrə bərpası bu tapşırığın əhatəsinə daxil edilməyib.
