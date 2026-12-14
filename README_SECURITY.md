# FileDrop — Security Setup Guide

Ye guide aapko batata hai ki **kya fix hua**, **kaise deploy karna hai**, aur
**kya cheez aapko khud karni hai** (jo code se nahi hoti).

---

## 1. Pehle kya galat tha (live audit ke results)

Maine aapke live backend `file-7fkw.onrender.com` par asli attack test kiye.
Sabse chinta ki baat — **ye sab bina kisi password ke possible tha:**

| # | Problem | Proof |
|---|---|---|
| 1 | Koi bhi kisi ka bhi data **delete** kar sakta tha | `DELETE /api/delete/<code>` → `{"status":"deleted"}`, HTTP 200 |
| 2 | **Stored XSS** — HTML file upload karke aapke domain par JS chalta tha | preview response: `content-disposition: inline` + `content-type: text/html` |
| 3 | **CORS `*`** — koi bhi website aapka data padh sakti thi | `Access-Control-Allow-Origin: *` evil.com par bhi mila |
| 4 | **Koi rate limit nahi** | 25 rapid requests → 25 pass, koi block nahi |
| 5 | Link ka code hi poora password tha | 8 chars, guess karna mushkil but delete/abuse khula |

---

## 2. Ab kya hai (naye backend me)

| Feature | Kaise |
|---|---|
| **Secret link** | Har link `/d/<code>/<secret>` — secret 12 chars, bina secret file nahi khulti (401) |
| **AES-256-GCM encryption** | Files disk par encrypted, 1 MB chunks me stream. Server owner/disk se bhi file nahi padhi ja sakti |
| **Delete protection** | Delete ke liye bhi secret chahiye (403 warna) |
| **XSS band** | Sirf image/video/audio/PDF/text inline khulta hai. HTML/SVG/JS hamesha `attachment` download |
| **CORS allowlist** | Sirf `filedrops.netlify.app` allowed. Doosri site se API call block |
| **Rate limit** | Upload 20/ghanta/IP, reads 300/min/IP, delete 20/min/IP |
| **Security headers** | nosniff, no-referrer, X-Frame-Options DENY, Permissions-Policy |
| **Secret hash** | Server par secret ka sirf SHA-256 hash rehta hai, plain nahi |
| **Temp cleanup** | Decrypt ke baad temp file turant delete |

### Test results (asli browser + curl se verify kiya)

```
[1] Bina secret info maango        -> HTTP 401  ✅
[2] Galat secret                   -> HTTP 401  ✅
[3] Sahi secret                    -> HTTP 200  ✅
[4] Bina secret file download      -> HTTP 401  ✅
[5] Bina secret DELETE             -> HTTP 403  ✅
[6] Delete ke baad file zinda?     -> HTTP 200  ✅
[7] HTML file inline khulti hai?   -> attachment (XSS band)  ✅
[8] PDF/text preview               -> inline (kaam karta hai)  ✅
[9] Disk par plaintext milta hai?  -> Nahi mila (encrypted)  ✅
[10] Download integrity (MD5)      -> 3/3 files byte-perfect  ✅
[11] Rate limit                    -> 24 me se 5 blocked  ✅
[12] CORS evil.com                 -> no header (blocked)  ✅
[13] Path traversal                -> 404  ✅
[14] Security headers              -> sab present  ✅
```

---

## 3. Deploy — step by step

### Step 1: `app.py` replace karo

Repo: **`https://github.com/karan243coder/file`**

- `app.py` ko is zip wale `app.py` se replace karo
- `requirements.txt` ko bhi replace karo (usme `cryptography` add hua hai)
- Commit karo

### Step 2: Render par encryption key set karo (ZAROORI)

Render dashboard → service `file-7fkw` → **Environment** → Add:

| Key | Value |
|---|---|
| `FILEDROP_KEY` | 64 hex chars (neeche se generate karo) |
| `ALLOWED_ORIGINS` | `https://filedrops.netlify.app` |

**Key generate karne ka tarika** (localhost terminal me):

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Output ko `FILEDROP_KEY` me paste karo. **Isko safe rakho** — iske bina
purani encrypted files kabhi decrypt nahi hongi.

> `FILEDROP_KEY` set nahi kiya to backend ek key file khud bana lega
> (`uploads/.key`) — par Render par disk reset ho sakta hai, isliye env var
> hi use karo.

### Step 3: Deploy karo

Render → **Manual Deploy** → *Deploy latest commit*
(ya auto-deploy on hai to khud ho jayega, 2-3 min)

### Step 4: Verify karo

```bash
curl https://file-7fkw.onrender.com/api/health
```

Expected:
```json
{"encrypted": true, "service": "FileDrop", "status": "ok"}
```

`encrypted: true` — matlab encryption chalu hai. `false` aaya to
`cryptography` install nahi hua, requirements check karo.

### Step 5: Frontend bhi replace karo

`fileshares-fixed.zip` se ye files:

- `index.html` — secret link ka UI
- `download.html` — `/d/<code>/<secret>` support
- `netlify.toml` — CSP + security headers

Netlify auto-deploy ho jayega.

---

## 4. Ye cheezein \*aapko\* karni hain (code se nahi hoti)

Code se security sirf aadha kaam hai. Ye bahut zaroori hain:

### 🔴 Render account par 2FA lagaao

Aapka poora data Render par hai. Agar Render username/password ya GitHub
(jo Render se juda hai) leak ho gaya, to attacker seedha disk padh sakta hai —
chahe backend me kitni bhi security ho.

- Render → Account Settings → Two-Factor Authentication → **ON**
- GitHub → Settings → Password and authentication → **2FA ON**

### 🔴 `.env` / `FILEDROP_KEY` kabhi commit na karo

Key sirf Render ke Environment me rakho. GitHub par na daalo.

### 🟠 "Sahi se" delete — purane links

Purane links (jo pehle bane the) me secret nahi hai, wo khulne band ho jayenge.
Agar unhe kaam karta rakhna hai to purane backend par 1 din aur chalao.
Warna 24 ghante me sab auto-expire ho jayenge (jo safe hai).

### 🟠 Share link ka dhyan

Secret link ka matlab: **jise link mila, wo file kholega.** Link WhatsApp group
me daala to poora group kholega. Ye by-design hai — bilkul Google Drive ke
"anyone with link" jaisa.

---

## 5. Aage kya kar sakte hain (optional)

| Level | Kya | Fayda |
|---|---|---|
| Easy | File link par **PIN** bhi lagao | Link leak ho to bhi PIN ke bina kuch nahi |
| Easy | **Download count limit** (1 ya 2 baar) | File ek hi bande tak |
| Medium | **Cloudflare Turnstile** captcha upload par | Bot abuse band |
| Medium | Files ko **Cloudflare R2** me rakho | Render disk reset se data safe |
| Hard | Per-file **client-side encryption** | Server kabhi plaintext dekhe hi na |

Bolo to main inme se jo chahiye wo bhi bana doonga.

---

## 6. Files is package me

| File | Kya hai |
|---|---|
| `app.py` | **Naya secure backend** — isko deploy karo |
| `app_ORIGINAL.py` | Purana code (reference/backup) |
| `requirements.txt` | `cryptography` add hua hai |
| `render.yaml`, `Procfile`, `runtime.txt` | Unchanged |
| `README_SECURITY.md` | Ye file |
| `README_EXPIRY_FIX.md` | Expiry bug ka detail (sath me fix hai) |
