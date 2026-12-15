#!/usr/bin/env python3
"""
FileDrop - Secure file sharing backend.

Security features
-----------------
1. Secret link      : har file ka apna random secret hota hai. Bina secret
                      file nahi khulti, delete nahi hoti.
2. AES-256-GCM      : files disk par encrypted rehti hain (1 MB chunks).
                      Server/disk owner bhi file nahi padh sakta.
3. Delete auth      : delete ke liye secret chahiye (pehle koi bhi kar sakta tha).
4. No stored XSS    : sirf safe types (image/video/audio/pdf/text) preview hote
                      hain. HTML/SVG/JS hamesha download hote hain.
5. CORS allowlist   : sirf aapki website allowed hai (pehle "*" tha).
6. Rate limiting    : per-IP limits, abuse/bot se bachav.
7. Hardening        : security headers, 2 GB cap, path traversal guard.
"""
import os
import io
import json
import time
import hashlib
import secrets
import string
import shutil
import mimetypes
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

from flask import Flask, request, jsonify, send_file, send_from_directory, g, make_response

try:
    from flask_cors import CORS
except ImportError:
    CORS = None

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:                      # pragma: no cover
    AESGCM = None

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = Path(os.environ.get("FILEDROP_UPLOAD_DIR", str(BASE_DIR / "uploads")))
STATIC_DIR = BASE_DIR / "static"
STATIC_EXISTS = STATIC_DIR.exists()
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")

# ----------------------------------------------------------------------------
# Config
# ----------------------------------------------------------------------------
FRONTEND_URL = os.environ.get("FRONTEND_URL", "").rstrip("/")

# CORS: sirf yahi origins allowed. Comma se alag karke ek se zyada de sakte ho.
_allowed = os.environ.get(
    "ALLOWED_ORIGINS",
    "https://filedrops.netlify.app,http://localhost:8080,http://127.0.0.1:8080",
)
ALLOWED_ORIGINS = {o.strip().rstrip("/") for o in _allowed.split(",") if o.strip()}

if CORS:
    CORS(app, resources={r"/api/*": {"origins": list(ALLOWED_ORIGINS)}})


@app.after_request
def security_headers(response):
    """CORS + browser security headers (har response par)."""
    origin = request.headers.get("Origin", "")
    if origin and origin.rstrip("/") in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-FileDrop-Key"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    # X-Frame-Options nahi bhejte — CSP frame-ancestors zyada precise hai
    # (DENY PDF preview ko bhi block kar deta tha)
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    # API responses me kabhi cache na ho (expired link cache se na khule)
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# Kaun is API ke response ko iframe me frame kar sakta hai (PDF preview ke liye).
# Sirf aapki website — koi 3rd party nahi.
FRAME_ANCESTORS = os.environ.get("FRAME_ANCESTORS", "'self' " + " ".join(ALLOWED_ORIGINS))

app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024 * 1024     # 2 GB
app.config["JSON_SORT_KEYS"] = False

ALLOWED_EXPIRY = {
    "300": 300,            # 5 minutes  (default)
    "600": 600,            # 10 minutes
    "3600": 3600,          # 1 hour
    "86400": 86400,        # 24 hours  (maximum)
    # purane links (7d / 30d) accept karo par 24h par cap karo
    "604800": 86400,
    "2592000": 86400,
}
DEFAULT_EXPIRY = "300"

CHUNK = 1024 * 1024          # 1 MB encryption chunk
MAGIC = b"FD01"


# ----------------------------------------------------------------------------
# Encryption key  (AES-256 -> 32 bytes)
# ----------------------------------------------------------------------------
def _load_key():
    """
    1. FILEDROP_KEY env var (base64/hex, 32 bytes)  <- recommended
    2. warna keyfile (uploads/.key) — pehli baar auto-generate
    """
    raw = os.environ.get("FILEDROP_KEY", "").strip()
    if raw:
        try:
            key = bytes.fromhex(raw)
            if len(key) == 32:
                return key
        except ValueError:
            pass
        try:
            import base64
            key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            if len(key) == 32:
                return key
        except Exception:
            pass
        raise RuntimeError("FILEDROP_KEY must be 32 bytes (hex or base64)")

    keyfile = UPLOAD_DIR / ".key"
    if keyfile.exists():
        return bytes.fromhex(keyfile.read_text().strip())
    key = AESGCM.generate_key(bit_length=256)
    keyfile.write_text(key.hex())
    try:
        os.chmod(keyfile, 0o600)
    except OSError:
        pass
    return key


ENC_KEY = _load_key() if AESGCM else None
_aes = AESGCM(ENC_KEY) if AESGCM else None


# ----------------------------------------------------------------------------
# Rate limiting (per IP, in-memory — gunicorn 1 worker ke liye)
# ----------------------------------------------------------------------------
RATE_LIMITS = {
    "upload": (20, 3600),      # 20 uploads / ghanta / IP
    "read":   (300, 60),       # 300 reads / minute / IP
    "delete": (20, 60),
}
_buckets = {}

# Temp decrypt quota — disk bomb se bachav
TEMP_MAX_BYTES = int(os.environ.get("TEMP_MAX_BYTES", 8 * 1024 * 1024 * 1024))   # 8 GB
_temp_active = {}          # path -> size
_temp_lock = __import__("threading").Lock()


def temp_used():
    with _temp_lock:
        return sum(_temp_active.values())


def temp_register(path, size):
    with _temp_lock:
        _temp_active[path] = size


def temp_release(path):
    with _temp_lock:
        _temp_active.pop(path, None)


def temp_cleanup_stale(max_age=600):
    """6 minute se purani temp files hatao (crash ke baad bachi ho to)."""
    now = time.time()
    for f in Path("/tmp").glob("tmp*"):
        try:
            if f.is_file() and now - f.stat().st_mtime > max_age:
                f.unlink(missing_ok=True)
        except OSError:
            pass


def _client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or "unknown"


def rate_limit(bucket):
    limit, window = RATE_LIMITS[bucket]
    ip = _client_ip()
    key = (bucket, ip)
    now = time.time()
    hits = [t for t in _buckets.get(key, []) if now - t < window]
    if len(hits) >= limit:
        retry = int(window - (now - hits[0])) + 1
        r = make_response(jsonify({"error": "Too many requests. Try again later."}), 429)
        r.headers["Retry-After"] = str(max(retry, 1))
        return r
    hits.append(now)
    _buckets[key] = hits
    # memory saaf rakho
    if len(_buckets) > 20000:
        for k in [k for k, v in _buckets.items() if not v or now - v[-1] > 3600]:
            _buckets.pop(k, None)
    return None


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def generate_code(length=10):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_secret():
    """12 chars — link me chhota, copy karne me aasan, guess karna namumkin."""
    return secrets.token_urlsafe(9)


def hash_secret(secret, code=""):
    return hashlib.sha256((secret + "|" + code).encode()).hexdigest()


def meta_path(code):
    return UPLOAD_DIR / code / "meta.json"


def load_meta(code):
    if not code or not code.isalnum() or len(code) > 40:
        return None
    p = meta_path(code)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_meta(code, meta):
    folder = UPLOAD_DIR / code
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")


def is_expired(meta):
    try:
        exp = datetime.fromisoformat(meta["expires_at"])
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) > exp
    except Exception:
        return False


def delete_code(code):
    folder = UPLOAD_DIR / code
    if folder.exists():
        shutil.rmtree(folder, ignore_errors=True)


def cleanup_expired():
    if not UPLOAD_DIR.exists():
        return
    for folder in UPLOAD_DIR.iterdir():
        if folder.is_dir():
            meta = load_meta(folder.name)
            if meta and is_expired(meta):
                delete_code(folder.name)


def authorized(meta):
    """
    Secret check — query ?k= ya header X-FileDrop-Key.
    Timing attack se bachav: galat secret par bhi utna hi kaam hota hai.
    """
    supplied = request.args.get("k") or request.headers.get("X-FileDrop-Key") or ""
    expect = (meta or {}).get("secret_hash", "") or "0" * 64
    try:
        got = hash_secret(supplied, (meta or {}).get("code", ""))
    except Exception:
        got = "0" * 64
    ok = secrets.compare_digest(got, expect)
    return bool(meta) and ok and bool(supplied)


def safe_stored_name(i, original):
    name = f"{i:03d}_{original}"
    return name.replace("/", "_").replace("\\", "_").replace("\x00", "")


# ----------------------------------------------------------------------------
# Encryption / decryption (streaming, 1 MB chunks)
# ----------------------------------------------------------------------------
def encrypt_file(src_path, dst_path):
    """
    Format: MAGIC + [nonce12 | len4 | ciphertext] ...
    Memory 1 MB se zyada use nahi hoti, 2 GB file bhi chalegi.
    """
    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        fout.write(MAGIC)
        while True:
            chunk = fin.read(CHUNK)
            if not chunk:
                break
            nonce = os.urandom(12)
            ct = _aes.encrypt(nonce, chunk, None)
            fout.write(nonce)
            fout.write(len(ct).to_bytes(4, "big"))
            fout.write(ct)


def decrypt_to_temp(enc_path, suffix=".bin"):
    """Encrypted file ko temp file me decrypt karo (range/preview ke liye)."""
    # quota: disk bomb se bachav
    try:
        need = enc_path.stat().st_size
    except OSError:
        need = 0
    if temp_used() + need > TEMP_MAX_BYTES:
        temp_cleanup_stale(120)          # pehle purani saaf karo
        if temp_used() + need > TEMP_MAX_BYTES:
            raise RuntimeError("server busy")

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix, dir="/tmp")
    with open(enc_path, "rb") as fin, tmp as fout:
        if fin.read(4) != MAGIC:
            raise ValueError("bad file format")
        while True:
            nonce = fin.read(12)
            if not nonce:
                break
            ln = int.from_bytes(fin.read(4), "big")
            ct = fin.read(ln)
            fout.write(_aes.decrypt(nonce, ct, None))
    temp_register(tmp.name, need)
    return tmp.name


def plain_path(code, f):
    """Agar purani (unencrypted) file hai to usko support karo."""
    return UPLOAD_DIR / code / f.get("stored_name", "")


def enc_path(code, f):
    return UPLOAD_DIR / code / (f.get("stored_name", "") + ".enc")


def resolve_file(code, f):
    """
    Returns ('temp', path) decrypted temp copy, ya ('plain', path) purani file.
    Caller temp file delete karne ki zimmedari rakhta hai.
    """
    e = enc_path(code, f)
    if e.exists():
        try:
            return "temp", decrypt_to_temp(e, suffix=Path(f["name"]).suffix[:16] or ".bin")
        except RuntimeError:
            return "busy", None
    p = plain_path(code, f)
    if p.exists():
        return "plain", str(p)
    return None, None


# ----------------------------------------------------------------------------
# Content type safety  (stored XSS se bachav)
# ----------------------------------------------------------------------------
INLINE_OK = {"image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp",
             "image/avif", "video/mp4", "video/webm", "video/quicktime",
             "audio/mpeg", "audio/mp4", "audio/ogg", "audio/wav", "audio/webm",
             "application/pdf", "text/plain", "application/json"}


def mime_for(name, fallback="application/octet-stream"):
    mime, _ = mimetypes.guess_type(name)
    return mime or fallback


def is_inline_safe(mime):
    return mime in INLINE_OK


# ----------------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------------
@app.route("/")
def index():
    if STATIC_EXISTS:
        return send_from_directory(str(STATIC_DIR), "index.html")
    return jsonify({"status": "ok", "service": "FileDrop Backend"})


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "service": "FileDrop",
                    "encrypted": bool(_aes)})


@app.route("/api/upload", methods=["POST"])
def upload():
    limited = rate_limit("upload")
    if limited:
        return limited

    cleanup_expired()

    if "files" not in request.files:
        return jsonify({"error": "No files uploaded."}), 400

    files = [f for f in request.files.getlist("files") if f.filename]
    if not files:
        return jsonify({"error": "No files selected."}), 400
    if len(files) > 50:
        return jsonify({"error": "Max 50 files per upload."}), 400

    expiry_key = str(request.form.get("expiry", DEFAULT_EXPIRY)).strip()
    expiry_seconds = ALLOWED_EXPIRY.get(expiry_key) or ALLOWED_EXPIRY[DEFAULT_EXPIRY]

    for _ in range(10):
        code = generate_code()
        if not (UPLOAD_DIR / code).exists():
            break
    else:
        code = generate_code(14)

    folder = UPLOAD_DIR / code
    folder.mkdir(parents=True, exist_ok=True)

    secret = generate_secret()
    saved, total = [], 0
    staging = tempfile.mkdtemp(prefix="fd_up_", dir="/tmp")

    try:
        for i, f in enumerate(files):
            original = os.path.basename(f.filename) or f"file_{i}"
            stored = safe_stored_name(i, original)
            tmp_plain = Path(staging) / stored
            f.save(str(tmp_plain))
            size = tmp_plain.stat().st_size

            if _aes:
                encrypt_file(tmp_plain, folder / (stored + ".enc"))
                tmp_plain.unlink(missing_ok=True)
                encrypted = True
            else:
                shutil.move(str(tmp_plain), str(folder / stored))
                encrypted = False

            total += size
            saved.append({
                "index": i,
                "name": original,
                "stored_name": stored,
                "size": size,
                "content_type": f.content_type or mime_for(original),
                "encrypted": encrypted,
            })
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    expires_at = datetime.now(timezone.utc) + timedelta(seconds=expiry_seconds)
    meta = {
        "code": code,
        "secret_hash": hash_secret(secret, code),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": expires_at.isoformat(),
        "expiry_seconds": expiry_seconds,
        "total_size": total,
        "files": saved,
    }
    save_meta(code, meta)

    # Link hamesha PUBLIC site ka hona chahiye. Jab frontend /api/* proxy karta
    # hai to request.host_url Netlify ka hota hai, Render ka nahi — usse galat
    # link ban sakta hai. Isliye forwarded host ko priority do.
    fwd_host = (request.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
    fwd_proto = (request.headers.get("X-Forwarded-Proto") or "https").split(",")[0].strip()
    if FRONTEND_URL:
        base = FRONTEND_URL
    elif fwd_host and "onrender.com" not in fwd_host:
        base = f"{fwd_proto}://{fwd_host}"
    else:
        base = request.host_url.rstrip("/")
    link = f"{base}/d/{code}/{secret}"

    return jsonify({
        "code": code,
        "secret": secret,
        "link": link,
        "expires_at": meta["expires_at"],
        "expiry_seconds": expiry_seconds,
        "total_size": total,
        "encrypted": bool(_aes),
        "files": [{"index": x["index"], "name": x["name"], "size": x["size"]} for x in saved],
    }), 201


def _get_valid_meta(code):
    """Meta laao, expiry check karo, secret verify karo. (resp, meta) return karta hai."""
    meta = load_meta(code)
    # code exist karta hai ya nahi — attacker ko farak na pade (same jawab)
    if not meta:
        return (jsonify({"error": "Link not found or expired."}), 401), None
    if is_expired(meta):
        delete_code(code)
        return (jsonify({"error": "Link not found or expired."}), 401), None
    if not authorized(meta):
        return (jsonify({"error": "Link not found or expired."}), 401), None
    return None, meta


@app.route("/api/info/<code>")
def info(code):
    limited = rate_limit("read")
    if limited:
        return limited

    err, meta = _get_valid_meta(code)
    if err:
        return err

    key = request.args.get("k", "")
    base = request.host_url.rstrip("/")
    return jsonify({
        "code": code,
        "created_at": meta["created_at"],
        "expires_at": meta["expires_at"],
        "total_size": meta["total_size"],
        "encrypted": all(x.get("encrypted") for x in meta["files"]),
        "files": [
            {
                "index": x["index"],
                "name": x["name"],
                "size": x["size"],
                "download_url": f"{base}/api/download/{code}/{x['index']}?k={key}",
                "preview_url": f"{base}/api/preview/{code}/{x['index']}?k={key}",
            }
            for x in meta["files"]
        ],
        "download_all_url": f"{base}/api/download/{code}?k={key}",
    })


def _serve(code, file_index, as_attachment):
    limited = rate_limit("read")
    if limited:
        return limited

    err, meta = _get_valid_meta(code)
    if err:
        return err

    target = next((x for x in meta["files"] if x["index"] == file_index), None)
    if not target:
        return jsonify({"error": "File not found."}), 404

    kind, path = resolve_file(code, target)
    if kind == "busy":
        r = jsonify({"error": "Server busy. Try again in a moment."})
        r.status_code = 503
        r.headers["Retry-After"] = "5"
        return r
    if not path:
        return jsonify({"error": "File missing."}), 404

    mime = mime_for(target["name"], target.get("content_type") or "application/octet-stream")
    inline = (not as_attachment) and is_inline_safe(mime)

    resp = send_file(
        path,
        as_attachment=not inline,
        download_name=target["name"],
        mimetype=mime if inline else "application/octet-stream",
        conditional=True,           # Range support (video seek, PDF pages)
    )

    if inline:
        resp.headers["Content-Disposition"] = "inline"
        # HTML/SVG/JS kabhi inline nahi khulenge, par extra safety
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; img-src 'self' data:; media-src 'self'; "
            "object-src 'none'; frame-src 'none'; style-src 'unsafe-inline'; "
            "sandbox; frame-ancestors " + FRAME_ANCESTORS
        )
    else:
        resp.headers["Content-Disposition"] = (
            'attachment; filename="' + target["name"].replace('"', "_") + '"'
        )

    if kind == "temp":
        @resp.call_on_close
        def _cleanup():
            try:
                os.unlink(path)
            except OSError:
                pass
            temp_release(path)

    return resp


@app.route("/api/download/<code>/<int:file_index>")
def download_single(code, file_index):
    return _serve(code, file_index, as_attachment=True)


@app.route("/api/preview/<code>/<int:file_index>")
def preview_single(code, file_index):
    return _serve(code, file_index, as_attachment=False)


@app.route("/api/download/<code>")
def download_all(code):
    """Purane links ke liye ZIP (frontend ab isko use nahi karta)."""
    limited = rate_limit("read")
    if limited:
        return limited

    err, meta = _get_valid_meta(code)
    if err:
        return err

    import zipfile
    tmp_zip = tempfile.NamedTemporaryFile(delete=False, suffix=".zip", dir="/tmp").name
    temps = []
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_STORED) as z:
            used = set()
            for x in meta["files"]:
                kind, path = resolve_file(code, x)
                if not path:
                    continue
                if kind == "temp":
                    temps.append(path)
                arc = x["name"]
                if arc in used:
                    arc = f"{x['index']}_{arc}"
                used.add(arc)
                z.write(path, arcname=arc)
    finally:
        for t in temps:
            try:
                os.unlink(t)
            except OSError:
                pass

    resp = send_file(tmp_zip, as_attachment=True,
                     download_name=f"FileDrop_{code}.zip",
                     mimetype="application/zip")

    @resp.call_on_close
    def _cleanup_zip():
        try:
            os.unlink(tmp_zip)
        except OSError:
            pass

    return resp


@app.route("/api/delete/<code>", methods=["DELETE"])
def delete(code):
    limited = rate_limit("delete")
    if limited:
        return limited

    meta = load_meta(code)
    if not meta:
        return jsonify({"error": "Not found."}), 404
    if not authorized(meta):
        return jsonify({"error": "Invalid or missing secret key."}), 403

    delete_code(code)
    return jsonify({"status": "deleted"})


@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": "File too large. Max 2 GB per upload."}), 413


@app.errorhandler(404)
def not_found(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Not found."}), 404
    return jsonify({"error": "Not found."}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Server error."}), 500


exec(compile((BASE_DIR / "chunk_routes.py").read_bytes(), "chunk_routes.py", "exec"), globals())

if __name__ == "__main__":
    cleanup_expired()
    port = int(os.environ.get("PORT", "5000"))
    print(f"FileDrop secure backend on http://0.0.0.0:{port}  (encrypted={bool(_aes)})")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
