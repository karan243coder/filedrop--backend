"""Chunked transfer endpoints for FileDrop (same encrypted storage format)."""
import fcntl
import re
import struct
from contextlib import contextmanager
from flask import Response

FRAME_BYTES = 1024 * 1024
PART_SIZE = FRAME_BYTES * 4
DOWNLOAD_PART = FRAME_BYTES * 4
MAX_TOTAL = int(os.environ.get('FILEDROP_MAX_UPLOAD_BYTES', str(2 * 1024**3)))
PENDING_TTL = 6 * 3600
PENDING = UPLOAD_DIR / '.pending'
PENDING.mkdir(exist_ok=True)


def _json_save(path, value):
    tmp = path.with_suffix('.new')
    with tmp.open('w', encoding='utf-8') as out:
        json.dump(value, out, ensure_ascii=False)
        out.flush()
    os.replace(tmp, path)


def _session(id):
    if not re.fullmatch(r'[a-f0-9]{32}', id):
        return None
    return PENDING / id


@contextmanager
def _locked(folder):
    with (folder / 'lock').open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _clean_pending():
    for folder in PENDING.iterdir():
        try:
            if folder.is_dir() and time.time() - folder.stat().st_mtime > PENDING_TTL:
                # Never delete an active upload.
                with (folder / 'lock').open('a+b') as f:
                    try:
                        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        continue
                    if time.time() - folder.stat().st_mtime > PENDING_TTL:
                        shutil.rmtree(folder, ignore_errors=True)
        except (FileNotFoundError, OSError):
            pass


def _read_session(folder):
    supplied = request.headers.get('X-FileDrop-Key', '')
    try:
        state = json.loads((folder / 'state.json').read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return None
    got = hashlib.sha256(supplied.encode()).hexdigest()
    if not supplied or not secrets.compare_digest(got, state['token_hash']):
        return None
    return state


@app.route('/api/upload/session', methods=['POST'])
def chunk_session_start():
    limited = rate_limit('upload')
    if limited:
        return limited
    _clean_pending()
    cleanup_expired()
    if not _aes:
        return jsonify(error='Encrypted storage is unavailable.'), 503
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('files'), list):
        return jsonify(error='Invalid upload request.'), 400
    files = data['files']
    if not 1 <= len(files) <= 50:
        return jsonify(error='Choose between 1 and 50 files.'), 400
    prepared = []
    total = 0
    for i, item in enumerate(files):
        if not isinstance(item, dict):
            return jsonify(error='Invalid file.'), 400
        name, size = item.get('name'), item.get('size')
        if not isinstance(name, str) or not name or len(name.encode('utf-8')) > 180 or any(ord(c) < 32 or ord(c) == 127 for c in name) or '/' in name or '\\' in name:
            return jsonify(error='Invalid file name.'), 400
        if type(size) is not int or size < 0 or size > MAX_TOTAL:
            return jsonify(error='Invalid file size.'), 400
        total += size
        prepared.append({'index': i, 'name': name, 'size': size, 'received': 0,
                         'encrypted_bytes': 4, 'last_offset': -1, 'last_hash': '',
                         'stored_name': safe_stored_name(i, name),
                         'content_type': mime_for(name), 'encrypted': True})
    if total > MAX_TOTAL:
        return jsonify(error='Upload is larger than the server limit.'), 413
    # Reserve space for encrypted data and safety headroom, not a storage guarantee.
    if shutil.disk_usage(UPLOAD_DIR).free < total + 64 * 1024**2:
        return jsonify(error='Not enough server storage for this upload.'), 507
    sid, token = secrets.token_hex(16), secrets.token_urlsafe(32)
    folder = PENDING / sid
    try:
        folder.mkdir(mode=0o700)
        for f in prepared:
            (folder / (f['stored_name'] + '.enc')).write_bytes(MAGIC)
        _json_save(folder / 'state.json', {'token_hash': hashlib.sha256(token.encode()).hexdigest(),
                   'expiry': str(data.get('expiry', DEFAULT_EXPIRY)), 'files': prepared,
                   'total': total, 'completed': False})
    except OSError:
        shutil.rmtree(folder, ignore_errors=True)
        return jsonify(error='Server storage is unavailable.'), 507
    return jsonify(id=sid, token=token, chunk_size=PART_SIZE), 201


@app.route('/api/upload/session/<sid>/<int:idx>/<int:offset>', methods=['POST'])
def chunk_session_part(sid, idx, offset):
    folder = _session(sid)
    if folder is None or not folder.is_dir():
        return jsonify(error='Upload session expired.'), 404
    if request.content_length is None or request.content_length > PART_SIZE:
        return jsonify(error='Invalid chunk size.'), 413
    data = request.get_data(cache=False)
    try:
        with _locked(folder):
            state = _read_session(folder)
            if state is None:
                return jsonify(error='Invalid upload session.'), 401
            if state.get('completed') or idx >= len(state['files']):
                return jsonify(error='Invalid upload state.'), 409
            f = state['files'][idx]
            digest = hashlib.sha256(data).hexdigest()
            if offset == f['last_offset'] and secrets.compare_digest(digest, f['last_hash']):
                return jsonify(received=f['received'])
            remaining = f['size'] - f['received']
            # Accept the old 1 MiB protocol and adaptive sizes as well as the
            # new 4 MiB chunks. Only the final encryption frame may be short.
            if (offset != f['received'] or remaining <= 0 or not data or
                len(data) > min(PART_SIZE, remaining) or
                (len(data) < remaining and len(data) % FRAME_BYTES)):
                return jsonify(error='Unexpected chunk.', received=f['received']), 409
            path = folder / (f['stored_name'] + '.enc')
            added = 0
            with path.open('r+b') as out:
                out.truncate(f['encrypted_bytes'])
                out.seek(f['encrypted_bytes'])
                # Keep on-disk AES-GCM frames exactly compatible with old links.
                for frame_start in range(0, len(data), FRAME_BYTES):
                    frame = data[frame_start:frame_start + FRAME_BYTES]
                    nonce = os.urandom(12)
                    ciphertext = _aes.encrypt(nonce, frame, None)
                    out.write(nonce + struct.pack('>I', len(ciphertext)) + ciphertext)
                    added += 16 + len(ciphertext)
                out.flush()
            f['encrypted_bytes'] += added
            f['received'] += len(data)
            f['last_offset'], f['last_hash'] = offset, digest
            _json_save(folder / 'state.json', state)
            os.utime(folder, None)
            return jsonify(received=f['received'])
    except FileNotFoundError:
        return jsonify(error='Upload session expired.'), 404
    except OSError:
        return jsonify(error='Server storage is full or unavailable.'), 507


@app.route('/api/upload/session/<sid>/finish', methods=['POST'])
def chunk_session_finish(sid):
    folder = _session(sid)
    if folder is None or not folder.is_dir():
        return jsonify(error='Upload session expired.'), 404
    try:
        with _locked(folder):
            state = _read_session(folder)
            if state is None:
                return jsonify(error='Invalid upload session.'), 401
            if state.get('completed'):
                return jsonify(state['result']), 201
            if any(f['received'] != f['size'] for f in state['files']):
                return jsonify(error='Upload is incomplete.'), 409
            code, secret = generate_code(), generate_secret()
            dest = UPLOAD_DIR / code
            dest.mkdir(exist_ok=False)
            expiry_seconds = ALLOWED_EXPIRY.get(state['expiry']) or ALLOWED_EXPIRY[DEFAULT_EXPIRY]
            now = datetime.now(timezone.utc)
            saved = [{k: f[k] for k in ('index','name','size','stored_name','content_type','encrypted')} for f in state['files']]
            meta = {'code':code, 'secret_hash':hash_secret(secret, code),
                    'created_at':now.isoformat(), 'expires_at':(now + timedelta(seconds=expiry_seconds)).isoformat(),
                    'expiry_seconds':expiry_seconds, 'total_size':state['total'], 'files':saved}
            try:
                for f in saved:
                    os.replace(folder / (f['stored_name'] + '.enc'), dest / (f['stored_name'] + '.enc'))
                save_meta(code, meta)
            except OSError:
                # Restore files, allowing a retry when possible.
                for f in saved:
                    name = f['stored_name'] + '.enc'
                    if (dest/name).exists(): os.replace(dest/name, folder/name)
                shutil.rmtree(dest, ignore_errors=True)
                raise
            fwd_host = (request.headers.get('X-Forwarded-Host') or '').split(',')[0].strip()
            fwd_proto = (request.headers.get('X-Forwarded-Proto') or 'https').split(',')[0].strip()
            base = FRONTEND_URL or (f'{fwd_proto}://{fwd_host}' if fwd_host and 'onrender.com' not in fwd_host else request.host_url.rstrip('/'))
            result = {'code':code, 'secret':secret, 'link':f'{base}/d/{code}/{secret}',
                      'expires_at':meta['expires_at'], 'expiry_seconds':expiry_seconds,
                      'total_size':state['total'], 'encrypted':True,
                      'files':[{k:f[k] for k in ('index','name','size')} for f in saved]}
            state.update(completed=True, result=result)
            _json_save(folder/'state.json', state)
            os.utime(folder, None)
            return jsonify(result), 201
    except FileNotFoundError:
        return jsonify(error='Upload session expired.'), 404
    except OSError:
        return jsonify(error='Server storage is full or unavailable.'), 507


@app.route('/api/download/<code>/<int:file_index>/part/<int:part>')
def download_part(code, file_index, part):
    limited = rate_limit('read')
    if limited:
        return limited
    err, meta = _get_valid_meta(code)
    if err:
        return err
    target = next((x for x in meta['files'] if x['index'] == file_index), None)
    if not target:
        return jsonify(error='File not found.'), 404
    size = target['size']
    start = part * DOWNLOAD_PART
    if start >= size:
        return jsonify(error='Invalid part.'), 416
    length = min(DOWNLOAD_PART, size - start)
    try:
        if target.get('encrypted'):
            path = enc_path(code, target)
            out = bytearray()
            with path.open('rb') as f:
                if f.read(4) != MAGIC: raise ValueError('Invalid file')
                frame = start // CHUNK
                f.seek(4 + frame * (CHUNK + 32))
                while len(out) < length:
                    nonce, rawlen = f.read(12), f.read(4)
                    if len(nonce) != 12 or len(rawlen) != 4: raise ValueError('Truncated')
                    n = struct.unpack('>I', rawlen)[0]
                    if n < 16 or n > CHUNK + 16: raise ValueError('Invalid frame')
                    cipher = f.read(n)
                    if len(cipher) != n: raise ValueError('Truncated')
                    out.extend(_aes.decrypt(nonce, cipher, None))
            data = bytes(out[:length])
        else:
            path = plain_path(code, target)
            with path.open('rb') as f:
                f.seek(start)
                data = f.read(length)
        if len(data) != length: raise ValueError('Truncated')
        return Response(data, status=200, content_type='application/octet-stream')
    except Exception:
        app.logger.exception('File part unavailable')
        return jsonify(error='File unavailable.'), 503
