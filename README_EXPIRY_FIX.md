# FileDrop Backend — Link Expiry Fix

## Problem kya thi

Frontend "Link expires in" me 4 option deta hai:

| Option | Frontend bhejta hai |
|---|---|
| 5 Min   | `expiry=300` |
| 10 Min  | `expiry=600` |
| 1 Hour  | `expiry=3600` |
| 24 Hours| `expiry=86400` |

Par purane backend (`app.py`) me `ALLOWED_EXPIRY` me sirf **3600, 86400, 604800, 2592000** the:

```python
ALLOWED_EXPIRY = {
    "3600": 3600,          # 1 hour
    "86400": 86400,        # 24 hours
    "604800": 604800,      # 7 days (default)
    "2592000": 2592000,    # 30 days
}
...
expiry_seconds = ALLOWED_EXPIRY.get(expiry_key, 604800)
```

Matlab jab aap **5 Min** ya **10 Min** chunte the, to `"300"` / `"600"` map me
nahi milta tha aur `.get()` ka default **`604800` (7 din)** lag jaata tha —
bina koi error, chupchaap.

Isi liye link 5 min ke bajaye **7 din** ka ban raha tha.

Live backend par test kiya gaya (fix se pehle):

```
sent=300    -> server=604800   (5 min  -> 7 din)   GALAT
sent=600    -> server=604800   (10 min -> 7 din)   GALAT
sent=3600   -> server=3600     SAHI
sent=86400  -> server=86400    SAHI
sent=7200, 21600, 43200, 172800, 999 -> sab 604800  GALAT
```

## Fix (app.py me 2 jagah)

### 1. `ALLOWED_EXPIRY` map thik karo

```python
ALLOWED_EXPIRY = {
    "300": 300,            # 5 minutes  (default)
    "600": 600,            # 10 minutes
    "3600": 3600,          # 1 hour
    "86400": 86400,        # 24 hours  (maximum)
    # purane links jo 7d / 30d bhejte the — accept karo par 24h par cap karo
    "604800": 86400,
    "2592000": 86400,
}
DEFAULT_EXPIRY = "300"     # 5 minutes
```

### 2. Upload handler me default `604800` hatao

```python
expiry_key = str(request.form.get("expiry", DEFAULT_EXPIRY)).strip()
expiry_seconds = ALLOWED_EXPIRY.get(expiry_key)
if expiry_seconds is None:
    expiry_seconds = ALLOWED_EXPIRY[DEFAULT_EXPIRY]
```

Pehle: koi bhi ajeeb value aane par **7 din**.
Ab: koi bhi ajeeb value aane par **5 min** (safe default), 24 ghante maximum.

## Deploy kaise kare

1. `app.py` ko repo `karan243coder/file` me replace karo (branch `main`)
2. Commit karo
3. Render dashboard → service `file-7fkw` → **Manual Deploy** → *Deploy latest commit*
   (ya auto-deploy on ho to khud ho jayega, ~2-3 min)
4. Deploy ke baad verify karo:

```bash
for e in 300 600 3600 86400; do
  echo -n "$e -> "
  curl -s -X POST "https://file-7fkw.onrender.com/api/upload" \
    -F "files=@somefile.txt" -F "expiry=$e" | grep -o '"expiry_seconds":[0-9]*'
done
```

Expected:
```
300   -> "expiry_seconds":300
600   -> "expiry_seconds":600
3600  -> "expiry_seconds":3600
86400 -> "expiry_seconds":86400
```

## Files

- `app.py` — **fixed** version (isko deploy karo)
- `app_ORIGINAL.py` — backup, original code (reference ke liye)
- `requirements.txt`, `render.yaml`, `Procfile`, `runtime.txt` — unchanged

## Test results (fixed backend, local)

```
sent=300     -> 300     ✓
sent=600     -> 600     ✓
sent=3600    -> 3600    ✓
sent=86400   -> 86400   ✓
sent=604800  -> 86400   capped at 24h
sent=2592000 -> 86400   capped at 24h
sent=60/999/abc -> 300  safe default
```

Frontend end-to-end test (fixed backend):

```
pill=5 Min    | Link expires on: 3:57:40 AM  (5 min baad)
pill=10 Min   | Link expires on: 4:02:44 AM  (10 min baad)
pill=1 Hour   | Link expires on: 4:52:48 AM  (1 ghanta baad)
pill=24 Hours | Link expires on: 12/15 3:52  (24 ghante baad)
```
