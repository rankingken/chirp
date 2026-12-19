# Chirp (X-style app)

## Local (SQLite, no setup)
    pip install -r requirements.txt
    python app.py            # http://127.0.0.1:5000

## Free hosting with persistent data (Render + Neon)
1. Create a free Neon project (neon.com) and copy its connection string (postgresql://...sslmode=require).
2. Push this folder to GitHub.
3. Render > New > Blueprint > pick the repo. When asked, paste the Neon string as DATABASE_URL. SECRET_KEY is generated for you.
4. Public link: https://<name>.onrender.com

Tables are created automatically on first request. If DATABASE_URL is missing on Render the app refuses to start, so data can never silently vanish.
Free web services sleep after inactivity, so the first visit after idle is slow; data is unaffected.

## Any other host
Start: gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4
Env: SECRET_KEY, DATABASE_URL (Postgres). Without DATABASE_URL it uses SQLite at DATA_DIR/chirp.db (needs a persistent disk).

## Security
- CSRF: every POST needs the session token (header `X-CSRF-Token` or form field `csrf_token`), taken from the `<meta name="csrf-token">` tag of any page. Missing or wrong token gives 403.
- Login rate limit: 5 failures per username or 10 per IP within 15 minutes, then 429 with a `Retry-After` header until the oldest failure ages out. Tune with LOGIN_MAX_PER_USER, LOGIN_MAX_PER_IP, LOGIN_WINDOW (seconds). Counters live in the database, so they work across workers and restarts.
- Behind a proxy, set TRUSTED_PROXIES to the number of proxy hops (defaults to 1 on Render, 0 elsewhere) so the real client IP is used.
- Run `python tests/test_security.py` (uses a throwaway SQLite DB).

## Images
Up to 4 images per post (JPEG, PNG, WebP; checked by content, max 1 MB each, 25 MP). They are re-encoded server-side (EXIF and hidden data stripped), resized to 1200px max and stored in the database (BLOB on SQLite, BYTEA on Postgres), served from `/img/<id>`. The browser also shrinks big photos before upload. Deleting a post removes its images and its replies' images. Watch the Neon 1 GB cap: roughly 100-300 KB per image after processing. Move to object storage when it grows. Run `python tests/test_uploads.py`.
