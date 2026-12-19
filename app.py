import sqlite3, os, re, secrets, time, hmac, math, io
from PIL import Image, ImageOps
from flask import Flask, g, request, session, redirect, url_for, render_template, jsonify, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
_proxies = int(os.environ.get("TRUSTED_PROXIES", "1" if os.environ.get("RENDER") else "0"))
if _proxies:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_proxies)

MAX_IMAGE_BYTES = 1024 * 1024
MAX_IMAGES_PER_POST = 4
MAX_IMAGE_SIDE = 1200
MAX_IMAGE_PIXELS = 25_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
LOGIN_MAX_PER_USER = int(os.environ.get("LOGIN_MAX_PER_USER", "5"))
LOGIN_MAX_PER_IP = int(os.environ.get("LOGIN_MAX_PER_IP", "10"))
LOGIN_WINDOW = int(os.environ.get("LOGIN_WINDOW", "900"))
DUMMY_HASH = generate_password_hash(secrets.token_hex(8))
BASE = os.path.dirname(os.path.abspath(__file__))

def load_secret():
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    path = os.path.join(os.environ.get("DATA_DIR", BASE), ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(path, 0o600)
    return open(path).read().strip()

app.secret_key = load_secret()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("INSECURE_COOKIES") != "1",
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)
DATABASE_URL = os.environ.get("DATABASE_URL", "").replace("postgres://", "postgresql://", 1)
USE_PG = bool(DATABASE_URL)
if os.environ.get("RENDER") and not USE_PG:
    raise RuntimeError("DATABASE_URL is required on Render: its filesystem is wiped on every restart.")
SQLITE_PATH = os.path.join(os.environ.get("DATA_DIR", BASE), "chirp.db")

if USE_PG:
    import psycopg
    from psycopg.rows import dict_row
    INTEGRITY = psycopg.errors.UniqueViolation
    PK = "BIGSERIAL PRIMARY KEY"
    BLOB = "BYTEA"
    NOW = "(to_char(now() AT TIME ZONE 'utc','YYYY-MM-DD HH24:MI:SS'))"
else:
    INTEGRITY = sqlite3.IntegrityError
    PK = "INTEGER PRIMARY KEY"
    BLOB = "BLOB"
    NOW = "CURRENT_TIMESTAMP"

SCHEMA = [
    f"CREATE TABLE IF NOT EXISTS users(id {PK}, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, bio TEXT DEFAULT '', created TEXT DEFAULT {NOW})",
    f"CREATE TABLE IF NOT EXISTS posts(id {PK}, user_id BIGINT NOT NULL, body TEXT NOT NULL, parent_id BIGINT, created TEXT DEFAULT {NOW})",
    "CREATE TABLE IF NOT EXISTS likes(user_id BIGINT, post_id BIGINT, PRIMARY KEY(user_id, post_id))",
    "CREATE TABLE IF NOT EXISTS follows(follower_id BIGINT, followee_id BIGINT, PRIMARY KEY(follower_id, followee_id))",
    f"CREATE TABLE IF NOT EXISTS login_attempts(id {PK}, ip TEXT NOT NULL, username TEXT NOT NULL, ts BIGINT NOT NULL)",
    f"CREATE TABLE IF NOT EXISTS images(id {PK}, post_id BIGINT NOT NULL, mime TEXT NOT NULL, data {BLOB} NOT NULL, width INTEGER, height INTEGER)",
    "CREATE INDEX IF NOT EXISTS idx_images_post ON images(post_id)",
    "CREATE INDEX IF NOT EXISTS idx_la_ip ON login_attempts(ip, ts)",
    "CREATE INDEX IF NOT EXISTS idx_la_user ON login_attempts(username, ts)",
    "CREATE INDEX IF NOT EXISTS idx_posts_parent ON posts(parent_id)",
    "CREATE INDEX IF NOT EXISTS idx_posts_user ON posts(user_id)",
]

def translate(sql):
    if not USE_PG:
        return sql
    sql = re.sub(r"(?<!:):([a-z_]+)", r"%(\1)s", sql)
    return sql.replace("?", "%s")

class DB:
    def __init__(self):
        if USE_PG:
            self.c = psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=15)
        else:
            self.c = sqlite3.connect(SQLITE_PATH)
            self.c.row_factory = sqlite3.Row
    def execute(self, sql, args=()):
        return self.c.execute(translate(sql), args)
    def commit(self):
        self.c.commit()
    def close(self):
        self.c.close()

_ready = False
def db():
    global _ready
    if "db" not in g:
        g.db = DB()
        if not _ready:
            for stmt in SCHEMA:
                g.db.execute(stmt)
            g.db.commit()
            _ready = True
    return g.db

@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d:
        d.close()

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def csrf_protect():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if request.path != "/api/post" and (request.content_length or 0) > 64 * 1024:
        return jsonify(error="Request too large"), 413
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
        return jsonify(error="Invalid or missing CSRF token. Reload the page and try again."), 403

def lockout_wait(ip, username):
    now = int(time.time())
    wait = 0
    for col, val, limit in (("ip", ip, LOGIN_MAX_PER_IP), ("username", username, LOGIN_MAX_PER_USER)):
        rows = db().execute(
            f"SELECT ts FROM login_attempts WHERE {col}=? AND ts>? ORDER BY ts DESC LIMIT ?",
            (val, now - LOGIN_WINDOW, limit)).fetchall()
        if len(rows) >= limit:
            wait = max(wait, rows[limit - 1]["ts"] + LOGIN_WINDOW - now)
    return max(wait, 1) if wait > 0 else 0

def record_failure(ip, username):
    now = int(time.time())
    db().execute("DELETE FROM login_attempts WHERE ts<?", (now - LOGIN_WINDOW,))
    db().execute("INSERT INTO login_attempts(ip, username, ts) VALUES(?,?,?)", (ip, username, now))
    db().commit()

def too_many(wait):
    mins = math.ceil(wait / 60)
    resp = jsonify(error=f"Too many failed login attempts. Try again in {mins} minute{'s' if mins != 1 else ''}.", retry_after=wait)
    resp.status_code = 429
    resp.headers["Retry-After"] = str(wait)
    return resp

def me():
    uid = session.get("uid")
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None

def login_required():
    if not me(): abort(401)

POST_SQL = """
SELECT p.*, u.username,
 (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
 (SELECT COUNT(*) FROM posts r WHERE r.parent_id=p.id) AS replies,
 EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=:me) AS liked
FROM posts p JOIN users u ON u.id=p.user_id
"""

def fetch(where="", args=None, limit=50):
    a = {"me": (me() or {"id": 0})["id"] if me() else 0}
    a.update(args or {})
    rows = db().execute(f"{POST_SQL} {where} ORDER BY p.id DESC LIMIT {limit}", a).fetchall()
    posts = [dict(r) for r in rows]
    if posts:
        ids = [p["id"] for p in posts]
        marks = ",".join("?" * len(ids))
        imgs = db().execute(f"SELECT id, post_id FROM images WHERE post_id IN ({marks}) ORDER BY id", ids).fetchall()
        by_post = {}
        for im in imgs:
            by_post.setdefault(im["post_id"], []).append(im["id"])
        for p in posts:
            p["images"] = by_post.get(p["id"], [])
    return posts

@app.route("/")
def home():
    u = me()
    return render_template("index.html", user=u, view="home", profile=None)

@app.route("/u/<username>")
def profile(username):
    p = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not p: abort(404)
    u = me()
    stats = {
        "followers": db().execute("SELECT COUNT(*) AS n FROM follows WHERE followee_id=?", (p["id"],)).fetchone()["n"],
        "following": db().execute("SELECT COUNT(*) AS n FROM follows WHERE follower_id=?", (p["id"],)).fetchone()["n"],
        "is_following": bool(u and db().execute("SELECT 1 FROM follows WHERE follower_id=? AND followee_id=?", (u["id"], p["id"])).fetchone()),
    }
    return render_template("index.html", user=u, view="profile", profile={"username": p["username"], "bio": p["bio"]} | stats)

@app.route("/post/<int:pid>")
def thread(pid):
    return render_template("index.html", user=me(), view="thread", profile={"id": pid})

@app.post("/signup")
def signup():
    n = request.form.get("username", "").strip().lower(); pw = request.form.get("password", "")
    if not (3 <= len(n) <= 15 and n.isalnum()) or len(pw) < 6:
        return jsonify(error="Username 3-15 letters/numbers; password 6+ chars"), 400
    try:
        uid = db().execute("INSERT INTO users(username,password) VALUES(?,?) RETURNING id", (n, generate_password_hash(pw))).fetchone()["id"]
        db().commit()
    except INTEGRITY:
        return jsonify(error="Username taken"), 400
    session.clear(); session["uid"] = uid; csrf_token()
    return jsonify(ok=True)

@app.post("/login")
def login():
    n = request.form.get("username", "").strip().lower()[:50]
    ip = request.remote_addr or "unknown"
    wait = lockout_wait(ip, n)
    if wait:
        return too_many(wait)
    u = db().execute("SELECT * FROM users WHERE username=?", (n,)).fetchone()
    pw = request.form.get("password", "")
    good = check_password_hash(u["password"] if u else DUMMY_HASH, pw) and u is not None
    if not good:
        record_failure(ip, n)
        return jsonify(error="Invalid credentials"), 400
    db().execute("DELETE FROM login_attempts WHERE username=?", (n,))
    db().commit()
    session.clear(); session["uid"] = u["id"]; csrf_token()
    return jsonify(ok=True)

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.get("/api/feed")
def feed():
    u = me(); tab = request.args.get("tab", "all")
    if tab == "following" and u:
        return jsonify(fetch("WHERE p.parent_id IS NULL AND (p.user_id=:me OR p.user_id IN (SELECT followee_id FROM follows WHERE follower_id=:me))"))
    return jsonify(fetch("WHERE p.parent_id IS NULL"))

@app.get("/api/user/<username>/posts")
def user_posts(username):
    return jsonify(fetch("WHERE u.username=:n AND p.parent_id IS NULL", {"n": username}))

@app.get("/api/post/<int:pid>")
def get_post(pid):
    main = fetch("WHERE p.id=:pid", {"pid": pid})
    if not main: abort(404)
    return jsonify(post=main[0], replies=fetch("WHERE p.parent_id=:pid", {"pid": pid}))

class UploadError(Exception):
    def __init__(self, msg, status):
        self.msg, self.status = msg, status

def process_image(raw):
    if len(raw) > MAX_IMAGE_BYTES:
        raise UploadError("Image too large (max 1 MB per image).", 413)
    try:
        probe = Image.open(io.BytesIO(raw))
        fmt = probe.format
        probe.verify()
        img = Image.open(io.BytesIO(raw))
        if fmt not in ("JPEG", "PNG", "WEBP"):
            raise ValueError
        if img.width * img.height > MAX_IMAGE_PIXELS:
            raise UploadError("Image dimensions too large.", 413)
        if getattr(img, "is_animated", False):
            raise UploadError("Animated images are not supported.", 415)
        img = ImageOps.exif_transpose(img)
        img.load()
    except UploadError:
        raise
    except Exception:
        raise UploadError("Only JPEG, PNG or WebP images are allowed.", 415)
    img.thumbnail((MAX_IMAGE_SIDE, MAX_IMAGE_SIDE))
    out = io.BytesIO()
    has_alpha = img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info)
    if has_alpha:
        img.convert("RGBA").save(out, "WEBP", quality=82, method=4)
        mime = "image/webp"
    else:
        img.convert("RGB").save(out, "JPEG", quality=85, optimize=True)
        mime = "image/jpeg"
    return out.getvalue(), mime, img.width, img.height

@app.errorhandler(413)
def too_big(_):
    return jsonify(error="Upload too large (max 1 MB per image, 4 images)."), 413

@app.post("/api/post")
def create_post():
    login_required()
    body = request.form.get("body", "").strip(); parent = request.form.get("parent_id") or None
    files = [f for f in request.files.getlist("images") if f and f.filename]
    if len(body) > 280: return jsonify(error="1-280 characters"), 400
    if not body and not files: return jsonify(error="Write something or attach an image"), 400
    if len(files) > MAX_IMAGES_PER_POST:
        return jsonify(error=f"At most {MAX_IMAGES_PER_POST} images per post"), 400
    processed = []
    try:
        for f in files:
            processed.append(process_image(f.stream.read(MAX_IMAGE_BYTES + 1)))
    except UploadError as e:
        return jsonify(error=e.msg), e.status
    pid = db().execute("INSERT INTO posts(user_id,body,parent_id) VALUES(?,?,?) RETURNING id", (me()["id"], body, parent)).fetchone()["id"]
    for data, mime, w, h in processed:
        db().execute("INSERT INTO images(post_id,mime,data,width,height) VALUES(?,?,?,?,?)", (pid, mime, data, w, h))
    db().commit()
    return jsonify(ok=True, id=pid)

@app.get("/img/<int:iid>")
def image(iid):
    row = db().execute("SELECT mime, data FROM images WHERE id=?", (iid,)).fetchone()
    if not row: abort(404)
    resp = app.response_class(bytes(row["data"]), mimetype=row["mime"])
    resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    resp.headers["Content-Disposition"] = "inline"
    return resp

@app.post("/api/post/<int:pid>/delete")
def delete_post(pid):
    login_required()
    if db().execute("DELETE FROM posts WHERE id=? AND user_id=?", (pid, me()["id"])).rowcount:
        kids = "SELECT id FROM posts WHERE parent_id=?"
        db().execute(f"DELETE FROM images WHERE post_id=? OR post_id IN ({kids})", (pid, pid))
        db().execute(f"DELETE FROM likes WHERE post_id=? OR post_id IN ({kids})", (pid, pid))
        db().execute("DELETE FROM posts WHERE parent_id=?", (pid,))
    db().commit()
    return jsonify(ok=True)

@app.post("/api/post/<int:pid>/like")
def like(pid):
    login_required(); uid = me()["id"]
    if db().execute("DELETE FROM likes WHERE user_id=? AND post_id=?", (uid, pid)).rowcount == 0:
        db().execute("INSERT INTO likes VALUES(?,?)", (uid, pid))
    db().commit(); return jsonify(ok=True)

@app.post("/api/follow/<username>")
def follow(username):
    login_required()
    t = db().execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if not t or t["id"] == me()["id"]: abort(400)
    if db().execute("DELETE FROM follows WHERE follower_id=? AND followee_id=?", (me()["id"], t["id"])).rowcount == 0:
        db().execute("INSERT INTO follows VALUES(?,?)", (me()["id"], t["id"]))
    db().commit(); return jsonify(ok=True)

@app.get("/api/search")
def search():
    q = f"%{request.args.get('q','')}%"
    return jsonify(fetch("WHERE LOWER(p.body) LIKE LOWER(:q)", {"q": q}))

@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    if r.mimetype == "text/html":
        r.headers["Cache-Control"] = "no-store"
    return r

@app.get("/healthz")
def healthz():
    return "ok"

if __name__ == "__main__":
    os.environ.setdefault("INSECURE_COOKIES", "1")
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
