import io, os, re, tempfile
os.environ["DATA_DIR"] = tempfile.mkdtemp()
os.environ["INSECURE_COOKIES"] = "1"
from PIL import Image
import app as chirp

def token(c):
    return re.search(r'name="csrf-token" content="([^"]+)"', c.get("/").get_data(as_text=True)).group(1)

def png(size, noise=False):
    im = Image.frombytes("RGB", size, os.urandom(size[0] * size[1] * 3)) if noise else Image.new("RGB", size, (30, 120, 200))
    b = io.BytesIO(); im.save(b, "PNG"); return b.getvalue()

res = []
def check(n, ok):
    res.append(ok); print("PASS" if ok else "FAIL", "-", n)

c = chirp.app.test_client()
c.post("/signup", data={"username": "pic", "password": "secret1"}, headers={"X-CSRF-Token": token(c)})
H = {"X-CSRF-Token": token(c)}

def up(files, body="img", headers=H):
    data = {"body": body, "images": [(io.BytesIO(raw), name) for raw, name in files]}
    return c.post("/api/post", data=data, content_type="multipart/form-data", headers=headers)

r = up([(png((3000, 2000)), "big.png")])
check("real image post accepted", r.status_code == 200 and r.get_json()["ok"])
post = c.get("/api/feed").get_json()[0]
check("post lists 1 image id", len(post["images"]) == 1)
r = c.get(f"/img/{post['images'][0]}")
im = Image.open(io.BytesIO(r.data))
check("served as JPEG/WebP, max side 1200", r.mimetype in ("image/jpeg", "image/webp") and max(im.size) <= 1200)
check("nosniff + long cache headers", r.headers.get("X-Content-Type-Options") == "nosniff" and "immutable" in r.headers.get("Cache-Control", ""))
check("image-only post (no text) accepted", up([(png((50, 50)), "a.png")], body="").status_code == 200)
check("oversized (>1 MB) refused with 413", up([(png((1000, 1000), noise=True), "huge.png")]).status_code == 413)
check("text file named .jpg refused (415)", up([(b"not an image at all", "evil.jpg")]).status_code == 415)
check("HTML disguised as .png refused (415)", up([(b"<script>alert(1)</script>", "x.png")]).status_code == 415)
check("5 images refused (400)", up([(png((20, 20)), f"{i}.png") for i in range(5)]).status_code == 400)
check("upload without CSRF token refused (403)", up([(png((20, 20)), "a.png")], headers={}).status_code == 403)
check("refused uploads left no posts behind", len(c.get("/api/feed").get_json()) == 2)
check("unknown image id is 404", c.get("/img/999999").status_code == 404)
pid = post["id"]
check("delete post succeeds", c.post(f"/api/post/{pid}/delete", headers=H).status_code == 200)
check("its image is gone (404)", c.get(f"/img/{post['images'][0]}").status_code == 404)
print(f"{sum(res)}/{len(res)} passed")
