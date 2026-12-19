import os, re, tempfile
os.environ["DATA_DIR"] = tempfile.mkdtemp()
os.environ["INSECURE_COOKIES"] = "1"
import app as chirp

def client():
    c = chirp.app.test_client()
    tok = re.search(r'name="csrf-token" content="([^"]+)"', c.get("/").get_data(as_text=True)).group(1)
    return c, {"X-CSRF-Token": tok}

res = []
def check(n, ok):
    res.append(ok); print("PASS" if ok else "FAIL", "-", n)

c, h = client()
check("signup without token refused (403)", c.post("/signup", data={"username": "ada", "password": "secret1"}).status_code == 403)
check("signup with wrong token refused (403)", c.post("/signup", data={"username": "ada", "password": "secret1"}, headers={"X-CSRF-Token": "bad"}).status_code == 403)
check("signup with token ok", c.post("/signup", data={"username": "ada", "password": "secret1"}, headers=h).status_code == 200)
h = {"X-CSRF-Token": re.search(r'name="csrf-token" content="([^"]+)"', c.get("/").get_data(as_text=True)).group(1)}
check("forged post without token refused", c.post("/api/post", data={"body": "forged"}).status_code == 403)
check("post with token ok", c.post("/api/post", data={"body": "real"}, headers=h).status_code == 200)
for name, url in [("like", "/api/post/1/like"), ("delete", "/api/post/1/delete"), ("follow", "/api/follow/ada"), ("logout", "/logout")]:
    check(f"{name} without token refused", c.post(url).status_code == 403)
check("feed still has the post", len(c.get("/api/feed").get_json()) == 1)
check("logout form token works", c.post("/logout", data={"csrf_token": h["X-CSRF-Token"]}).status_code in (200, 302))

a, ha = client()
codes = [a.post("/login", data={"username": "ada", "password": "nope"}, headers=ha).status_code for _ in range(6)]
check("5 failures answer 400, 6th is 429", codes == [400] * 5 + [429])
r = a.post("/login", data={"username": "ada", "password": "secret1"}, headers=ha)
check("correct password refused while locked, with Retry-After", r.status_code == 429 and int(r.headers["Retry-After"]) > 0)
print(r.get_json())
print(f"{sum(res)}/{len(res)} passed")
