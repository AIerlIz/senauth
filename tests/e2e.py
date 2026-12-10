#!/usr/bin/env python3
"""端到端测试：起一个真实服务进程（临时库/端口），按用户视角跑完整个链路。

覆盖：初始化口令 → 登录/会话 → 绑定 UID → 发 Secret → 客户端 /auth/key /auth/login /auth/me
→ uid 授权判定 → 解绑 → 吊销 → 设置开关 → 日志分页/导出/清理 → 口令修改 → 注销。
"""
import json, os, shlex, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request, csv, io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY_BIN = sys.executable
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  ✓ " if cond else "  ✗ ") + name + ((" — " + str(extra)) if (extra and not cond) else ""))


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Client:
    def __init__(self, base):
        self.base = base
        self.token = ""

    def req(self, method, path, body=None, headers=None, raw=False):
        data = None if body is None else json.dumps(body).encode()
        h = {"Content-Type": "application/json"}
        if self.token:
            h["X-Admin-Token"] = self.token
        h.update(headers or {})
        r = urllib.request.Request(self.base + path, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                payload = resp.read()
                return resp.status, (payload if raw else json.loads(payload or b"{}"))
        except urllib.error.HTTPError as e:
            payload = e.read()
            try:
                return e.code, json.loads(payload or b"{}")
            except Exception:
                return e.code, payload

    def api(self, act, body=None):
        return self.req("POST", "/admin/api/" + act, body or {})


def main():
    tmp = tempfile.mkdtemp(prefix="sen-e2e-")
    port = free_port()
    cfg = {
        "host": "127.0.0.1", "port": port, "db": os.path.join(tmp, "e2e.db"),
        "allow_plain_http": True, "admin_token": "", "log_requests": True,
        "force_plain_auth": True, "public_url": "https://e2e.local:8443",
        "session_ttl_days": 30, "password_min_len": 6,
    }
    cfg_path = os.path.join(tmp, "config.json")
    json.dump(cfg, open(cfg_path, "w"))
    cmd = shlex.split(os.environ.get("SEN_SERVER_CMD") or f"{PY_BIN} {os.path.join(ROOT, 'sen_server.py')}")
    cmd += ["--config", cfg_path]
    proc = subprocess.Popen(cmd,
                            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1).read(); break
            except Exception:
                time.sleep(0.1)
        run(base)
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
        print("\n" + ("全部通过：%d 项" % len(PASS) if not FAIL else "失败 %d 项：%s" % (len(FAIL), FAIL)))
    return 1 if FAIL else 0


def run(base):
    c = Client(base)

    print("\n[1] 初始化与登录")
    st, j = c.api("authinfo")
    check("未初始化时 authinfo.initialized=false", st == 200 and j.get("initialized") is False, j)
    st, j = c.api("state")
    check("未登录访问 state 返回 401", st == 401, st)
    st, j = c.api("setup", {"password": "abc"})
    check("口令太短被拒", st == 400, (st, j))
    st, j = c.api("setup", {"password": "e2e-pass-1"})
    check("初始化拿到会话", st == 200 and j.get("token", "").startswith("sess_"), j)
    c.token = j["token"]
    st, j = c.api("setup", {"password": "another"})
    check("重复初始化被拒 409", st == 409, st)
    st, j = c.api("state")
    check("会话可访问 state", st == 200 and "service" in j, st)

    print("\n[2] 绑定 / 发 Secret / 客户端授权")
    st, j = c.api("bind", {"uid": "2088111122223333", "label": "主力机"})
    check("绑定第一个 UID", st == 200 and j.get("secret"), j)
    secret1 = j.get("secret", "")
    st, j = c.api("bind", {"uid": "/bind 2088444455556666", "label": "备用机"})
    check("绑定第二个 UID", st == 200, j)
    st, j = c.api("state")
    uids = sorted(b["alipay_uid"] for b in j["users"][0]["bindings"])
    check("两个 UID 都在库里", uids == ["2088111122223333", "2088444455556666"], uids)

    st, j = c.req("GET", "/api/v1/client/auth/key")
    check("/auth/key 明文模式返回空 data", st == 200 and j["data"] == {}, j)
    st, j = c.req("POST", "/api/v1/client/auth/login", {"secret": "bad-secret"})
    check("错误 Secret 被拒", st == 200 and j["code"] == 401, j)
    st, j = c.req("POST", "/api/v1/client/auth/login", {"secret": secret1})
    check("正确 Secret 登录成功", st == 200 and j["code"] == 200, j)
    client_token = j["data"]["token"]
    accounts = j["data"]["userInfo"]["accounts"]
    check("登录返回 accounts 两条", len(accounts) == 2, accounts)

    st, j = c.req("GET", "/api/v1/client/auth/me", headers={"Authorization": "Bearer " + client_token})
    check("/auth/me 返回账号", st == 200 and j["code"] == 200, j)
    have = {a["externalUid"] for a in j["data"]["accounts"]}
    check("uidOk：已绑定 UID 命中", "2088111122223333" in have, have)
    check("uidOk：未绑定 UID 不命中", "2088999999999999" not in have, have)

    print("\n[3] 解绑 / 吊销")
    st, j = c.api("unbind", {"uid": "2088111122223333"})
    check("解绑成功", st == 200, j)
    st, j = c.api("state")
    check("解绑后只剩一个", len(j["users"][0]["bindings"]) == 1, j["users"][0]["bindings"])
    st, j = c.req("POST", "/api/v1/client/auth/login", {"secret": secret1})
    check("解绑不影响 Secret 本身", j["code"] == 200, j)
    st, j = c.api("revoke", {"secret": secret1})
    check("吊销 Secret", st == 200, j)
    st, j = c.req("POST", "/api/v1/client/auth/login", {"secret": secret1})
    check("吊销后登录失败", j["code"] == 401 and "secret" in j["msg"], j)

    print("\n[4] 设置 / 日志 / 导出 / 清理")
    st, j = c.api("settings", {})
    check("读取设置", st == 200 and "settings" in j, j)
    st, j = c.api("settings", {"log_requests": False})
    check("关闭请求日志", st == 200 and j["settings"]["log_requests"] is False, j)
    st, j = c.api("settings", {"log_requests": True})
    check("重新打开日志", st == 200 and j["settings"]["log_requests"] is True, j)
    st, j = c.api("log", {"limit": 3, "offset": 0})
    check("日志分页返回 has_more/total", st == 200 and "has_more" in j and j["total"] >= 3, j)
    st, csv_text = c.req("POST", "/admin/api/export", {"limit": 10}, raw=True)
    rows = list(csv.reader(io.StringIO(csv_text.decode())))
    check("CSV 导出有表头与数据", st == 200 and rows[0][0] == "id" and len(rows) > 1, rows[:2])
    st, j = c.api("cleanup", {"keep_days": 30})
    check("清理日志返回删除数", st == 200 and "deleted" in j, j)

    print("\n[5] 口令与会话安全")
    st, j = c.api("login", {"password": "wrong"})
    check("错误口令 401", st == 401, st)
    st, j = c.api("password", {"current": "wrong", "new": "whatever-1"})
    check("改口令需要当前口令", st == 401, (st, j))
    st, j = c.api("password", {"current": "e2e-pass-1", "new": "e2e-pass-2"})
    check("修改口令成功", st == 200, j)
    st, j = c.req("POST", "/admin/api/login", {"password": "e2e-pass-1"})
    check("旧口令失效", st == 401, st)
    st, j = c.req("POST", "/admin/api/login", {"password": "e2e-pass-2"})
    check("新口令可登录", st == 200 and j.get("token"), j)
    other = j["token"]
    st, j = c.api("logout")
    check("注销当前会话", st == 200, j)
    st, j = c.req("POST", "/admin/api/state", {}, headers={"X-Admin-Token": c.token})
    check("注销后会话失效 401", st == 401, st)
    st, j = c.req("POST", "/admin/api/state", {}, headers={"X-Admin-Token": other})
    check("另一会话仍可用", st == 200, st)
    c.token = other

    print("\n[5b] Secret 删除级联")
    st, j = c.api("secret", {"note": "级联测试"})
    check("创建带备注的 Secret", st == 200 and j.get("secret"), j)
    cascade_secret = j["secret"]
    st, j = c.api("bind", {"uid": "2088999900001111", "label": "临时", "secret": cascade_secret})
    check("绑定归属指定 Secret", st == 200 and j.get("user_id"), j)
    st, j = c.api("state", {})
    binding = [b for b in j["users"][0]["bindings"] if b["alipay_uid"] == "2088999900001111"]
    check("绑定记录带 secret", bool(binding) and binding[0]["secret"] == cascade_secret, binding)
    st, j = c.api("revoke", {"secret": cascade_secret})
    st, j = c.api("state", {})
    uids = [b["alipay_uid"] for b in j["users"][0]["bindings"]]
    check("删除 Secret 连带删除其绑定", "2088999900001111" not in uids, uids)

    print("\n[6] 页面与静态资源")
    st, html = c.req("GET", "/admin", raw=True)
    check("后台首页 200 且含 app.js", st == 200 and b"app.js" in html, st)
    for route in ("/admin/account", "/admin/logs", "/admin/settings"):
        st, body = c.req("GET", route, raw=True)
        check(f"SPA 路由 {route} 返回壳", st == 200 and b'id="view"' in body, st)
    for asset, ctype in (("/admin/assets/app.js", "javascript"), ("/admin/assets/styles.css", "css"),
                         ("/admin/assets/icons.svg", "svg")):
        r = urllib.request.urlopen(base + asset, timeout=5)
        check(f"{asset} 200/{ctype}", r.status == 200 and ctype in r.headers.get("Content-Type", ""), r.headers.get("Content-Type"))
    st, j = c.req("GET", "/healthz")
    check("/healthz 正常", st == 200 and j.get("ok") is True, j)


if __name__ == "__main__":
    sys.exit(main())
