#!/usr/bin/env python3
"""浏览器端到端：真 Chromium 里点按钮、填表单、切筛选、开关、退出登录。"""
import json, os, shlex, socket, subprocess, sys, tempfile, time, urllib.request
import websocket

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY_BIN = sys.executable
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  ✓ " if cond else "  ✗ ") + name + ((" — " + str(extra)) if (extra and not cond) else ""))


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def post(base, path, body, headers=None):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    r = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers=h, method="POST")
    with urllib.request.urlopen(r, timeout=10) as resp:
        return json.loads(resp.read())


class CDP:
    def __init__(self, ws_url):
        self.ws = websocket.create_connection(ws_url, timeout=20)
        self.n = 0

    def call(self, method, params=None):
        self.n += 1
        mid = self.n
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                return msg

    def js(self, expr):
        r = self.call("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
        res = r.get("result", {})
        if "exceptionDetails" in res:
            raise RuntimeError(res["exceptionDetails"].get("text") + " :: " + expr)
        return res.get("result", {}).get("value")

    def wait(self, expr, timeout=6):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.js(expr):
                    return True
            except Exception:
                pass
            time.sleep(0.15)
        return False


def main():
    tmp = tempfile.mkdtemp(prefix="sen-ui-")
    port = free_port()
    cfg = {"host": "127.0.0.1", "port": port, "db": os.path.join(tmp, "ui.db"),
           "allow_plain_http": True, "admin_token": "", "log_requests": True,
           "force_plain_auth": True, "session_ttl_days": 30}
    cfg_path = os.path.join(tmp, "config.json"); json.dump(cfg, open(cfg_path, "w"))
    cmd = shlex.split(os.environ.get("SEN_SERVER_CMD") or f"{PY_BIN} {os.path.join(ROOT, 'sen_server.py')}")
    cmd += ["--config", cfg_path]
    srv = subprocess.Popen(cmd,
                           cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    chrome = None
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1).read(); break
            except Exception:
                time.sleep(0.1)
        tok = post(base, "/admin/api/setup", {"password": "ui-pass-1"})["token"]
        post(base, "/api/v1/client/auth/login", {"secret": "bad-secret"})
        post(base, "/admin/api/bind", {"uid": "2088000000000001", "label": "主力机"}, {"X-Admin-Token": tok})
        post(base, "/admin/api/bind", {"uid": "2088000000000002", "label": "备用机"}, {"X-Admin-Token": tok})

        cport = free_port()
        chrome = subprocess.Popen(["chromium", "--headless=new", "--no-sandbox", "--disable-gpu",
                                   f"--remote-debugging-port={cport}", f"--user-data-dir={tmp}/chrome",
                                   "--no-first-run", "about:blank"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws_url = None
        for _ in range(60):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{cport}/json/list", timeout=1) as r:
                    pages = [t for t in json.loads(r.read()) if t.get("type") == "page"]
                if pages:
                    ws_url = pages[0]["webSocketDebuggerUrl"]; break
            except Exception:
                pass
            time.sleep(0.2)
        assert ws_url, "拿不到 CDP 页面"
        cdp = CDP(ws_url)
        cdp.call("Page.enable")
        cdp.call("Page.navigate", {"url": f"{base}/admin?token={tok}"})
        check("页面加载出概览", cdp.wait("document.body.innerText.includes('概览')", 10))

        print("\n[UI 1] 概览渲染")
        check("显示已授权，UID 默认打码",
              cdp.js("document.body.innerText.includes('已授权') && document.body.innerText.includes('••••') && !document.body.innerText.includes('2088000000000001')"))
        check("没有底栏 Tab，只有右上设置入口",
              cdp.js("!document.querySelector('.tabbar') && !!document.querySelector('.nav-btn')"))

        print("\n[UI 1b] 日志筛选与失败原因")
        cdp.js("document.querySelector('[data-act=log-filter][data-filter=fail]').click()")
        check("切到失败后能看到状态码与原因",
              cdp.wait("document.querySelector('.log-code') && document.body.innerText.includes('Secret 无效')", 6))
        cdp.js("document.querySelector('[data-act=log-filter][data-filter=all]').click()")
        check("切回全部", cdp.js("document.querySelector('[data-filter=all]').getAttribute('aria-pressed') === 'true'"))

        print("\n[UI 2] 添加 UID 弹层")
        cdp.js("document.querySelector('[data-act=bind]').click()")
        check("弹层打开", cdp.wait("!!document.querySelector('.sheet-overlay[data-open=\"1\"]')"))
        cdp.js("document.querySelector('#sheetUid').value='123'")
        cdp.js("document.querySelector('[data-sheet=ok]').click()")
        check("非法 UID 就地报错", cdp.wait("document.querySelector('#sheetErr').textContent.includes('15')"))
        cdp.js("document.querySelector('#sheetUid').value='/bind 2088000000000003'; document.querySelector('#sheetLabel').value='测试机'")
        cdp.js("document.querySelector('[data-sheet=ok]').click()")
        check("合法 UID 添加后以打码形式出现", cdp.wait("document.body.innerText.includes('••••') && !document.querySelector('.sheet-overlay')", 8))
        cdp.js("document.querySelectorAll('[data-act=reveal-uid]')[0].click()")
        check("点一下可显示完整 UID", cdp.wait("document.body.innerText.includes('2088000000000001')", 5))

        print("\n[UI 2b] 修改设备备注")
        cdp.js("document.querySelector('.uid-label').click()")
        check("备注弹层打开", cdp.wait("!!document.querySelector('#labelInput')", 5))
        cdp.js("document.querySelector('#labelInput').value='改过的备注'")
        cdp.js("document.querySelector('[data-sheet=ok]').click()")
        check("备注保存后立刻显示", cdp.wait("document.body.innerText.includes('改过的备注') && !document.querySelector('.sheet-overlay')", 8))

        print("\n[UI 2c] 返回键关闭弹层")
        cdp.js("document.querySelector('[data-act=bind]').click()")
        check("弹层打开", cdp.wait("!!document.querySelector('.sheet-overlay')", 5))
        cdp.js("history.back()")
        check("返回键只关弹层、不离开页面", cdp.wait("!document.querySelector('.sheet-overlay') && location.pathname === '/admin'", 6))

        print("\n[UI 2d] 回车提交与密码可见")
        cdp.js("document.querySelector('[data-act=bind]').click()")
        cdp.wait("!!document.querySelector('#sheetUid')", 5)
        cdp.js("document.querySelector('#sheetUid').value='2088000000000004'")
        cdp.js("document.querySelector('#sheetUid').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}))")
        check("回车直接提交", cdp.wait("!document.querySelector('.sheet-overlay') && document.body.innerText.includes('0004')", 8))

        print("\n[UI 3] 新增 Secret")
        cdp.js("document.querySelector('[data-act=secret]').click()")
        check("Secret 弹层打开", cdp.wait("!!document.querySelector('.sheet-overlay')"))
        cdp.js("document.querySelector('[data-sheet=ok]').click()")
        check("生成后出现一次性提示", cdp.wait("document.body.innerText.includes('新 Secret')", 8))

        print("\n[UI 3b] 删除 Secret 需二次确认")
        cdp.js("document.querySelector('.secret-del').click()")
        check("确认弹层提示影响所有设备", cdp.wait("document.body.innerText.includes('会同时删除该 Secret 下已绑定的')", 5))
        cdp.js("document.querySelector('[data-sheet=cancel]').click()")
        check("取消后 Secret 仍在", cdp.js("document.querySelectorAll('.secret-del').length > 0"))

        print("\n[UI 4] 设置页导航与开关")
        cdp.js("document.querySelector('.nav-btn').click()")
        check("进入设置页", cdp.wait("document.body.innerText.includes('修改后台口令')", 6))
        check("设置页有导出/清理/重启",
              cdp.js("['export','cleanup','restart'].every(a=>!!document.querySelector('[data-act='+a+']'))"))
        cdp.js("document.querySelector('[data-act=cleanup]').click()")
        check("清理前先确认", cdp.wait("!!document.querySelector('.sheet-overlay')", 5))
        cdp.js("document.querySelector('[data-sheet=cancel]').click()")
        st1 = cdp.js("document.querySelector('.switch').getAttribute('aria-checked')")
        cdp.js("document.querySelector('.switch').click()")
        check("开关状态翻转", cdp.wait(f"document.querySelector('.switch').getAttribute('aria-checked') !== '{st1}'"))
        cdp.js("document.querySelector('.nav-btn').click()")
        check("返回概览", cdp.wait("document.body.innerText.includes('概览') && !!document.querySelector('[data-act=bind]')", 6))

        print("\n[UI 5] 退出登录")
        cdp.js("document.querySelector('.nav-btn').click()")
        cdp.wait("document.body.innerText.includes('修改后台口令')", 6)
        cdp.js("document.querySelector('[data-act=logout]').click()")
        check("退出确认弹层", cdp.wait("!!document.querySelector('.sheet-overlay')"))
        cdp.js("document.querySelector('[data-sheet=ok]').click()")
        check("回到口令登录页", cdp.wait("document.body.innerText.includes('输入口令')", 6))
        cdp.js("document.querySelector('.pw-toggle').click()")
        check("口令可切换明文", cdp.js("document.querySelector('#adminPw').type === 'text'"))
    finally:
        if chrome: chrome.terminate()
        srv.terminate()
        try: srv.wait(timeout=5)
        except Exception: srv.kill()
    print("\n" + ("全部通过：%d 项" % len(PASS) if not FAIL else "失败 %d 项：%s" % (len(FAIL), FAIL)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
