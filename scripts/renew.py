#!/usr/bin/env python3
"""
Enzonic 免费机器人自动续期

流程：
  1. 用 Cookie 登录 -> 打开机器人页面 -> 截图（便于查看弹窗/广告）
  2. 读取 "在线至 MM月DD日 HH:MM"，与当前时间比较
       剩余 > RENEW_THRESHOLD_DAYS(默认 4 天)  -> 不处理
       剩余 <= 阈值                          -> 点击「让我的机器人保持在线」，检查「已续费」
  3. 发送 Telegram 通知（纯文字，不带截图）
  4. 导出最新 Cookie 到 COOKIE_OUT 文件，供工作流回写到 Secret
"""
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from playwright.sync_api import TimeoutError as PWTimeout
from playwright.sync_api import sync_playwright

URL = os.environ.get("ENZONIC_URL") or "https://beta.panel.enzonic.com/s/dd28a493/bot"
COOKIE_RAW = os.environ.get("ENZONIC_COOKIE", "")
COOKIE_OUT = os.environ.get("COOKIE_OUT", "/tmp/enzonic_cookies.json")
SHOT_DIR = os.environ.get("SHOT_DIR", "screenshots")
PROXY = os.environ.get("PROXY_SERVER", "").strip()          # 例如 socks5://127.0.0.1:1080
TZ = ZoneInfo(os.environ.get("TZ_NAME", "Asia/Shanghai"))
THRESHOLD = timedelta(days=float(os.environ.get("RENEW_THRESHOLD_DAYS", "4")))
TG_TOKEN = os.environ.get("TG_BOT_TOKEN", "")
TG_CHAT = os.environ.get("TG_CHAT_ID", "")
RUN_URL = os.environ.get("RUN_URL", "")

BTN_RE = re.compile(r"让我的机器人保持在线|Keep\s+my\s+bot\s+online", re.I)
RENEWED_RE = re.compile(r"已续费|Renewed", re.I)
MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}

os.makedirs(SHOT_DIR, exist_ok=True)


# ----------------------------------------------------------------- utils
def log(msg):
    print(f"[{datetime.now(TZ):%H:%M:%S}] {msg}", flush=True)


def now():
    return datetime.now(TZ)


def fmt_td(td: timedelta) -> str:
    secs = int(td.total_seconds())
    sign = "-" if secs < 0 else ""
    secs = abs(secs)
    d, r = divmod(secs, 86400)
    h, r = divmod(r, 3600)
    m = r // 60
    return f"{sign}{d}天{h}小时{m}分"


def send_tg(text: str):
    if not (TG_TOKEN and TG_CHAT):
        log("未配置 TG_BOT_TOKEN / TG_CHAT_ID，跳过通知")
        return
    data = urllib.parse.urlencode({
        "chat_id": TG_CHAT, "text": text, "disable_web_page_preview": "true",
    }).encode()
    try:
        urllib.request.urlopen(
            f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage", data=data, timeout=20).read()
        log("TG 通知已发送")
    except Exception as e:
        log(f"TG 通知发送失败: {e}")


def parse_cookies(raw: str):
    """支持两种格式：Playwright/浏览器导出的 JSON 数组，或请求头里的 'a=b; c=d' 字符串。"""
    raw = raw.strip()
    if not raw:
        raise RuntimeError("ENZONIC_COOKIE 为空")
    if raw.startswith("["):
        items = json.loads(raw)
        cookies = []
        for c in items:
            ck = {"name": c["name"], "value": c["value"],
                  "domain": c.get("domain") or ".enzonic.com", "path": c.get("path") or "/",
                  "secure": bool(c.get("secure", True)), "httpOnly": bool(c.get("httpOnly", False))}
            exp = c.get("expires", c.get("expirationDate"))
            if exp and float(exp) > 0:
                ck["expires"] = float(exp)
            ss = str(c.get("sameSite", "Lax")).capitalize()
            ck["sameSite"] = ss if ss in ("Strict", "Lax", "None") else "Lax"
            cookies.append(ck)
        return cookies
    if raw.lower().startswith("cookie:"):
        raw = raw[7:]
    cookies = []
    for part in raw.split(";"):
        if "=" not in part:
            continue
        k, v = part.strip().split("=", 1)
        if not k:
            continue
        # 设到 .enzonic.com，使 beta.panel.enzonic.com 与 clerk.enzonic.com 都能带上
        cookies.append({"name": k, "value": v.strip(), "domain": ".enzonic.com", "path": "/",
                        "secure": True, "sameSite": "Lax"})
    return cookies


def parse_expiry(text: str):
    """从页面文字中解析 “在线至 12月21日 19:20” / “Online until Dec 21, 19:20”。"""
    cur = now()
    m = (re.search(r"在线至\s*(\d{1,2})\s*月\s*(\d{1,2})\s*日[^\d]{0,8}(\d{1,2}):(\d{2})", text)
         or re.search(r"(\d{1,2})\s*月\s*(\d{1,2})\s*日[^\d]{0,8}(\d{1,2}):(\d{2})", text))
    if m:
        mon, day, hh, mm = map(int, m.groups())
    else:
        m = re.search(r"until\s+([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s*(?:at\s*)?(\d{1,2}):(\d{2})\s*([AP]M)?",
                      text, re.I)
        if not m:
            return None
        mon = MONTHS.get(m.group(1)[:3].lower())
        if not mon:
            return None
        day, hh, mm = int(m.group(2)), int(m.group(3)), int(m.group(4))
        ap = (m.group(5) or "").upper()
        if ap == "PM" and hh < 12:
            hh += 12
        if ap == "AM" and hh == 12:
            hh = 0
    dt = datetime(cur.year, mon, day, hh, mm, tzinfo=TZ)
    # 跨年处理（例如现在 12 月，到期 1 月）
    if dt < cur - timedelta(days=180):
        dt = dt.replace(year=cur.year + 1)
    elif dt > cur + timedelta(days=180):
        dt = dt.replace(year=cur.year - 1)
    return dt


def dismiss_popups(page):
    """尽量关闭弹窗/广告，不影响主流程。"""
    selectors = [
        "button[aria-label*='close' i]", "button[aria-label*='关闭']", "[data-dismiss]",
        "button:has-text('关闭')", "button:has-text('我知道了')", "button:has-text('知道了')",
        "button:has-text('Close')", "button:has-text('Got it')", "button:has-text('Dismiss')",
        "button:has-text('No thanks')", "button:has-text('×')", "[class*='close' i]:visible",
    ]
    for sel in selectors:
        try:
            for el in page.locator(sel).all()[:3]:
                if el.is_visible():
                    el.click(timeout=1500)
                    log(f"关闭弹窗: {sel}")
                    page.wait_for_timeout(500)
        except Exception:
            pass
    try:
        page.keyboard.press("Escape")
    except Exception:
        pass


def shot(page, name):
    path = os.path.join(SHOT_DIR, name)
    try:
        page.screenshot(path=path, full_page=True)
        log(f"截图: {path}")
    except Exception as e:
        log(f"截图失败 {name}: {e}")


def save_cookies(context):
    cookies = [c for c in context.cookies() if "enzonic" in c.get("domain", "")]
    if not cookies:
        log("没有拿到 Cookie，跳过保存")
        return
    with open(COOKIE_OUT, "w") as f:
        json.dump(cookies, f, separators=(",", ":"))
    log(f"已导出最新 Cookie {len(cookies)} 条 -> {COOKIE_OUT}")


# ------------------------------------------------------------------ main
def run():
    result = {"status": "error", "detail": "", "expiry": None, "remain": None, "new_expiry": None}
    cookies = parse_cookies(COOKIE_RAW)

    with sync_playwright() as p:
        launch = {"headless": True, "args": ["--no-sandbox", "--disable-blink-features=AutomationControlled"]}
        if PROXY:
            launch["proxy"] = {"server": PROXY}
            log(f"浏览器使用代理: {PROXY}")
        browser = p.chromium.launch(**launch)
        context = browser.new_context(
            locale="zh-CN", timezone_id=str(TZ), viewport={"width": 1440, "height": 900},
            user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
        )
        context.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined})")
        context.add_cookies(cookies)
        page = context.new_page()

        try:
            log(f"打开 {URL}")
            page.goto(URL, wait_until="domcontentloaded", timeout=90_000)
            try:
                page.wait_for_load_state("networkidle", timeout=30_000)
            except PWTimeout:
                pass

            # 等待机器人卡片出现（Clerk 会先刷新 session）
            btn = page.get_by_role("button", name=BTN_RE)
            try:
                page.get_by_text(BTN_RE).first.wait_for(timeout=45_000)
            except PWTimeout:
                pass
            page.wait_for_timeout(2000)
            shot(page, "01_loaded.png")  # 原始画面（含弹窗/广告）

            if re.search(r"sign-in|login|signin", page.url, re.I) or page.get_by_text(BTN_RE).count() == 0:
                result["status"] = "login_failed"
                result["detail"] = f"Cookie 可能已失效，当前页面: {page.url}"
                return result

            log("登录成功")
            dismiss_popups(page)
            page.wait_for_timeout(800)
            shot(page, "02_page.png")

            text = page.inner_text("body")
            expiry = parse_expiry(text)
            if not expiry:
                result["detail"] = "未能在页面上找到“在线至”时间"
                return result
            remain = expiry - now()
            result["expiry"], result["remain"] = expiry, remain
            log(f"在线至 {expiry:%Y-%m-%d %H:%M}，剩余 {fmt_td(remain)}")

            if remain > THRESHOLD:
                result["status"] = "skip"
                result["detail"] = f"剩余时间大于 {THRESHOLD.days} 天，无需续期"
                return result

            log("剩余不足阈值，开始续期")
            target = btn.first if btn.count() else page.get_by_text(BTN_RE).first
            if target.is_disabled():
                result["status"] = "not_ready"
                result["detail"] = "续期按钮暂不可点（签到未开放）"
                return result
            target.click(timeout=15_000)
            page.wait_for_timeout(3000)
            try:
                page.wait_for_load_state("networkidle", timeout=15_000)
            except PWTimeout:
                pass
            shot(page, "03_after_click.png")

            text2 = page.inner_text("body")
            new_expiry = parse_expiry(text2)
            result["new_expiry"] = new_expiry
            if RENEWED_RE.search(text2) or (new_expiry and new_expiry > expiry):
                result["status"] = "renewed"
                result["detail"] = "已续费，机器人可再活跃 7 天"
            else:
                result["status"] = "renew_failed"
                result["detail"] = "点击后未检测到“已续费”"
            return result
        except Exception as e:
            result["detail"] = f"{type(e).__name__}: {e}"
            shot(page, "99_error.png")
            return result
        finally:
            if result["status"] not in ("login_failed",):
                save_cookies(context)
            browser.close()


def main():
    try:
        r = run()
    except Exception as e:
        r = {"status": "error", "detail": f"{type(e).__name__}: {e}", "expiry": None,
             "remain": None, "new_expiry": None}

    icons = {"skip": "✅", "renewed": "🎉", "not_ready": "⏳", "login_failed": "❌",
             "renew_failed": "❌", "error": "❌"}
    titles = {"skip": "无需续期", "renewed": "续期成功", "not_ready": "暂不可续期",
              "login_failed": "登录失败", "renew_failed": "续期失败", "error": "运行出错"}
    lines = [f"{icons.get(r['status'], 'ℹ️')} Enzonic 机器人 · {titles.get(r['status'], r['status'])}",
             f"当前时间：{now():%Y-%m-%d %H:%M}"]
    if r["expiry"]:
        lines.append(f"在线至：{r['expiry']:%Y-%m-%d %H:%M}（剩余 {fmt_td(r['remain'])}）")
    if r["new_expiry"] and r["status"] == "renewed":
        lines.append(f"续期后在线至：{r['new_expiry']:%Y-%m-%d %H:%M}（剩余 {fmt_td(r['new_expiry'] - now())}）")
    lines.append(f"说明：{r['detail']}")
    lines.append(f"代理：{'已启用' if PROXY else '未使用'}")
    if RUN_URL:
        lines.append(f"运行记录：{RUN_URL}")
    msg = "\n".join(lines)
    print(msg)
    send_tg(msg)

    sys.exit(0 if r["status"] in ("skip", "renewed", "not_ready") else 1)


if __name__ == "__main__":
    main()
