#!/usr/bin/env python3
"""
解析 VLESS 节点链接 (NODE_LINK)，生成本地代理配置。

- 同时生成 sing-box 配置 (sing-box.json) 和 Xray 配置 (xray.json，含
  wsSettings / tcpSettings / grpcSettings / httpSettings 等)。
- 默认使用 sing-box；遇到 sing-box 不支持的传输（tcp+http 伪装头、xhttp/splithttp、kcp）
  时自动改用 Xray。
- 选择结果写入 GITHUB_OUTPUT: core=sing-box|xray

本地监听: socks5://127.0.0.1:<SOCKS_PORT>（默认 1080）
"""
import base64
import json
import os
import sys
from urllib.parse import parse_qs, unquote, urlsplit

OUT_DIR = os.environ.get("PROXY_DIR", "/tmp/proxy")
SOCKS_PORT = int(os.environ.get("SOCKS_PORT", "1080"))


def b64decode_loose(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def pick_vless_link(raw: str) -> str:
    raw = raw.strip()
    if "vless://" not in raw:
        # 可能是 base64 订阅内容
        try:
            raw = b64decode_loose(raw)
        except Exception:
            pass
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("vless://"):
            return line
    raise SystemExit("NODE_LINK 中没有找到 vless:// 链接")


def q(params, key, default=""):
    v = params.get(key)
    return unquote(v[0]).strip() if v else default


def parse_vless(link: str) -> dict:
    u = urlsplit(link)
    params = parse_qs(u.query, keep_blank_values=True)
    net = (q(params, "type", "tcp") or "tcp").lower()
    if net == "h2":
        net = "http"
    if net == "splithttp":
        net = "xhttp"
    security = (q(params, "security", "none") or "none").lower()
    if security == "xtls":
        security = "tls"
    node = {
        "uuid": unquote(u.username or ""),
        "server": u.hostname,
        "port": u.port or 443,
        "name": unquote(u.fragment or ""),
        "net": net,
        "security": security,
        "flow": q(params, "flow"),
        "sni": q(params, "sni") or q(params, "peer"),
        "fp": q(params, "fp"),
        "alpn": [a for a in q(params, "alpn").split(",") if a],
        "insecure": q(params, "allowInsecure") in ("1", "true") or q(params, "insecure") in ("1", "true"),
        "pbk": q(params, "pbk"),
        "sid": q(params, "sid"),
        "spx": q(params, "spx"),
        "host": q(params, "host"),
        "path": q(params, "path"),
        "service_name": q(params, "serviceName") or q(params, "servicename"),
        "authority": q(params, "authority"),
        "mode": q(params, "mode"),
        "header_type": (q(params, "headerType", "none") or "none").lower(),
        "seed": q(params, "seed"),
    }
    if not node["uuid"] or not node["server"]:
        raise SystemExit("VLESS 链接格式错误：缺少 uuid 或 server")
    # ws 路径里的 ?ed=2048 早期数据
    node["ed"] = 0
    if node["net"] == "ws" and "?ed=" in node["path"]:
        p, _, ed = node["path"].partition("?ed=")
        node["path"] = p or "/"
        try:
            node["ed"] = int(ed.split("&")[0])
        except ValueError:
            pass
    return node


# ----------------------------- sing-box -----------------------------
def singbox_supported(n: dict) -> bool:
    if n["net"] in ("xhttp", "kcp", "quic"):
        return False
    if n["net"] == "tcp" and n["header_type"] == "http":
        return False
    return True


def build_singbox(n: dict) -> dict:
    ob = {
        "type": "vless",
        "tag": "proxy",
        "server": n["server"],
        "server_port": n["port"],
        "uuid": n["uuid"],
        "packet_encoding": "xudp",
    }
    if n["flow"]:
        ob["flow"] = n["flow"]

    if n["security"] in ("tls", "reality"):
        tls = {"enabled": True, "server_name": n["sni"] or n["host"] or n["server"]}
        if n["insecure"]:
            tls["insecure"] = True
        if n["alpn"]:
            tls["alpn"] = n["alpn"]
        fp = n["fp"] or ("chrome" if n["security"] == "reality" else "")
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if n["security"] == "reality":
            tls["reality"] = {"enabled": True, "public_key": n["pbk"], "short_id": n["sid"]}
        ob["tls"] = tls

    net = n["net"]
    if net == "ws":
        t = {"type": "ws", "path": n["path"] or "/"}
        if n["host"]:
            t["headers"] = {"Host": n["host"]}
        if n["ed"]:
            t["max_early_data"] = n["ed"]
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        ob["transport"] = t
    elif net == "grpc":
        ob["transport"] = {"type": "grpc", "service_name": n["service_name"]}
    elif net == "http":
        t = {"type": "http", "path": n["path"] or "/"}
        if n["host"]:
            t["host"] = [h for h in n["host"].split(",") if h]
        ob["transport"] = t
    elif net == "httpupgrade":
        t = {"type": "httpupgrade", "path": n["path"] or "/"}
        if n["host"]:
            t["host"] = n["host"]
        ob["transport"] = t
    # tcp(none) 不需要 transport

    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": SOCKS_PORT,
        }],
        "outbounds": [ob],
    }


# ------------------------------- Xray -------------------------------
def build_xray(n: dict) -> dict:
    user = {"id": n["uuid"], "encryption": "none"}
    if n["flow"]:
        user["flow"] = n["flow"]
    stream = {"network": n["net"], "security": n["security"]}

    if n["security"] == "tls":
        tls = {"serverName": n["sni"] or n["host"] or n["server"]}
        if n["insecure"]:
            tls["allowInsecure"] = True
        if n["alpn"]:
            tls["alpn"] = n["alpn"]
        if n["fp"]:
            tls["fingerprint"] = n["fp"]
        stream["tlsSettings"] = tls
    elif n["security"] == "reality":
        stream["realitySettings"] = {
            "serverName": n["sni"] or n["server"],
            "fingerprint": n["fp"] or "chrome",
            "publicKey": n["pbk"],
            "shortId": n["sid"],
            "spiderX": n["spx"] or "/",
        }

    net = n["net"]
    hosts = [h for h in n["host"].split(",") if h]
    if net == "tcp":
        if n["header_type"] == "http":
            stream["tcpSettings"] = {"header": {
                "type": "http",
                "request": {
                    "path": [p for p in (n["path"] or "/").split(",") if p],
                    "headers": {"Host": hosts} if hosts else {},
                },
            }}
        else:
            stream["tcpSettings"] = {"header": {"type": "none"}}
    elif net == "ws":
        ws = {"path": n["path"] or "/"}
        if n["ed"]:
            ws["path"] = f'{ws["path"]}?ed={n["ed"]}'
        if n["host"]:
            ws["host"] = n["host"]
        stream["wsSettings"] = ws
    elif net == "grpc":
        g = {"serviceName": n["service_name"], "multiMode": n["mode"] == "multi"}
        if n["authority"]:
            g["authority"] = n["authority"]
        stream["grpcSettings"] = g
    elif net == "http":
        stream["httpSettings"] = {"path": n["path"] or "/", **({"host": hosts} if hosts else {})}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": n["path"] or "/", **({"host": n["host"]} if n["host"] else {})}
    elif net == "xhttp":
        x = {"path": n["path"] or "/", "mode": n["mode"] or "auto"}
        if n["host"]:
            x["host"] = n["host"]
        stream["xhttpSettings"] = x
    elif net == "kcp":
        k = {"header": {"type": n["header_type"]}}
        if n["seed"]:
            k["seed"] = n["seed"]
        stream["kcpSettings"] = k

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": SOCKS_PORT,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }],
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": n["server"], "port": n["port"], "users": [user]}]},
            "streamSettings": stream,
        }],
    }


def main():
    raw = os.environ.get("NODE_LINK", "")
    if not raw.strip():
        raise SystemExit("NODE_LINK 为空")
    node = parse_vless(pick_vless_link(raw))
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "sing-box.json"), "w") as f:
        json.dump(build_singbox(node), f, indent=2)
    with open(os.path.join(OUT_DIR, "xray.json"), "w") as f:
        json.dump(build_xray(node), f, indent=2)

    core = os.environ.get("PROXY_CORE", "auto").lower()
    if core not in ("sing-box", "xray"):
        core = "sing-box" if singbox_supported(node) else "xray"

    print(f"节点: {node['name'] or '(未命名)'}  传输: {node['net']}  安全: {node['security']}  使用内核: {core}")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as f:
            f.write(f"core={core}\n")


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        print(f"::error::{e}", file=sys.stderr)
        sys.exit(1)
