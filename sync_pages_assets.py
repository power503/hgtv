#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把网页版静态站（hongguo-desktop-client.pages.dev）的 4 个文件镜像到本仓库。

给 GitHub Actions 定时跑：runner 在国外，到 pages.dev 是正常速度；本机（联通）
实测只有 ~300 B/s，30 KB 的入口页要一分多钟 —— 所以不在本地拉，交给 Actions。

## 取的 4 个文件

    1. /app/                            入口页，只为了从中找出 boot-<hex>.js 的文件名
    2. /app/boot-<hex>.js               配置源：app_id / service_id / keys / encryptionKeys
                                        / builtinAlgorithm / sources
    3. /app/algorithm-builtin-<hash>.json   算法脚本 + config 参数 + 自检向量
    4. domains/<id>.txt                 后端寻址清单（boot.js 的 sources 指向的那几份，加密的，原样搬）

产出目录（默认就是仓库根，配 GitHub Pages 用 branch 根最省事）：

    app/index.html
    app/boot-<hex>.js
    app/algorithm-builtin-<hash>.json
    domains/<id>.txt
    manifest.json          这次同步的事实记录（给人看的，也方便对齐 sha256）

## 两个要点

**文件名是内容哈希**，上游一发版就换名。脚本每次都重新解析，旧哈希文件会被删掉
（只留当前这一份），所以仓库里不会越堆越多。

**boot.js 本身没有签名**，只有它自己声明的 sha256。加了 `--mirror-base` 会把它
`sources` 数组里的域名改写成镜像地址，让 App 取 domains 时也不用再碰原站。
算法制品一个字节都不改 —— 它的 sha256 在 boot.js 里写着，改了就对不上。

## 用法

    python3 sync_pages_assets.py                       # 产出到仓库根，不改写 sources
    # 推荐：反代 + raw（不需要开 Pages，国内也能取）
    python3 sync_pages_assets.py --mirror-base \\
        "https://v4.gh-proxy.org/https://raw.githubusercontent.com/owner/repo/main"
    python3 sync_pages_assets.py --mirror-base auto --dry-run   # auto = https://<owner>.github.io/<repo>

`auto` 从环境变量 `GITHUB_REPOSITORY`（Actions 自带，形如 `owner/repo`）推出来，
但那要求仓库**开了 GitHub Pages**；没开 Pages 就老老实实给反代前缀。
"""

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://hongguo-desktop-client.pages.dev/app/"
TIMEOUT = 30
RETRIES = 4
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36"

# 单个文件的总预算（秒）。国外 runner 几百毫秒就完事；本机联通直连实测只有 ~580 B/s，
# 165 KB 的 boot.js 要五分多钟 —— 所以超时必须按"总时长"算，不能按"一次 read 超时"算，
# 否则分块读的每一块都够快、整体却永远读不完。用 --budget 可以再放宽。
BUDGET = 900
CHUNK = 8192

# Cloudflare 优选 IP。本机（联通）直连 pages.dev 实测极不稳定：同一分钟内既可能 1 秒回来，
# 也可能 30 秒连一个字节都读不到（`TimeoutError: read operation timed out`）。
# 固定到下面这几个节点后稳定在 1 秒级 —— 电视上 App 用的就是同一批地址。
# 只在 `--pin-ip` 时使用，且用完仍会回退直连；Actions 的 runner 直连本来就是好的，不受影响。
CF_IPS = ["162.159.140.85", "162.159.136.85", "162.159.137.85", "104.21.0.1", "172.64.81.1"]

# 只有这两个域名认优选 IP：它们背后是同一个 CF 边缘，换 IP 仍是同一份内容。
# github.io / raw.githubusercontent.com 换 IP 就是别的主机了，不能这么干。
PIN_HOSTS = ("hongguo-desktop-client.pages.dev", "hongguo-client-bootstrap.pages.dev")


class _PinConnection(http.client.HTTPSConnection):
    """把域名固定解析到某个 IP，但 SNI 与 Host 仍是真实域名 —— 证书照常校验，不是绕过。"""

    def __init__(self, host, ip, timeout, ctx):
        super().__init__(host, 443, timeout=timeout, context=ctx)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def get_via_ip(url, limit, budget, ip):
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = _PinConnection(parts.hostname, ip, TIMEOUT, ssl.create_default_context())
    try:
        conn.request("GET", path, headers={
            "Host": parts.netloc,
            "User-Agent": UA,
            "Accept": "application/octet-stream",
            "Cache-Control": "no-cache",
        })
        resp = conn.getresponse()
        if resp.status != 200:
            raise IOError("HTTP %d" % resp.status)
        started = time.time()
        out = bytearray()
        while True:
            if time.time() - started > budget:
                raise IOError("超过总预算 %d 秒（已收 %d B）" % (budget, len(out)))
            chunk = resp.read(CHUNK)
            if not chunk:
                break
            out += chunk
            if len(out) > limit:
                raise IOError("正文超过上限 %d" % limit)
        if not out:
            raise IOError("空正文")
        return bytes(out)
    finally:
        try:
            conn.close()
        except Exception:
            pass

# 上游换域名时只改这里
SITE_HOST = "https://hongguo-desktop-client.pages.dev"

# 单文件上限，防代理返回一坨 HTML 把磁盘塞满
MAX_ENTRY = 256 * 1024
MAX_BOOT = 512 * 1024
MAX_ARTIFACT = 512 * 1024
MAX_DOMAINS = 16 * 1024


def log(msg):
    print("[sync] %s" % msg, flush=True)


def http_get(url, limit, budget=None, pin=False):
    """
    取一次，不跟随重定向（跟随了容易把代理的错误页当正文存下来）。

    读法是**分块 + 总预算**：`urlopen(timeout=…)` 只管单次 socket 操作，
    而"30 秒内读完整个文件"对慢速链路是不可能完成的任务（580 B/s 下 165 KB 要 5 分钟）。
    分块后每块 8 KB 只要 30 秒内到达即可，总时长由 [BUDGET] 单独卡住。
    """
    budget = budget or BUDGET
    if pin:
        host = urllib.parse.urlsplit(url).hostname or ""
        if host in PIN_HOSTS:
            for ip in CF_IPS:
                started = time.time()
                try:
                    data = get_via_ip(url, limit, budget, ip)
                    log("  %s 经优选 IP %s 取到 %d B（%.1fs）"
                        % (host, ip, len(data), time.time() - started))
                    return data
                except Exception as e:
                    log("  优选 IP %s 失败（%.1fs %s: %s）"
                        % (ip, time.time() - started, e.__class__.__name__, e))
            log("  优选 IP 全不通，改走直连")
    last = None
    for attempt in range(1, RETRIES + 1):
        started = time.time()
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": UA,
                "Accept": "application/octet-stream",
                "Cache-Control": "no-cache",
            })
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                if resp.status != 200:
                    raise IOError("HTTP %d" % resp.status)
                out = bytearray()
                while True:
                    if time.time() - started > budget:
                        raise IOError("超过总预算 %d 秒（已收 %d B）" % (budget, len(out)))
                    chunk = resp.read(CHUNK)
                    if not chunk:
                        break
                    out += chunk
                    if len(out) > limit:
                        raise IOError("正文超过上限 %d" % limit)
                if not out:
                    raise IOError("空正文")
                return bytes(out)
        except urllib.error.HTTPError as e:
            last = "HTTP %d" % e.code
        except Exception as e:  # 超时 / 连接重置 / 证书
            last = "%s: %s" % (e.__class__.__name__, e)
        if attempt < RETRIES:
            wait = 2 * attempt
            log("  %s 第 %d 次失败（%s），%d 秒后重试" % (url, attempt, last, wait))
            time.sleep(wait)
    raise IOError("取不到 %s（%s）" % (url, last))


def pick(pattern, text, group=1):
    m = re.search(pattern, text)
    return m.group(group) if m else None


def parse_sources(block):
    """`[{id:"…",tier:1,url:"…"}]` —— 和 App 的 WebChannel.parseSources 同一套形状匹配。"""
    out = []
    for piece in re.findall(r"\{[^{}]*\}", block):
        sid = pick(r'\bid\s*:\s*"([^"]+)"', piece)
        url = pick(r'\burl\s*:\s*"([^"]+)"', piece)
        tier = pick(r'\btier\s*:\s*(\d+)', piece)
        if not sid or not url:
            continue
        out.append({"id": sid, "tier": int(tier or 0), "url": url, "raw": piece})
    out.sort(key=lambda s: s["tier"])
    return out


def rewrite_sources(boot_text, sources, mirror_base):
    """
    把 sources 里的 url 换成镜像地址，让 App 取 domains 时也不用碰原站。

    只做**逐对象内的 url 字符串替换**，不重建整个数组 —— 压缩后的 JS 少一个逗号就废了。
    """
    block = pick(r"\bsources\s*:\s*\[(.*?)\]\s*\}", boot_text, 1)
    if block is None:
        log("  boot.js 里没找到 sources，跳过改写")
        return boot_text, 0
    new_block = block
    changed = 0
    for s in sources:
        new_url = "%s/domains/%s.txt" % (mirror_base.rstrip("/"), s["id"])
        old_piece = s["raw"]
        if ('url:"%s"' % s["url"]) in old_piece:
            new_piece = old_piece.replace('url:"%s"' % s["url"], 'url:"%s"' % new_url, 1)
        else:
            continue
        if old_piece in new_block:
            new_block = new_block.replace(old_piece, new_piece, 1)
            changed += 1
    if not changed:
        return boot_text, 0
    old_whole = "sources:[%s]" % block
    new_whole = "sources:[%s]" % new_block
    if old_whole not in boot_text:
        # sources 前后可能有空格，退一步只换 block 本体（同名片段在上游是唯一的）
        return boot_text.replace(block, new_block, 1), changed
    return boot_text.replace(old_whole, new_whole, 1), changed


def write(path, data):
    """内容一样就不写，让 git diff 保持干净（Actions 里据此判断有没有变化）。"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if os.path.isfile(path):
        with open(path, "rb") as f:
            if f.read() == data:
                return False
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return True


def prune_app(app_dir, keep):
    """删掉上一个版本留下的哈希文件，只留当前这一份。"""
    removed = []
    if not os.path.isdir(app_dir):
        return removed
    for name in os.listdir(app_dir):
        if name in keep:
            continue
        if name.startswith("boot-") or name.startswith("algorithm-builtin-"):
            os.remove(os.path.join(app_dir, name))
            removed.append(name)
    return removed


def main():
    ap = argparse.ArgumentParser(description="镜像网页版静态站的取流素材")
    ap.add_argument("--out", default=".", help="产出目录（默认仓库根）")
    ap.add_argument("--mirror-base", default="",
                    help="镜像对外地址，或写 auto 从 GITHUB_REPOSITORY 推导；给了就改写 sources")
    ap.add_argument("--base", default=BASE, help="上游入口地址（默认 %s）" % BASE)
    ap.add_argument("--budget", type=int, default=BUDGET,
                    help="单个文件的总下载预算（秒，默认 %d）；慢速链路调大" % BUDGET)
    ap.add_argument("--dry-run", action="store_true", help="只打印，不落盘")
    ap.add_argument("--pin-ip", action="store_true",
                    help="pages.dev 优先走 CF 优选 IP（本机直连不稳时用；Actions 不用加）")
    ap.add_argument("--resume", action="store_true",
                    help="复用上一轮已经落盘的文件（本地慢链路断点续传用；Actions 别加，"
                         "否则入口页一直是旧的、永远发现不了上游发版）")
    args = ap.parse_args()

    mirror = args.mirror_base.strip()
    if mirror.lower() == "auto":
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        if "/" not in repo:
            log("没有 GITHUB_REPOSITORY，无法推导镜像地址；这次不改写 sources")
            mirror = ""
        else:
            owner, name = repo.split("/", 1)
            mirror = "https://%s.github.io/%s" % (owner.lower(), name)
    log("产出目录 %s，镜像地址 %s" % (os.path.abspath(args.out), mirror or "（不改写）"))

    # 落盘路径提前算好：慢链路上必须**边取边存**。本机实测 580 B/s 时，165 KB 的 boot.js
    # 要五分钟；老写法是"全取到再写"，最后一个文件超时就把前面几分钟全废掉。
    out = args.out
    app_dir = os.path.join(out, "app")
    changed = []

    def save(rel, data):
        if args.dry_run:
            return False
        if write(os.path.join(out, rel), data):
            changed.append(rel)
            return True
        return False

    def cached(rel):
        """--resume 时复用上一轮已经落盘的字节，省掉慢链路上重复下载。"""
        if not args.resume:
            return None
        path = os.path.join(out, rel)
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            data = f.read()
        if data:
            log("  复用本地 %s（%d B）" % (rel, len(data)))
            return data
        return None

    # 1. 入口页 → boot 文件名
    entry = cached("app/index.html")
    if entry is None:
        entry = http_get(args.base, MAX_ENTRY, args.budget, args.pin_ip)
        save("app/index.html", entry)
    entry_text = entry.decode("utf-8", "replace")
    boot_name = pick(r'src="\./(boot-[0-9a-f]+\.js)"', entry_text)
    if not boot_name:
        # 个别版本入口页直接内联，退一步按全页找
        boot_name = pick(r"(boot-[0-9a-f]{8,}\.js)", entry_text)
    if not boot_name:
        log("入口页里找不到 boot 文件名，上游结构变了")
        return 2
    log("入口页 %d B → %s" % (len(entry), boot_name))

    # 2. boot.js → 配置
    boot = cached("app/" + boot_name)
    # 复用来的 boot 里 sources 可能已经被上一轮改写过；镜像地址一变就必须重拉，否则
    # 会一直指向那个旧地址，看起来"同步成功"但电视取不到 domains。
    if boot is not None and mirror and mirror.rstrip("/").encode() not in boot:
        log("  本地 boot 的 sources 不是当前镜像地址，重拉")
        boot = None
    if boot is None:
        boot = http_get(args.base + boot_name, MAX_BOOT, args.budget, args.pin_ip)
        save("app/" + boot_name, boot)
    boot_text = boot.decode("utf-8", "replace")
    app_id = pick(r'\bapp_id\s*:\s*"([^"]+)"', boot_text)
    env = pick(r'\benvironment\s*:\s*"([^"]+)"', boot_text)
    service_id = pick(r'\bservice_id\s*:\s*"([^"]+)"', boot_text)
    builtin = pick(r"\bbuiltinAlgorithm\s*:\s*\{([^}]*)\}", boot_text)
    if not (app_id and env and service_id and builtin):
        log("boot.js 结构不对（app_id/environment/service_id/builtinAlgorithm 缺一）")
        return 2
    art_file = pick(r'file\s*:\s*"([^"]+)"', builtin)
    art_hash = pick(r'hash\s*:\s*"([^"]+)"', builtin)
    art_rev = pick(r'revision\s*:\s*(\d+)', builtin)
    art_ver = pick(r'version\s*:\s*"([^"]+)"', builtin)
    if not (art_file and art_hash):
        log("boot.js 里 builtinAlgorithm 缺 file/hash")
        return 2
    sources = parse_sources(pick(r"\bsources\s*:\s*\[(.*?)\]\s*\}", boot_text, 1) or "")
    log("boot %d B → %s · %s · 制品 %s rev=%s v=%s · %d 个源"
        % (len(boot), app_id, env, art_file, art_rev, art_ver, len(sources)))

    # 3. 算法制品（sha256 必须和 boot.js 声明的一致，否则这次同步作废）
    art = cached("app/" + art_file)
    if art is not None and hashlib.sha256(art).hexdigest() != art_hash:
        log("  本地制品与 boot 声明的 hash 不符，重拉")
        art = None
    if art is None:
        art = http_get(args.base + art_file, MAX_ARTIFACT, args.budget, args.pin_ip)
        save("app/" + art_file, art)
    actual = hashlib.sha256(art).hexdigest()
    if actual != art_hash:
        log("制品 sha256 不符：声明 %s / 实得 %s（上游可能正在发布）" % (art_hash, actual))
        return 3
    log("制品 %d B sha256 校验通过" % len(art))

    # 4. domains：sources 指向的每一份都原样搬（内容是加密的，App 自己解）
    domains = []
    for s in sources:
        rel = "domains/%s.txt" % s["id"]
        blob = cached(rel)
        if blob is None:
            try:
                blob = http_get(s["url"], MAX_DOMAINS, args.budget, args.pin_ip)
            except Exception as e:
                log("  源 %s 取不到（%s），跳过" % (s["id"], e))
                continue
            save(rel, blob)
        domains.append({"id": s["id"], "tier": s["tier"], "source": s["url"],
                        "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest(), "blob": blob})
        log("  源 %s %d B" % (s["id"], len(blob)))

    # 5. 改写 sources（可选）
    saved_boot = boot
    rewritten = 0
    if mirror:
        new_text, rewritten = rewrite_sources(boot_text, sources, mirror)
        if rewritten:
            saved_boot = new_text.encode("utf-8")
            save("app/" + boot_name, saved_boot)
            log("已把 %d 个源的地址改写到镜像 %s/domains/" % (rewritten, mirror))

    if args.dry_run:
        log("dry-run，不落盘")
        return 0

    # 6. 收尾：清掉上一个版本留下的哈希文件（落盘在 1~5 里已经边取边存了）
    removed = prune_app(app_dir, {boot_name, art_file})
    if removed:
        log("清掉旧版本文件 %s" % ", ".join(removed))

    manifest = {
        "fetchedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "upstream": args.base,
        "appId": app_id,
        "environment": env,
        "serviceId": service_id,
        "entry": {"file": "app/index.html", "size": len(entry),
                  "sha256": hashlib.sha256(entry).hexdigest()},
        "boot": {"file": "app/" + boot_name, "size": len(saved_boot),
                 "sha256": hashlib.sha256(saved_boot).hexdigest(),
                 "sourcesRewritten": rewritten},
        "artifact": {"file": "app/" + art_file, "size": len(art), "sha256": art_hash,
                     "revision": int(art_rev or 0), "version": art_ver or ""},
        "domains": [{"id": d["id"], "tier": d["tier"], "source": d["source"],
                     "file": "domains/%s.txt" % d["id"], "size": d["size"],
                     "sha256": d["sha256"]} for d in domains],
        "mirrorBase": mirror,
    }
    manifest_path = os.path.join(out, "manifest.json")
    # 内容一个字都没变就不重写 manifest：它带 fetchedAt，每写一次就是一次空提交，
    # 一天两轮下来仓库提交记录会被灌满。第一次同步或真有变化时才写。
    if changed or not os.path.isfile(manifest_path):
        if write(manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"):
            changed.append("manifest.json")
    else:
        log("上游内容没变，manifest 保持不动")

    log("完成：%d 个文件有变化 %s" % (len(changed), ", ".join(changed) if changed else "（无）"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
