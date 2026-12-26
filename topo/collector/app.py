#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
topo collector — 动态网络安全拓扑监控采集器

单进程双职责：
  · 主线程：stdlib http.server 静态托管 WEB_DIR（含 index.html / topo-live.js / assets / status.json）
  · 后台线程：每 POLL_INTERVAL 秒轮询 3 台 NGFW 的 PAN-OS XML API（只读 op 命令）
             + 查本机 Elasticsearch 聚合，原子写 WEB_DIR/status.json

设计铁律：
  · 只读：仅调用 PAN-OS <show> 命令，绝不改设备配置。
  · 容错：每设备/每命令/每查询独立 try/except + 超时；单点失败标 unknown，不中断整轮。
  · 原子写：先写 .tmp 再 os.replace，前端永不读到半截文件。
  · API key 经 POST body 传递（不进 URL/代理日志），从环境变量读取，绝不硬编码/落日志。
"""
import os, sys, time, json, threading, traceback
import xml.etree.ElementTree as ET
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from datetime import datetime, timezone, timedelta

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("FATAL: requests not installed", file=sys.stderr); sys.exit(1)

# ---------------- config ----------------
WEB_DIR       = os.environ.get("WEB_DIR", "/app/web")
STATUS_FILE   = os.path.join(WEB_DIR, "status.json")
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "30"))
HTTP_PORT     = int(os.environ.get("HTTP_PORT", "8080"))
ES_URL        = os.environ.get("ES_URL", "http://elasticsearch:9200")
API_TIMEOUT   = float(os.environ.get("API_TIMEOUT", "8"))
TZ            = timezone(timedelta(hours=8))   # 展示用本地时区（上海）
# NetSec-Agentic 反代上游：把 /api/* 转发到同 elk_elk 网内的 agent 容器 8081。
# 这样浏览器只需访问已放行的 8080，不必再单独放行 8081（中间防火墙常只放了 8080）。
AGENT_UPSTREAM = os.environ.get("AGENT_UPSTREAM", "http://netsec-agent:8081")

# 设备表：host 为公网地址（已在恢复手册/仓库记录），key 从环境变量读取。
DEVICES = {
    "gpgw": {
        "host": os.environ.get("PANOS_HOST_SASE_EXTERNAL_GW") or os.environ.get("PANOS_HOST_GPGW_AZURE", "203.0.113.21"),
        "key_env": "PANOS_API_KEY_SASE_EXTERNAL_GW",
        "key_env_legacy": "PANOS_API_KEY_GPGW_AZURE",   # 原名 gpgw-azure(2026-11-20 重命名)，旧 env 名仍兼容
        "has_gp": True,
        # gpgw 到当前 SASE 只有 1 条 IPsec：tunnel.10 lab-ipsectunnel-prismaaccess → 198.51.100.10
        # (= RemoteNetwork-To-AzureChina, BGP 192.168.66.1⇄192.168.255.6 SPN loopback)。2026-12-25 由 .1 改为 .6（SCM 不再允许 Local IP 落在 infra 网段）。
        # partner-china-sc / partner-global-rn 隧道及其 BGP 属其他环境，不计入本拓扑。
        "prisma_links": ["rn-azure-cn"],
        "prisma_remotes": ["198.51.100.10"],
        "prisma_bgp_peers": ["192.168.255.6"],
        "gp_link": "gp-sh",
        "syslog_link": "syslog-gpgw",
        # ES device_hostname 匹配子串（已实测生效）
        "es_host_match": ["GPGW", "PAVM300", "VM300"],
    },
    "scvm": {   # scvm-aws-hk（AWS 香港 SC，6.6.6.6）
        "host": os.environ.get("PANOS_HOST_SCVM_AWS", "203.0.113.22"),
        "key_env": "PANOS_API_KEY_SCVM_AWS",
        "has_gp": False,
        "prisma_links": ["sc-aws-hk"],
        "prisma_remotes": ["198.51.100.11"],      # SC TO-AWS-HongKong (2026-12-04: a 2nd tunnel exists now)
        "prisma_bgp_peers": ["10.101.234.1"],
        # 2026-12-04 post-quantum IPsec + eBGP DCI to scvm-aws-sg (tunnel.30, AS65533 <-> AS65535)
        "dc_links": {"pq-hk-sg": {"tunnels": ["IPSec-PQ-To-SG"], "peers": ["10.255.30.2"]}},
        "gp_link": None,
        "syslog_link": "syslog-scvm",
        "es_host_match": ["PrismaSC-HK", "PAVM100-PrismaSC-HK", "scvm-aws-hk"],
    },
    "aws-sg": {  # scvm-aws-sg（AWS 新加坡 SC，5.5.5.5）
        "host": os.environ.get("PANOS_HOST_SCVM_AWS_SG", "203.0.113.23"),
        "key_env": "PANOS_API_KEY_SCVM_AWS_SG",
        "has_gp": False,
        "prisma_links": ["sc-aws-sg"],
        "prisma_remotes": ["198.51.100.12"],      # SC TO-AWS-Singapore
        "prisma_bgp_peers": ["10.101.234.11"],
        "dc_links": {"pq-hk-sg": {"tunnels": ["IPSec-PQ-To-HK"], "peers": ["10.255.30.1"]}},
        "gp_link": None,
        "syslog_link": "syslog-sg",     # 2026-12-01: verified UDP514 → ELK, ~40k logs/day
        "es_host_match": ["PrismaSC-SG", "PAVM100-PrismaSC-SG", "scvm-aws-sg"],
    },
    "aivm": {
        "host": os.environ.get("PANOS_HOST_AIVM_ALIBABA", "203.0.113.24"),
        "key_env": "PANOS_API_KEY_AIVM_ALIBABA",
        "has_gp": True,
        "prisma_links": ["rn-alibaba"],
        "gp_link": "gp-jp",
        "syslog_link": None,            # 2026-12-01: aivm does not send syslog to ELK (no plan) — line removed per user
        "prisma_static": True,          # aivm→Prisma 纯静态无 BGP
        "es_host_match": ["AI-SECVM", "Alibaba", "aivm"],
    },
    "pavm-hk": {  # PAVM300-HongKong（Azure 香港，AI agent 出口防火墙，2026-12-01 加入）
        # 只有 1 条 IPsec：tunnel.1 Ipsec-Tunnel-PrismaAccess-HK → 198.51.100.10
        # = SASE RN「RemoteNetwork-To-AzureHongKong」(eBGP AS65532, 192.168.99.1⇄192.168.255.1，通告 10.88.1.0/24)。
        # RemoteNetwork-To-HK-AIRSFW 属另一台防火墙，不计入本拓扑（用户确认）。
        "host": os.environ.get("PANOS_HOST_PAVM_HK", "203.0.113.25"),
        "key_env": "PANOS_API_KEY_PAVM_HK",
        "has_gp": False,
        "prisma_links": ["rn-azure-hk"],
        "prisma_remotes": ["198.51.100.10"],
        "prisma_bgp_peers": ["192.168.255.1"],
        "gp_link": None,
        "syslog_link": None,
        "es_host_match": ["PAVM300-HongKong"],
    },
}

# Prisma 侧 BGP 对端地址（从各设备自己的 bgp 表看到的 peer-address 即 Prisma 的地址）
PRISMA_BGP_PEERS = {"10.101.234.1", "10.101.234.11", "192.168.255.1", "192.168.255.6"}

_LOCK = threading.Lock()

def log(*a):
    print(datetime.now(TZ).strftime("%H:%M:%S"), "[topo]", *a, flush=True)

# ---------------- PAN-OS XML API ----------------
def panos_op(host, key, cmd_xml):
    """执行一条只读 op 命令，返回 <result> Element 或抛异常。key 走 POST body。"""
    url = "https://%s/api/" % host
    r = requests.post(url, data={"type": "op", "cmd": cmd_xml, "key": key},
                      verify=False, timeout=API_TIMEOUT)
    r.raise_for_status()
    root = ET.fromstring(r.text)
    if root.get("status") != "success":
        raise RuntimeError("API status=%s" % root.get("status"))
    return root.find("result")

def parse_resources(result):
    """从 show system resources 的 top 文本抠 CPU/内存%（按实测 top 格式，排除 Swap 行）。"""
    import re
    cpu = mem = None
    txt = "".join(result.itertext()) if result is not None else ""
    for line in txt.splitlines():
        s = line.strip()
        # CPU: "%Cpu(s): 14.7 us, ... 76.5 id, ..." → 100 - idle
        if ("Cpu" in s) and ("id" in s):
            m = re.search(r'([\d.]+)\s*id', s)
            if m:
                try: cpu = round(100.0 - float(m.group(1)), 1)
                except Exception: pass
        # 内存: "MiB Mem : 14014.8 total, 516.5 free, 5048.1 used, 8450.1 buff/cache"
        # 关键：必须是内存行，排除 "MiB Swap:"（其行尾也含 "avail Mem"）
        if ("Mem" in s) and ("total" in s) and ("Swap" not in s):
            pairs = re.findall(r'([\d.]+)\s*(total|free|used|buff/cache|buff)', s)
            d = {}
            for v, k in pairs:
                try: d[k] = float(v)
                except Exception: pass
            if d.get("total"):
                used = d.get("used")
                if used is None and d.get("free") is not None:
                    used = d["total"] - d["free"] - d.get("buff/cache", 0) - d.get("buff", 0)
                if used is not None:
                    mem = round(used / d["total"] * 100.0, 1)
    return cpu, mem

def parse_sessions(result):
    if result is None: return None
    el = result.find(".//num-active")
    if el is not None and el.text and el.text.strip().isdigit():
        return int(el.text.strip())
    return None

def parse_gp_users(result):
    if result is None: return None
    n = len(result.findall(".//entry"))
    return n

def parse_ipsec(result):
    """show vpn ipsec-sa 的 entry 无 <state>：能列出 SA = 该隧道 P2 已建立=up。
    返回隧道列表 [{name,gateway,remote,state}]。"""
    tunnels = []
    if result is None:
        return tunnels
    for e in result.findall(".//entry"):
        name = (e.findtext("name") or "").strip()
        gw = (e.findtext("gateway") or "").strip()
        remote = (e.findtext("remote") or "").strip()
        if not name and not gw:
            continue
        tunnels.append({"name": name or gw, "gateway": gw, "remote": remote, "state": "up"})
    return tunnels

def parse_bgp(result):
    """返回 [{peer,addr,state}]；addr 为 peer-address 去端口，用于匹配 Prisma 对端。"""
    peers = []
    if result is None:
        return peers
    for e in result.findall(".//entry"):
        name = (e.get("peer") or "").strip()
        addr = (e.findtext("peer-address") or "").strip().split(":")[0]
        st = (e.findtext("status") or e.findtext("state") or "").strip()
        if not name and not addr:
            continue  # 跳过无地址/无名的残留条目
        label = name or addr
        peers.append({"peer": ("%s (%s)" % (name, addr)) if (name and addr) else label,
                      "addr": addr,
                      "state": "established" if st.lower().startswith("estab") else (st or "unknown")})
    return peers

def poll_device(nid, cfg):
    """轮询单台设备，返回 (node_dict, link_updates)。全程 try/except，失败标 unknown。"""
    key = (os.environ.get(cfg["key_env"]) or os.environ.get(cfg.get("key_env_legacy", ""), "")).strip()
    node = {"status": "unknown"}
    link_updates = {}
    if not key:
        node["error"] = "missing API key (%s)" % cfg["key_env"]
        return node, link_updates
    host = cfg["host"]

    def safe(cmd):
        try:
            return panos_op(host, key, cmd)
        except Exception as e:
            raise

    # 1) 探活 + 资源（任一成功即认为设备 up）
    reachable = False
    try:
        res = safe("<show><system><resources></resources></system></show>")
        node["cpu"], node["mem"] = parse_resources(res)
        reachable = True
    except Exception as e:
        node["error"] = "resources: %s" % (str(e)[:80])

    # 2) 会话
    try:
        res = safe("<show><session><info></info></session></show>")
        s = parse_sessions(res)
        if s is not None: node["sessions"] = s
        reachable = True
    except Exception:
        pass

    # 3) IPSec 隧道（entry 存在即 up）
    tunnels = []
    try:
        res = safe("<show><vpn><ipsec-sa></ipsec-sa></vpn></show>")
        tunnels = parse_ipsec(res)
        if tunnels: node["tunnels"] = tunnels
        reachable = True
    except Exception:
        pass

    # 4) BGP peer
    peers = []
    try:
        res = safe("<show><routing><protocol><bgp><peer></peer></bgp></protocol></routing></show>")
        peers = parse_bgp(res)
        if peers: node["bgp"] = peers
        reachable = True
    except Exception:
        pass

    # 5) GP 在线用户（仅网关）
    if cfg.get("has_gp"):
        try:
            res = safe("<show><global-protect-gateway><current-user></current-user></global-protect-gateway></show>")
            g = parse_gp_users(res)
            if g is not None: node["gp_users"] = g
        except Exception:
            pass

    # ---- 由隧道/BGP 推导该设备关联的前端链路状态 ----
    # 到 Prisma 的可达性：有任一 IPSec 隧道 OR 有到 Prisma peer 的 established BGP
    has_tunnel = len(tunnels) > 0
    # 只认"连当前 SASE"的隧道/BGP 邻居（设备可选配置 prisma_remotes / prisma_bgp_peers）
    remotes = set(cfg.get("prisma_remotes") or [])
    allowed_peers = set(cfg.get("prisma_bgp_peers") or PRISMA_BGP_PEERS)
    dc_peers = {a for d in (cfg.get("dc_links") or {}).values() for a in d.get("peers", [])}
    if cfg.get("prisma_bgp_peers"):
        for p in peers:
            if p.get("addr") in dc_peers:
                p["scope"] = "dc"
            elif p.get("addr") not in allowed_peers:
                p["scope"] = "other"
    prisma_tunnels = [t for t in tunnels if not remotes or (t.get("remote") or "").split(":")[0] in remotes]
    bgp_to_prisma_up = any(p["state"] == "established" and p.get("addr") in allowed_peers for p in peers)
    prisma_up = len(prisma_tunnels) > 0 or bgp_to_prisma_up
    for lid in cfg.get("prisma_links", []):
        st = {"tunnel": "up" if prisma_up else "down"}
        if cfg.get("prisma_static"):
            st["bgp"] = "static"
        elif bgp_to_prisma_up:
            st["bgp"] = "established"
        elif prisma_up:
            st["bgp"] = "unknown"
        link_updates[lid] = st
    # 2026-12-04 DC-to-DC links (PQ IPsec + eBGP): tunnel by IPsec SA name, bgp by DC peer address
    for lid, d in (cfg.get("dc_links") or {}).items():
        t_up = any(t.get("name") in d.get("tunnels", []) for t in tunnels)
        b_st = [p["state"] for p in peers if p.get("addr") in d.get("peers", [])]
        link_updates[lid] = {"tunnel": "up" if t_up else "down",
                             "bgp": "established" if "established" in b_st else (b_st[0] if b_st else "down")}
    # GP 链路：网关设备且有隧道即认为 GP 服务在线（GP 隧道也出现在 ipsec-sa 或用户在线）
    if cfg.get("gp_link"):
        gp_up = has_tunnel or (node.get("gp_users", 0) or 0) > 0
        link_updates[cfg["gp_link"]] = {"tunnel": "up" if gp_up else "down"}

    if reachable:
        node["status"] = "up"
        node.pop("error", None)
    return node, link_updates

# ---------------- Elasticsearch 聚合 ----------------
def es_search(index, body):
    r = requests.post("%s/%s/_search" % (ES_URL, index), json=body, timeout=API_TIMEOUT)
    r.raise_for_status()
    return r.json()

def es_traffic_rate_by_host(window_min=5):
    """近 window_min 分钟按 device_hostname 的 bytes 速率(bps)。返回 {hostname: bps}。"""
    body = {"size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-%dm" % window_min}}},
            "aggs": {"byhost": {"terms": {"field": "device_hostname", "size": 20},
                                "aggs": {"b": {"sum": {"field": "bytes"}}}}}}
    out = {}
    try:
        j = es_search("panos-traffic-*", body)
        for b in j["aggregations"]["byhost"]["buckets"]:
            bytes_sum = b["b"]["value"] or 0
            out[b["key"]] = (bytes_sum * 8.0) / (window_min * 60.0)  # bits per second
    except Exception as e:
        log("ES traffic agg failed:", str(e)[:100])
    return out

def es_threats_by_host(window_min=60):
    body = {"size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-%dm" % window_min}}},
            "aggs": {"byhost": {"terms": {"field": "device_hostname", "size": 20},
                                "aggs": {"sev": {"terms": {"field": "severity", "size": 10}}}}}}
    out = {}
    try:
        j = es_search("panos-threat-*", body)
        for b in j["aggregations"]["byhost"]["buckets"]:
            sev = {}
            for s in b["sev"]["buckets"]:
                sev[str(s["key"]).lower()] = s["doc_count"]
            out[b["key"]] = sev
    except Exception as e:
        log("ES threat agg failed:", str(e)[:100])
    return out

def es_sls_count(window_min=15):
    body = {"size": 0, "query": {"bool": {"filter": [
        {"term": {"log_origin": "sls"}},
        {"range": {"@timestamp": {"gte": "now-%dm" % window_min}}}]}}}
    try:
        j = es_search("panos-*", body)
        return j["hits"]["total"]["value"] if isinstance(j["hits"]["total"], dict) else j["hits"]["total"]
    except Exception as e:
        log("ES sls count failed:", str(e)[:100])
        return None

def es_direct_logs_by_host(window_min=10):
    """NGFW 直发 syslog（非 SLS）最近 window_min 分钟按 device_hostname 计数；失败返回 None。"""
    body = {"size": 0, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-%dm" % window_min}}}],
                                          "must_not": [{"term": {"log_origin": "sls"}}]}},
            "aggs": {"h": {"terms": {"field": "device_hostname", "size": 50}}}}
    try:
        j = es_search("panos-*,-panos-*-sls-*", body)
        return {b["key"]: b["doc_count"] for b in j["aggregations"]["h"]["buckets"]}
    except Exception as e:
        log("ES direct-log count failed:", str(e)[:100])
        return None

LOGSTASH_URL = os.environ.get("LOGSTASH_URL", "http://logstash:9600")

def elk_health():
    """ELK 节点实时状态（2026-12-01 起不再是静态节点）：ES 集群健康 + 10 分钟入库量 + 磁盘 + Logstash API。"""
    nd = {"metrics": []}
    try:
        h = requests.get("%s/_cluster/health" % ES_URL, timeout=API_TIMEOUT).json()
        cl = h.get("status", "unknown")
    except Exception as e:
        return {"status": "down", "error": "Elasticsearch unreachable (%s)" % type(e).__name__}
    try:
        ing = es_search("panos-*", {"size": 0, "track_total_hits": True,
                                    "query": {"range": {"@timestamp": {"gte": "now-10m"}}}})["hits"]["total"]["value"]
    except Exception:
        ing = None
    disk = None
    try:
        a = requests.get("%s/_cat/allocation?format=json&h=disk.percent" % ES_URL, timeout=API_TIMEOUT).json()
        disk = int(a[0].get("disk.percent") or 0) if a else None
    except Exception:
        pass
    try:
        ls_ok = requests.get(LOGSTASH_URL + "/", timeout=5).status_code == 200
    except Exception:
        ls_ok = False
    nd["metrics"] = [["ES", cl], ["Ingest 10m", "{:,}".format(ing) if ing is not None else "—"],
                     ["Disk", "%s%%" % disk if disk is not None else "—"], ["Logstash", "ok" if ls_ok else "down"]]
    if cl == "red":
        nd["status"], nd["error"] = "down", "ES cluster status red"
    elif not ls_ok:
        nd["status"], nd["note"] = "warn", "Logstash API not answering (http://logstash:9600)"
    elif not ing:
        nd["status"], nd["note"] = "warn", "no logs ingested in the last 10 minutes"
    elif disk is not None and disk >= 85:
        nd["status"], nd["note"] = "warn", "ES disk %d%% (high watermark 90%%) — check ILM retention" % disk
    else:
        nd["status"] = "up"
    return nd

def es_pb_activity():
    """Prisma Browser traffic seen by Prisma Access (SLS src_zone prisma-access-browser) — BYOD / unmanaged-device scenario."""
    body = {"size": 0, "query": {"bool": {"filter": [{"term": {"src_zone": "prisma-access-browser"}},
                                                     {"range": {"@timestamp": {"gte": "now-7d"}}}]}},
            "aggs": {"last": {"max": {"field": "@timestamp"}},
                     "h1": {"filter": {"range": {"@timestamp": {"gte": "now-1h"}}}},
                     "d1": {"filter": {"range": {"@timestamp": {"gte": "now-24h"}}},
                            "aggs": {"priv": {"filter": {"bool": {"must_not": [{"term": {"dst_zone": "untrust"}}]}}}}}}}
    try:
        a = es_search("panos-traffic-sls-*", body)["aggregations"]
        return {"h1": a["h1"]["doc_count"], "d1": a["d1"]["doc_count"], "priv": a["d1"]["priv"]["doc_count"], "last": a["last"].get("value")}
    except Exception as e:
        log("ES PB activity failed:", str(e)[:100]); return None

def match_host(es_map, matchers):
    """在 ES 聚合结果里按子串匹配设备主机名，返回命中的聚合值。"""
    for host, val in es_map.items():
        for m in matchers:
            if m.lower() in str(host).lower():
                return val
    return None

# ---------------- 组装快照 ----------------
def build_snapshot():
    nodes = {}
    links = {}

    # 设备轮询
    for nid, cfg in DEVICES.items():
        try:
            node, lu = poll_device(nid, cfg)
        except Exception as e:
            node, lu = {"status": "unknown", "error": str(e)[:80]}, {}
        nodes[nid] = node
        for lid, st in lu.items():
            # st 是 dict {tunnel,bgp?}；多设备触达同一 link 时 up 优先
            if links.get(lid, {}).get("tunnel") != "up":
                links[lid] = st

    # ES 聚合
    traffic = es_traffic_rate_by_host(5)
    threats = es_threats_by_host(60)
    for nid, cfg in DEVICES.items():
        if nodes[nid].get("status") in ("up", "warn"):
            tr = match_host(traffic, cfg["es_host_match"])
            if tr is not None:
                nodes[nid]["traffic_bps"] = int(tr)
            th = match_host(threats, cfg["es_host_match"])
            if th is not None:
                nodes[nid]["threats_1h"] = {
                    "critical": th.get("critical", 0), "high": th.get("high", 0),
                    "medium": th.get("medium", 0), "low": th.get("low", 0)}

    # 节点降级：关联的 Prisma 链路若 down，则该 NGFW 降为 warn（隧道断但设备可达）
    for nid, cfg in DEVICES.items():
        if nodes[nid].get("status") == "up":
            for lid in cfg.get("prisma_links", []):
                if links.get(lid, {}).get("tunnel") == "down":
                    nodes[nid]["status"] = "warn"
                    break

    # Prisma 节点：由 4 台 NGFW（2 SC + gpgw 单 RN + aivm RN）到它的隧道/BGP + SLS 到达综合推断
    prisma_link_ids = ("sc-aws-hk", "sc-aws-sg", "rn-azure-cn", "rn-alibaba", "rn-azure-hk")
    up_tuns = [lid for lid in prisma_link_ids if links.get(lid, {}).get("tunnel") == "up"]
    sls = es_sls_count(15)
    prisma = {"status": "inferred",
              "note": "Inferred status (no cloud-side credentials on the server): derived from the tunnels/BGP of the 5 NGFWs to Prisma (HK + SG service connections, sase-external-gw RN To-AzureChina, aivm RN, PAVM300-HongKong RN To-AzureHongKong) plus SLS log arrival.",
              "sls_logs_15m": sls}
    total_prisma_links = len(prisma_link_ids)
    if len(up_tuns) == 0:
        prisma["status"] = "down"
    elif len(up_tuns) < total_prisma_links:
        prisma["status"] = "warn"
    else:
        prisma["status"] = "up"
    prisma["tunnels"] = {"sc": sum(1 for l in up_tuns if l.startswith("sc-")), "sc_total": sum(1 for l in prisma_link_ids if l.startswith("sc-")),
                         "rn": sum(1 for l in up_tuns if l.startswith("rn-")), "rn_total": sum(1 for l in prisma_link_ids if l.startswith("rn-"))}
    nodes["prisma"] = prisma

    # 静态节点（aws-sg 现已受管，不在此列）
    try:
        nodes["elk"] = elk_health()
    except Exception as e:
        nodes["elk"] = {"status": "unknown", "error": "elk check: %s" % str(e)[:80]}
    for sid in ("airs", "koi", "dc-hk", "dc-sg", "gp-sh", "gp-jp", "ai-user"):
        nodes.setdefault(sid, {"status": "static"})

    # 补全前端期望的 link 键（未探测到的置 unknown）
    for lid in ("sc-aws-hk", "sc-aws-sg", "rn-azure-cn", "rn-alibaba", "rn-azure-hk",
                "gp-sh", "gp-jp", "syslog-gpgw", "syslog-scvm", "syslog-sg", "syslog-prisma"):
        links.setdefault(lid, {"tunnel": "unknown"})
    # syslog 链路：设备 up 即视为在发日志（粗略）
    # syslog 链路（2026-12-01 起按 ELK 实际收到的直发日志判定；ES 查询失败时退回"设备 up 即视为在发"）
    direct = es_direct_logs_by_host(10)
    for nid, cfg in DEVICES.items():
        lid = cfg.get("syslog_link")
        if not lid: continue
        if direct is None:
            if nodes[nid].get("status") in ("up", "warn"): links[lid] = {"tunnel": "up"}
            continue
        cnt = match_host(direct, cfg["es_host_match"]) or 0
        links[lid] = {"tunnel": "up" if cnt > 0 else "down", "logs_10m": cnt}
    if sls: links["syslog-prisma"] = {"tunnel": "up"}

    # BYOD + Prisma Browser → SASE Explicit Proxy (2026-12-03) — status from SLS logs in ELK
    try:
        pb = es_pb_activity()
        if pb is None:
            nodes["byod"] = {"status": "unknown", "error": "ELK query for Prisma Browser logs failed"}
        else:
            last = datetime.fromtimestamp(pb["last"] / 1000.0, TZ).strftime("%m-%d %H:%M") if pb.get("last") else "—"
            nodes["byod"] = {"status": "up" if pb["h1"] > 0 else "idle",
                             "metrics": [["PB sessions 1h", str(pb["h1"])], ["24h", str(pb["d1"])], ["Private apps 24h", str(pb["priv"])], ["Last", last]],
                             "note": "From Prisma Access SLS logs (src_zone prisma-access-browser) in ELK; grey = no PB activity in the last hour"}
        links["pb-ep"] = {"tunnel": "up" if nodes["byod"]["status"] == "up" else "unknown"}
    except Exception as e:
        log("byod merge error: %s" % str(e)[:120])

    # AI Agent 工作流链路（独立线程采集，这里只合并缓存；任何异常都不影响上面的既有节点）
    try:
        merge_ai_chain(nodes, links)
    except Exception as e:
        log("ai chain merge error: %s" % str(e)[:120])

    return {"generated_at": datetime.now(TZ).isoformat(timespec="seconds"),
            "poll_interval": POLL_INTERVAL,
            "collector": "topo-collector",
            "nodes": nodes, "links": links}

# ---------------- AI Agent workflow chain (2026-12-01) ----------------
# Azure HK: 员工 → Entra ID 认证 → Ubuntu AI Agent(10.88.1.9) → PAVM300-HongKong → IPsec RN To-AzureHongKong
#           → Prisma Access(JP) 出口 198.51.100.10 → Prisma AIRS AI Gateway(SaaS, TSG <aigw-tsg>) → AWS Bedrock
# 独立线程按各自频率采集，结果缓存在 _AI_STATE；build_snapshot 只读缓存，慢/失败都不拖累 30s 主循环。
AI_AGENT_HEALTH_URL = os.environ.get("AI_AGENT_HEALTH_URL", "http://203.0.113.26:8501/_stcore/health")
ENTRA_TENANT_ID     = os.environ.get("ENTRA_TENANT_ID", "<entra-tenant-id>")
AIGW_TSG_ID         = os.environ.get("AIGW_TSG_ID", "<aigw-tsg>")
AIGW_API_BASE       = os.environ.get("AIGW_API_BASE", "https://api.apps.paloaltonetworks.com/ai_gw")
AIGW_INFER_URL      = os.environ.get("AIGW_INFER_URL", "https://aigw.portkey.ai/v1")
AIGW_MODEL          = os.environ.get("AIGW_MODEL", "@bedrock-llm-new/us.anthropic.claude-haiku-4-5-20251001-v1:0")
AIGW_INTEGRATION    = os.environ.get("AIGW_INTEGRATION", "bedrock-llm")
AIGW_PROVIDER       = os.environ.get("AIGW_PROVIDER", "bedrock-llm-new")
AIGW_WORKSPACE_ID   = os.environ.get("AIGW_WORKSPACE_ID", "<aigw-workspace-id>")
AI_FAST_INTERVAL    = int(os.environ.get("AI_FAST_INTERVAL", "30"))     # agent health
AI_CFG_INTERVAL     = int(os.environ.get("AI_CFG_INTERVAL", "300"))     # Entra OIDC + gateway config
AI_PROBE_INTERVAL   = int(os.environ.get("AI_PROBE_INTERVAL", "600"))   # active inference probe (uses tokens)
AI_PROBE_PROMPT     = os.environ.get("AI_PROBE_PROMPT", "What is the capital of France?")

_AI_LOCK = threading.Lock()
_AI_STATE = {}          # key -> {"ts": epoch, ...result}
_AIGW_TOKEN = {"tok": None, "exp": 0}

def _ai_put(k, v):
    v["ts"] = time.time()
    with _AI_LOCK:
        _AI_STATE[k] = v

def _ai_get(k):
    with _AI_LOCK:
        return dict(_AI_STATE.get(k) or {})

def _ms(t0):
    return int((time.time() - t0) * 1000)

def ai_check_agent():
    t0 = time.time()
    try:
        r = requests.get(AI_AGENT_HEALTH_URL, timeout=8)
        ok = r.status_code == 200 and r.text.strip().lower().startswith("ok")
        _ai_put("agent", {"ok": ok, "latency_ms": _ms(t0), "http": r.status_code,
                          "error": None if ok else "health HTTP %s" % r.status_code})
    except Exception as e:
        _ai_put("agent", {"ok": False, "error": "unreachable (%s) — check Azure NSG allow-list for the collector egress IP" % type(e).__name__})

def ai_check_entra():
    t0 = time.time()
    try:
        r = requests.get("https://login.microsoftonline.com/%s/v2.0/.well-known/openid-configuration" % ENTRA_TENANT_ID, timeout=10)
        j = r.json() if r.status_code == 200 else {}
        ok = ENTRA_TENANT_ID in (j.get("issuer") or "")
        _ai_put("entra", {"ok": ok, "latency_ms": _ms(t0), "issuer_ok": ok,
                          "device_flow": "device_authorization_endpoint" in j,
                          "error": None if ok else "OIDC metadata HTTP %s" % r.status_code})
    except Exception as e:
        _ai_put("entra", {"ok": False, "error": "OIDC metadata unreachable (%s)" % type(e).__name__})

def _aigw_token():
    if _AIGW_TOKEN["tok"] and time.time() < _AIGW_TOKEN["exp"] - 60:
        return _AIGW_TOKEN["tok"]
    cid, sec = os.environ.get("AIGW_CLIENT_ID", ""), os.environ.get("AIGW_CLIENT_SECRET", "")
    if not cid or not sec:
        raise RuntimeError("AIGW_CLIENT_ID/SECRET not configured")
    r = requests.post("https://auth.apps.paloaltonetworks.com/oauth2/access_token", auth=(cid, sec),
                      data={"grant_type": "client_credentials", "scope": "tsg_id:%s" % AIGW_TSG_ID}, timeout=15)
    r.raise_for_status()
    j = r.json()
    _AIGW_TOKEN["tok"], _AIGW_TOKEN["exp"] = j["access_token"], time.time() + int(j.get("expires_in", 900))
    return _AIGW_TOKEN["tok"]

def ai_check_gateway_config():
    try:
        h = {"Authorization": "Bearer " + _aigw_token()}
        ri = requests.get("%s/admin/v2/integrations/%s" % (AIGW_API_BASE, AIGW_INTEGRATION), headers=h, timeout=20)
        ri.raise_for_status()
        ji = ri.json(); cfg = ji.get("configurations") or {}
        rp = requests.get("%s/v2/providers/%s" % (AIGW_API_BASE, AIGW_PROVIDER), headers=h,
                          params={"workspace_id": AIGW_WORKSPACE_ID}, timeout=20)
        jp = rp.json() if rp.status_code == 200 else {}
        _ai_put("gwcfg", {"ok": ji.get("status") == "active" and jp.get("status", "active") == "active",
                          "integration": AIGW_INTEGRATION, "integration_status": ji.get("status"),
                          "auth_type": cfg.get("aws_auth_type"), "region": cfg.get("aws_region"),
                          "provider": AIGW_PROVIDER, "provider_status": jp.get("status"),
                          "updated": ji.get("last_updated_at"), "error": None})
    except Exception as e:
        _ai_put("gwcfg", {"ok": False, "error": "SCM ai_gw API: %s" % str(e)[:100]})

def ai_probe_inference():
    key = os.environ.get("AIGW_PROBE_KEY", "").strip()
    if not key:
        _ai_put("probe", {"configured": False})
        return
    t0 = time.time()
    try:
        r = requests.post(AIGW_INFER_URL.rstrip("/") + "/chat/completions",
                          headers={"Authorization": "Bearer " + key, "Content-Type": "application/json",
                                   "x-portkey-metadata": json.dumps({"_user": "netsec-agentic-probe", "user_group": "probe"})},
                          json={"model": AIGW_MODEL, "max_tokens": 10,
                                "messages": [{"role": "user", "content": AI_PROBE_PROMPT}]}, timeout=45)
        lat = _ms(t0)
        try: j = r.json()
        except Exception: j = {}
        verdict, airs = None, {}
        for phase in ("before_request_hooks", "after_request_hooks"):
            for hk in ((j.get("hook_results") or {}).get(phase) or []):
                v = "allow" if hk.get("verdict") else "block"
                if phase == "before_request_hooks": verdict = v
                else: airs["resp_verdict"] = v
                for ch in (hk.get("checks") or []):
                    d = ch.get("data") or {}
                    if d.get("profile_name"):
                        airs.update(profile=d.get("profile_name"), category=d.get("category"), action=d.get("action"))
                    if phase == "before_request_hooks" and ch.get("execution_time") is not None:
                        airs["ms"] = ch.get("execution_time")
        res = {"configured": True, "http": r.status_code, "latency_ms": lat, "airs_verdict": verdict, "airs": airs}
        if r.status_code == 200:
            u = j.get("usage") or {}
            res.update({"gw_ok": True, "bedrock_ok": True, "tokens": u.get("total_tokens"),
                        "model": j.get("model") or AIGW_MODEL.split("/", 1)[-1]})
        else:
            msg = ((j.get("error") or {}).get("message") if isinstance(j.get("error"), dict) else None) or r.text[:120]
            if r.status_code == 446:      # AIRS guardrail blocked the prompt before the provider
                res.update({"gw_ok": True, "bedrock_ok": None, "airs_verdict": "block", "error": "probe prompt blocked by AIRS guardrail"})
            elif j.get("provider") == "bedrock" or str(msg).lower().startswith("bedrock error"):
                res.update({"gw_ok": True, "bedrock_ok": False, "error": str(msg)[:140]})
            else:
                res.update({"gw_ok": r.status_code < 500, "bedrock_ok": None, "error": "gateway HTTP %s: %s" % (r.status_code, str(msg)[:110])})
        _ai_put("probe", res)
    except Exception as e:
        _ai_put("probe", {"configured": True, "gw_ok": False, "bedrock_ok": None, "error": "gateway unreachable (%s)" % type(e).__name__})

# ---- AI endpoints activity (2026-12-02): Ubuntu web agent + Windows WorkBuddy, no agent on the hosts ----
AI_AGENT_IP   = os.environ.get("AI_AGENT_IP", "10.88.1.9")
WORKBUDDY_IP  = os.environ.get("WORKBUDDY_IP", "10.88.1.6")
AIGW_HOSTNAME = os.environ.get("AIGW_HOSTNAME", "aigw.portkey.ai")

def _aigw_ips():
    import socket
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(AIGW_HOSTNAME, 443, socket.AF_INET)})
    except Exception:
        return []

def _es_ai_activity(ip, gw_ips):
    """Prisma SLS traffic in ELK: any traffic from ip in 10 min, AI-gateway connections in 1h, last AI call (24h)."""
    out = {}
    try:
        j = es_search("panos-traffic-sls-*", {"size": 0, "query": {"bool": {"filter": [
                {"term": {"src_ip": ip}}, {"range": {"@timestamp": {"gte": "now-10m"}}}]}}})
        out["any_10m"] = j["hits"]["total"]["value"]
        if gw_ips:
            j = es_search("panos-traffic-sls-*", {"size": 0, "query": {"bool": {"filter": [
                    {"term": {"src_ip": ip}}, {"terms": {"dst_ip": gw_ips}}, {"range": {"@timestamp": {"gte": "now-24h"}}}]}},
                    "aggs": {"last": {"max": {"field": "@timestamp"}},
                             "h1": {"filter": {"range": {"@timestamp": {"gte": "now-1h"}}}}}})
            out["ai_1h"] = j["aggregations"]["h1"]["doc_count"]
            v = j["aggregations"]["last"].get("value")
            out["ai_last"] = datetime.fromtimestamp(v / 1000.0, TZ).strftime("%m-%d %H:%M") if v else None
    except Exception as e:
        out["es_error"] = str(e)[:80]
    return out

def ai_check_endpoints():
    gw_ips = _aigw_ips()
    cfg = DEVICES.get("pavm-hk") or {}
    key = (os.environ.get(cfg.get("key_env", ""), "") or "").strip()
    for name, ip in (("ep_agent", AI_AGENT_IP), ("ep_workbuddy", WORKBUDDY_IP)):
        res = {"ip": ip}
        if key:
            try:
                r = panos_op(cfg["host"], key, "<show><session><all><filter><source>%s</source></filter></all></session></show>" % ip)
                ents = r.findall(".//entry") if r is not None else []
                res["sessions"] = len(ents)
                res["sessions_ai"] = sum(1 for e in ents if (e.findtext("dst") or "") in gw_ips)
                res["sessions_sase"] = sum(1 for e in ents if (e.findtext("egress") or "").startswith("tunnel"))
            except Exception as e:
                res["pavm_error"] = str(e)[:80]
        res.update(_es_ai_activity(ip, gw_ips))
        _ai_put(name, res)

# ---- KOI endpoint security (2026-12-03): tenant "lerb" contains only the AI-agent endpoints ----
KOI_API_BASE   = os.environ.get("KOI_API_BASE", "https://api.prod.koi.security/api/external/v2")
KOI_AI_HOSTS   = [h.strip() for h in os.environ.get("KOI_AI_HOSTS", "XF-Ubuntu,win-ai-endpoint").split(",") if h.strip()]
KOI_STALE_MIN  = int(os.environ.get("KOI_STALE_MIN", "15"))     # Ubuntu reports every 3 min (cron)
KOI_INTERVAL   = int(os.environ.get("KOI_INTERVAL", "120"))

def ai_check_koi():
    key = os.environ.get("KOI_API_KEY", "").strip()
    if not key:
        _ai_put("koi", {"error": "KOI_API_KEY not configured"}); return
    try:
        r = requests.get(KOI_API_BASE + "/devices", params={"limit": 100}, timeout=20,
                         headers={"Authorization": "Bearer " + key})
        if r.status_code in (401, 403):
            _ai_put("koi", {"error": "KOI API rejected the key (HTTP %s) — expired or revoked?" % r.status_code}); return
        r.raise_for_status()
        devs = r.json().get("devices") or []
        now = datetime.now(timezone.utc); hosts = {}
        for d in devs:
            h = d.get("hostname")
            if h not in KOI_AI_HOSTS: continue
            seen = d.get("last_seen")
            try: age = (now - datetime.fromisoformat(seen.replace("Z", "+00:00"))).total_seconds() / 60
            except Exception: age = None
            cur = hosts.get(h)
            if cur is None or (age is not None and (cur["age"] is None or age < cur["age"])):   # newest record per host
                hosts[h] = {"status": d.get("status"), "age": age, "os": d.get("os"),
                            "seen": datetime.fromisoformat(seen.replace("Z", "+00:00")).astimezone(TZ).strftime("%m-%d %H:%M") if seen else None}
        _ai_put("koi", {"hosts": hosts, "total": len(devs)})
    except Exception as e:
        _ai_put("koi", {"error": "KOI API: %s" % str(e)[:90]})

# ---- Prisma Access Insights (SASE hub live stats, 2026-12-03) ----
# Same SCM service account as the copilot scm MCP. Tunnel/RN/SC status queries are RBAC-denied for this SA,
# so tunnel health keeps coming from the 5 NGFWs; Insights gives tenant apps/threats/GenAI + alerts/incidents.
SCM_TSG_ID        = os.environ.get("SCM_TSG_ID", "<your-tsg-id>")
SASE_API          = "https://api.sase.paloaltonetworks.com"
INSIGHTS_REGION   = os.environ.get("INSIGHTS_REGION", "americas")
INSIGHTS_INTERVAL = int(os.environ.get("INSIGHTS_INTERVAL", "300"))
_SCM_TOKEN = {"tok": None, "exp": 0}
SLS_BLOCK_ACTIONS = ["block-url", "reset-both", "reset-client", "reset-server", "deny", "drop", "drop-all",
                     "block", "block-ip", "sinkhole", "block-continue", "block-override"]

def _scm_token():
    if _SCM_TOKEN["tok"] and time.time() < _SCM_TOKEN["exp"] - 60:
        return _SCM_TOKEN["tok"]
    cid, sec = os.environ.get("SCM_CLIENT_ID", ""), os.environ.get("SCM_CLIENT_SECRET", "")
    if not cid or not sec:
        raise RuntimeError("SCM_CLIENT_ID/SECRET not configured")
    r = requests.post("https://auth.apps.paloaltonetworks.com/oauth2/access_token", auth=(cid, sec),
                      data={"grant_type": "client_credentials", "scope": "tsg_id:%s" % SCM_TSG_ID}, timeout=15)
    r.raise_for_status(); j = r.json()
    _SCM_TOKEN["tok"], _SCM_TOKEN["exp"] = j["access_token"], time.time() + int(j.get("expires_in", 900))
    return _SCM_TOKEN["tok"]

def prisma_insights_check():
    h = {"Authorization": "Bearer " + _scm_token(), "Content-Type": "application/json", "X-PANW-Region": INSIGHTS_REGION}
    def q(path, unit, n):
        r = requests.post(SASE_API + path, headers=h, timeout=40,
                          json={"filter": {"rules": [{"property": "event_time", "operator": unit, "values": [n]}]}})
        r.raise_for_status(); return r.json().get("data") or []
    out = {}
    apps = q("/insights/v3.0/resource/query/applications/application_list", "last_n_hours", 24)
    out["apps_24h"] = len(apps)
    out["threats_24h"] = sum(int(a.get("total_threats") or 0) for a in apps)
    gen = sorted([a for a in apps if a.get("is_genai_app")], key=lambda a: -(a.get("usage_bytes") or 0))
    out["genai_24h"] = len(gen); out["genai_apps"] = [a.get("app") for a in gen]
    try:
        al = (q("/mt/monitor/v1/agg/alerts/list", "last_n_days", 1) or [{}])[0]
        out["alerts"] = {k: int(al.get(k + "_count") or 0) for k in ("sc", "rn", "mu")}
    except Exception as e:
        out["alerts_error"] = str(e)[:80]
    try:
        out["incidents_30d"] = len([i for i in q("/mt/monitor/v1/agg/incidents/list", "last_n_days", 30)
                                    if (i.get("status") or "").lower() != "cleared"])
    except Exception as e:
        out["incidents_error"] = str(e)[:80]
    try:
        j = es_search("panos-threat-sls-*", {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": "now-24h"}}}, {"terms": {"action": SLS_BLOCK_ACTIONS}}]}}})
        t = j["hits"]["total"]; out["blocked_24h"] = t["value"] if isinstance(t, dict) else t
    except Exception as e:
        out["blocked_error"] = str(e)[:80]
    out["at"] = datetime.now(TZ).strftime("%H:%M")
    _ai_put("insights", out)

def ai_loop():
    log("ai chain loop started: agent %ds / config %ds / probe %ds" % (AI_FAST_INTERVAL, AI_CFG_INTERVAL, AI_PROBE_INTERVAL))
    last = {"cfg": 0, "probe": 0, "koi": 0}
    while True:
        t0 = time.time()
        for fn in (ai_check_agent, ai_check_endpoints):
            try: fn()
            except Exception: log("ai_check error:\n" + traceback.format_exc())
        if t0 - last["cfg"] >= AI_CFG_INTERVAL:
            last["cfg"] = t0
            for fn in (ai_check_entra, ai_check_gateway_config):
                try: fn()
                except Exception: log("ai_check error:\n" + traceback.format_exc())
        if t0 - last["koi"] >= KOI_INTERVAL:
            last["koi"] = t0
            try: ai_check_koi()
            except Exception: log("ai_check_koi error:\n" + traceback.format_exc())
        if t0 - last.get("ins", 0) >= INSIGHTS_INTERVAL:
            last["ins"] = t0
            try: prisma_insights_check()
            except Exception as e:
                prev = _ai_get("insights"); prev.pop("ts", None)       # keep last good values, flag as stale
                prev["error"] = "Insights API: %s" % (type(e).__name__ if "Timeout" in type(e).__name__ else str(e)[:90])
                _ai_put("insights", prev); log("insights error: %s" % str(e)[:160])
        if t0 - last["probe"] >= AI_PROBE_INTERVAL:
            last["probe"] = t0
            try: ai_probe_inference()
            except Exception: log("ai_probe error:\n" + traceback.format_exc())
        dt = AI_FAST_INTERVAL - (time.time() - t0)
        if dt > 0: time.sleep(dt)

def _age_note(st, interval):
    if not st.get("ts"): return None
    age = time.time() - st["ts"]
    return "stale (%ds old)" % age if age > interval * 3 else None

def merge_ai_chain(nodes, links):
    ag, en, gc, pr = _ai_get("agent"), _ai_get("entra"), _ai_get("gwcfg"), _ai_get("probe")
    ins = _ai_get("insights")
    if ins and "prisma" in nodes:
        ins.pop("ts", None); nodes["prisma"]["insights"] = ins
    hk = nodes.get("pavm-hk", {})

    # AI Agent (Ubuntu XF-Ubuntu, Streamlit)
    if not ag:
        nodes["aiagent"] = {"status": "unknown", "note": "first check pending"}
    else:
        nd = {"status": "up" if ag.get("ok") else "down",
              "metrics": [["Health", "ok" if ag.get("ok") else "fail"], ["RTT", "%s ms" % ag.get("latency_ms", "—")]]}
        if ag.get("error"): nd["error"] = ag["error"]
        if _age_note(ag, AI_FAST_INTERVAL): nd["stale"] = True
        nodes["aiagent"] = nd

    ea, ew = _ai_get("ep_agent"), _ai_get("ep_workbuddy")
    if ea and nodes.get("aiagent", {}).get("metrics") is not None:
        nodes["aiagent"]["metrics"].append(["Last AI call", ea.get("ai_last") or "—"])

    # WorkBuddy (Windows desktop agent): online state inferred from PAVM sessions + Prisma SLS logs
    if not ew:
        nodes["workbuddy"] = {"status": "unknown", "note": "first check pending"}
    else:
        online = (ew.get("sessions") or 0) > 0 or (ew.get("any_10m") or 0) > 0
        nodes["workbuddy"] = {
            "status": "up" if online else "idle",
            "metrics": [["Host", "online" if online else "idle / off"],
                        ["Last AI call", ew.get("ai_last") or "—"],
                        ["AI calls 1h", str(ew.get("ai_1h", "—"))]],
            "note": "Inferred from PAVM300-HongKong sessions and Prisma Access (SLS) traffic logs — no agent on the Windows host"}
        if ew.get("pavm_error") and ew.get("es_error"):
            nodes["workbuddy"]["status"] = "unknown"; nodes["workbuddy"]["error"] = ew["pavm_error"]

    # KOI (endpoint security on the AI endpoints)
    kc = _ai_get("koi")
    if kc.get("error"):
        nodes["koi"] = {"status": "down", "error": kc["error"]}
    elif kc.get("hosts") is not None:
        h = kc["hosts"]; ok = [n for n in KOI_AI_HOSTS if (h.get(n) or {}).get("status") == "active" and (h.get(n) or {}).get("age") is not None and h[n]["age"] <= KOI_STALE_MIN]
        nodes["koi"] = {"status": "up" if len(ok) == len(KOI_AI_HOSTS) else ("warn" if ok else "down"),
                        "metrics": [["AI endpoints", "%d/%d reporting" % (len(ok), len(KOI_AI_HOSTS))]] +
                                   [[n, (h.get(n) or {}).get("seen") or "not enrolled"] for n in KOI_AI_HOSTS],
                        "note": "KOI tenant lerb · endpoint counted as reporting when active and seen within %d min" % KOI_STALE_MIN}
        missing = [n for n in KOI_AI_HOSTS if n not in ok]
        if missing: nodes["koi"]["note"] = "not reporting: " + ", ".join(missing) + " · " + nodes["koi"]["note"]

    # Entra ID
    if not en:
        nodes["entra"] = {"status": "unknown", "note": "first check pending"}
    else:
        nd = {"status": "up" if en.get("ok") else "down",
              "metrics": [["OIDC", "ok" if en.get("ok") else "fail"], ["Device code", "yes" if en.get("device_flow") else "—"],
                          ["RTT", "%s ms" % en.get("latency_ms", "—")]]}
        if en.get("error"): nd["error"] = en["error"]
        nodes["entra"] = nd

    # AI Gateway: active probe decides, config adds context
    gw = {"metrics": []}
    if pr.get("configured"):
        gw["status"] = "up" if pr.get("gw_ok") else "down"
        if pr.get("gw_ok") and pr.get("airs_verdict") == "block": gw["status"] = "warn"
        gw["metrics"].append(["Probe", "HTTP %s · %s ms" % (pr.get("http", "—"), pr.get("latency_ms", "—"))])
        if pr.get("airs_verdict"): gw["metrics"].append(["AIRS scan", pr["airs_verdict"]])
        if pr.get("error") and not pr.get("gw_ok"): gw["error"] = pr["error"]
        elif pr.get("error"): gw["note"] = pr["error"]
        gw["probe_at"] = datetime.fromtimestamp(pr["ts"], TZ).strftime("%H:%M:%S")
    elif gc:
        gw["status"] = "up" if gc.get("ok") else "warn"
        gw["note"] = "config check only — active probe not configured (AIGW_PROBE_KEY)"
    else:
        gw["status"] = "unknown"; gw["note"] = "first check pending"
    if gc.get("error"):
        gw.setdefault("note", gc["error"])
    elif gc:
        gw["metrics"].append(["Integration", "%s · %s" % (gc.get("integration_status"), gc.get("auth_type"))])
        gw["config"] = {k: gc.get(k) for k in ("integration", "integration_status", "auth_type", "region", "provider", "provider_status", "updated")}
    nodes["aigw"] = gw

    # Bedrock: only an end-to-end probe can prove it
    if pr.get("configured") and pr.get("bedrock_ok") is True:
        nodes["bedrock"] = {"status": "up", "metrics": [["Model", "Claude Haiku 4.5"], ["Tokens", str(pr.get("tokens") or "—")], ["Region", gc.get("region") or "us-east-1"]]}
    elif pr.get("configured") and pr.get("bedrock_ok") is False:
        nodes["bedrock"] = {"status": "down", "error": pr.get("error") or "Bedrock error"}
    else:
        nodes["bedrock"] = {"status": "inferred", "note": "not verified end-to-end (probe %s)" % ("blocked/failed" if pr.get("configured") else "not configured")}

    # Prisma AIRS: inline prompt/response scan performed by the AI Gateway (seen in the probe's hook_results)
    pa = pr.get("airs") or {}
    if pr.get("configured") and (pr.get("airs_verdict") or pa):
        nodes["airs"] = {"status": "warn" if pr.get("airs_verdict") == "block" else "up",
                         "metrics": [["Prompt", pr.get("airs_verdict") or "—"], ["Response", pa.get("resp_verdict") or "—"],
                                     ["Scan", "%s ms" % pa.get("ms", "—")]],
                         "note": "Inline AIRS scan in the AI Gateway · profile %s · last verdict %s/%s" % (
                             pa.get("profile") or "?", pa.get("action") or "?", pa.get("category") or "?")}
    links["ai-airs"] = {"tunnel": "up" if (nodes.get("airs") or {}).get("status") in ("up", "warn") and pr.get("configured") else "unknown"}

    up = lambda n: (nodes.get(n) or {}).get("status") in ("up", "warn")
    links["ai-access"] = {"tunnel": "up" if up("aiagent") else "down"}
    links["ai-login"]  = {"tunnel": "up" if up("entra") else "down"}
    links["ai-lan"]    = {"tunnel": "up" if (up("aiagent") and hk.get("status") in ("up", "warn")) else "down"}
    wb_up = (nodes.get("workbuddy") or {}).get("status") == "up"
    links["wb-lan"]    = {"tunnel": "up" if (wb_up and hk.get("status") in ("up", "warn")) else "unknown"}
    links["ai-egress"] = {"tunnel": "up" if up("aigw") else ("unknown" if nodes["aigw"]["status"] == "unknown" else "down")}
    bs = nodes["bedrock"]["status"]
    links["ai-bedrock"] = {"tunnel": "up" if bs == "up" else ("down" if bs == "down" else "unknown")}

def write_atomic(snap):
    tmp = STATUS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(snap, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, STATUS_FILE)

def poll_loop():
    log("poll loop started, interval=%ds, ES=%s" % (POLL_INTERVAL, ES_URL))
    while True:
        t0 = time.time()
        try:
            snap = build_snapshot()
            write_atomic(snap)
            ups = sum(1 for n in snap["nodes"].values() if n.get("status") == "up")
            log("snapshot written: %d nodes up, %.1fs" % (ups, time.time() - t0))
        except Exception:
            log("poll cycle error:\n" + traceback.format_exc())
        dt = POLL_INTERVAL - (time.time() - t0)
        if dt > 0:
            time.sleep(dt)

# ---------------- static web server + agent 反代 ----------------
# ---------------- login gate (2026-11-20) ----------------
# Server-side session login in front of everything this server serves (page, status.json, /api/* proxy).
# Public without a session: /login.html, /assets/*, /favicon.ico and the /auth/* endpoints.
#   TOPO_AUTH=off           → kill switch: gate disabled, behaves exactly like before
#   TOPO_AUTH_USER / _PASS  → credentials (default admin / <TOPO_AUTH_PASS>)
#   TOPO_SESSION_TTL        → session lifetime in seconds (default 12 h)
import secrets as _secrets, hmac as _hmac
from urllib.parse import urlparse as _urlparse, parse_qs as _parse_qs, quote as _quote

AUTH_ON     = os.environ.get("TOPO_AUTH", "on").strip().lower() != "off"
AUTH_USER   = os.environ.get("TOPO_AUTH_USER", "admin")
AUTH_PASS   = os.environ.get("TOPO_AUTH_PASS") or _secrets.token_urlsafe(12)   # unset → random one-time password (see log)
SESSION_TTL = int(os.environ.get("TOPO_SESSION_TTL", "43200"))
AUTH_COOKIE = "nsa_session"
_SESSIONS, _FAILS = {}, {}            # token -> expiry ; client ip -> [failure timestamps]
_AUTH_LOCK = threading.Lock()
_PUBLIC_PATHS = ("/login.html", "/favicon.ico")
_PUBLIC_PREFIXES = ("/assets/", "/auth/")

def _session_ok(token):
    if not token:
        return False
    now = time.time()
    with _AUTH_LOCK:
        exp = _SESSIONS.get(token)
        if exp is None or exp < now:
            _SESSIONS.pop(token, None)
            return False
        return True

def _session_new():
    tok = _secrets.token_urlsafe(32)
    now = time.time()
    with _AUTH_LOCK:
        for k in [k for k, v in _SESSIONS.items() if v < now]:
            _SESSIONS.pop(k, None)
        _SESSIONS[tok] = now + SESSION_TTL
    return tok

def _locked_out(ip):
    """Brute-force brake: 10 failed logins from one address within 5 minutes → wait."""
    now = time.time()
    with _AUTH_LOCK:
        recent = [t for t in _FAILS.get(ip, []) if now - t < 300]
        _FAILS[ip] = recent
        return len(recent) >= 10

def _record_fail(ip):
    with _AUTH_LOCK:
        _FAILS.setdefault(ip, []).append(time.time())

log("login gate: %s (user=%s, session ttl=%ds)" % ("ON" if AUTH_ON else "OFF (TOPO_AUTH=off)", AUTH_USER, SESSION_TTL))
if AUTH_ON and not os.environ.get("TOPO_AUTH_PASS"):
    log("TOPO_AUTH_PASS is not set — generated password for user %s: %s  (set TOPO_AUTH_PASS in secrets/topo.env)" % (AUTH_USER, AUTH_PASS))


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=WEB_DIR, **kw)

    # ---- login gate ----
    def _cookie_token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == AUTH_COOKIE:
                return v.strip()
        return ""

    def _send_json(self, code, obj, extra_headers=()):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in extra_headers:
            self.send_header(k, v)
        self.end_headers()
        try: self.wfile.write(body)
        except Exception: pass

    def _gate(self):
        """True = request fully handled here (auth endpoint / redirect / 401). False = continue as before."""
        path = _urlparse(self.path).path
        if path.startswith("/auth/"):
            return self._auth_endpoint(path)
        if not AUTH_ON or path in _PUBLIC_PATHS or path.startswith(_PUBLIC_PREFIXES):
            return False
        if _session_ok(self._cookie_token()):
            return False
        if self.command == "GET" and (path == "/" or path.endswith(".html")):
            self.send_response(302)
            self.send_header("Location", "/login.html?next=" + _quote(self.path, safe=""))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True
        self._send_json(401, {"error": "authentication required"}, [("X-Auth-Required", "1")])
        return True

    def _auth_endpoint(self, path):
        ip = self.client_address[0] if self.client_address else "?"
        if path == "/auth/status" and self.command == "GET":
            self._send_json(200, {"auth": AUTH_ON, "authenticated": (not AUTH_ON) or _session_ok(self._cookie_token())})
            return True
        if path == "/auth/logout":
            tok = self._cookie_token()
            with _AUTH_LOCK:
                _SESSIONS.pop(tok, None)
            self.send_response(302)
            self.send_header("Set-Cookie", "%s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" % AUTH_COOKIE)
            self.send_header("Location", "/login.html")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True
        if path == "/auth/login" and self.command == "POST":
            if _locked_out(ip):
                self._send_json(429, {"ok": False, "error": "Too many attempts. Try again in a few minutes."})
                return True
            try:
                n = min(int(self.headers.get("Content-Length") or 0), 4096)
                raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
            except Exception:
                raw = ""
            if "json" in (self.headers.get("Content-Type") or ""):
                try: data = json.loads(raw or "{}")
                except Exception: data = {}
            else:
                data = {k: v[0] for k, v in _parse_qs(raw).items()}
            user, pw = str(data.get("username", "")), str(data.get("password", ""))
            ok = _hmac.compare_digest(user.encode(), AUTH_USER.encode()) & _hmac.compare_digest(pw.encode(), AUTH_PASS.encode())
            if not ok:
                _record_fail(ip)
                log("login failed from %s" % ip)
                time.sleep(0.6)
                self._send_json(401, {"ok": False, "error": "Invalid username or password."})
                return True
            tok = _session_new()
            log("login ok from %s" % ip)
            self._send_json(200, {"ok": True}, [("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (AUTH_COOKIE, tok, SESSION_TTL))])
            return True
        self._send_json(404, {"error": "not found"})
        return True
    def end_headers(self):
        # 2026-12-04: browsers heuristically cached index.html (stale cards) -> always revalidate HTML
        p = (self.path or "").split("?")[0]
        if p in ("", "/") or p.endswith(".html"):
            self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def log_message(self, fmt, *args):
        pass  # 静默访问日志

    # /api/* → 流式反代到 NetSec-Agentic(netsec-agent:8081)。
    # 关键：SSE 必须逐块透传、每块 flush，绝不缓冲整体，否则前端收不到增量/心跳。
    def _proxy(self, method):
        path = self.path
        if not path.startswith("/api/"):
            return False
        url = AGENT_UPSTREAM + path
        # 读请求体（POST /api/chat 带 JSON）
        body = None
        clen = self.headers.get("Content-Length")
        if clen:
            try: body = self.rfile.read(int(clen))
            except Exception: body = None
        # 透传必要请求头（去掉 Host/Content-Length，让 requests 重算）
        fwd_headers = {}
        for h in ("Content-Type", "Accept"):
            v = self.headers.get(h)
            if v: fwd_headers[h] = v
        try:
            # stream=True + 长读超时(隧道级)：agent 深查可能 1-2 分钟；连接超时短、读超时长。
            up = requests.request(
                method, url, data=body, headers=fwd_headers,
                stream=True, timeout=(6, 300),
            )
        except Exception as e:
            self.send_response(502)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            try: self.wfile.write(('{"error":"agent upstream unreachable: %s"}' % str(e)[:120]).encode())
            except Exception: pass
            return True
        # 回写状态行 + 头（透传 Content-Type；SSE 关缓冲）
        self.send_response(up.status_code)
        ct = up.headers.get("Content-Type", "application/octet-stream")
        self.send_header("Content-Type", ct)
        is_sse = "text/event-stream" in ct
        if is_sse:
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
        self.end_headers()
        try:
            # 原始字节流逐块透传；SSE 用小 chunk + flush 保证增量与心跳即时到达。
            for chunk in up.iter_content(chunk_size=1):
                if not chunk:
                    continue
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass  # 客户端断开，正常
        except Exception as e:
            log("proxy stream error:", str(e)[:120])
        finally:
            try: up.close()
            except Exception: pass
        return True

    def do_GET(self):
        if self._gate():            # login gate (no-op when TOPO_AUTH=off)
            return
        if self._proxy("GET"):
            return
        return super().do_GET()

    def do_HEAD(self):
        if self._gate():
            return
        return super().do_HEAD()

    def do_POST(self):
        if self._gate():            # login gate (no-op when TOPO_AUTH=off)
            return
        if self._proxy("POST"):
            return
        self.send_response(405); self.end_headers()

    def do_OPTIONS(self):
        if self.path.startswith("/api/"):
            # 同源(都在 8080)其实不需要 CORS，但保留 OPTIONS 兜底
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()
            return
        self.send_response(405); self.end_headers()

def serve():
    httpd = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Handler)
    log("http server on :%d serving %s" % (HTTP_PORT, WEB_DIR))
    httpd.serve_forever()

# ---------------- probe (P4 校准用) ----------------
def probe():
    """打印每台设备各命令的原始 XML 片段 + ES 聚合，用于校准解析器。不写 status.json。"""
    cmds = {
        "resources": "<show><system><resources></resources></system></show>",
        "session": "<show><session><info></info></session></show>",
        "ipsec": "<show><vpn><ipsec-sa></ipsec-sa></vpn></show>",
        "bgp": "<show><routing><protocol><bgp><peer></peer></bgp></protocol></routing></show>",
        "gp": "<show><global-protect-gateway><current-user></current-user></global-protect-gateway></show>",
    }
    for nid, cfg in DEVICES.items():
        key = (os.environ.get(cfg["key_env"]) or os.environ.get(cfg.get("key_env_legacy", ""), "")).strip()
        print("\n==================== %s (%s) key=%s ====================" % (nid, cfg["host"], "yes" if key else "MISSING"))
        if not key: continue
        for cname, cmd in cmds.items():
            try:
                res = panos_op(cfg["host"], key, cmd)
                raw = ET.tostring(res, encoding="unicode")
                print("\n----- %s ----- (%d chars)\n%s" % (cname, len(raw), raw[:1500]))
            except Exception as e:
                print("\n----- %s ----- ERROR: %s" % (cname, str(e)[:150]))
    print("\n==================== ES aggregations ====================")
    print("traffic 5m by host:", json.dumps(es_traffic_rate_by_host(5), ensure_ascii=False))
    print("threats 60m by host:", json.dumps(es_threats_by_host(60), ensure_ascii=False))
    print("sls 15m count:", es_sls_count(15))

# ---------------- main ----------------
if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--probe":
        probe(); sys.exit(0)
    if not os.path.isdir(WEB_DIR):
        log("FATAL: WEB_DIR not found:", WEB_DIR); sys.exit(1)
    # 启动即先写一份占位（若不存在），避免前端首次 404
    if not os.path.exists(STATUS_FILE):
        try:
            write_atomic({"generated_at": datetime.now(TZ).isoformat(timespec="seconds"),
                          "poll_interval": POLL_INTERVAL, "collector": "starting",
                          "nodes": {}, "links": {}})
        except Exception:
            pass
    t = threading.Thread(target=poll_loop, daemon=True)
    t.start()
    threading.Thread(target=ai_loop, daemon=True).start()
    serve()
