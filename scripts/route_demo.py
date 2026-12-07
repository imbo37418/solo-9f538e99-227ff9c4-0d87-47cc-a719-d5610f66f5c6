#!/usr/bin/env python3
"""多网段路由下发演示（HTTP 配置 + 真实 UDP 握手，仅依赖标准库 + httpx）。

覆盖需求的四个自测点：
  1. 旧终端：选项 55 不含 121（含完全不发 55 的情形）→ 只收选项 3，地址照常；
  2. 完整 121：表较小时单个 121 TLV 发全，含 0.0.0.0/0 默认路由；
  3. 分段：36 条 /24 + 默认路由超过 255 字节单选项 → 常规区多个 121 TLV，整表可重组；
  4. 容量不足：48 条 /24 且选项 57=300 → 降级只发选项 3，/routes/deliveries 可查省略网段；
  另演示 48 条表在 576 下用选项 52 重载（sname/file）保全整表。

用法（先 `docker compose up --build`，或 bash scripts/run_local.sh）：
  python scripts/route_demo.py --http http://127.0.0.1:9101 --server 127.0.0.1 --port 6767
在容器内也可：
  docker compose exec server-a python scripts/route_demo.py \
      --http http://127.0.0.1:8000 --server 127.0.0.1 --port 6767
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import dhcp_codec as codec  # noqa: E402
from app import routes as route_mod  # noqa: E402
from scripts import udp_probe  # noqa: E402

GATEWAY = "10.0.0.1"

DEMO_ROUTES = [
    ("10.10.0.0/16", "10.0.0.254"),
    ("10.20.0.0/16", "10.0.0.254"),
    ("10.30.0.0/16", "10.0.0.254"),
    ("10.40.0.0/16", "10.0.0.254"),
    ("10.50.0.0/16", "10.0.0.254"),
    ("10.60.1.0/24", "10.0.0.253"),
    ("10.60.2.0/24", "10.0.0.253"),
    ("172.16.0.0/12", "10.0.0.254"),
    ("192.168.10.0/24", "10.0.0.254"),
    ("192.168.20.0/24", "10.0.0.254"),
    ("192.168.30.0/24", "10.0.0.254"),
    ("192.168.40.0/24", "10.0.0.254"),
]

SEG_ROUTES = [(f"10.200.{i}.0/24", "10.0.0.254") for i in range(36)]
CAP_ROUTES = [(f"10.201.{i}.0/24", "10.0.0.254") for i in range(48)]

LEGACY_PRL = [1, 3, 51, 54]
MODERN_PRL = [1, 3, 51, 54, 121]
ROUTE_PRL = [121]

failures: list[str] = []


def line(title: str) -> None:
    print(f"\n{'='*72}\n{title}\n{'='*72}")


def check(name: str, ok: bool, detail: str = "") -> None:
    flag = "PASS" if ok else "FAIL"
    print(f"  [{flag}] {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        failures.append(name)


def post_config(http: httpx.Client, routes_list: list[tuple[str, str]],
                gateway: str = GATEWAY, policy: str = "auto") -> httpx.Response:
    return http.post("/routes/config", json={
        "default_gateway": gateway,
        "routes": [{"cidr": c, "next_hop": nh} for c, nh in routes_list],
        "overflow_policy": policy,
    })


def udp_handshake(server: tuple[str, int], mac: str, prl: list[int], size: int | None):
    offer = udp_probe.discover(server, mac, prl=prl, max_msg_size=size)
    if offer["msg_type"] == codec.MSG_NAK:
        return offer, None
    ack = udp_probe.request_offer(server, offer, mac, prl=prl, max_msg_size=size)
    return offer, ack


def print_routes(pkt: dict, indent: str = "    ") -> None:
    opt3 = codec.read_option_ip(pkt["options"], codec.OPT_ROUTER)
    if opt3:
        print(f"{indent}选项3 Router = {opt3}")
    tlvs = route_mod.count_121_tlvs(pkt)
    if tlvs["total"]:
        sent = route_mod.extract_sent_routes(pkt)
        print(f"{indent}选项121 共 {len(sent)} 条；TLV 段 {tlvs['total']} "
              f"(常规 {tlvs['options']}/file {tlvs['file']}/sname {tlvs['sname']})")
        for r in sent:
            tag = "  <- 默认路由" if r["prefix"] == 0 else ""
            print(f"{indent}  {r['cidr']:<18} -> {r['next_hop']}{tag}")
    ov = pkt.get("overload")
    if ov:
        print(f"{indent}选项52 Overload mode={ov['mode']}")
    print(f"{indent}回包 {pkt['raw_length']} 字节")


def latest_delivery(http: httpx.Client, mac: str, tries: int = 10) -> dict | None:
    for _ in range(tries):
        data = http.get("/routes/deliveries", params={"limit": 20}).json()["deliveries"]
        for rec in data:
            if rec.get("mac") == mac:
                return rec
        time.sleep(0.2)
    return None


def wait_health(http: httpx.Client, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if http.get("/health", timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    raise RuntimeError("HTTP 控制台未就绪")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--http", default="http://127.0.0.1:9101")
    ap.add_argument("--server", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=6767)
    args = ap.parse_args()

    http = httpx.Client(base_url=args.http, timeout=5.0)
    udp_server = (args.server, args.port)
    wait_health(http)
    print(f"目标：HTTP {args.http}；UDP {udp_server}")

    cfg0 = http.get("/routes/config").json()
    print(f"当前路由表来源={cfg0['source']}，网关={cfg0['default_gateway']}，"
          f"CIDR 条数={cfg0['route_count']}")

    # ---- 0) 无效配置沿用原表 ------------------------------------------------
    line("0) 配置校验：非法表整体拒绝，原表不变")
    before = http.get("/routes/config").json()
    r = post_config(http, CAP_ROUTES + [("10.202.0.0/24", "10.0.0.254")])  # 49 条
    check("49 条路由被拒绝(422)", r.status_code == 422, f"status={r.status_code}")
    after_bad = http.get("/routes/config").json()
    check("拒绝后原表仍在", after_bad["route_count"] == before["route_count"]
          and after_bad["default_gateway"] == before["default_gateway"],
          f"before={before['route_count']}条 after={after_bad['route_count']}条")
    r = http.post("/routes/config", json={"default_gateway": "999.1.1.1", "routes": []})
    check("非法网关被拒绝(422)", r.status_code == 422)
    r = http.post("/routes/config", json={
        "default_gateway": GATEWAY,
        "routes": [{"cidr": "10.0.0.0/33", "next_hop": "10.0.0.254"}]})
    check("非法 CIDR 前缀被拒绝(422)", r.status_code == 422)

    # 写入标准演示表
    r = post_config(http, DEMO_ROUTES)
    check("写入 12 条演示路由(200)", r.status_code == 200, r.text[:120])

    # ---- 1) 旧终端：PRL 不含 121 → 只发选项 3 -------------------------------
    line("1) 旧终端（PRL=[1,3,51,54]，不请求 121）→ 仅选项 3")
    mac1 = "02:00:00:70:00:01"
    offer1, ack1 = udp_handshake(udp_server, mac1, LEGACY_PRL, 576)
    check("OFFER 消息类型正确", offer1["msg_type"] == codec.MSG_OFFER, offer1["msg_name"])
    check("OFFER 分到地址", bool(offer1["yiaddr"]) and offer1["yiaddr"] != "0.0.0.0",
          offer1["yiaddr"])
    check("OFFER 携带选项3=网关",
          codec.read_option_ip(offer1["options"], codec.OPT_ROUTER) == GATEWAY)
    check("OFFER 不携带选项121",
          route_mod.count_121_tlvs(offer1)["total"] == 0)
    check("OFFER 不超过 576 字节", offer1["raw_length"] <= 576, f"{offer1['raw_length']}")
    print_routes(offer1)
    check("REQUEST 后收到 ACK", ack1 is not None and ack1["msg_type"] == codec.MSG_ACK,
          ack1["msg_name"] if ack1 else "无响应")
    check("ACK 与 OFFER 地址一致", ack1 and ack1["yiaddr"] == offer1["yiaddr"])
    rec1 = latest_delivery(http, mac1)
    check("审计记录策略=option3 且省略 12 条 CIDR",
          rec1 is not None and rec1["strategy"] == "option3" and rec1["omitted_count"] == 12,
          f"rec={rec1['strategy'] if rec1 else None} omitted={rec1['omitted_count'] if rec1 else None}")

    # ---- 2) 现代终端请求 121：完整单 TLV，含默认路由 ------------------------
    line("2) 请求选项121（12 条表）→ 完整 121，含 0.0.0.0/0 默认路由")
    mac2 = "02:00:00:70:00:02"
    offer2, ack2 = udp_handshake(udp_server, mac2, MODERN_PRL, 576)
    check("OFFER 类型", offer2["msg_type"] == codec.MSG_OFFER)
    routes2 = route_mod.extract_sent_routes(offer2)
    check("121 解出 13 条（默认+12）", len(routes2) == 13, f"实际 {len(routes2)}")
    check("包含默认路由 0.0.0.0/0 -> 网关",
          any(r["cidr"] == "0.0.0.0/0" and r["next_hop"] == GATEWAY for r in routes2))
    check("单个 121 TLV（未触发分段）",
          route_mod.count_121_tlvs(offer2)["total"] == 1,
          str(route_mod.count_121_tlvs(offer2)))
    check("整包 ≤ 576", offer2["raw_length"] <= 576, f"{offer2['raw_length']}")
    print_routes(offer2)
    check("ACK 成功且地址一致", ack2 and ack2["msg_type"] == codec.MSG_ACK
          and ack2["yiaddr"] == offer2["yiaddr"])
    rec2 = latest_delivery(http, mac2)
    check("审计策略=option121，无省略",
          rec2 and rec2["strategy"] == "option121" and rec2["omitted_count"] == 0,
          rec2["strategy"] if rec2 else "无记录")

    # ---- 3) 分段：36 条 /24（值 293 字节）→ 常规区 2 个 121 TLV -------------
    line("3) 分段自测（36 条 /24 + 默认，121 值 293 字节 > 255）")
    r = post_config(http, SEG_ROUTES)
    check("写入 36 条分段表(200)", r.status_code == 200)
    mac3 = "02:00:00:70:00:03"
    offer3, ack3 = udp_handshake(udp_server, mac3, ROUTE_PRL, 576)
    tlvs3 = route_mod.count_121_tlvs(offer3)
    routes3 = route_mod.extract_sent_routes(offer3)
    check("OFFER 类型", offer3["msg_type"] == codec.MSG_OFFER)
    check("常规区出现 2 个 121 TLV（RFC3396 分段）", tlvs3["options"] == 2, str(tlvs3))
    check("重组后完整 37 条（默认+36）", len(routes3) == 37, f"实际 {len(routes3)}")
    seg_lens = [len(v) for c, v in offer3["option_list"]
                if c == codec.OPT_CLASSLESS_STATIC_ROUTE]
    check("每个 121 TLV 值均 ≤255", all(n <= 255 for n in seg_lens), f"段长={seg_lens}")
    check("整包 ≤ 576", offer3["raw_length"] <= 576, f"{offer3['raw_length']}")
    print_routes(offer3)
    check("ACK 成功", ack3 and ack3["msg_type"] == codec.MSG_ACK)
    rec3 = latest_delivery(http, mac3)
    check("审计策略=option121_segmented",
          rec3 and rec3["strategy"] == "option121_segmented"
          and rec3["option_121_tlv_count"] == 2,
          rec3["strategy"] if rec3 else "无记录")

    # ---- 4) 容量不足：48 条 + 选项57=300 → 只发选项 3，地址照常 --------------
    line("4) 容量不足自测（48 条 /24，客户端选项57=300）→ 降级选项3 + 省略审计")
    r = post_config(http, CAP_ROUTES)
    check("写入 48 条满表(200)", r.status_code == 200)
    mac4 = "02:00:00:70:00:04"
    offer4, ack4 = udp_handshake(udp_server, mac4, ROUTE_PRL, 300)
    check("OFFER 仍正常发放地址", offer4["msg_type"] == codec.MSG_OFFER
          and bool(offer4["yiaddr"]), offer4["yiaddr"])
    check("回包 ≤ 选项57 声明的 300 字节", offer4["raw_length"] <= 300,
          f"{offer4['raw_length']}")
    check("降级为选项3=网关",
          codec.read_option_ip(offer4["options"], codec.OPT_ROUTER) == GATEWAY)
    check("未发送 121", route_mod.count_121_tlvs(offer4)["total"] == 0)
    print_routes(offer4)
    check("容量不足时 REQUEST 仍收到 ACK（地址照常发放）",
          ack4 and ack4["msg_type"] == codec.MSG_ACK and ack4["yiaddr"] == offer4["yiaddr"],
          ack4["msg_name"] if ack4 else "无响应")
    rec4 = latest_delivery(http, mac4)
    check("审计策略=option3 且省略 48 个网段",
          rec4 and rec4["strategy"] == "option3" and rec4["omitted_count"] == 48
          and rec4["within_size_limit"] is True,
          f"strategy={rec4['strategy'] if rec4 else None} "
          f"omitted={rec4['omitted_count'] if rec4 else None}")
    if rec4 and rec4["omitted_routes"]:
        print("    省略示例:", rec4["omitted_routes"][0])

    # ---- 5) 选项重载保全：同样 48 条，选项57=576 ----------------------------
    line("5) 选项重载保全（48 条 /24，选项57=576 → 52 重载 + 常规区分段）")
    mac5 = "02:00:00:70:00:05"
    offer5, ack5 = udp_handshake(udp_server, mac5, ROUTE_PRL, 576)
    tlvs5 = route_mod.count_121_tlvs(offer5)
    routes5 = route_mod.extract_sent_routes(offer5)
    check("OFFER 正常", offer5["msg_type"] == codec.MSG_OFFER and bool(offer5["yiaddr"]))
    check("使用选项52 重载", offer5.get("overload") is not None
          and offer5["overload"]["mode"] in (1, 2, 3),
          str(offer5.get("overload")))
    check("整包 ≤ 576", offer5["raw_length"] <= 576, f"{offer5['raw_length']}")
    check("重载后仍保全全部 49 条路由（默认+48）", len(routes5) == 49,
          f"实际重组 {len(routes5)}")
    check("121 TLV 分布在多个区域", tlvs5["total"] >= 2 and tlvs5["file"] + tlvs5["sname"] >= 1,
          str(tlvs5))
    print_routes(offer5)
    check("ACK 成功", ack5 and ack5["msg_type"] == codec.MSG_ACK)
    rec5 = latest_delivery(http, mac5)
    check("审计策略=overload 且无省略",
          rec5 and rec5["strategy"] == "overload" and rec5["omitted_count"] == 0
          and rec5["route_count_sent"] == 49,
          f"strategy={rec5['strategy'] if rec5 else None}")

    # ---- 6) /docs 审计汇总 ---------------------------------------------------
    line("6) GET /routes/deliveries 最近实发记录（/docs 同接口可查）")
    recs = http.get("/routes/deliveries", params={"limit": 10}).json()["deliveries"]
    for rec in recs[:8]:
        print(f"  #{rec['seq']:<3} {rec['msg_type']:<5} {rec['mac']} "
              f"策略={rec['strategy']:<20} 包长={rec['packet_size']}/{rec['size_limit']} "
              f"发路由={len(rec['sent_routes'])} 省略={rec['omitted_count']}")
    check("审计日志包含本次 5 次 UDP 下发", len(recs) >= 5, f"记录数={len(recs)}")

    # 恢复标准演示表，方便后续手工客户端查看
    post_config(http, DEMO_ROUTES)
    preview = http.get("/routes/preview", params={"prl": "121", "max_size": 576}).json()["plan"]
    print(f"\n已恢复演示表；/routes/preview?prl=121&max_size=576 -> "
          f"{preview['strategy']}，{preview['route_count_sent']} 条路由，"
          f"包长 {preview['total_packet_size']}")

    line("演示结论")
    if failures:
        print(f"存在 {len(failures)} 项失败: {failures}")
        return 1
    print("全部自测点通过：旧终端选项3 / 完整121含默认路由 / 超长分段 / 容量不足降级并审计 / 重载保全。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
