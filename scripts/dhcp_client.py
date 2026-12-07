#!/usr/bin/env python3
"""真实 UDP DHCPv4 风格客户端（仅用标准库 + 项目 codec）。

用法：
  python scripts/dhcp_client.py discover --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:01
  python scripts/dhcp_client.py request  --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:01 [--requested-ip 10.0.0.16]
  python scripts/dhcp_client.py renew    --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:01
  python scripts/dhcp_client.py release  --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:01
  python scripts/dhcp_client.py full      --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:02
    [--prl 1,3,51,54,121] [--max-msg-size 576]

路由演示要点：
  --prl 1,3,51,54          旧终端参数列表（不含 121）→ 服务端只回选项 3
  --prl 1,3,51,54,121      现代终端请求无类静态路由 → 回完整选项 121（含默认路由，可分段/重载）
  --max-msg-size 300       声明小报文上限 → 触发容量兜底（只发选项 3 + 审计省略网段）
"""
from __future__ import annotations

import argparse
import random
import socket
import struct
import sys

sys.path.insert(0, ".")
from app import dhcp_codec as codec  # noqa: E402
from app import routes as route_mod  # noqa: E402


def exchange(server: str, port: int, packet: bytes, timeout: float = 3.0) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, port))
        data, addr = sock.recvfrom(4096)
    finally:
        sock.close()
    pkt = codec.decode(data)
    pkt["_from"] = f"{addr[0]}:{addr[1]}"
    return pkt


def parse_prl(text: str | None) -> list[int] | None:
    if not text:
        return None
    codes = []
    for part in text.split(","):
        part = part.strip()
        if part:
            codes.append(int(part))
    return codes


def print_routes(resp: dict) -> None:
    """把回包里的选项 3 / 121（含分段与重载）按人读方式打印出来。"""
    opt3 = codec.read_option_ip(resp["options"], codec.OPT_ROUTER)
    if opt3:
        print(f"  选项3  Router(默认网关) = {opt3}")
    prl_note = ""
    ov = resp.get("overload")
    if ov:
        prl_note = f"；选项52 重载 mode={ov['mode']}（sname={len(ov['sname'])}个TLV, file={len(ov['file'])}个TLV）"
    tlv_counts = route_mod.count_121_tlvs(resp)
    if tlv_counts["total"]:
        sent = route_mod.extract_sent_routes(resp)
        print(f"  选项121 Classless-Static-Route：{len(sent)} 条路由，"
              f"TLV 段数={tlv_counts['total']}（常规区 {tlv_counts['options']}"
              f"/file {tlv_counts['file']}/sname {tlv_counts['sname']}）{prl_note}")
        for r in sent:
            mark = " (默认路由)" if r["prefix"] == 0 else ""
            print(f"    {r['cidr']:<18} -> {r['next_hop']}{mark}")
    elif ov is None and opt3:
        print("  选项121：本回包未携带（终端未请求或容量降级为选项3）")
    if resp.get("raw_length"):
        print(f"  回包总长 {resp['raw_length']} 字节")


def main() -> int:
    ap = argparse.ArgumentParser(description="UDP DHCPv4 演练客户端（支持选项 55/57 与 121 路由展示）")
    ap.add_argument("action", choices=["discover", "request", "renew", "release", "full"])
    ap.add_argument("--server", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=6767)
    ap.add_argument("--mac", required=True)
    ap.add_argument("--requested-ip", default=None)
    ap.add_argument("--xid", type=lambda x: int(x, 0), default=None)
    ap.add_argument("--prl", default=None,
                    help="选项55 参数请求列表，逗号分隔，如 1,3,51,54,121；不传则不发选项55")
    ap.add_argument("--max-msg-size", type=int, default=None,
                    help="选项57 最大 DHCP 报文字节数，如 576；不传则服务端按缺省 576")
    args = ap.parse_args()

    mac = codec.normalize_mac(args.mac)
    xid = args.xid or random.randint(1, 0xFFFFFFFF)
    prl = parse_prl(args.prl)

    def client_options(extra: dict | None = None) -> dict:
        opts = dict(extra or {})
        if prl is not None:
            opts[codec.OPT_PARAM_REQUEST_LIST] = bytes(prl)
        if args.max_msg_size is not None:
            opts[codec.OPT_MAX_DHCP_MSG_SIZE] = struct.pack("!H", args.max_msg_size)
        return opts

    def send(mtype: int, options: dict | None = None, use_xid: int | None = None) -> dict:
        pkt = codec.encode(msg_type=mtype, xid=use_xid or xid, chaddr=mac,
                           options=client_options(options))
        return exchange(args.server, args.port, pkt)

    if args.action == "discover":
        resp = send(codec.MSG_DISCOVER)
    elif args.action == "request":
        opts = {}
        if args.requested_ip:
            opts[codec.OPT_REQUESTED_IP] = codec.option_ip(codec.OPT_REQUESTED_IP, args.requested_ip)[1]
        resp = send(codec.MSG_REQUEST, opts)
    elif args.action == "renew":
        resp = send(codec.MSG_REQUEST)
    elif args.action == "release":
        resp = send(codec.MSG_RELEASE)
    else:  # full 四步握手
        r1 = send(codec.MSG_DISCOVER, use_xid=xid)
        if r1["msg_type"] == codec.MSG_NAK:
            print("DISCOVER 收到 NAK")
            return 2
        print(f"DISCOVER -> OFFER {r1['yiaddr']} (xid={r1['xid']}, from {r1['_from']})")
        print_routes(r1)
        opts = {codec.OPT_REQUESTED_IP: codec.option_ip(codec.OPT_REQUESTED_IP, r1["yiaddr"])[1]}
        resp = send(codec.MSG_REQUEST, opts, use_xid=xid + 1)
        print(f"REQUEST -> ACK/NAK {resp['yiaddr']}")
        print_routes(resp)

    name = resp["msg_name"]
    ttl = codec.read_option_u32(resp["options"], codec.OPT_LEASE_TIME)
    server_id = codec.read_option_ip(resp["options"], codec.OPT_SERVER_ID)
    print(f"{args.action.upper()} -> {name} yiaddr={resp['yiaddr']} lease_time={ttl} "
          f"server_id={server_id} xid={resp['xid']} from={resp['_from']}")
    if args.action != "full":
        print_routes(resp)
    return 0 if name != "NAK" else 2


if __name__ == "__main__":
    raise SystemExit(main())
