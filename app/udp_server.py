"""真实 UDP socket 上的 DHCPv4 风格服务端（asyncio datagram endpoint）。

OFFER/ACK 的路由选项由 app.routes 按终端选项 55（PRL）与选项 57（最大报文）
统一规划：旧终端只收选项 3；请求 121 时发完整（可分段/可重载）的 121；
容量不足时降级选项 3。每次实发都写入 engine.route_log 供 /routes/deliveries 核查。
"""
from __future__ import annotations

import asyncio
import random

from . import config, dhcp_codec as codec, routes
from .engine import Engine


class DhcpUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine):
        self.engine = engine
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport
        self.engine.log("UDP", f"DHCP UDP 服务监听 :{config.UDP_PORT}")

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            pkt = codec.decode(data)
        except codec.DhcpDecodeError as exc:
            self.engine.log("UDP_BAD", f"丢弃坏报文: {exc}")
            return
        asyncio.create_task(self._handle(pkt, addr))

    async def _handle(self, pkt: dict, addr: tuple[str, int]) -> None:
        mtype = pkt["msg_type"]
        mac = pkt["chaddr"]
        xid = pkt["xid"]
        opts = pkt["options"]
        try:
            if mtype == codec.MSG_DISCOVER:
                result = await self.engine.discover(mac)
                if not result["ok"]:
                    self._send_nak(xid, mac, addr, result["reason_text"])
                    return
                self._send_routed_reply(codec.MSG_OFFER, xid, mac, result, addr, pkt)
            elif mtype == codec.MSG_REQUEST:
                wanted = codec.read_option_ip(opts, codec.OPT_REQUESTED_IP)
                result = await self.engine.request(mac, wanted)
                if not result["ok"]:
                    self._send_nak(xid, mac, addr, result["reason_text"])
                    return
                self._send_routed_reply(codec.MSG_ACK, xid, mac, result, addr, pkt)
            elif mtype == codec.MSG_RELEASE:
                result = await self.engine.release(mac)
                # 演练简化：RELEASE 也回 ACK，便于客户端确认（RFC 里服务器不回应）
                lease = self.engine.store.get_lease(mac)
                if lease is None and result.get("released"):
                    # 已删除，构造一个仅用于回包的 ACK
                    result = {"ok": True, "ip": result["released"],
                              "expires_at": self.engine.clock.now(), "lease_ttl": 0}
                    self._send_routed_reply(codec.MSG_ACK, xid, mac, result, addr, pkt)
            else:
                self.engine.log("UDP", f"暂不支持的消息类型 {pkt['msg_name']}，忽略")
        except Exception as exc:  # noqa: BLE001 - 演练平台不能让单包打挂进程
            self.engine.log("UDP_ERR", f"处理 {mac} 报文异常: {exc!r}")

    def _route_context(self, req_pkt: dict) -> tuple[list[int], int | None]:
        """从请求报文提取选项 55 参数请求列表与选项 57 最大报文长度。"""
        opts = req_pkt["options"]
        prl_raw = opts.get(codec.OPT_PARAM_REQUEST_LIST)
        prl = list(prl_raw) if prl_raw else None
        max_size = codec.read_option_u16(opts, codec.OPT_MAX_DHCP_MSG_SIZE)
        return prl or [], max_size

    def _send_routed_reply(self, mtype: int, xid: int, mac: str, result: dict,
                           addr: tuple[str, int], req_pkt: dict) -> None:
        prl, max_size = self._route_context(req_pkt)
        table = self.engine.route_table
        plan = routes.plan_delivery(
            table, prl=prl, max_msg_size=max_size,
            policy=table.overflow_policy, lease_ttl=result.get("lease_ttl") or 0,
        )
        pkt_bytes = routes.build_reply_packet(
            plan, msg_type=mtype, xid=xid, mac=mac,
            yiaddr=result["ip"], siaddr=config.SERVER_IP,
            lease_ttl=result.get("lease_ttl") or 0,
        )
        assert self.transport is not None
        self.transport.sendto(pkt_bytes, addr)

        # 以实际发出的字节反解审计，保证 /routes/deliveries 记录的就是“实发”
        try:
            sent_pkt = codec.decode(pkt_bytes)
            sent_routes = routes.extract_sent_routes(sent_pkt)
            tlv_counts = routes.count_121_tlvs(sent_pkt)
            record = {
                "sim_now": self.engine.clock.now(),
                "msg_type": codec.MSG_NAMES[mtype],
                "mac": mac,
                "xid": xid,
                "client_addr": f"{addr[0]}:{addr[1]}",
                "yiaddr": result["ip"],
                "prl": prl,
                "client_max_msg_size": max_size if max_size is not None else config.DEFAULT_MAX_MSG_SIZE,
                "size_limit": plan.limit,
                "strategy": plan.strategy,
                "packet_size": len(pkt_bytes),
                "within_size_limit": len(pkt_bytes) <= plan.limit,
                "option_3": codec.read_option_ip(sent_pkt["options"], codec.OPT_ROUTER),
                "overload_mode": sent_pkt["overload"]["mode"] if sent_pkt["overload"] else None,
                "option_121_tlv_count": tlv_counts["total"],
                "option_121_tlv_regions": {k: v for k, v in tlv_counts.items() if k != "total"},
                "sent_routes": sent_routes,
                "route_count_sent": len(sent_routes),
                "omitted_routes": plan.omitted,
                "omitted_count": len(plan.omitted),
                "requested_121": codec.OPT_CLASSLESS_STATIC_ROUTE in prl,
            }
            self.engine.route_log.add(record)
        except Exception as exc:  # noqa: BLE001 - 审计失败不能影响发包
            self.engine.log("ROUTE_AUDIT_ERR", f"路由下发审计记录失败: {exc!r}")
            record = None

        route_summary = self._route_summary(plan, record)
        self.engine.log(
            "UDP_TX",
            f"-> {addr[0]}:{addr[1]} {codec.MSG_NAMES[mtype]} {result['ip']} (xid={xid}) "
            f"路由策略={plan.strategy} 包长={len(pkt_bytes)}/{plan.limit} {route_summary}",
        )

    @staticmethod
    def _route_summary(plan: routes.DeliveryPlan, record: dict | None) -> str:
        if plan.strategy == routes.STRATEGY_OPTION3:
            om = len(plan.omitted)
            return f"选项3网关={plan.sent_option3}；省略CIDR {om} 条"
        n = len(plan.sent_routes)
        regions = ""
        if plan.strategy == routes.STRATEGY_OVERLOAD:
            regions = f"，重载mode={plan.overload_mode}"
        return f"选项121共 {n} 条路由(含默认路由)，TLV段={len(plan.segments)}{regions}"

    def _send_nak(self, xid: int, mac: str, addr: tuple[str, int], reason: str | None) -> None:
        pkt = codec.encode(
            msg_type=codec.MSG_NAK, xid=xid, chaddr=mac,
            siaddr=config.SERVER_IP,
            options={codec.OPT_SERVER_ID: codec.option_ip(codec.OPT_SERVER_ID, config.SERVER_IP)[1]},
        )
        assert self.transport is not None
        self.transport.sendto(pkt, addr)
        self.engine.log("UDP_TX", f"-> {addr[0]}:{addr[1]} NAK (xid={xid}) {reason or ''}")


async def start_udp_server(engine: Engine) -> tuple[asyncio.DatagramTransport, DhcpUdpProtocol]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: DhcpUdpProtocol(engine),
        local_addr=("0.0.0.0", config.UDP_PORT),
    )
    return transport, protocol


def new_xid() -> int:
    return random.randint(1, 0xFFFFFFFF)
