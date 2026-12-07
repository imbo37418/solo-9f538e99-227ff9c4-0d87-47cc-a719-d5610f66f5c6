"""多网段路由下发：配置校验、RFC 3442 选项 121 编码、RFC 3396 分段、
选项 57 容量预算与选项 52 重载（overload）装箱。

规则（对应本次需求）：
- 每个服务器本端维护一张路由表：1 个默认网关（选项 3）+ 最多 48 条 IPv4 CIDR
  静态路由（各带自己的下一跳）；非法配置整体拒绝，沿用原表。
- OFFER/ACK 按终端选项 55（参数请求列表）决定：
  * 列表不含 121（或终端根本没发 55）→ 只发选项 3（默认网关），兼容旧终端；
  * 列表含 121 → 发完整 121，其中包含 0.0.0.0/0 → 默认网关 的默认路由。
- 单个选项值不得超过 255 字节；超出时把 121 的值按 RFC 3396 切成多个同码 TLV。
- 整个回包长度不得超过选项 57 声明的最大报文，缺省 576。
- 常规选项区（240 字节固定头之后的 TLV 区）放不下整表时：
  * auto 策略先尝试用选项 52 把剩余 121 段装进 sname/file 字段保全整表；
  * 仍放不下则降级为只发选项 3，地址照常发放，并记录被省略的网段。
"""
from __future__ import annotations

import ipaddress
import struct
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from . import config, dhcp_codec as codec

ROUTE_KV_KEY = "route_config_v1"

#: 常规 DHCP 选项区里各必带 TLV 的线长（code+len+value）
MSGTYPE_TLV_LEN = 3                 # 选项 53：encode 自动置于选项区最前
SERVER_ID_TLV_LEN = 6              # 选项 54：2 + 4
LEASE_TIME_TLV_LEN = 6             # 选项 51：2 + 4
BASE_OPTION_TLV_LEN = SERVER_ID_TLV_LEN + LEASE_TIME_TLV_LEN  # 我们显式放入的基础选项
END_TLV_LEN = 1                     # 选项 255
OVERLOAD_TLV_LEN = 3               # 选项 52：code(1)+len(1)+value(1)
#: 常规选项区相对“240 字节固定前缀”的固定开销（53 + 54 + 51 + END）
REGULAR_FIXED_OVERHEAD = MSGTYPE_TLV_LEN + BASE_OPTION_TLV_LEN + END_TLV_LEN


class RouteConfigError(ValueError):
    """路由配置非法；调用方应返回 422 且不得替换当前生效表。"""

    def __init__(self, message: str, errors: list[str] | None = None):
        super().__init__(message)
        self.message = message
        self.errors = errors or [message]


# ---------------------------------------------------------------------------
# 数据模型与校验
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RouteEntry:
    cidr: str          # 规范化后的 CIDR，如 10.10.0.0/16
    prefix: int        # 前缀长度 0..32
    network: str       # 网络地址（主机位清零），如 10.10.0.0
    next_hop: str      # 下一跳 IPv4

    def to_dict(self) -> dict[str, str]:
        return {"cidr": self.cidr, "next_hop": self.next_hop}


@dataclass
class RouteTable:
    default_gateway: str
    routes: list[RouteEntry] = field(default_factory=list)
    overflow_policy: str = "auto"   # auto | overload | option3

    def all_121_entries(self) -> list[RouteEntry]:
        """选项 121 的完整条目：默认路由（0/0 → 网关）在前，其余 CIDR 在后。"""
        default = RouteEntry("0.0.0.0/0", 0, "0.0.0.0", self.default_gateway)
        return [default, *self.routes]

    def to_dict(self) -> dict[str, Any]:
        return {
            "default_gateway": self.default_gateway,
            "routes": [r.to_dict() for r in self.routes],
            "max_routes": config.MAX_ROUTES,
            "overflow_policy": self.overflow_policy,
            "route_count": len(self.routes),
        }

    def to_json(self) -> str:
        import json

        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> "RouteTable":
        import json

        return cls.from_dict(json.loads(raw))

    @classmethod
    def from_dict(cls, data: Any) -> "RouteTable":
        """严格校验并构造；任何非法项抛 RouteConfigError（整张表不生效）。"""
        if not isinstance(data, dict):
            raise RouteConfigError("配置必须是 JSON 对象")
        errors: list[str] = []

        gw_raw = data.get("default_gateway")
        gateway = _validate_ipv4(gw_raw, "默认网关", errors)

        policy = data.get("overflow_policy", "auto")
        if policy not in ("auto", "overload", "option3"):
            errors.append(f"overflow_policy 只能是 auto/overload/option3，收到 {policy!r}")
            policy = "auto"

        raw_routes = data.get("routes", [])
        if not isinstance(raw_routes, list):
            raise RouteConfigError("routes 必须是数组")
        if len(raw_routes) > config.MAX_ROUTES:
            errors.append(f"最多配置 {config.MAX_ROUTES} 条 CIDR 路由，当前 {len(raw_routes)} 条")

        entries: list[RouteEntry] = []
        seen: set[str] = set()
        for idx, item in enumerate(raw_routes):
            where = f"第 {idx + 1} 条路由"
            if not isinstance(item, dict):
                errors.append(f"{where} 必须是对象 {{cidr, next_hop}}")
                continue
            cidr_raw = item.get("cidr")
            nh_raw = item.get("next_hop")
            entry = _parse_cidr_entry(cidr_raw, nh_raw, where, errors)
            if entry is None:
                continue
            if entry.prefix == 0:
                errors.append(
                    f"{where} 是 0.0.0.0/0 默认路由；默认路由请通过 default_gateway 设置，"
                    "系统会自动把它写入选项 121"
                )
                continue
            if entry.cidr in seen:
                errors.append(f"{where} 与其它路由重复: {entry.cidr}")
                continue
            seen.add(entry.cidr)
            entries.append(entry)

        if errors:
            raise RouteConfigError("路由配置校验失败，已沿用原表", errors)
        return cls(default_gateway=gateway, routes=entries, overflow_policy=policy)


def _validate_ipv4(value: Any, label: str, errors: list[str]) -> str:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label}缺失或不是字符串")
        return "0.0.0.0"
    text = value.strip()
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        errors.append(f"{label}不是合法 IPv4 地址: {value!r}")
        return "0.0.0.0"
    if addr.is_unspecified:
        errors.append(f"{label}不能是 0.0.0.0")
    if addr.is_multicast:
        errors.append(f"{label}不能是组播地址: {text}")
    return str(addr)


def _parse_cidr_entry(cidr_raw: Any, nh_raw: Any, where: str,
                      errors: list[str]) -> RouteEntry | None:
    if not isinstance(cidr_raw, str) or "/" not in cidr_raw:
        errors.append(f"{where} cidr 必须是形如 10.10.0.0/16 的 IPv4 CIDR")
        return None
    net_text, _, prefix_text = cidr_raw.strip().partition("/")
    if not prefix_text.isdigit():
        errors.append(f"{where} CIDR 前缀长度必须是 0..32 的整数: {cidr_raw!r}")
        return None
    prefix = int(prefix_text)
    if not 0 <= prefix <= 32:
        errors.append(f"{where} CIDR 前缀长度越界(0..32): {prefix}")
        return None
    try:
        network = ipaddress.IPv4Network(f"{net_text}/{prefix}", strict=False)
    except ValueError:
        errors.append(f"{where} CIDR 网络地址非法: {cidr_raw!r}")
        return None
    nh = _validate_ipv4(nh_raw, f"{where} 的下一跳", errors)
    if nh == "0.0.0.0":
        return None
    return RouteEntry(
        cidr=str(network),
        prefix=prefix,
        network=str(network.network_address),
        next_hop=nh,
    )


def table_from_env(server_id: str) -> RouteTable | None:
    """从 DEFAULT_GATEWAY / ROUTES 环境变量构造初始表；未配置返回 None。"""
    if not config.DEFAULT_GATEWAY and not config.ROUTES_RAW:
        return None
    routes: list[dict[str, str]] = []
    for chunk in config.ROUTES_RAW.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        sep = ":" if ":" in chunk else "="
        cidr, _, nh = chunk.partition(sep)
        routes.append({"cidr": cidr.strip(), "next_hop": nh.strip()})
    gateway = config.DEFAULT_GATEWAY or config.SERVER_IP
    # 环境变量是运维预置，若非法直接抛错比静默更利于发现 compose 配置问题
    return RouteTable.from_dict({
        "default_gateway": gateway,
        "routes": routes,
        "overflow_policy": "auto",
    })


def builtin_table(server_id: str) -> RouteTable:
    """无环境变量、无持久化配置时的内置演示表（多网段迁移故事）。"""
    gateway = config.SERVER_IP  # A -> 10.0.0.1, B -> 10.0.0.2
    raw_routes = [
        ("10.10.0.0/16", "10.0.0.254"),    # 装机镜像-构建网段
        ("10.20.0.0/16", "10.0.0.254"),    # 装机镜像-测试网段
        ("10.30.0.0/16", "10.0.0.254"),    # 装机镜像-预发网段
        ("10.40.0.0/16", "10.0.0.254"),    # 装机镜像-生产网段
        ("10.50.0.0/16", "10.0.0.254"),    # 批量装机管理网段
        ("10.60.1.0/24", "10.0.0.253"),    # 镜像仓库网段
        ("10.60.2.0/24", "10.0.0.253"),    # 包仓库网段
        ("172.16.0.0/12", "10.0.0.254"),   # 机房内网段
        ("192.168.10.0/24", "10.0.0.254"), # 办公/带外管理
        ("192.168.20.0/24", "10.0.0.254"),
        ("192.168.30.0/24", "10.0.0.254"),
        ("192.168.40.0/24", "10.0.0.254"),
    ]
    return RouteTable(
        default_gateway=gateway,
        routes=[
            RouteEntry(cidr=c, prefix=int(c.split("/")[1]),
                       network=str(ipaddress.IPv4Network(c, strict=False).network_address),
                       next_hop=nh)
            for c, nh in raw_routes
        ],
        overflow_policy="auto",
    )


# ---------------------------------------------------------------------------
# RFC 3442 选项 121 编解码
# ---------------------------------------------------------------------------
def encode_route_value(table: RouteTable) -> bytes:
    """把整张表（含默认路由）编码成选项 121 的值字节流（尚未按 255 分段）。"""
    out = bytearray()
    for entry in table.all_121_entries():
        out.append(entry.prefix)
        octets = (entry.prefix + 7) // 8
        net_packed = ipaddress.IPv4Address(entry.network).packed
        out.extend(net_packed[:octets])
        out.extend(ipaddress.IPv4Address(entry.next_hop).packed)
    return bytes(out)


def decode_route_value(raw: bytes) -> list[dict[str, Any]]:
    """解析选项 121 值（允许是多个同码 TLV 拼接后的完整值）。"""
    entries: list[dict[str, Any]] = []
    i = 0
    while i < len(raw):
        prefix = raw[i]
        i += 1
        net_octets = (prefix + 7) // 8
        if i + net_octets + 4 > len(raw):
            raise ValueError(f"选项 121 路由条目截断于前缀 {prefix}")
        net_bytes = raw[i:i + net_octets]
        i += net_octets
        network = ipaddress.IPv4Address(net_bytes.ljust(4, b"\x00"))
        next_hop = ipaddress.IPv4Address(raw[i:i + 4])
        i += 4
        entries.append({
            "cidr": f"{network}/{prefix}",
            "prefix": prefix,
            "network": str(network),
            "next_hop": str(next_hop),
        })
    return entries


def chunk_value(value: bytes, limit: int = 255) -> list[bytes]:
    return [value[i:i + limit] for i in range(0, len(value), limit)] or [b""]


def tlv_wire_len(pairs: list[tuple[int, bytes]]) -> int:
    return sum(2 + len(v) for _, v in pairs)


def pack_tlv_stream(pairs: list[tuple[int, bytes]]) -> bytes:
    return b"".join(bytes([code, len(val)]) + val for code, val in pairs)


# ---------------------------------------------------------------------------
# 下发规划：PRL 判定 + 容量预算 + 重载装箱
# ---------------------------------------------------------------------------
STRATEGY_OPTION3 = "option3"
STRATEGY_121 = "option121"
STRATEGY_121_SEGMENTED = "option121_segmented"
STRATEGY_OVERLOAD = "overload"


@dataclass
class DeliveryPlan:
    strategy: str
    limit: int
    prl: list[int]
    wants_121: bool
    option_pairs: list[tuple[int, bytes]]          # 常规选项区 TLV（不含 53）
    sname_raw: bytes = b""                         # 写入 sname 字段的 TLV 流
    file_raw: bytes = b""                          # 写入 file 字段的 TLV 流
    overload_mode: int | None = None               # 选项 52 的值 1/2/3
    total_size: int = 0                            # 最终整包字节数
    route_value_hex: str | None = None
    sent_routes: list[dict[str, Any]] = field(default_factory=list)
    sent_option3: str | None = None
    omitted: list[dict[str, str]] = field(default_factory=list)
    segments: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "size_limit": self.limit,
            "prl": self.prl,
            "wants_option_121": self.wants_121,
            "total_packet_size": self.total_size,
            "fits_limit": self.total_size <= self.limit,
            "sent_option_3": self.sent_option3,
            "overload_mode": self.overload_mode,
            "route_value_hex": self.route_value_hex,
            "sent_routes": self.sent_routes,
            "route_count_sent": len(self.sent_routes),
            "segments": self.segments,
            "omitted_routes": self.omitted,
            "omitted_count": len(self.omitted),
            "regular_options_hex": [
                {"code": c, "length": len(v), "value_hex": v.hex()} for c, v in self.option_pairs
            ],
            "sname_options_hex": self.sname_raw.hex(),
            "file_options_hex": self.file_raw.hex(),
        }


def _omission(entry: RouteEntry, reason: str) -> dict[str, str]:
    return {"cidr": entry.cidr, "next_hop": entry.next_hop, "reason": reason}


def _base_pairs(table: RouteTable, lease_ttl: int) -> list[tuple[int, bytes]]:
    return [
        (codec.OPT_SERVER_ID, codec._pack_ip(config.SERVER_IP)),
        (codec.OPT_LEASE_TIME, struct.pack("!I", max(0, int(lease_ttl)))),
    ]


def _legacy_plan(table: RouteTable, prl: list[int], limit: int,
                 reason: str) -> DeliveryPlan:
    pairs = _base_pairs(table, 0)  # 长度与 TTL 取值无关；真正发包时由 builder 补 TTL
    pairs.append((codec.OPT_ROUTER, codec._pack_ip(table.default_gateway)))
    total = (codec.OPTIONS_START + MSGTYPE_TLV_LEN
             + tlv_wire_len(pairs) + END_TLV_LEN)
    omitted = [_omission(r, reason) for r in table.routes]
    return DeliveryPlan(
        strategy=STRATEGY_OPTION3,
        limit=limit,
        prl=prl,
        wants_121=False,
        option_pairs=pairs,
        total_size=total,
        sent_option3=table.default_gateway,
        omitted=omitted,
    )


def _pack_value_into_buckets(value: bytes,
                             buckets: list[tuple[str, int]]
                             ) -> dict[str, list[tuple[int, bytes]]] | None:
    """把 route value 顺序切成 121 TLV，贪心装进各容量桶。

    桶按 (名称, 该区域可承载的 TLV 流字节数) 给出；每个 TLV 值 ≤255。
    成功时返回每个桶内的 (121, chunk) 列表，且所有 chunk 按桶顺序拼接 == value。
    """
    packed: dict[str, list[tuple[int, bytes]]] = {name: [] for name, _ in buckets}
    pos = 0
    for name, cap in buckets:
        used = 0
        while pos < len(value):
            room = cap - used - 2  # 一个 TLV 的 code+len 头
            take = min(len(value) - pos, room, 255)
            if take <= 0:
                break
            chunk = value[pos:pos + take]
            packed[name].append((codec.OPT_CLASSLESS_STATIC_ROUTE, chunk))
            pos += take
            used += 2 + take
    return packed if pos == len(value) else None


def plan_delivery(table: RouteTable, *, prl: list[int] | None = None,
                  max_msg_size: int | None = None,
                  policy: str | None = None,
                  lease_ttl: int = 120) -> DeliveryPlan:
    """根据终端 PRL / 选项 57 与路由表，给出确定性的下发布局。"""
    prl_codes = list(prl or [])
    try:
        limit = int(max_msg_size) if max_msg_size not in (None, "") else config.DEFAULT_MAX_MSG_SIZE
    except (TypeError, ValueError):
        limit = config.DEFAULT_MAX_MSG_SIZE
    if limit <= 0:
        limit = config.DEFAULT_MAX_MSG_SIZE
    pol = policy or table.overflow_policy or "auto"
    wants_121 = codec.OPT_CLASSLESS_STATIC_ROUTE in prl_codes

    # 1) 终端没请求 121（或显式策略只要选项 3）：旧终端兼容路径
    if not wants_121 or pol == STRATEGY_OPTION3:
        reason = (
            "终端参数请求列表(选项55)未包含选项121，按规则仅下发选项3默认网关，"
            "CIDR 路由未下发"
            if not wants_121
            else "配置策略 overflow_policy=option3，强制仅下发选项3"
        )
        plan = _legacy_plan(table, prl_codes, limit, reason)
        # _legacy_plan 里的 base 对 TTL 用了 0；按真实 TTL 重算长度（同为 4 字节值，长度不变）
        return plan

    value = encode_route_value(table)
    sent_entries = decode_route_value(value)
    segments = [
        {"region": "options", "code": codec.OPT_CLASSLESS_STATIC_ROUTE,
         "length": len(chunk), "value_hex": chunk.hex()}
        for chunk in chunk_value(value, 255)
    ]

    # 2) 整表按 RFC 3396 分段后能放进常规选项区（受选项 57 总长度约束）
    route_pairs = [(codec.OPT_CLASSLESS_STATIC_ROUTE, c) for c in chunk_value(value, 255)]
    regular_pairs = _base_pairs(table, lease_ttl) + route_pairs
    regular_total = (codec.OPTIONS_START + MSGTYPE_TLV_LEN
                      + tlv_wire_len(regular_pairs) + END_TLV_LEN)
    if pol != STRATEGY_OVERLOAD and regular_total <= limit:
        plan = DeliveryPlan(
            strategy=STRATEGY_121_SEGMENTED if len(route_pairs) > 1 else STRATEGY_121,
            limit=limit, prl=prl_codes, wants_121=True,
            option_pairs=regular_pairs, total_size=regular_total,
            route_value_hex=value.hex(), sent_routes=sent_entries,
            segments=segments,
        )
        return plan

    # 3) 常规区放不下：尝试选项 52 重载，把段装进 sname/file 字段保全整表
    if pol in ("auto", STRATEGY_OVERLOAD):
        # 常规区中留给 121 TLV 的字节预算：上限减去 53/54/51/52/END 固定开销
        reg_route_cap = (limit - codec.OPTIONS_START - REGULAR_FIXED_OVERHEAD
                          - OVERLOAD_TLV_LEN)
        buckets: list[tuple[str, int]] = [
            ("options", max(0, reg_route_cap)),
            ("file", codec.FILE_LEN),
            ("sname", codec.SNAME_LEN),
        ]
        packed = _pack_value_into_buckets(value, buckets)
        if packed is not None and (any(packed["file"]) or any(packed["sname"])):
            reg_route_pairs = packed["options"]
            file_pairs = packed["file"]
            sname_pairs = packed["sname"]
            mode = (1 if file_pairs else 0) | (2 if sname_pairs else 0)
            if mode:
                regular_pairs = (
                    _base_pairs(table, lease_ttl)
                    + [(codec.OPT_OVERLOAD, bytes([mode]))]
                    + reg_route_pairs
                )
                total = (codec.OPTIONS_START + MSGTYPE_TLV_LEN
                         + tlv_wire_len(regular_pairs) + END_TLV_LEN)
                if total <= limit:
                    all_segments: list[dict[str, Any]] = []
                    for region, pairs in (("options", reg_route_pairs),
                                          ("file", file_pairs),
                                          ("sname", sname_pairs)):
                        for code, chunk in pairs:
                            all_segments.append({
                                "region": region, "code": code,
                                "length": len(chunk), "value_hex": chunk.hex(),
                            })
                    return DeliveryPlan(
                        strategy=STRATEGY_OVERLOAD,
                        limit=limit, prl=prl_codes, wants_121=True,
                        option_pairs=regular_pairs,
                        sname_raw=pack_tlv_stream(sname_pairs),
                        file_raw=pack_tlv_stream(file_pairs),
                        overload_mode=mode, total_size=total,
                        route_value_hex=value.hex(), sent_routes=sent_entries,
                        segments=all_segments,
                    )

    # 4) 重载也装不下（或策略禁止）：降级只发选项 3，地址照常发放，记录省略网段
    plan = _legacy_plan(
        table, prl_codes, limit,
        "整表超出选项57容量且选项重载空间仍不足，降级为仅发选项3，"
        "其余 CIDR 网段本次省略（地址正常分配）",
    )
    plan.wants_121 = True
    return plan


def build_reply_packet(plan: DeliveryPlan, *, msg_type: int, xid: int, mac: str,
                       yiaddr: str, siaddr: str, lease_ttl: int) -> bytes:
    """按规划布局组装最终 DHCP 回包（53 由 codec 自动置于最前）。"""
    # plan.option_pairs 里的 51 使用规划时的 ttl 占位长度一致；这里用真实 ttl 重建 51/54
    pairs: list[tuple[int, bytes]] = [
        (codec.OPT_SERVER_ID, codec.option_ip(codec.OPT_SERVER_ID, siaddr)[1]),
        (codec.OPT_LEASE_TIME, codec.option_u32(
            codec.OPT_LEASE_TIME, max(0, int(lease_ttl)))[1]),
    ]
    for code, val in plan.option_pairs:
        if code in (codec.OPT_SERVER_ID, codec.OPT_LEASE_TIME):
            continue  # 用上面的真实值
        pairs.append((code, val))
    return codec.encode(
        msg_type=msg_type, xid=xid, chaddr=mac, yiaddr=yiaddr, siaddr=siaddr,
        options=pairs, sname=plan.sname_raw, file=plan.file_raw,
    )


# ---------------------------------------------------------------------------
# 从实际回包反查路由选项（审计 / 客户端展示）
# ---------------------------------------------------------------------------
def extract_sent_routes(pkt: dict) -> list[dict[str, Any]]:
    """按本模块装箱顺序（常规区 → file → sname）重组 121 段并解码路由。"""
    chunks: list[bytes] = [v for c, v in pkt.get("option_list", [])
                           if c == codec.OPT_CLASSLESS_STATIC_ROUTE]
    ov = pkt.get("overload")
    if ov:
        if ov["mode"] & 1:
            chunks.extend(v for c, v in ov["file"] if c == codec.OPT_CLASSLESS_STATIC_ROUTE)
        if ov["mode"] & 2:
            chunks.extend(v for c, v in ov["sname"] if c == codec.OPT_CLASSLESS_STATIC_ROUTE)
    if not chunks:
        return []
    return decode_route_value(b"".join(chunks))


def count_121_tlvs(pkt: dict) -> dict[str, int]:
    main_n = sum(1 for c, _ in pkt.get("option_list", []) if c == codec.OPT_CLASSLESS_STATIC_ROUTE)
    ov = pkt.get("overload")
    file_n = sum(1 for c, _ in (ov or {}).get("file", []) if c == codec.OPT_CLASSLESS_STATIC_ROUTE)
    sname_n = sum(1 for c, _ in (ov or {}).get("sname", []) if c == codec.OPT_CLASSLESS_STATIC_ROUTE)
    return {"options": main_n, "file": file_n, "sname": sname_n, "total": main_n + file_n + sname_n}


# ---------------------------------------------------------------------------
# 实发审计日志（内存环形队列，/routes/deliveries 可查）
# ---------------------------------------------------------------------------
class RouteDeliveryLog:
    def __init__(self, maxlen: int = 100):
        self._items: deque[dict[str, Any]] = deque(maxlen=maxlen)
        self._seq = 0

    def add(self, record: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        item = {"seq": self._seq, **record}
        self._items.appendleft(item)
        return item

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        return list(self._items)[: max(1, min(limit, len(self._items)))]

    def latest(self) -> dict[str, Any] | None:
        return self._items[0] if self._items else None
