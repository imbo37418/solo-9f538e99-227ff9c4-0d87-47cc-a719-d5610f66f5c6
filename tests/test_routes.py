"""多网段路由下发：配置校验、RFC3442 编码、RFC3396 分段、容量规划与重载装箱测试。"""
from __future__ import annotations

import ipaddress

import pytest

from app import config, dhcp_codec as codec, routes
from app.clock import SimClock
from app.engine import Engine
from app.storage import LeaseStore


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------
def _table(payload: dict) -> routes.RouteTable:
    return routes.RouteTable.from_dict(payload)


def test_valid_config_normalizes_cidr():
    t = _table({
        "default_gateway": "10.0.0.1",
        "routes": [
            {"cidr": "10.10.0.5/16", "next_hop": "10.0.0.254"},  # 主机位被规范化
            {"cidr": "192.168.1.0/24", "next_hop": "10.0.0.253"},
        ],
    })
    assert t.default_gateway == "10.0.0.1"
    assert t.routes[0].cidr == "10.10.0.0/16"
    assert t.routes[0].prefix == 16
    assert t.routes[1].next_hop == "10.0.0.253"
    assert len(t.routes) == 2


def test_empty_routes_allowed():
    t = _table({"default_gateway": "10.0.0.1", "routes": []})
    assert t.routes == []
    assert len(t.all_121_entries()) == 1  # 只剩默认路由


@pytest.mark.parametrize("payload,fragment", [
    ({"default_gateway": "bad-ip", "routes": []}, "默认网关"),
    ({"default_gateway": "0.0.0.0", "routes": []}, "0.0.0.0"),
    ({"default_gateway": "224.0.0.1", "routes": []}, "组播"),
    ({"default_gateway": "10.0.0.1", "routes": [{"cidr": "10.0.0.0/33", "next_hop": "1.2.3.4"}]}, "前缀长度"),
    ({"default_gateway": "10.0.0.1", "routes": [{"cidr": "not-a-cidr", "next_hop": "1.2.3.4"}]}, "CIDR"),
    ({"default_gateway": "10.0.0.1", "routes": [{"cidr": "10.0.0.0/24", "next_hop": "nope"}]}, "下一跳"),
    ({"default_gateway": "10.0.0.1", "routes": [{"cidr": "0.0.0.0/0", "next_hop": "10.0.0.1"}]}, "default_gateway"),
])
def test_invalid_configs_rejected(payload, fragment):
    with pytest.raises(routes.RouteConfigError) as ei:
        _table(payload)
    assert fragment in ei.value.message or any(fragment in e for e in ei.value.errors)


def test_more_than_48_routes_rejected():
    payload = {"default_gateway": "10.0.0.1",
               "routes": [{"cidr": f"10.{i // 256}.{i % 256}.0/24", "next_hop": "10.0.0.254"}
                          for i in range(49)]}
    with pytest.raises(routes.RouteConfigError) as ei:
        _table(payload)
    assert any("最多配置 48" in e for e in ei.value.errors)


def test_duplicate_cidr_rejected():
    payload = {"default_gateway": "10.0.0.1", "routes": [
        {"cidr": "10.0.0.0/24", "next_hop": "10.0.0.254"},
        {"cidr": "10.0.0.0/24", "next_hop": "10.0.0.253"},
    ]}
    with pytest.raises(routes.RouteConfigError):
        _table(payload)


def test_invalid_update_keeps_previous_table(tmp_path):
    store = LeaseStore(str(tmp_path / "r.db"), "A", ["10.0.0.11"], ["10.0.0.11"])
    eng = Engine(store, SimClock(), None)  # type: ignore[arg-type]
    old_gw = eng.route_table.default_gateway
    old_n = len(eng.route_table.routes)
    with pytest.raises(routes.RouteConfigError):
        eng.update_routes({"default_gateway": "10.0.0.1",
                           "routes": [{"cidr": "10.0.0.0/40", "next_hop": "10.0.0.254"}]})
    # 原表原样保留
    assert eng.route_table.default_gateway == old_gw
    assert len(eng.route_table.routes) == old_n
    # 库内持久化的也是旧表
    assert eng.route_table.to_dict()["default_gateway"] == old_gw
    store.close()


def test_valid_update_persists_and_reloads(tmp_path):
    db = str(tmp_path / "r2.db")
    store = LeaseStore(db, "A", ["10.0.0.11"], ["10.0.0.11"])
    eng = Engine(store, SimClock(), None)  # type: ignore[arg-type]
    eng.update_routes({"default_gateway": "10.9.9.1",
                       "routes": [{"cidr": "10.10.0.0/16", "next_hop": "10.0.0.254"}]})
    assert eng.route_source == "api"
    store.close()

    store2 = LeaseStore(db, "A", ["10.0.0.11"], ["10.0.0.11"])
    eng2 = Engine(store2, SimClock(), None)  # type: ignore[arg-type]
    assert eng2.route_source == "persisted"
    assert eng2.route_table.default_gateway == "10.9.9.1"
    assert eng2.route_table.routes[0].cidr == "10.10.0.0/16"
    store2.close()


# ---------------------------------------------------------------------------
# RFC 3442 编码向量与往返
# ---------------------------------------------------------------------------
def test_rfc3442_known_bytes_default_and_24():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry("10.0.0.0/24", 24, "10.0.0.0", "10.0.0.254"),
    ])
    raw = routes.encode_route_value(t)
    # 默认路由 0/0 -> 10.0.0.1: [00] + 4 字节下一跳 = 5
    assert raw[:5] == bytes.fromhex("000a000001")
    # 10.0.0.0/24 -> 10.0.0.254: [18 0a 00 00] + 0a 00 00 fe = 8
    assert raw[5:] == bytes.fromhex("180a0000" + "0a0000fe")
    decoded = routes.decode_route_value(raw)
    assert decoded[0] == {"cidr": "0.0.0.0/0", "prefix": 0,
                          "network": "0.0.0.0", "next_hop": "10.0.0.1"}
    assert decoded[1]["cidr"] == "10.0.0.0/24"
    assert decoded[1]["next_hop"] == "10.0.0.254"


@pytest.mark.parametrize("prefix", [0, 1, 8, 9, 16, 17, 24, 25, 32])
def test_encode_decode_roundtrip_prefixes(prefix):
    if prefix <= 16:
        net_text = f"10.{prefix}.0.0/{prefix}"
    else:
        net_text = f"10.1.2.{prefix if prefix == 32 else 0}/{prefix}"
    network = str(ipaddress.IPv4Network(net_text, strict=False).network_address)
    t = routes.RouteTable(default_gateway="192.168.0.1", routes=[
        routes.RouteEntry(net_text, prefix, network, "172.16.0.1"),
    ])
    raw = routes.encode_route_value(t)
    back = routes.decode_route_value(raw)
    assert len(back) == 2
    assert back[1]["prefix"] == prefix
    assert back[1]["next_hop"] == "172.16.0.1"


def test_segmentation_chunks_respect_255():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry(f"10.200.{i}.0/24", 24, f"10.200.{i}.0", "10.0.0.254")
        for i in range(36)
    ])
    value = routes.encode_route_value(t)
    assert len(value) == 36 * 8 + 5 == 293
    chunks = routes.chunk_value(value, 255)
    assert [len(c) for c in chunks] == [255, 38]
    assert b"".join(chunks) == value


# ---------------------------------------------------------------------------
# 规划规则
# ---------------------------------------------------------------------------
def test_legacy_when_prl_absent_or_without_121():
    t = routes.builtin_table("A")
    for prl in (None, [], [1, 3, 51, 54], [1, 51]):
        p = routes.plan_delivery(t, prl=prl, max_msg_size=576)
        assert p.strategy == routes.STRATEGY_OPTION3
        assert p.sent_option3 == t.default_gateway
        assert p.option_pairs and any(c == codec.OPT_ROUTER for c, _ in p.option_pairs)
        assert not any(c == codec.OPT_CLASSLESS_STATIC_ROUTE for c, _ in p.option_pairs)
        # 12 条 CIDR 全部记入省略
        assert len(p.omitted) == 12


def test_full_121_single_tlv_includes_default():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry("10.10.0.0/16", 16, "10.10.0.0", "10.0.0.254"),
    ])
    p = routes.plan_delivery(t, prl=[53, 54, 51, 121], max_msg_size=576)
    assert p.strategy == routes.STRATEGY_121
    assert len(p.sent_routes) == 2
    assert p.sent_routes[0]["cidr"] == "0.0.0.0/0"
    assert p.omitted == []
    pkt = routes.build_reply_packet(p, msg_type=2, xid=1, mac="02:00:00:00:00:01",
                                    yiaddr="10.0.0.11", siaddr="10.0.0.1", lease_ttl=120)
    assert len(pkt) <= 576 and p.total_size == len(pkt)
    dec = codec.decode(pkt)
    assert sum(1 for c, _ in dec["option_list"] if c == 121) == 1
    assert codec.read_option_ip(dec["options"], codec.OPT_ROUTER) is None  # 请求121时不重复发3


def test_segmented_regular_fits_576():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry(f"10.200.{i}.0/24", 24, f"10.200.{i}.0", "10.0.0.254")
        for i in range(36)
    ])
    p = routes.plan_delivery(t, prl=[121], max_msg_size=576)
    assert p.strategy == routes.STRATEGY_121_SEGMENTED
    pkt = routes.build_reply_packet(p, msg_type=2, xid=1, mac="02:00:00:00:00:01",
                                    yiaddr="10.0.0.11", siaddr="10.0.0.1", lease_ttl=120)
    dec = codec.decode(pkt)
    assert routes.count_121_tlvs(dec)["options"] == 2
    assert len(routes.extract_sent_routes(dec)) == 37
    assert len(pkt) <= 576


def test_48_routes_overload_preserves_at_576():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry(f"10.201.{i}.0/24", 24, f"10.201.{i}.0", "10.0.0.254")
        for i in range(48)
    ])
    p = routes.plan_delivery(t, prl=[121], max_msg_size=576)
    assert p.strategy == routes.STRATEGY_OVERLOAD
    assert p.overload_mode in (1, 2, 3)
    pkt = routes.build_reply_packet(p, msg_type=5, xid=2, mac="02:00:00:00:00:02",
                                    yiaddr="10.0.0.12", siaddr="10.0.0.1", lease_ttl=120)
    assert len(pkt) <= 576
    dec = codec.decode(pkt)
    assert dec["overload"] is not None
    assert len(routes.extract_sent_routes(dec)) == 49
    # 重载字段没有越界写入固定头之外
    assert len(p.sname_raw) <= codec.SNAME_LEN and len(p.file_raw) <= codec.FILE_LEN


def test_capacity_short_limit_falls_back_to_option3_with_omissions():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry(f"10.201.{i}.0/24", 24, f"10.201.{i}.0", "10.0.0.254")
        for i in range(48)
    ])
    p = routes.plan_delivery(t, prl=[121], max_msg_size=300)
    assert p.strategy == routes.STRATEGY_OPTION3
    assert len(p.omitted) == 48
    assert p.sent_option3 == "10.0.0.1"
    pkt = routes.build_reply_packet(p, msg_type=2, xid=3, mac="02:00:00:00:00:03",
                                    yiaddr="10.0.0.13", siaddr="10.0.0.1", lease_ttl=120)
    assert len(pkt) <= 300
    dec = codec.decode(pkt)
    assert 121 not in dec["options"]
    assert codec.read_option_ip(dec["options"], codec.OPT_ROUTER) == "10.0.0.1"


def test_default_limit_is_576_when_option57_absent():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry(f"10.201.{i}.0/24", 24, f"10.201.{i}.0", "10.0.0.254")
        for i in range(48)
    ])
    p = routes.plan_delivery(t, prl=[121], max_msg_size=None)
    assert p.limit == config.DEFAULT_MAX_MSG_SIZE == 576
    assert p.strategy == routes.STRATEGY_OVERLOAD  # 576 下重载可保全


@pytest.mark.parametrize("n,prefix,limit", [
    (0, 24, 576), (1, 24, 576), (12, 16, 400), (30, 24, 576),
    (36, 24, 576), (48, 24, 300), (48, 24, 576), (48, 32, 576),
    (48, 32, 400), (48, 1, 576), (48, 24, 1500),
])
def test_packet_always_within_limit_and_roundtrips(n, prefix, limit):
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry(f"10.0.{i}.{prefix if prefix == 32 else 0}/{prefix}",
                          prefix, f"10.0.{i}.{0 if prefix < 32 else prefix}",
                          "10.0.0.254")
        for i in range(n)
    ])
    p = routes.plan_delivery(t, prl=[121], max_msg_size=limit)
    pkt = routes.build_reply_packet(p, msg_type=2, xid=9, mac="02:00:00:00:00:09",
                                    yiaddr="10.0.0.20", siaddr="10.0.0.1", lease_ttl=120)
    assert len(pkt) == p.total_size
    assert len(pkt) <= limit
    dec = codec.decode(pkt)
    if p.strategy == routes.STRATEGY_OPTION3:
        assert routes.count_121_tlvs(dec)["total"] == 0
    else:
        assert len(routes.extract_sent_routes(dec)) == n + 1


def test_policy_option3_forces_legacy_even_with_room():
    t = routes.RouteTable(default_gateway="10.0.0.1", routes=[
        routes.RouteEntry("10.0.0.0/24", 24, "10.0.0.0", "10.0.0.254"),
    ])
    p = routes.plan_delivery(t, prl=[121], max_msg_size=1500, policy="option3")
    assert p.strategy == routes.STRATEGY_OPTION3
    assert len(p.omitted) == 1


# ---------------------------------------------------------------------------
# codec 重复选项 / 重载解析
# ---------------------------------------------------------------------------
def test_codec_repeated_121_segments_concat_and_list():
    chunks = [b"\x18\x0a\x00\x00\x0a\x00\x00\xfe" * 10, b"\x00\x0a\x00\x00\x01"]
    # 手工切成两个 121 TLV
    v1, v2 = chunks[0], chunks[1]
    raw = codec.encode(msg_type=codec.MSG_OFFER, xid=1, chaddr="02:00:00:00:00:01",
                       yiaddr="10.0.0.11", siaddr="10.0.0.1",
                       options=[(codec.OPT_SERVER_ID, codec._pack_ip("10.0.0.1")),
                                (codec.OPT_LEASE_TIME, b"\x00\x00\x00\x78"),
                                (121, v1), (121, v2)])
    pkt = codec.decode(raw)
    assert [v for c, v in pkt["option_list"] if c == 121] == [v1, v2]
    assert pkt["options"][121] == v1 + v2  # 拼接重组
    entries = routes.decode_route_value(pkt["options"][121])
    assert len(entries) == 11  # 10 条 /24 + 默认


def test_codec_overload_fields_roundtrip():
    # 用 routes 的打包助手构造 file 字段中的 121 段
    inner = routes.pack_tlv_stream([(121, b"\x00\x0a\x00\x00\x01")])
    raw = codec.encode(msg_type=codec.MSG_ACK, xid=2, chaddr="02:00:00:00:00:02",
                       yiaddr="10.0.0.12",
                       options=[(54, codec._pack_ip("10.0.0.1")), (52, bytes([1]))],
                       file=inner)
    pkt = codec.decode(raw)
    assert pkt["overload"] == {"mode": 1, "sname": [], "file": [(121, b"\x00\x0a\x00\x00\x01")]}
    assert routes.extract_sent_routes(pkt)[0]["next_hop"] == "10.0.0.1"


def test_read_option_u16():
    import struct

    raw = codec.encode(msg_type=1, xid=1, chaddr="02:00:00:00:00:03",
                      options=[(codec.OPT_MAX_DHCP_MSG_SIZE, struct.pack("!H", 576))])
    pkt = codec.decode(raw)
    assert codec.read_option_u16(pkt["options"], codec.OPT_MAX_DHCP_MSG_SIZE) == 576
