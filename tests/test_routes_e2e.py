"""路由下发端到端：真实 uvicorn 进程 + 真实 UDP，覆盖旧终端/分段/容量不足/重载/审计。

与 tests/test_e2e.py 一样启动真实子进程，但使用独立端口与更大的自有地址池，
不依赖双机同步。
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from app import dhcp_codec as codec, routes
from scripts import udp_probe

ROOT = Path(__file__).resolve().parents[1]
HTTP_BASE = "http://127.0.0.1:9201"
UDP_SERVER = ("127.0.0.1", 6777)

GATEWAY = "10.0.0.1"
DEMO_ROUTES = [
    ("10.10.0.0/16", "10.0.0.254"),
    ("10.20.0.0/16", "10.0.0.254"),
    ("192.168.10.0/24", "10.0.0.254"),
]
SEG_ROUTES = [(f"10.200.{i}.0/24", "10.0.0.254") for i in range(36)]
CAP_ROUTES = [(f"10.201.{i}.0/24", "10.0.0.254") for i in range(48)]
POOL = ",".join(f"10.0.0.{i}" for i in range(11, 31))  # 20 个，全部归 A，避免借址干扰


def _wait_healthy(base: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(base + "/health", timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"{base} 未就绪")


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    data_dir = tmp_path_factory.mktemp("route-data")
    log_dir = tmp_path_factory.mktemp("route-logs")
    extra_paths = [p for p in sys.path if p and p not in ("", ".")]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), *extra_paths])
    env.update({
        "SERVER_ID": "A",
        "PEER_API": "http://127.0.0.1:9999",  # 本测试不触发借址
        "UDP_PORT": str(UDP_SERVER[1]),
        "DB_PATH": str(data_dir / "route-a.db"),
        "SERVER_IP": GATEWAY,
        "POOL": POOL,
        "OWNED": POOL,
        "LEASE_TTL": "120",
        "DEFAULT_GATEWAY": GATEWAY,
        "ROUTES": ",".join(f"{c}:{nh}" for c, nh in DEMO_ROUTES),
    })
    log_f = open(log_dir / "route-server.log", "w")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
         "--port", "9201"],
        cwd=ROOT, env=env, stdout=log_f, stderr=subprocess.STDOUT, text=True,
    )
    try:
        _wait_healthy(HTTP_BASE)
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_f.close()


def _post_config(routes_list, gateway=GATEWAY, policy="auto"):
    return httpx.post(HTTP_BASE + "/routes/config", json={
        "default_gateway": gateway,
        "routes": [{"cidr": c, "next_hop": nh} for c, nh in routes_list],
        "overflow_policy": policy,
    }, timeout=5)


def _wait_delivery(mac: str, timeout: float = 5.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        recs = httpx.get(HTTP_BASE + "/routes/deliveries", params={"limit": 50},
                         timeout=5).json()["deliveries"]
        for rec in recs:
            if rec.get("mac") == mac:
                return rec
        time.sleep(0.15)
    raise AssertionError(f"未找到 {mac} 的下发审计记录")


def _handshake(mac: str, prl, size):
    r = udp_probe.full_handshake_ex(UDP_SERVER, mac, prl=prl, max_msg_size=size)
    assert r["offer"] is not None
    return r["offer"], r["ack"]


def test_01_docs_and_invalid_config_retains_old(server):
    # /docs 与 openapi 可访问，路由分组已注册
    assert httpx.get(HTTP_BASE + "/docs", timeout=5).status_code == 200
    spec = httpx.get(HTTP_BASE + "/openapi.json", timeout=5).json()
    assert "/routes/config" in spec["paths"]
    assert "/routes/deliveries" in spec["paths"]

    before = httpx.get(HTTP_BASE + "/routes/config", timeout=5).json()
    assert before["route_count"] == 3  # 环境变量预置的 DEMO_ROUTES
    assert before["source"] == "env"

    # 49 条 -> 422，原表不变
    bad49 = [(f"10.202.{i}.0/24", "10.0.0.254") for i in range(49)]
    r = _post_config(bad49)
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert any("最多配置 48" in e for e in detail["errors"])
    after = httpx.get(HTTP_BASE + "/routes/config", timeout=5).json()
    assert after["route_count"] == 3
    assert after["default_gateway"] == GATEWAY

    # 非法网关 / 非法 CIDR 同样拒绝
    assert httpx.post(HTTP_BASE + "/routes/config",
                      json={"default_gateway": "x", "routes": []}, timeout=5).status_code == 422
    assert httpx.post(HTTP_BASE + "/routes/config", json={
        "default_gateway": GATEWAY,
        "routes": [{"cidr": "10.0.0.0/33", "next_hop": "10.0.0.254"}]},
        timeout=5).status_code == 422

    # 合法更新生效
    r = _post_config(DEMO_ROUTES)
    assert r.status_code == 200 and r.json()["ok"] is True


def test_02_legacy_terminal_with_prl_without_121_gets_option3(server):
    mac = "02:00:00:71:00:01"
    offer, ack = _handshake(mac, [1, 3, 51, 54], 576)
    assert offer["msg_type"] == codec.MSG_OFFER
    assert offer["yiaddr"].startswith("10.0.0.")
    assert codec.read_option_ip(offer["options"], codec.OPT_ROUTER) == GATEWAY
    assert routes.count_121_tlvs(offer)["total"] == 0
    assert offer["raw_length"] <= 576
    assert ack["msg_type"] == codec.MSG_ACK and ack["yiaddr"] == offer["yiaddr"]
    # ACK 同样只发选项 3
    assert codec.read_option_ip(ack["options"], codec.OPT_ROUTER) == GATEWAY
    assert routes.count_121_tlvs(ack)["total"] == 0

    rec = _wait_delivery(mac)
    assert rec["strategy"] == "option3"
    assert rec["requested_121"] is False
    assert rec["omitted_count"] == 3
    assert rec["within_size_limit"] is True


def test_03_terminal_without_prl_at_all_also_gets_option3(server):
    """最旧的终端可能根本不发选项 55：按规则同样回选项 3。"""
    mac = "02:00:00:71:00:02"
    offer, ack = _handshake(mac, None, None)
    assert offer["msg_type"] == codec.MSG_OFFER
    assert codec.read_option_ip(offer["options"], codec.OPT_ROUTER) == GATEWAY
    assert routes.count_121_tlvs(offer)["total"] == 0
    assert ack["msg_type"] == codec.MSG_ACK
    rec = _wait_delivery(mac)
    assert rec["strategy"] == "option3"
    assert rec["client_max_msg_size"] == 576  # 缺省值


def test_04_full_121_single_tlv_contains_default_route(server):
    mac = "02:00:00:71:00:03"
    offer, ack = _handshake(mac, [1, 3, 51, 54, 121], 576)
    assert offer["msg_type"] == codec.MSG_OFFER
    sent = routes.extract_sent_routes(offer)
    assert len(sent) == 4  # 默认 + 3 条
    assert sent[0] == {"cidr": "0.0.0.0/0", "prefix": 0,
                      "network": "0.0.0.0", "next_hop": GATEWAY}
    assert routes.count_121_tlvs(offer)["total"] == 1
    # 请求了 121 时不再重复发选项 3（默认路由已在 121 内）
    assert codec.read_option_ip(offer["options"], codec.OPT_ROUTER) is None
    assert offer["raw_length"] <= 576
    assert ack["msg_type"] == codec.MSG_ACK
    rec = _wait_delivery(mac)
    assert rec["strategy"] == "option121" and rec["omitted_count"] == 0
    assert len(rec["sent_routes"]) == 4


def test_05_segmentation_across_two_121_tlvs(server):
    r = _post_config(SEG_ROUTES)
    assert r.status_code == 200
    mac = "02:00:00:71:00:04"
    offer, ack = _handshake(mac, [121], 576)
    counts = routes.count_121_tlvs(offer)
    assert counts["options"] == 2 and counts["total"] == 2
    seg_lens = [len(v) for c, v in offer["option_list"]
                if c == codec.OPT_CLASSLESS_STATIC_ROUTE]
    assert max(seg_lens) <= 255 and sum(seg_lens) == 36 * 8 + 5
    sent = routes.extract_sent_routes(offer)
    assert len(sent) == 37
    assert any(r_["cidr"] == "0.0.0.0/0" and r_["next_hop"] == GATEWAY for r_ in sent)
    assert offer["raw_length"] <= 576
    assert ack["msg_type"] == codec.MSG_ACK
    rec = _wait_delivery(mac)
    assert rec["strategy"] == "option121_segmented"
    assert rec["option_121_tlv_count"] == 2
    assert rec["route_count_sent"] == 37


def test_06_capacity_insufficient_falls_back_to_option3_and_reports_omitted(server):
    r = _post_config(CAP_ROUTES)
    assert r.status_code == 200
    mac = "02:00:00:71:00:05"
    offer, ack = _handshake(mac, [121], 300)
    # 地址照常发放
    assert offer["msg_type"] == codec.MSG_OFFER and offer["yiaddr"]
    assert ack["msg_type"] == codec.MSG_ACK and ack["yiaddr"] == offer["yiaddr"]
    # 整包不超过选项 57 声明的 300
    assert offer["raw_length"] <= 300
    assert ack["raw_length"] <= 300
    # 降级只发选项 3，没有 121
    assert codec.read_option_ip(offer["options"], codec.OPT_ROUTER) == GATEWAY
    assert routes.count_121_tlvs(offer)["total"] == 0
    rec = _wait_delivery(mac)
    assert rec["strategy"] == "option3"
    assert rec["size_limit"] == 300
    assert rec["packet_size"] <= 300
    assert rec["omitted_count"] == 48
    assert all(item["cidr"].startswith("10.201.") for item in rec["omitted_routes"])
    assert "容量" in rec["omitted_routes"][0]["reason"] or "未包含" in rec["omitted_routes"][0]["reason"]


def test_07_overload_preserves_full_48_route_table_at_576(server):
    mac = "02:00:00:71:00:06"
    offer, ack = _handshake(mac, [121], 576)
    assert offer["msg_type"] == codec.MSG_OFFER and offer["yiaddr"]
    assert offer["raw_length"] <= 576
    assert offer["overload"] is not None and offer["overload"]["mode"] in (1, 2, 3)
    counts = routes.count_121_tlvs(offer)
    assert counts["total"] >= 2 and counts["file"] + counts["sname"] >= 1
    sent = routes.extract_sent_routes(offer)
    assert len(sent) == 49  # 默认 + 48
    assert ack["msg_type"] == codec.MSG_ACK
    rec = _wait_delivery(mac)
    assert rec["strategy"] == "overload"
    assert rec["omitted_count"] == 0 and rec["route_count_sent"] == 49
    assert rec["overload_mode"] in (1, 2, 3)


def test_08_preview_endpoint_reflects_planner(server):
    # 当前是 48 条满表
    r = httpx.get(HTTP_BASE + "/routes/preview",
                  params={"prl": "121", "max_size": 300}, timeout=5)
    assert r.status_code == 200
    plan = r.json()["plan"]
    assert plan["strategy"] == "option3" and plan["omitted_count"] == 48
    assert plan["total_packet_size"] <= 300

    r = httpx.get(HTTP_BASE + "/routes/preview",
                  params={"prl": "1,3", "max_size": 576}, timeout=5)
    plan = r.json()["plan"]
    assert plan["strategy"] == "option3" and plan["sent_option_3"] == GATEWAY

    r = httpx.get(HTTP_BASE + "/routes/preview",
                  params={"prl": "121", "max_size": 576}, timeout=5)
    plan = r.json()["plan"]
    assert plan["strategy"] == "overload" and plan["route_count_sent"] == 49

    # 非法 prl -> 422
    r = httpx.get(HTTP_BASE + "/routes/preview", params={"prl": "abc"}, timeout=5)
    assert r.status_code == 422


def test_09_alias_shaped_config_payload_accepted(server):
    """兼容其它验证脚本可能使用的别名键（gateway/network/next-hop 等）。"""
    r = httpx.post(HTTP_BASE + "/routes/config", json={
        "gateway": "10.0.0.9",
        "routes": [
            {"network": "10.77.0.0/16", "next-hop": "10.0.0.254"},
            {"destination": "10.88.0.0/24", "nexthop": "10.0.0.253"},
        ],
    }, timeout=5)
    assert r.status_code == 200, r.text
    cfg = r.json()["config"]
    assert cfg["default_gateway"] == "10.0.0.9"
    assert cfg["routes"] == [
        {"cidr": "10.77.0.0/16", "next_hop": "10.0.0.254"},
        {"cidr": "10.88.0.0/24", "next_hop": "10.0.0.253"},
    ]
    # 别名配置同样立即作用于 UDP：新终端请求 121 应拿到 2 条 CIDR + 默认
    mac = "02:00:00:71:00:09"
    offer, ack = _handshake(mac, [121], 576)
    sent = routes.extract_sent_routes(offer)
    assert len(sent) == 3
    assert any(x["cidr"] == "10.77.0.0/16" and x["next_hop"] == "10.0.0.254" for x in sent)
    assert ack["msg_type"] == codec.MSG_ACK
