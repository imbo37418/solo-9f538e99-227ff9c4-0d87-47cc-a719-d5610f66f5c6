"""UDP 四步握手小工具，供场景脚本和测试复用（仅标准库 + 项目 codec）。"""
from __future__ import annotations

import random
import socket
import struct

from app import dhcp_codec as codec


def _send(server: tuple[str, int], packet: bytes, timeout: float = 3.0,
          bufsize: int = 4096) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, server)
        data, _ = sock.recvfrom(bufsize)
    finally:
        sock.close()
    return codec.decode(data)


def _route_request_options(prl: list[int] | None,
                            max_msg_size: int | None) -> dict[int, bytes]:
    opts: dict[int, bytes] = {}
    if prl is not None:
        opts[codec.OPT_PARAM_REQUEST_LIST] = bytes(prl)
    if max_msg_size is not None:
        opts[codec.OPT_MAX_DHCP_MSG_SIZE] = struct.pack("!H", max_msg_size)
    return opts


def discover(server: tuple[str, int], mac: str, *,
             prl: list[int] | None = None, max_msg_size: int | None = None,
             xid: int | None = None) -> dict:
    mac = codec.normalize_mac(mac)
    xid = xid or random.randint(1, 0xFFFFFFFF)
    opts = _route_request_options(prl, max_msg_size)
    return _send(server, codec.encode(msg_type=codec.MSG_DISCOVER, xid=xid,
                                      chaddr=mac, options=opts))


def request_offer(server: tuple[str, int], offer: dict, mac: str, *,
                  prl: list[int] | None = None, max_msg_size: int | None = None,
                  xid: int | None = None) -> dict:
    mac = codec.normalize_mac(mac)
    xid = xid or (offer["xid"] + 1)
    opts = _route_request_options(prl, max_msg_size)
    opts[codec.OPT_REQUESTED_IP] = codec.option_ip(
        codec.OPT_REQUESTED_IP, offer["yiaddr"])[1]
    return _send(server, codec.encode(msg_type=codec.MSG_REQUEST, xid=xid,
                                      chaddr=mac, options=opts))


def full_handshake_ex(server: tuple[str, int], mac: str, *,
                      prl: list[int] | None = None,
                      max_msg_size: int | None = None) -> dict:
    """DISCOVER->OFFER->REQUEST->ACK，返回含 offer/ack 解码报文的字典。"""
    xid = random.randint(1, 0xFFFFFFFF)
    mac = codec.normalize_mac(mac)
    offer = discover(server, mac, prl=prl, max_msg_size=max_msg_size, xid=xid)
    if offer["msg_type"] == codec.MSG_NAK:
        return {"offer": offer, "ack": None, "offer_ip": "NAK", "ack_ip": "NAK"}
    ack = request_offer(server, offer, mac, prl=prl,
                        max_msg_size=max_msg_size, xid=xid + 1)
    return {"offer": offer, "ack": ack,
            "offer_ip": offer["yiaddr"],
            "ack_ip": ack["yiaddr"] if ack["msg_type"] != codec.MSG_NAK else "NAK"}


def full_handshake(server: tuple[str, int], mac: str) -> tuple[str, str]:
    """DISCOVER->OFFER, REQUEST->ACK，返回 (offer_ip, ack_ip)；NAK 时返回 ('NAK','NAK')。"""
    r = full_handshake_ex(server, mac)
    return r["offer_ip"], r["ack_ip"]


def renew(server: tuple[str, int], mac: str) -> dict:
    mac = codec.normalize_mac(mac)
    return _send(server, codec.encode(msg_type=codec.MSG_REQUEST,
                                      xid=random.randint(1, 0xFFFFFFFF), chaddr=mac))


def release(server: tuple[str, int], mac: str) -> dict:
    mac = codec.normalize_mac(mac)
    return _send(server, codec.encode(msg_type=codec.MSG_RELEASE,
                                      xid=random.randint(1, 0xFFFFFFFF), chaddr=mac))
