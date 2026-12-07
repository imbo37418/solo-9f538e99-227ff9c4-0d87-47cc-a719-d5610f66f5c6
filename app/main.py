"""FastAPI 入口：控制台 API（/docs 选服务器）+ UDP DHCP 服务 + 内部同步接口。"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, model_validator

from . import config, dhcp_codec as codec, routes
from .clock import SimClock
from .engine import REASONS, Engine
from .storage import LeaseStore
from .sync_client import SyncClient
from .udp_server import start_udp_server

store = LeaseStore(config.DB_PATH, config.SERVER_ID, config.POOL, config.OWNED)
clock = SimClock()
sync_client = SyncClient(config.PEER_API)
engine = Engine(store, clock, sync_client)


class AcquireReq(BaseModel):
    mac: str = Field(..., examples=["02:00:00:00:00:01"], description="终端 MAC")
    requested_ip: str | None = Field(None, examples=["10.0.0.16"], description="可选：指定想申请的 IP")


class MacReq(BaseModel):
    mac: str = Field(..., examples=["02:00:00:00:00:01"])


class LinkReq(BaseModel):
    online: bool


class AdvanceReq(BaseModel):
    seconds: int = Field(..., ge=0, examples=[200])


class BorrowReq(BaseModel):
    server_id: str
    wanted_ip: str | None = None


class ReturnReq(BaseModel):
    ip: str
    server_id: str


class ReconcileReq(BaseModel):
    server_id: str
    leases: list[dict] = []
    addresses: list[dict] = []


class RouteItemReq(BaseModel):
    cidr: str = Field(..., examples=["10.10.0.0/16"], description="IPv4 CIDR 网段，如 10.10.0.0/16")
    next_hop: str = Field(..., examples=["10.0.0.254"], description="该网段的下一跳 IPv4 地址")

    @model_validator(mode="before")
    @classmethod
    def _accept_aliases(cls, data: object) -> object:
        """兼容常见别名：network/destination → cidr；nexthop/next-hop/gateway/router → next_hop。"""
        if isinstance(data, dict):
            data = dict(data)
            cidr = data.get("cidr") or data.get("network") or data.get("destination") or data.get("dest")
            nh = (data.get("next_hop") or data.get("nexthop") or data.get("next-hop")
                  or data.get("nextHop") or data.get("gateway") or data.get("router"))
            if cidr is not None:
                data["cidr"] = str(cidr)
            if nh is not None:
                data["next_hop"] = str(nh)
        return data


class RouteConfigReq(BaseModel):
    default_gateway: str = Field(
        ..., examples=["10.0.0.1"],
        description="本端默认网关（发选项 3；并作为选项 121 中 0.0.0.0/0 默认路由的下一跳）；"
                    "也接受别名 gateway/router"
    )
    routes: list[RouteItemReq] = Field(
        default_factory=list,
        description="最多 48 条 IPv4 CIDR 路由及各自下一跳；非法配置整体拒绝并沿用原表",
    )
    overflow_policy: str = Field(
        "auto",
        description="容量策略：auto=常规区→选项重载→仅选项3；overload=允许重载保全；option3=直接只发选项3",
    )

    @model_validator(mode="before")
    @classmethod
    def _accept_top_aliases(cls, data: object) -> object:
        if isinstance(data, dict):
            data = dict(data)
            gw = (data.get("default_gateway") or data.get("gateway")
                  or data.get("defaultGateway") or data.get("router"))
            if gw is not None:
                data["default_gateway"] = str(gw)
        return data


_bg_tasks: set[asyncio.Task] = set()


async def _periodic_reconcile() -> None:
    """每 5 秒模拟心跳：联通时自动对账，保证重连后最终一致。"""
    while True:
        await asyncio.sleep(5)
        if engine.link_online():
            try:
                await engine.reconcile()
            except Exception as exc:  # noqa: BLE001
                engine.log("RECONCILE_FAIL", str(exc))


@asynccontextmanager
async def lifespan(app: FastAPI):
    transport, _protocol = await start_udp_server(engine)
    task = asyncio.create_task(_periodic_reconcile())
    _bg_tasks.add(task)
    engine.log("BOOT", f"服务器 {config.SERVER_ID} 启动，初始持有 {sorted(store.held_ips())}")
    try:
        yield
    finally:
        task.cancel()
        transport.close()
        store.close()


app = FastAPI(
    title=f"DHCPv4 断链演练 - 服务器 {config.SERVER_ID}",
    description="两台 DHCPv4 服务器共享地址池、SQLite 独立记租约；可断开/恢复同步链路、推进模拟时钟；"
                "并支持在 /routes/config 配置默认网关与最多 48 条 IPv4 CIDR 路由，"
                "UDP OFFER/ACK 按选项 55 下发选项 3/121（分段、选项 57 容量、选项 52 重载）。",
    version="1.1",
    lifespan=lifespan,
    root_path=config.DOC_PREFIX,
    servers=[{"url": config.DOC_PREFIX}] if config.DOC_PREFIX else None,
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def _check_link() -> None:
    if not engine.link_online():
        raise HTTPException(status_code=503, detail="同步链路当前断开（仅内部同步接口受限，DHCP 领址仍可用）")


# ---------------- 控制台业务接口 ----------------
@app.get("/", include_in_schema=False)
async def root() -> HTMLResponse:
    peer = config.PEER_DOCS_URL
    return HTMLResponse(f"""
    <html><head><meta charset="utf-8"><title>DHCPv4 断链演练 - {config.SERVER_ID}</title>
    <style>body{{font-family:system-ui,sans-serif;margin:2rem}} code{{background:#f3f3f3;padding:2px 6px}} ul{{line-height:1.9}}</style></head>
    <body>
    <h1>DHCPv4 双服务器断链演练（当前：服务器 {config.SERVER_ID}）</h1>
    <ul>
      <li><a href="/docs">本服务器（{config.SERVER_ID}）Swagger 控制台 /docs</a></li>
      <li><a href="{peer}">切换到对端服务器控制台</a></li>
      <li><a href="/status">查看本端地址池与租约 /status</a></li>
      <li><a href="/routes/config">查看本端多网段路由表 /routes/config（选项 3/121）</a></li>
      <li><a href="/routes/preview?prl=121&max_size=576">路由下发预览 /routes/preview</a></li>
      <li><a href="/routes/deliveries">实发路由选项与省略网段审计 /routes/deliveries</a></li>
    </ul>
    <p>多网段装机路由：打开 <a href="/docs">/docs Swagger 控制台</a>，
       在「{ROUTE_TAG}」分组用 <code>POST /routes/config</code>
       设置默认网关与最多 48 条 CIDR 路由（非法配置返回 422 并沿用原表）；
       UDP OFFER/ACK 按终端选项 55 发选项 121（含默认路由，超长自动分段），
       并受选项 57（缺省 576）容量约束，放不下时用选项 52 重载或降级选项 3。</p>
    <p>真实领址走 UDP 端口 <code>{config.UDP_PORT}</code>，可用
       <code>python scripts/dhcp_client.py full --server host --port {config.UDP_PORT} --mac 02:00:00:00:00:01 --prl 1,3,51,54,121 --max-msg-size 576</code> 实跑；
       完整演示：<code>python scripts/route_demo.py --http http://127.0.0.1:910{1 if config.SERVER_ID == 'A' else 2} --server 127.0.0.1 --port {config.UDP_PORT}</code>。</p>
    </body></html>""")


@app.get("/health", tags=["观测"])
async def health() -> dict:
    snap = engine.pool_snapshot()
    return {"server_id": config.SERVER_ID, "sim_now": clock.now(),
            "link_online": engine.link_online(),
            "available_count": len(snap["available"]),
            "active_lease_count": sum(1 for l in snap["leases"] if l["active"])}


@app.get("/status", tags=["观测"])
async def status() -> dict:
    snap = engine.pool_snapshot()
    snap["link_online"] = engine.link_online()
    snap["peer_id"] = engine.peer_id
    snap["reasons"] = REASONS
    snap["events"] = engine.events()
    snap["route_config"] = engine.route_table.to_dict()
    snap["route_config_source"] = engine.route_source
    snap["last_route_delivery"] = engine.route_log.latest()
    return snap


@app.post("/dhcp/discover", tags=["DHCP 控制台（与 UDP 同一状态机）"])
async def http_discover(req: AcquireReq) -> dict:
    try:
        mac = codec.normalize_mac(req.mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    result = await engine.discover(mac)
    return {"server_id": config.SERVER_ID, **result}


@app.post("/dhcp/request", tags=["DHCP 控制台（与 UDP 同一状态机）"])
async def http_request(req: AcquireReq) -> dict:
    try:
        mac = codec.normalize_mac(req.mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    result = await engine.request(mac, req.requested_ip)
    return {"server_id": config.SERVER_ID, **result}


@app.post("/dhcp/renew", tags=["DHCP 控制台（与 UDP 同一状态机）"])
async def http_renew(req: MacReq) -> dict:
    try:
        mac = codec.normalize_mac(req.mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    result = await engine.renew(mac)
    return {"server_id": config.SERVER_ID, **result}


@app.post("/dhcp/release", tags=["DHCP 控制台（与 UDP 同一状态机）"])
async def http_release(req: MacReq) -> dict:
    try:
        mac = codec.normalize_mac(req.mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"server_id": config.SERVER_ID, **(await engine.release(mac))}


@app.get("/dhcp/lease/{mac}", tags=["DHCP 控制台（与 UDP 同一状态机）"])
async def get_lease(mac: str) -> dict:
    try:
        mac = codec.normalize_mac(mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    lease = store.get_lease(mac)
    if not lease:
        return {"mac": mac, "lease": None}
    return {"mac": mac, "lease": {**lease, "active": engine._is_active(lease)}}  # noqa: SLF001


# ---------------- 多网段路由下发（选项 3 / 121 / 52 / 55 / 57） ----------------
ROUTE_TAG = "路由下发（DHCP 选项 3/121/52/55/57）"


@app.get("/routes/config", tags=[ROUTE_TAG],
         summary="查看本端默认网关与最多 48 条 CIDR 路由表")
async def get_route_config() -> dict:
    return {
        "server_id": config.SERVER_ID,
        "source": engine.route_source,
        **engine.route_table.to_dict(),
        "rules": {
            "prl_without_121": "终端选项55未请求121（或未发55）→ 只发选项3默认网关",
            "prl_with_121": "请求121 → 发完整121并含 0.0.0.0/0 默认路由；值>255 按 RFC3396 分段",
            "size_cap": f"整包不超过选项57声明值，缺省 {config.DEFAULT_MAX_MSG_SIZE} 字节",
            "overflow": "常规区放不下时优先选项52重载(sname/file)保全整表，否则只发选项3并记录省略网段",
        },
    }


@app.post("/routes/config", tags=[ROUTE_TAG],
          summary="设置路由表（校验失败返回 422 且沿用原表）")
@app.put("/routes/config", tags=[ROUTE_TAG],
         summary="设置路由表（PUT 别名，行为同 POST）")
async def set_route_config(req: RouteConfigReq) -> dict:
    payload = req.model_dump()
    try:
        table = engine.update_routes(payload)
    except routes.RouteConfigError as exc:
        # 关键：update_routes 先校验后替换，异常时 engine.route_table 仍是旧表
        raise HTTPException(
            status_code=422,
            detail={
                "message": exc.message,
                "errors": exc.errors,
                "current_config": engine.route_table.to_dict(),
                "current_source": engine.route_source,
            },
        ) from exc
    preview = routes.plan_delivery(table, prl=[codec.OPT_CLASSLESS_STATIC_ROUTE],
                                   max_msg_size=config.DEFAULT_MAX_MSG_SIZE)
    return {
        "ok": True,
        "server_id": config.SERVER_ID,
        "source": engine.route_source,
        "config": table.to_dict(),
        "preview_121_at_576": preview.to_dict(),
    }


@app.post("/routes/reset", tags=[ROUTE_TAG],
          summary="恢复为环境变量/内置演示路由表")
async def reset_route_config() -> dict:
    table = engine.reset_routes()
    return {"ok": True, "server_id": config.SERVER_ID,
            "source": engine.route_source, "config": table.to_dict()}


@app.get("/routes/preview", tags=[ROUTE_TAG],
         summary="按给定 PRL 与选项57 预算预览将发出的路由选项（不发包）")
async def route_preview(
    prl: str = "121",
    max_size: int = config.DEFAULT_MAX_MSG_SIZE,
    policy: str = "auto",
) -> dict:
    """prl 为逗号分隔的选项号，如 ``1,3,51,54,121``；也接受 ``none`` 表示不带 55。"""
    codes: list[int] = []
    for part in prl.split(","):
        part = part.strip()
        if not part or part.lower() in ("none", "no", "-"):
            continue
        try:
            codes.append(int(part))
        except ValueError as exc:
            raise HTTPException(status_code=422,
                                detail=f"prl 必须是逗号分隔的选项号: {part!r}") from exc
    if policy not in ("auto", "overload", "option3"):
        raise HTTPException(status_code=422, detail="policy 只能是 auto/overload/option3")
    plan = routes.plan_delivery(engine.route_table, prl=codes,
                                max_msg_size=max_size, policy=policy,
                                lease_ttl=engine.ttl)
    return {"server_id": config.SERVER_ID, "config": engine.route_table.to_dict(),
            "plan": plan.to_dict()}


@app.get("/routes/deliveries", tags=[ROUTE_TAG],
         summary="查询最近真实 UDP OFFER/ACK 实发的路由选项与省略网段")
async def route_deliveries(limit: int = 50) -> dict:
    limit = max(1, min(limit, 100))
    return {"server_id": config.SERVER_ID, "deliveries": engine.route_log.list(limit)}


# ---------------- 演练控制 ----------------
@app.post("/control/link", tags=["演练控制"])
async def control_link(req: LinkReq) -> dict:
    return await engine.set_link(req.online)


@app.post("/control/advance", tags=["演练控制"])
async def control_advance(req: AdvanceReq) -> dict:
    now = clock.advance(req.seconds)
    engine.log("CLOCK", f"模拟时钟前进 {req.seconds}s -> {now}")
    # 推进后顺手清理过期视图（不删记录，过期记录保留以便审计；状态由 expires_at 判定）
    return {"sim_now": now, "expired_leases": [
        l["mac"] for l in store.all_leases() if not engine._is_active(l)  # noqa: SLF001
    ]}


@app.post("/control/reconcile", tags=["演练控制"])
async def control_reconcile() -> dict:
    _check_link()
    return await engine.reconcile()


@app.get("/control/events", tags=["演练控制"])
async def control_events(limit: int = 30) -> dict:
    return {"events": engine.events(limit)}


# ---------------- 内部同步接口（断链时 503） ----------------
@app.post("/internal/borrow", include_in_schema=False)
async def internal_borrow(req: BorrowReq) -> dict:
    _check_link()
    return engine.internal_borrow(req.server_id, req.wanted_ip)


@app.post("/internal/return", include_in_schema=False)
async def internal_return(req: ReturnReq) -> JSONResponse:
    _check_link()
    return JSONResponse(engine.internal_return(req.ip, req.server_id))


@app.post("/internal/reconcile", include_in_schema=False)
async def internal_reconcile(req: ReconcileReq) -> dict:
    _check_link()
    return engine.internal_reconcile(req.leases, req.addresses)
