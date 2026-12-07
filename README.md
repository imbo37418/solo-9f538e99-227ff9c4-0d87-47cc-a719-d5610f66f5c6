# DHCPv4 双服务器断链演练平台（多网段路由下发版）

模拟「装机网两台 DHCPv4 服务器同步链路中断、两侧仍要接新设备」的本地演练环境。
两台服务器共享一个小地址池、各自用独立 SQLite 记租约；通过 FastAPI 控制台选服务器、
经真实 UDP 收发 DHCPv4 风格报文完成领址/续租，并可断开/恢复同步链路、推进模拟时钟。

装机镜像迁到多个网段后，装机终端还要靠 DHCP 拿到各网段的下一跳：每端可在 `/docs`
配置**默认网关 + 最多 48 条 IPv4 CIDR 路由及各自下一跳**（非法配置整体拒绝、沿用原表）；
UDP OFFER/ACK 按终端选项 55（参数请求列表）下发——没请求选项 121 就发选项 3，
请求 121 时发完整 121（含 `0.0.0.0/0` 默认路由），单选项超 255 字节按 RFC 3396 分段，
整包不超过选项 57 声明的字节数（缺省 576）；常规选项区放不下时用选项 52 重载
（sname/file 字段）保全整表，或降级只发选项 3、地址照常发放。`/routes/deliveries`
可查实发的路由选项、包长策略与被省略的网段。

## 1. 架构与实现

```
                         ┌─────────────────────── portal (nginx, :9000)
                         │   /a/docs -> server-a   /b/docs -> server-b
   浏览器 /docs 选服务器 ─┘
 ┌──────────────────────────────┐        内部 HTTP 同步（借址/对账，可断开）
 │ server-a                     │◄──────────────────────────────────►┌──────────────┐
 │  FastAPI 控制台  :8000       │                                     │ server-b     │
 │  UDP DHCP 服务  :6767/udp    │        真实 UDP DHCPv4 报文          │ 同左 :6767   │
 │  SQLite /data/dhcp-a.db      │ ◄──────── 新设备/客户端 ─────────►  │ 独立 db      │
 └──────────────────────────────┘                                     └──────────────┘
```

### 模块

| 文件 | 职责 |
| --- | --- |
| `app/dhcp_codec.py` | RFC 2131/2132/3396 风格 BOOTP/DHCP 二进制编解码（236 字节定长头 + magic cookie + TLV options），支持 DISCOVER/OFFER/REQUEST/ACK/NAK/RELEASE；选项 1/3/50/51/52/53/54/55/57/121，同码多 TLV 拼接重组、选项重载字段解析、有序 TLV 与 sname/file 注入 |
| `app/routes.py` | **多网段路由核心**：路由表模型与严格校验（网关 + ≤48 条 CIDR/下一跳，非法即拒）、RFC 3442 选项 121 编码/解码、RFC 3396 分段、选项 57 容量预算、选项 52 重载装箱（常规区→file→sname）、option3 降级规划、回包组装与实发审计日志 |
| `app/udp_server.py` | asyncio datagram endpoint，真实 UDP socket 收发包；OFFER/ACK 按请求 PRL/选项 57 走路由规划，发包后反解实际字节写审计记录，复用与 HTTP 完全相同的引擎状态机 |
| `app/engine.py` | 核心状态机：领址、续租、释放、借址、断联发放、重连对账、split-brain 仲裁、事件日志；持有本端路由表（kv 持久化/环境变量/内置表三级来源）与 `RouteDeliveryLog` |
| `app/storage.py` | SQLite 持久层：`leases`（租约，含 version）、`addresses`（owner/holder 持有关系）、`kv`（链路开关、路由表 JSON 等） |
| `app/clock.py` | 模拟时钟，默认冻结，只随 `/control/advance` 推进 |
| `app/sync_client.py` | 对端内部 HTTP 客户端，断链/不可达统一抛 `SyncUnavailable` |
| `app/main.py` | FastAPI：控制台 API、路由配置/预览/审计 API、演练控制 API、内部同步接口（断链时 503）；`/docs` 按「路由下发」分组提供 Try-it |
| `scripts/dhcp_client.py` | 纯标准库 UDP 客户端，支持 `--prl`/`--max-msg-size` 并打印解码后的选项 3/121（含分段与重载） |
| `scripts/route_demo.py` | **路由功能演示脚本**：HTTP 配表 + 真实 UDP 握手，自动跑旧终端/完整121/分段/容量不足降级/重载保全五个场景并逐项断言 |
| `scripts/run_scenario.py` | 端到端双机场景脚本（HTTP 控制 + 真实 UDP 握手，原有断链演练） |
| `scripts/udp_probe.py` | UDP 四步握手小工具，支持 PRL/选项 57，返回完整解码报文 |
| `tests/` | **76 项测试全部通过**：编解码 5 + 引擎双机一致性 10 + 真实双进程 UDP 端到端 7 + 路由单元 45（校验/编码向量/分段/容量矩阵/重载）+ 路由真实子进程 UDP 端到端 9 |

### 地址池与一致性规则

- 共享池 10 个地址 `10.0.0.11–10.0.0.20`，初始 A/B 各持 5 个（`OWNED` 环境变量可改）。
- **联通借址**：本端持有地址全部占用时，向对端 `POST /internal/borrow` 借一个空闲地址，
  地址 holder 改为本端；被借地址在对端立即从可发集合消失。
- **断联发放**：链路开关断开后内部接口直接 503，每侧只能发 `holder=本端` 的地址；
  两侧初始地址不重叠，因此同一地址在断联期至多一份有效租约。本端耗尽时返回 NAK，
  原因码 `POOL_EXHAUSTED`（附中文说明）。
- **重连对账**：恢复链路时（及此后每 5 秒心跳）双向全量对账——
  租约按 `version` 归并（续租单调递增），释放用 tombstone 标记同步删除；
  若检测到同一 IP 存在两份不同 MAC 的有效租约（split-brain），保留高版本并记录事件。
- **借址保护**：已借出且存在有效租约的地址，其 holder 不会被周期性对账的旧视图抢回。
- **过期重发**：模拟时钟推进超过 TTL（默认 120 模拟秒）后租约标为过期，
  地址立即回到可发集合，可重新发放给新终端；过期记录保留在库中便于审计。
- **任一侧续租**：重连对账后，断联期间在对端确认的租约在本侧同样可见、可续租。

### 多网段路由下发（选项 3 / 121 / 52 / 55 / 57）

装机镜像迁到多个网段后，终端从任一 DHCP 服务器领址时都要拿到各网段下一跳。每台服务器
**各自维护本端路由表**（A/B 可不同网关），配置与下发规则如下。

**配置模型（`POST /routes/config`，`PUT` 为别名；Swagger 见 `/docs` 的「路由下发」分组）**

```json
{
  "default_gateway": "10.0.0.1",
  "routes": [
    {"cidr": "10.10.0.0/16", "next_hop": "10.0.0.254"},
    {"cidr": "192.168.10.0/24", "next_hop": "10.0.0.254"}
  ],
  "overflow_policy": "auto"
}
```

- `default_gateway`：合法 IPv4（不能是 0.0.0.0/组播），同时用于选项 3 和选项 121 的
  `0.0.0.0/0` 默认路由条目。
- `routes`：**最多 48 条** IPv4 CIDR，每条带自己的下一跳；前缀 0..32、CIDR 网络地址
  与下一跳均校验、CIDR 去重；显式 `0.0.0.0/0` 会被拒绝（默认路由由网关自动生成）。
- **配置无效时整体返回 422 并附错误清单，当前生效表与库内持久化均不变**（先校验后替换）。
- 兼容别名键：`gateway/router`、`network/destination/dest`、`nexthop/next-hop/nextHop`。
- 配置三级来源：SQLite `kv` 中持久化的 JSON（`/routes/config` 写入）→ 环境变量
  `DEFAULT_GATEWAY` 与 `ROUTES="CIDR:下一跳,..."`（docker-compose/run_local 预置 12 条）
  → 内置 12 条演示表。`POST /routes/reset` 回到环境变量/内置表。

**下发决策（`app/routes.py:plan_delivery`，OFFER 与 ACK 同一套逻辑）**

| 终端请求（选项 55 PRL） | 容量情况 | 回包路由内容 | 策略名 |
| --- | --- | --- | --- |
| 不带 55，或 PRL 不含 121（旧终端） | 任意 | 仅选项 3 = 默认网关；48 条 CIDR 记入 `omitted_routes`（原因：未请求 121） | `option3` |
| PRL 含 121 | 完整 121（含默认路由）单 TLV ≤255 且整包 ≤ 选项57 | 一个完整 121 TLV | `option121` |
| PRL 含 121 | 121 值 >255，或分段后整包仍 ≤ 选项57 | 按 RFC 3396 切成多个同码 121 TLV（每段值 ≤255，顺序拼接即原值） | `option121_segmented` |
| PRL 含 121 | 常规选项区放不下，但选项 52 重载桶可装箱 | 选项 52（mode=1 file / 2 sname / 3 两者）+ 把 121 段装进常规区与 sname/file 字段，**整表保全** | `overload` |
| PRL 含 121 | 重载空间仍不足（如 48 条 /32 且选项57=400） | 降级只发选项 3；全部 CIDR 记入省略清单；**地址照常分配、ACK 照常** | `option3` |

- **容量预算**：固定前缀 240 字节（236 BOOTP 头 + 4 magic），常规 TLV 流还要放
  53/54/51（共 15 字节 TLV）与 END(1)；上限取终端选项 57 的 2 字节值，缺省
  `DEFAULT_MAX_MSG_SIZE=576`。规划长度与实际发包长度逐字节相等（测试矩阵覆盖
  0..48 条、/1//8//16//24//32、300..1500 上限，全部 `实际长度 ≤ 声明上限`）。
- **RFC 3442 编码**：每条路由 = `前缀长度(1)` + `ceil(prefix/8)` 字节网络号 +
  `4` 字节下一跳；默认路由编码为 `[0x00] + 网关 4 字节`（共 5 字节）。
- **重载装箱顺序**：路由值顺序切片为 121 TLV，贪心装入桶
  `常规区(受 57 预算) → file 字段(128B) → sname 字段(64B)`；我方解码器/客户端按
  `常规区 121 顺序 → file → sname` 重组。跨字段拼接顺序是本演练的约定（见待补项）。
- **审计可查**：每次真实 UDP OFFER/ACK 发出后，服务端反解实际字节，写一条
  delivery 记录（MAC/xid/PRL/选项57/策略/实际包长/是否达标/选项3/各 121 段所在区域与
  hex/解出的全部路由/省略清单），保留最近 100 条：`GET /routes/deliveries?limit=50`；
  `GET /routes/preview?prl=121,3&max_size=576&policy=auto` 可不发包预览同一规划。
  `/status` 也附带 `route_config` 与 `last_route_delivery`。

### 主要 API（两侧各一份，见 `/docs`）

- 观测：`GET /status`（可发地址、全量地址/租约、失败原因字典、事件日志、路由表与最近下发）、`GET /health`
- **路由下发**：`GET /routes/config`、`POST|PUT /routes/config`（非法 422 沿用原表）、
  `POST /routes/reset`、`GET /routes/preview`（按 PRL/选项57 预览布局）、
  `GET /routes/deliveries`（实发路由选项与省略网段审计）
- DHCP（与 UDP 同一状态机，便于无 socket 环境演练）：`/dhcp/discover|request|renew|release`
- 控制：`POST /control/link`（断/连同步链路）、`POST /control/advance`（推进模拟时钟）、
  `POST /control/reconcile`、`GET /control/events`
- 内部（不出现在 docs，断链时 503）：`/internal/borrow|return|reconcile`

## 2. 启动方式

### 方式一：Docker Compose（推荐，交付要求）

```bash
docker compose up --build
```

| 入口 | 地址 |
| --- | --- |
| 统一门户（在两台 /docs 间切换；前缀已适配 Swagger 加载与 Try-it） | http://localhost:9000/a/docs 、 http://localhost:9000/b/docs |
| 服务器 A 控制台（路由配置主入口） | http://localhost:9101/docs |
| 服务器 B 控制台 | http://localhost:9102/docs |
| A 的 UDP 端口 | 宿主 `6767/udp` -> 容器 `6767` |
| B 的 UDP 端口 | 宿主 `6768/udp` -> 容器 `6767` |

两个 SQLite 库分别保存在命名卷 `data-a`、`data-b` 中，互不共享文件；路由表经
`/routes/config` 写入各自的 kv 表，重启容器后保留。compose 已为 A/B 注入
`DEFAULT_GATEWAY` 与 12 条 `ROUTES` 预置表（A 网关 `10.0.0.1`、B 网关 `10.0.0.2`），
并设置 `DOC_PREFIX=/a|/b` 配合门户前缀。

**路由功能一键演示（推荐）**：

```bash
docker compose up --build -d
# 方式 A：在宿主机用本地 UDP 客户端跑完整五场景（需要 httpx，requirements 已含）
pip install -r requirements.txt
python scripts/route_demo.py --http http://127.0.0.1:9101 --server 127.0.0.1 --port 6767
# 方式 B：用 compose 的一次性演示容器在 docker 网络内跑（无需宿主机装依赖）
docker compose --profile demo run --rm route-demo
# 方式 C：在 A 容器内直接跑
docker compose exec server-a python scripts/route_demo.py \
    --http http://127.0.0.1:8000 --server 127.0.0.1 --port 6767
```

`route_demo.py` 会自动：提交 49 条/非法配置验证「沿用原表」→ 旧终端只收选项 3 →
12 条表发完整 121（含默认路由）→ 36 条 /24 触发两段 121 → 48 条 + 选项57=300
降级选项 3 并核对 48 条省略审计 → 48 条 + 576 用选项 52 重载保全 49 条路由，
每步都有 PASS/FAIL 断言，失败时退出码为 1。

### 方式二：本机直接运行（无 Docker 时）

```bash
pip install -r requirements.txt
bash scripts/run_local.sh          # A: HTTP 9101/UDP 6767，B: HTTP 9102/UDP 6768（注入同款路由预置表）
python scripts/route_demo.py       # 另开终端：路由五场景自测
python scripts/run_scenario.py     # 或跑原有断链/借址端到端场景
```

### 手工 UDP 实跑（路由选项示例）

```bash
# 原有四类消息（不带 --prl 时终端不发选项55，服务端按旧终端规则回选项3）
python scripts/dhcp_client.py full    --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:01
python scripts/dhcp_client.py renew   --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:01
python scripts/dhcp_client.py release --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:01
# 收到 NAK 时进程退出码为 2

# 旧终端：PRL 不含 121 → 只打印选项 3 网关
python scripts/dhcp_client.py full --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:10 \
    --prl 1,3,51,54
# 现代装机终端：请求 121 并声明 576 字节上限 → 打印完整路由表（含 0.0.0.0/0）与分段/重载信息
python scripts/dhcp_client.py full --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:11 \
    --prl 1,3,51,54,121 --max-msg-size 576
# 容量压迫：把表配成 48 条 /24 后声明 300 字节上限 → 降级选项3
python3 - <<'PY'
import httpx
routes = [{"cidr": f"10.201.{i}.0/24", "next_hop": "10.0.0.254"} for i in range(48)]
print(httpx.post("http://127.0.0.1:9101/routes/config",
                 json={"default_gateway": "10.0.0.1", "routes": routes}).status_code)
PY
python scripts/dhcp_client.py discover --server 127.0.0.1 --port 6767 --mac 02:00:00:00:00:12 \
    --prl 121 --max-msg-size 300
curl 'http://127.0.0.1:9101/routes/deliveries?limit=1' | python3 -m json.tool
# 完整的 48 条分段/重载/降级自动断言见 scripts/route_demo.py
```

也可以直接在浏览器打开 `http://localhost:9101/docs`，在「路由下发」分组里
`POST /routes/config` → Try it out 提交配置，再用 `GET /routes/preview` 预览布局、
`GET /routes/deliveries` 核查真实 UDP 下发。

## 3. 实测记录（本机，2026-12-07）

环境无 Docker，采用方式二实测；**全量 `python3 -m pytest tests/` 共 76 项全部通过**
（编解码 5、引擎双机一致性 10、原有真实双 uvicorn 进程 + 真实 UDP 端到端 7、
路由单元 45、路由真实子进程 + UDP 端到端 9）。路由 54 项测试覆盖：配置校验与
「非法沿用原表」、RFC 3442 已知字节向量与各前缀往返、255 分段、PRL 判定矩阵、
0..48 条 × 多种前缀（/1//8//16//24//32）× 300/400/576/1024/1500 上限的
「实际包长 == 规划长度且 ≤ 声明上限」不变量、重载装箱重组、真实 UDP
旧终端/分段/容量降级/重载/审计/别名载荷。

**路由功能本机实测（`bash scripts/run_local.sh` 起 A/B 双实例，A=HTTP 9101/UDP 6767，
注入与 compose 相同的 12 条路由表；随后 `python3 scripts/route_demo.py`）——全部断言 PASS：**

1. **配置校验**：提交 49 条 → HTTP 422「最多配置 48 条」，`GET /routes/config` 仍为原 12 条；
   非法网关 `999.1.1.1`、非法前缀 `/33` 均 422 且原表不变；合法 12 条写入 200。
2. **旧终端自测**：PRL=`[1,3,51,54]`（无 121）+ 选项57=576，OFFER/ACK 均为 262 字节、
   只含选项 3=`10.0.0.1`、无 121，分到 `10.0.0.11`；审计 `strategy=option3, omitted=12`。
   另测完全不发选项 55 的客户端（`test_03`）同样只收选项 3、缺省上限按 576。
3. **完整 121 自测**：12 条表 + PRL 含 121，OFFER/ACK 为 353 字节、单个 121 TLV，
   解出 13 条路由且首条 `0.0.0.0/0 -> 10.0.0.1`；审计 `strategy=option121, omitted=0`。
4. **分段自测**：36 条 `10.200.{0..35}.0/24`（121 值 293 字节）→ 常规区 2 个 121 TLV
   （段长 `[255, 38]`），重组 37 条完整路由，回包 553 ≤ 576；审计 `option121_segmented`。
5. **容量不足自测**：48 条 `10.201.{0..47}.0/24` + 选项57=300 → 回包 262 ≤ 300，
   降级只发选项 3、无 121，OFFER/ACK 地址一致（`10.0.0.14`）；审计
   `strategy=option3, packet_size=262/300, omitted_count=48`，省略清单含每条 CIDR 与原因。
6. **选项重载保全**：同 48 条表 + 选项57=576 → `strategy=overload`，选项 52 mode=1
   （file 字段承载第 3 个 121 段，常规区 2 段），整包恰好 576，跨区重组出全部 49 条路由、
   `omitted=0`；ACK 正常。
7. **CLI 与回归**：增强后的 `scripts/dhcp_client.py` 实跑 `--prl` 各场景，路由表打印正确；
   A 自有 5 地址被演示占用后，旧终端 CLI 第 6/7 台分别经原有借址逻辑从 B 拿到 `.16/.17`，
   证明新选项逻辑与双机借址/对账互不干扰；全量 76 项测试通过。
8. **门户链路**：本沙箱无 nginx/docker，用等价的 stdlib 前缀反代（按 `nginx.conf` 的
   `/a/` 去前缀 + HTML 改写规则）验证 `:9000/a/docs`、`/a/openapi.json`（servers=/a）、
   `/a/routes/config` GET/POST（含 422）全部通畅；`DOC_PREFIX=/a` 实例直连
   `:9103/a/...` 与不带前缀的 `:9103/routes/config` 均 200。

原有断链演练关键场景（`scripts/run_scenario.py` 实测输出摘要）：

1. **联通借址（真实 UDP 四步握手）**：A 发完自有 5 个地址（.11–.15）后，
   第 6 台设备 DISCOVER 经 UDP 从 B 借到 `.16`，OFFER/ACK 一致；B 可发集合立即减 1。
2. **断联各自发放**：`/control/link {"online":false}` 后，A 再领址收到
   `NAK POOL_EXHAUSTED「本端持有地址已全部分配，且同步链路断开，无法向对端借址」`；
   B 继续独立发完剩余 4 个地址后同样 NAK，两侧发放 IP 集合互不相交。
3. **模拟时钟推进 200s（TTL=120）**：两侧全部租约变过期，地址回到可发集合并成功重新发放。
4. **重连对账 + 跨侧续租**：恢复链路后两侧租约均合并为 10 条；断联期间 B 侧发放的租约，
   重连后在 A 侧 HTTP 续租与 UDP REQUEST 续租均成功返回 ACK。
5. **单有效租约校验**：全量扫描有效租约 IP，无重复地址。
6. **真实 UDP NAK**：填满 B 后对其 UDP 发 DISCOVER，收到二进制 NAK 报文，客户端退出码 2。
7. **借址保护回归**：修复了周期性全量对账会把借出地址 holder 抢回出借方的缺陷，
   新增回归测试 `test_borrowed_address_not_revoked_by_periodic_reconcile`。

## 4. 待补项 / 已知简化

- **DHCP 报文仍是 RFC 子集**：6 类消息；选项已覆盖 1/3/50/51/52/53/54/55/57/121
  （路由下发所需齐备），但未实现广播标志、DHCPDECLINE/INFORM、option 6 DNS、option 82、
  FQDN、option 1 子网掩码自动派生等；RELEASE 按演练需要回 ACK（RFC 规定不回应）。
- **重载跨字段分段的重组顺序是演练约定**：本端把 121 段按「常规区 → file → sname」
  顺序装箱，自带解码器与 `scripts/dhcp_client.py` 按同序重组，实测完整；真实第三方客户端
  对选项 52 各字段中同码选项的拼接顺序未必一致，生产化建议优先让整表落在常规选项区
  （或保证单区域内自洽），并补一个真实 dhclient/kea 互操作测试。
- **路由表不跨机同步**：A/B 各自在 `/routes/config` 配置本端表（需求即「为本端设置」），
  不经过既有同步链路复制；当前 compose 用相同 `ROUTES` 环境串预置，网关按 A/B 区分。
- **容量策略为确定性自动降级**：`auto` 固定按「常规完整 → 重载保全 → 仅选项 3」选择，
  未实现按终端能力（如 PRL 是否含 52/121）协商；`overflow_policy` 可强制 `overload`/`option3`。
- **时钟为单侧独立模拟时钟**：两侧时钟需分别 advance，未做 NTP 式时钟同步或漂移模拟。
- **split-brain 仲裁策略简单**：同 IP 冲突按 version 取高、再按 MAC 字典序兜底，
  未实现 RFC 2131 的冲突探测（免费 ARP/DECLINE 闭环）。
- **借址不自动归还**：地址随 holder 转移，释放租约后 holder 不变；
  已有 `/internal/return` 接口但未编排自动回收策略。
- **无鉴权**：控制台、路由配置与内部接口默认信任网络，生产化需加认证与网络隔离
  （`/routes/config` 可改全网路由，更应纳入访问控制）。
- **持久化与并发**：SQLite 单文件 + 进程内 asyncio 锁，路由表为 kv 单行 JSON，
  仅适用单机演练，未压测高并发。
- **Docker Compose 未在本构建沙箱实际执行**：环境内没有 `docker`/`docker compose`
  二进制与 daemon（非 root、无 /var/run/docker.sock）。已完成：compose YAML 解析、
  两个服务 `ROUTES` 环境串经真实校验器/规划器验证、`Dockerfile` 仅 COPY 已存在的
  `app/`、`scripts/` 且无新增依赖；并用 `scripts/run_local.sh` 起同款双 uvicorn 实例
  完成全部真实 UDP 实测。交付环境执行 `docker compose up --build` 即可复现；
  门户 `/a/docs` 前缀链路另用等价反代做了端到端验证。
