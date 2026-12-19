<div align="center">

# ProxyPool

**零第三方依赖的通用代理池守护进程、透明网关、质量审计与桌面管理台**

[![ProxyPool tests](https://github.com/07xh/proxypool/actions/workflows/proxypool-ci.yml/badge.svg)](https://github.com/07xh/proxypool/actions/workflows/proxypool-ci.yml)
[![ProxyPool Windows EXE](https://github.com/07xh/proxypool/actions/workflows/proxypool-desktop.yml/badge.svg)](https://github.com/07xh/proxypool/actions/workflows/proxypool-desktop.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-2ea44f)

[项目简介](#项目简介) · [核心特性](#核心特性) · [架构与目录](#技术架构与目录结构) · [快速开始](#快速开始) · [API 与配置](#http-api-与配置) · [安全与合规](#注意事项与合规声明)

</div>

---

## 项目简介

`proxypool` 是一个基于纯 Python 标准库构建的常驻代理池基础设施，单个进程同时提供**透明代理网关**、**HTTP 管理 API**、**周期健康体检与质量审计**、**SQLite 持久化**以及 **Windows Tkinter 桌面工作台**，宿主程序可按需选择三种接入方式：

| 接入方式 | 宿主改造方式 | 适用场景 |
| :--- | :--- | :--- |
| **网关模式** | 配置 `HTTP_PROXY` / `HTTPS_PROXY` 或浏览器 `--proxy-server` | `curl` / `requests` / Scrapy / Selenium / Playwright 等透明代理接入 |
| **取用模式** | 调用 `GET /get` 或 `GET /get/{session}` 获取代理地址 | 需要自主控制换线时机、自定义粘性会话 |
| **回调上报** | 每次业务请求后调用 `POST /report` 上报成败与耗时 | 让调度权重基于真实业务成功率而非单一探针动态收敛 |

---

## 核心特性

### 1. 多协议转发与调度引擎 (`poolsd.py`)
- **协议支持**：支持 HTTP 明文转发、HTTPS `CONNECT` 隧道以及 `socks5://` 上游隧道。
- **状态机与退避复活**：`new` → `alive` → `probation` → `dead`（按 `60s × 2^n` 指数退避，上限 30 分钟后复检）；临时网络抖动与内容篡改隔离（`blacklist`）严格分离。
- **四种调度策略**：`weighted_random`（默认，`0.55×成功率 + 0.30×延迟分 + 0.15×新鲜度`）、`round_robin`、`fastest`、`random`。
- **粘性会话与失败排除**：支持 `/get/{session}` 粘性绑定、`POST /sessions/invalidate` 精准解绑、`/get?exclude=1,2` 排除本轮失败节点，网关重试期间自动避开已失败候选。

### 2. 健康体检与质量审计 (`poolopt.py`)
- **三道基础活体判据**：2xx/3xx 状态码校验、拒绝 200 空响应体、支持 `expect_contains` 目标特征串校验，过滤拦截页与假活节点。
- **质量审计与黑名单**：通过 `POST /audit`、`GET /audit/detail`、`GET /blacklist`、`DELETE /blacklist` 独立审计转发头泄漏、响应篡改等异常行为；经核查确认后可人工解除隔离。
- **节律与请求整理**：支持按目标域与出口维度的令牌桶节律（`POST /rhythm`、`GET /hardening`）、域亲和与冷却，以及可选请求头整形与画像分桶。

### 3. 公开代理订阅与独立 IPv4 统计 (`public_sources.py`)
- **安全边界**：公开源仅允许 HTTPS 的 `raw.githubusercontent.com` 文本列表（单次上限 1 MiB），仅接纳全球可路由 IPv4 的 HTTP/SOCKS5 节点，拒绝内网地址、带认证条目与 SOCKS4。
- **先验后用**：公开来源节点默认隔离，须经健康检查器验证通过后才进入可用池；支持 `GET /sources` 与 `POST /sources/refresh`。
- **独立公网 IPv4 指标**：`/stats` 与 Prometheus `/metrics` 同时区分代理条目数与去重后的公网 IPv4 数（`unique_public_ipv4_total` / `alive` / `verified_5m`）。

### 4. CDN 直连节点目录（与代理池隔离）(`direct_nodes.py`)
- 独立的**目标站直连 TLS 端点目录**（`direct_nodes.local.txt`），绝不混入 `/get`、`/all`、代理网关或自动轮换流程。
- 仅接纳 `pool.json` 中 `direct_nodes.allowed_hosts` 明确允许的 SNI（默认 `kyfw.12306.cn`），提供 `/direct/stats`、`/direct/all`、`/direct/get`、`/direct/reload` 接口与 72 小时数据新鲜度检查。

### 5. Windows 桌面管理台 (`manager_gui.py`)
- 标准库 Tkinter 图形界面，支持一键启停本地守护进程、查看总览/独立 IPv4 统计、导入本地普通代理 TXT、刷新公开来源、触发体检以及管理独立 CDN 直连节点页。
- 数据与配置锚定在 `%LOCALAPPDATA%\ProxyPoolManager`，退出时等待后台优雅停机与数据库落盘。

---

## 技术架构与目录结构

```mermaid
flowchart LR
    Client["宿主程序 / 浏览器 / SDK"] -->|HTTP / CONNECT :18080| GW["透明代理网关"]
    Client -->|REST API :18081| API["管理 API / 仪表盘 / Metrics"]
    GUI["Tkinter 桌面工作台"] --> API
    GW --> Pool["调度核心 & 状态机 (poolsd.py)"]
    API --> Pool
    Opt["质量审计 / 节律 / 画像 (poolopt.py)"] --> Pool
    Chk["周期健康体检器"] --> Pool
    Src["本地文件 / URL / 公开源 (public_sources.py)"] --> Pool
    Pool --> DB[("SQLite (proxies.db)")]
    Direct["CDN 直连节点目录 (direct_nodes.py)"] -.严格隔离.-> API
```

```text
proxypool/
├── poolsd.py                 # 核心守护进程：池调度、体检、网关、HTTP API、SQLite 持久化、内置自测
├── poolopt.py                # 质量审计、黑名单、节律控制、域亲和与请求头整形
├── poolclient.py             # 宿主侧 Python SDK（ProxyPoolClient / GatewaySession / request_with_rotation）
├── public_sources.py         # 公开代理订阅拉取、过滤与隔离验证
├── direct_nodes.py           # 独立 CDN 直连 TLS 节点目录（与代理池隔离）
├── manager_gui.py            # Windows Tkinter 桌面管理台
├── pool.json                 # 默认配置样例
├── proxies.txt               # Git 跟踪的格式样例（勿填写真实代理或密码）
├── build_windows.cmd         # Windows PyInstaller 打包脚本
├── verify.py                 # 一键验收脚本（--fast 跑快速回归）
├── verify-local.cmd          # Windows 本地语法与全量回归入口
├── *_test.py / smoke.py      # 离线单测与本地回环集成测试（安全、报文边界、响应完整性、轮换、审计等）
├── DESKTOP.md                # Windows 桌面管理台与打包说明
└── OPTIMIZE.md               # 隐蔽性工程审计与改造报告
```

---

## 快速开始

### 命令行守护进程

```bash
# 1. 在本地创建 proxies.local.txt（已加入 .gitignore，一行一条）
#    支持格式：
#    1.2.3.4:8080
#    http://user:pass@1.2.3.4:8080
#    socks5://user:pass@1.2.3.4:1080

# 2. 启动守护进程（默认网关 :18080，管理 API :18081）
python poolsd.py -c pool.json

# 3. 周期性单次拉源 + 体检并落盘退出（适合 cron）
python poolsd.py -c pool.json --once
```

通过环境变量接管出网流量：

```bash
export HTTP_PROXY=http://127.0.0.1:18080
export HTTPS_PROXY=http://127.0.0.1:18080
export NO_PROXY=127.0.0.1,localhost
curl -s http://example.com
```

### Python SDK 接入 (`poolclient.py`)

```python
import requests
from poolclient import ProxyPoolClient, request_with_rotation

pc = ProxyPoolClient("http://127.0.0.1:18081", token="")

def fetch(proxy_url, proxy_id):
    return requests.get(
        "https://example.com",
        timeout=15,
        proxies={"http": proxy_url, "https": proxy_url},
    )

# 仅对幂等读取请求显式指定 method="GET" 以启用自动换线重试与结果上报
r = request_with_rotation(fetch, pc, session="job-1", attempts=4, method="GET")
print(r.status_code, pc.public_ipv4_count())
```

### Windows 桌面管理台与打包

```cmd
:: 开发模式运行（需系统 Python 带 tkinter）
python manager_gui.py

:: 打包单文件 EXE（需 Python 与 PyInstaller，输出 dist\ProxyPoolManager.exe）
build_windows.cmd
```

### 本地离线验收

```bash
python verify.py --fast      # 内置自测 + 离线安全回归
python verify.py             # 全套：内置自测 + 安全/报文/响应/轮换/公开源/直连/审计 + 回环冒烟与认证面
python hardening_test.py     # 单独运行质量审计与回环集成测试
```

Windows 也可直接运行 `verify-local.cmd`。

---

## HTTP API 与配置

默认监听 `http://127.0.0.1:18081`，推荐通过环境变量 `PROXYPOOL_API_TOKEN` 设置鉴权令牌，并使用 `Authorization: Bearer <token>` 请求头（带密码的代理必须配置非空 API Token 才允许 `/get` 或 `/add`）。

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/get` / `/get/{session}` | 获取代理，支持 `strategy=`、`exclude=`、`format=json\|text\|url\|env\|curl\|scrapy` |
| `GET` | `/all` | 全量代理列表（默认脱敏，`?alive=1` 仅返回健康条目） |
| `GET` | `/stats` / `/metrics` / `/health` | 池统计（含独立公网 IPv4 指标）、Prometheus 指标、存活探针 |
| `POST` | `/add` / `/delete` | 增删代理条目（自动按 `scheme+host+port` 去重） |
| `POST` | `/report` / `/check` / `/flush` | 上报业务成败、立即触发体检、内存状态落盘 |
| `POST` | `/sessions/invalidate` | 精准解除指定 `session` 与 `proxy_id` 的粘性绑定 |
| `GET` / `POST` | `/sources` / `/sources/refresh` | 查看公开来源状态 / 手动触发拉取刷新 |
| `POST` / `GET` / `DELETE` | `/audit` / `/audit/detail` / `/blacklist` | 发起质量审计、查看审计详情、查看与人工解除黑名单 |
| `GET` / `POST` | `/hardening` / `/rhythm` | 查看硬化配置 / 调整节流参数 |
| `GET` / `POST` | `/direct/stats` / `/direct/all` / `/direct/get` / `/direct/reload` | 独立 CDN 直连节点查询与重载（非代理） |
| `GET` | `/` | 内置 Web 仪表盘 |

常用环境变量覆盖：`PROXYPOOL_API_PORT`、`PROXYPOOL_GATEWAY_PORT`、`PROXYPOOL_API_TOKEN`、`PROXYPOOL_DB`。
常用命令行参数：`--port`、`--gateway-port`、`--token`、`--db`、`--strategy`、`--log-level`、`--import FILE`、`--once`。

---

## 注意事项与合规声明

- **不可信第三方代理警示**：公开代理 IP 是不可信的第三方节点，列表来源可信不代表节点本身可信。**切勿通过公开代理传输登录凭据、校园账号、金融/医疗或任何个人敏感信息。**
- **凭据安全边界**：`proxies.txt` 仅为 Git 跟踪的格式样例，请将真实代理放在本地 `proxies.local.txt` 并保护文件权限。`storage.persist_credentials` 默认为 `false`（新代理密码不落盘 SQLite）；对外暴露网关时必须配置 `gateway.auth`。
- **请求安全语义**：网关与 SDK 默认不重放 `POST`/`PUT`/`PATCH`/`DELETE` 等非幂等请求；HTTP 429 不自动换线重试；HTTPS 上游与目标均启用系统信任链校验。对 CDN 直连 TLS 端点发起合法请求时，宿主必须按 SNI 域名严格校验证书，**不得使用 `CERT_NONE` / `verify=False`**。
- **合规边界**：本项目仅提供通用网络代理基础设施、来源检测与质量审计，**不包含自动注册、批量创建账号或绕过目标平台访问限制的流程**。请将节流能力用于遵守目标站点的使用规则。
- **未实测与验收边界**：
  - 代码中尚未经真实上游实测的场景包括：HTTPS-over-HTTPS 双层 TLS 代理、`socks4://` 握手（目前仅实现 SOCKS5）、NTLM/Digest 上游认证以及大规模公网池压测。
  - GitHub Actions 构建的 Windows EXE 为**未签名测试工件**，CI 绿色仅代表离线与回环自动化测试通过，正式使用前需在实体 Windows 机器上自行验收。

---

## 相关文档

- [DESKTOP.md](DESKTOP.md) — Windows 桌面管理台、数据路径与 EXE 打包验收说明
- [OPTIMIZE.md](OPTIMIZE.md) — 隐蔽性工程审计、质量门禁与改造细节
