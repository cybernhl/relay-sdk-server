# relay-sdk-server

[![CI](https://github.com/cybernhl/relay-sdk-server/actions/workflows/ci.yml/badge.svg)](https://github.com/cybernhl/relay-sdk-server/actions/workflows/ci.yml)

Version: `v0.1.0-poc`（PoC 階段，介面可能變更）

Server SDK — processing-side integration: prepare-request and process-response callbacks over a matched session.

Server SDK：加工端整合，prepare-request / process-response callback

## 職責

加工端 SDK：整合者實作 prepare-request / process-response callback，媒合、交握與 session 由 SDK 內部接管，公開介面只露加工與 session 狀態。

## 結構（對照 core / shared / app 分層）

本 repo 是 **shared 層（加工端 SDK）**：整合者只實作兩個 callback；core 模組 vendored 自 relay-sdk-core（見 VENDORED.md）。

```
relay-sdk-server/
├── relay_sdk_server/
│   ├── sdk.py            公開 facade（只露 start/session_ready/match_outcome）
│   ├── server_agent.py   加工端 prepare/process-response 範例
│   └── common/peer/init_brokers/server_group/…   vendored 共用模組
├── kmp/
│   ├── server-api/       公開介面（ProcessingCallbacks/RelayServer/Config）
│   ├── server-runtime/   執行期實作
│   ├── spring-boot-starter/  Spring Boot autoconfigure + properties
│   └── sample/、sample-spring-boot/   範例 app
├── docs/                 整合、KMP、Spring Boot 文件
└── tests/                Python smoke test
```

| 模組 | 職責 |
|---|---|
| `sdk.py` / `kmp/server-api` | 整合者唯一入口：加工 callback 與 session 狀態 |
| `server_agent.py` | 加工邏輯範例（prepare 加簽、process-response 改寫） |
| vendored 共用模組 | 媒合/加密/session/§19 群組，來源見 VENDORED.md |
| `kmp/spring-boot-starter` | Spring Boot 整合（bean 偵測、lifecycle） |
| `kmp/sample*` | 最小範例與 Spring Boot demo app |

## 快速開始

```bash
pip install -r requirements.txt
python3 tests/test_smoke.py
# 整合方式見 docs/integration.md；KMP/Spring Boot 見 docs/kmp.md、docs/spring-boot.md
# KMP 建置走 GitHub Actions（不本機跑 Gradle）
```

## 與其他 repo 的關係

| Repo | 職責 |
|---|---|
| relay-market-web | 商城前端 |
| relay-market-api | 商城後端 |
| relay-init-gateway | 信令閘道 |
| relay-sdk-core | SDK 共用核心（私有） |
| relay-sdk-server | 加工端 SDK |
| relay-sdk-client | 執行端 SDK |
| relay-demo-server-app | 加工端示意 app |
| relay-demo-client-app | 執行端示意 app（含 Android demo） |

## 狀態

PoC 已拆分進本 repo（`v0.1.0-poc`），機制經本地 PoC 與 smoke test 驗證；尚未發布正式版，介面可能變更。

## 文件索引

- [docs/README.md](docs/README.md)：文件總索引
- [docs/integration.md](docs/integration.md)：整合規劃
- [docs/kmp.md](docs/kmp.md)：KMP SDK 骨架（Phase 4）
- [docs/spring-boot.md](docs/spring-boot.md)：Spring Boot starter 整合
- [VENDORED.md](VENDORED.md)：vendored 模組來源
- [docs/CHANGELOG.md](docs/CHANGELOG.md)：變更歷史

## PoC 程式碼

`relay_sdk_server/`：server_agent（加工端 prepare/process-response 範例）+ sdk facade（只露 start/session_ready/match_outcome）。核心模組 vendored，見 [VENDORED.md](VENDORED.md)。測試：`python3 tests/test_smoke.py`。

## Server 群組與容錯（SPEC §19）

一台 server 服務多台 client：`relay_sdk_server/server_group.py`（vendored 自 relay-sdk-core）提供多 client KV 狀態（client_id+session_id 命名空間隔離、每 client 併發上限與公平排程、txn 上下文/seq/配額/最後活動）；賣方可加入多台 server 成群（主/備、優先序），成員須持商城簽章證書，移除即撤銷並輪替群組金鑰；session key 不在群內明文共享，切換時 rekey，需延續的 txn 上下文以群組金鑰 wrapped 同步。KV/JSON 用 canonical 編碼，body base64；MD5 不用於傳輸。

> PoC 轉正式規劃：[PRODUCTION-PLAN（relay-market-api 主副本）](https://github.com/cybernhl/relay-market-api/blob/main/docs/PRODUCTION-PLAN.md)，本 repo 不複製內容。

> Git 規則：動手前先 fetch / pull --rebase 同步、不開分支、不 force push，見 [docs/git-workflow.md](docs/git-workflow.md)。

> 授權：`LICENSE` 目前為 proprietary 佔位（All rights reserved），正式授權方式待 owner 決定；public 前須先定版，勿逕行套用開源授權。

## History / 變更歷史

| 日期 | 版本 | 變更 |
|---|---|---|
| 2026-12-29 | v0.1.0-poc | AI agent 快速扮演 server：docs/agent-import.md 指向 demo-server AGENT-IMPORT.md + agent-start.sh 一鍵啟動 |
| 2026-12-29 | v0.1.0-poc | public 前整理：README 補結構圖/模組職責表/快速開始/文件索引、LICENSE 佔位提醒；secret 與 transport 洩漏掃描（見 docs/CHANGELOG） |
| 2026-12-24 | v0.1.0-poc | 初始骨架：README + docs/integration.md（`8c25331`） |
| 2026-12-24 | v0.1.0-poc | PoC 拆分進 repo：server_agent 加工範例 + RelayServerSdk facade，核心 vendored（`bb4fdee`） |
| 2026-12-24 | v0.1.0-poc | 補齊 .gitignore、LICENSE 佔位、SECURITY.md、CI workflow、版本 badge（`bad94bb`） |
| 2026-12-24 | v0.1.0-poc | SPEC §19：多 client KV 服務、備援群成員證書、切換 rekey 與 wrapped 上下文延續（`d8384ad`） |
| 2026-12-24 | v0.1.0-poc | README History 章節 + docs/CHANGELOG.md；修正狀態敘述與文件索引 |
| 2026-12-24 | v0.1.0-poc | SPEC §19 HiveMQ 真 broker 實測同步：MqttConn LWT presence、主掛點 LWT/心跳偵測、wrapped 同步備援（core 實測 15/15） |
| 2026-12-24 | v0.1.0-poc | README/docs 連結 PRODUCTION-PLAN 主副本（relay-market-api） |

| 2026-12-24 | v0.2.0-SNAPSHOT | KMP 骨架（Phase 4）：`kmp/` 模組化單一職責、JVM/Android/iOS targets、CI 三 job；未本機編譯，CI 驗證 |

| 2026-12-24 | v0.1.0-poc | Git 工作規則：fetch/pull 先行、不開分支（docs/git-workflow.md） |

| 2026-12-24 | v0.2.0-SNAPSHOT | KMP 修正：android {} 改 extensions.configure<LibraryExtension>；CI 補 spring-starter job（sibling core composite build，需 RELAY_CORE_REPO_TOKEN secret，無 secret 警告跳過）；不本機跑 gradle，CI 驗證 |

完整紀錄見 [docs/CHANGELOG.md](docs/CHANGELOG.md)。

## KMP SDK（Phase 4）

`kmp/`：Kotlin Multiplatform + Ktor，server-api/server-runtime/sample 三模組。詳見 [docs/kmp.md](docs/kmp.md)。未本機編譯，CI 驗證。
- 2026-12-24 KMP CI blind fix: Android target gated by RELAY_ANDROID=1 (runner ANDROID_HOME no longer hijacks JVM/iOS jobs), Android/iOS jobs continue-on-error with SDK34 install, iOS job compiles Kotlin/Native instead of missing XCFramework task.
| 2026-12-24 | v0.2.0-SNAPSHOT | Spring Boot starter：`kmp/spring-boot-starter` autoconfigure + `relay.server.*` properties + ProcessingCallbacks bean 偵測註冊 RelayServer/lifecycle，WebFlux/servlet 範例與 sample-spring-boot demo app（盲寫，CI 驗證） |
