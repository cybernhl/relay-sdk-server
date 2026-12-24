# relay-sdk-server

[![CI](https://github.com/cybernhl/relay-sdk-server/actions/workflows/ci.yml/badge.svg)](https://github.com/cybernhl/relay-sdk-server/actions/workflows/ci.yml)

Version: `v0.1.0-poc`（PoC 階段，介面可能變更）

Server SDK — processing-side integration: prepare-request and process-response callbacks over a matched session.

Server SDK：加工端整合，prepare-request / process-response callback

## 職責

加工端 SDK：整合者實作 prepare-request / process-response callback，媒合、交握與 session 由 SDK 內部接管，公開介面只露加工與 session 狀態。

## 與其他 repo 的關係

| Repo | 職責 |
|---|---|
| relay-market-web | 商城前端 |
| relay-market-api | 商城後端 |
| relay-init-gateway | 信令閘道 |
| relay-sdk-core | SDK 共用核心（私有） |
| relay-sdk-server | 加工端 SDK |
| relay-sdk-client | 執行端 SDK |

## 狀態

PoC 規劃中：機制已在本地 PoC 驗證，本 repo 為正式拆分骨架，尚未發布。

## 文件

見 [docs/](docs/README.md)。

## PoC 程式碼

`relay_sdk_server/`：server_agent（加工端 prepare/process-response 範例）+ sdk facade（只露 start/session_ready/match_outcome）。核心模組 vendored，見 [VENDORED.md](VENDORED.md)。測試：`python3 tests/test_smoke.py`。
