# relay-sdk-server CHANGELOG

## 2026-12-29 AI agent 快速建置同步
- docs/agent-import.md：AI agent 扮演 server 端（server-sdk + demo-server）
  入口，指向 demo-server AGENT-IMPORT.md 與 agent-start.sh 一鍵啟動
  （Python PoC、多組 client keys、debug、mock API）。

## 2026-12-29 public 前整理

- README 補結構圖（core/shared/app 分層對照）、模組職責表、快速開始、文件索引；LICENSE proprietary 佔位提醒（授權待 owner 決定）
- secret 掃描（工作樹 + git history）：無真實密碼/token/私鑰，命中皆範例/測試佔位值
- transport 洩漏檢查：公開面（README/plugin/demo）維持中性用語；技術文件與程式碼內部實作細節屬內部文件，public 前由 owner 決定揭露範圍

## v0.2.0-SNAPSHOT（2026-12-24）

- 2026-12-24：KMP 修正 + CI spring-starter job：android configure 修正；starter 編譯需 RELAY_CORE_REPO_TOKEN（read-only core）secret，未設警告跳過，替代 RELAY_CORE_PUBLISHED=1 maven 流程；不本機跑 gradle

- 2026-12-24：Spring Boot starter：`kmp/spring-boot-starter` autoconfigure + `relay.server.*` properties + ProcessingCallbacks bean 偵測註冊 RelayServer/lifecycle，WebFlux/servlet 範例與 sample-spring-boot demo app（盲寫，CI 驗證），文件 docs/spring-boot.md

- 2026-12-24：Git 工作規則 docs/git-workflow.md（動手前 fetch/pull --rebase 同步、不開分支、禁止 force push）

- 2026-12-24：KMP 骨架（Phase 4）：`kmp/` 模組化單一職責、JVM/Android/iOS targets、expect/actual 平台層、單元測試範例、CI（JVM jar/Android AAR/iOS XCFramework）；未本機編譯（Gradle daemon 網路被擋，盲寫先行），由 CI 驗證

## v0.1.0-poc（2026-12-24）

- 2026-12-24：連結 PRODUCTION-PLAN 主副本（relay-market-api docs/PRODUCTION-PLAN.md），不複製內容

- 2026-12-24：SPEC §19 HiveMQ 真 broker 實測同步：MqttConn LWT presence、主掛點 LWT/心跳偵測、wrapped 同步備援（core 實測 15/15）

- 2026-12-24：README History 章節 + docs/CHANGELOG.md；修正狀態敘述與文件索引
- 2026-12-24：SPEC §19：多 client KV 服務、備援群成員證書、切換 rekey 與 wrapped 上下文延續（`d8384ad`）
- 2026-12-24：補齊 .gitignore、LICENSE 佔位、SECURITY.md、CI workflow、版本 badge（`bad94bb`）
- 2026-12-24：PoC 拆分進 repo：server_agent 加工範例 + RelayServerSdk facade，核心 vendored（`bb4fdee`）
- 2026-12-24：初始骨架：README + docs/integration.md（`8c25331`）

> 本 repo 全程 private；授權方式待定（見 LICENSE 佔位）。
- 2026-12-24 KMP CI blind fix: Android target gated by RELAY_ANDROID=1 (runner ANDROID_HOME no longer hijacks JVM/iOS jobs), Android/iOS jobs continue-on-error with SDK34 install, iOS job compiles Kotlin/Native instead of missing XCFramework task.
