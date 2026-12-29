# AI agent 快速扮演 server 端（server-sdk + demo-server）

主文件在 demo-server repo（角色定義、一鍵啟動、環境變數、HTTP API、
登入流程、邊界、不要做的事）：
[relay-demo-server-app/AGENT-IMPORT.md](https://github.com/cybernhl/relay-demo-server-app/blob/main/AGENT-IMPORT.md)

摘要：PoC 用 Python。agent 接手 server 角色 =
`relay-sdk-server`（本 repo，加工端 SDK：prepare-request / process-response
callback、session 內部接管）+ `relay-demo-server-app`（操作介面：多組
clients keys 管理、clients 清單、debug 看解密內容、mock API）。

```bash
git clone https://github.com/cybernhl/relay-sdk-server.git
git clone https://github.com/cybernhl/relay-demo-server-app.git
cd relay-demo-server-app && ./agent-start.sh   # 自動接 sibling 本 repo PYTHONPATH
```

邊界：demo envelope 鏈路 ≠ 真 SDK 媒合 session（需 marketplace config）；
keys 只存記憶體/本機示範檔，不入 repo、不印 log。SDK 正式整合見
[integration.md](integration.md)；Spring Boot / CLI standalone 見
[spring-boot.md](spring-boot.md)，不必經 demo UI。
