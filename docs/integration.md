# 整合規劃

- RelayServer 與 onPrepareRequest / onProcessResponse
- 能力宣告：tier、max payload、max concurrent
- 錯誤映射為中性錯誤碼
- 加工秘密只留在加工端

狀態：PoC 已實作對應機制並拆分進 repo（v0.1.0-poc）；正式版依驗證結果逐步落實。

## Server 群組與容錯（SPEC §19）

- 多 client 服務：`MultiClientKVStore` 以 client_id+session_id 隔離狀態，併發上限/配額/seq/最後活動 per client，單一 client 佔滿不影響其他 client。
- 備援群：主/備成員持商城簽章證書；被移除即證書撤銷且群組金鑰輪替。
- 切換：接手前以群組金鑰 unwrap 同步的 txn 上下文延續 seq/配額/KV；與 client 以新 ephemeral key rekey，舊 session key 不共享。
