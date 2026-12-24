# Spring Boot 整合（relay-sdk-server）

JVM 專用 starter 模組 `kmp/spring-boot-starter`，Spring Boot 3.4 / Java 17 / Kotlin 2.0。
公開介面只有 `RelayServer` bean、`ProcessingCallbacks` bean 與 `relay.server.*`
設定，不露傳輸細節。盲寫先行，未本機跑 gradle，由 CI／整合者環境驗證；
starter 依賴 KMP runtime 的 JVM variant，需 core sibling composite build 或
已發布 core artifacts 才會被 include。

## 加入依賴

```kotlin
dependencies {
    implementation("com.cybernhl.relay:spring-boot-starter:0.2.0-SNAPSHOT")
    // 狀態查詢 endpoint 用，WebFlux 或 servlet 擇一；純加工服務可不加 web
    implementation("org.springframework.boot:spring-boot-starter-webflux")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-reactor")
}
```

## application.yml

```yaml
relay:
  server:
    enabled: true
    app-key: ${RELAY_APP_KEY}        # 環境變數注入，勿 commit 真 key
    service-id: demo-service
    max-payload-bytes: 262144
    max-concurrent-txns: 8
    auto-start: true                  # context ready 後自動 start session
```

## 提供加工邏輯 bean

整合者只需把加工邏輯寫成 `ProcessingCallbacks` bean，starter 偵測到後
自動註冊 `RelayServer` bean 與 lifecycle（SmartLifecycle 啟停）：

```kotlin
@Component
class MyProcessingCallbacks : ProcessingCallbacks {
    override suspend fun onPrepareRequest(request: KvMessage): KvMessage =
        request.copy(headers = request.headers + KvEntry("X-Signature", sign(request)))

    override suspend fun onProcessResponse(response: KvMessage): KvMessage = response
}
```

簽章/token 密鑰放在這個 bean 內（env／secret manager 注入），不進 yml、不下發。
沒有 callbacks bean 時不註冊 server（不會半套啟動）；自己定義 `RelayServer`
bean 可覆寫；`relay.server.enabled=false` 完全停用。

## WebFlux／servlet 狀態 endpoint

WebFlux suspend handler 直接讀注入的 bean；servlet 版用 `runBlocking` 橋接：

```kotlin
@RestController
class StatusController(private val server: RelayServer) {
    @GetMapping("/relay/status")           // WebFlux
    suspend fun status() = mapOf("sessionReady" to server.awaitSessionReady())

    // servlet 等價寫法：
    // @GetMapping("/relay/status")
    // fun status() = runBlocking { mapOf("sessionReady" to server.awaitSessionReady()) }
}
```

完整可跑範例：`kmp/sample-spring-boot`（callbacks bean + `/relay/status`）。

## 測試

`spring-boot-starter/src/test` 有 ApplicationContextRunner 測試：
有 callbacks bean 時註冊 server、沒有時不註冊。
