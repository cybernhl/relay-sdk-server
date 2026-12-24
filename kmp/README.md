# relay-sdk-server KMP

Kotlin Multiplatform server SDK. Modular, single-responsibility modules:

| Module | Responsibility |
|---|---|
| `:server-api` | Public facade + value types + config (no transport details) |
| `:server-runtime` | Runtime wiring on relay-sdk-core (session, crypto, transport) |
| `:sample` | Demo app import example (JVM main, public surface only) |

Targets: JVM (jar), Android (AAR when ANDROID_HOME set), iOS (XCFramework via CI macOS).
Runtime/sample join the build when sibling `relay-sdk-core` checkout exists (composite build)
or `RELAY_CORE_PUBLISHED=1` with core artifacts in mavenLocal.

Not yet compiled locally (Gradle daemon networking blocked on dev host); CI verifies.
Python PoC remains behavior reference.

## Spring Boot starter（JVM）

`spring-boot-starter/` + `sample-spring-boot/`：autoconfigure、properties、bean/lifecycle，文件見 `../docs/spring-boot.md`。需 core sibling 或已發布 core artifacts 才 include；盲寫，CI 驗證。
