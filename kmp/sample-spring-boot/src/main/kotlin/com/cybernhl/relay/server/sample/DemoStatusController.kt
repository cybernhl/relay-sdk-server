package com.cybernhl.relay.server.sample

import com.cybernhl.relay.server.api.RelayServer
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

/**
 * WebFlux integration example: suspend handler reading the injected
 * RelayServer bean. Servlet (spring-boot-starter-web) equivalent:
 * a regular @GetMapping with runBlocking { server.awaitSessionReady() };
 * see docs/spring-boot.md.
 */
@RestController
class DemoStatusController(private val server: RelayServer) {
    @GetMapping("/relay/status")
    suspend fun status(): Map<String, Any?> = mapOf(
        "sessionReady" to server.awaitSessionReady(),
        "matchOutcome" to server.matchOutcome()?.toString(),
    )
}
