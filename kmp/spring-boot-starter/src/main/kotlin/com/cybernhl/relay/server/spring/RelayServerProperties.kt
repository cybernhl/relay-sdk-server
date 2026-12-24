package com.cybernhl.relay.server.spring

import com.cybernhl.relay.server.api.RelayServerConfig
import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * Integrator-facing properties only (relay.server.*).
 * Example:
 * relay:
 *   server:
 *     app-key: ${RELAY_APP_KEY}
 *     service-id: demo-service
 */
@ConfigurationProperties(prefix = "relay.server")
class RelayServerProperties {
    var enabled: Boolean = true
    var appKey: String = ""
    var serviceId: String = ""
    var maxPayloadBytes: Int = 256 * 1024
    var maxConcurrentTxns: Int = 8

    /** Start the session when the application context is ready. */
    var autoStart: Boolean = true

    fun toConfig(): RelayServerConfig {
        require(appKey.isNotBlank()) { "relay.server.app-key must be set" }
        require(serviceId.isNotBlank()) { "relay.server.service-id must be set" }
        return RelayServerConfig(
            appKey = appKey,
            serviceId = serviceId,
            maxPayloadBytes = maxPayloadBytes,
            maxConcurrentTxns = maxConcurrentTxns,
        )
    }
}
