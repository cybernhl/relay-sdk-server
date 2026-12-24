package com.cybernhl.relay.server.spring

import com.cybernhl.relay.server.api.ProcessingCallbacks
import com.cybernhl.relay.server.api.RelayServer
import com.cybernhl.relay.server.runtime.DefaultRelayServer
import org.springframework.boot.autoconfigure.AutoConfiguration
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.annotation.Bean

/**
 * Registers a RelayServer bean from relay.server.* properties once the
 * integrator provides a ProcessingCallbacks bean (their processing logic).
 * Define your own RelayServer bean to override; set
 * relay.server.enabled=false to disable entirely.
 */
@AutoConfiguration
@EnableConfigurationProperties(RelayServerProperties::class)
@ConditionalOnProperty(prefix = "relay.server", name = ["enabled"], matchIfMissing = true)
class RelayServerAutoConfiguration {

    @Bean
    @ConditionalOnBean(ProcessingCallbacks::class)
    @ConditionalOnMissingBean(RelayServer::class)
    fun relayServer(
        properties: RelayServerProperties,
        callbacks: ProcessingCallbacks,
    ): RelayServer = DefaultRelayServer(properties.toConfig(), callbacks)

    @Bean
    @ConditionalOnBean(RelayServer::class)
    @ConditionalOnMissingBean(RelayServerLifecycle::class)
    fun relayServerLifecycle(
        server: RelayServer,
        properties: RelayServerProperties,
    ): RelayServerLifecycle = RelayServerLifecycle(server, properties.autoStart)
}
