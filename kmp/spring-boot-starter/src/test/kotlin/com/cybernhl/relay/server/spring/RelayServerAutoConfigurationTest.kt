package com.cybernhl.relay.server.spring

import com.cybernhl.relay.server.api.KvMessage
import com.cybernhl.relay.server.api.ProcessingCallbacks
import com.cybernhl.relay.server.api.RelayServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.boot.autoconfigure.AutoConfigurations
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration

class RelayServerAutoConfigurationTest {
    private val runner = ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(RelayServerAutoConfiguration::class.java))

    @Configuration(proxyBeanMethods = false)
    class CallbacksConfig {
        @Bean
        fun callbacks(): ProcessingCallbacks = object : ProcessingCallbacks {
            override suspend fun onPrepareRequest(request: KvMessage): KvMessage = request
            override suspend fun onProcessResponse(response: KvMessage): KvMessage = response
        }
    }

    @Test
    fun `registers RelayServer bean when callbacks bean exists`() {
        runner.withUserConfiguration(CallbacksConfig::class.java)
            .withPropertyValues(
                "relay.server.app-key=demo",
                "relay.server.service-id=demo-service",
                "relay.server.auto-start=false",
            ).run { context ->
                assertThat(context).hasSingleBean(RelayServer::class.java)
                assertThat(context).hasSingleBean(RelayServerLifecycle::class.java)
            }
    }

    @Test
    fun `no callbacks bean registers no server`() {
        runner.withPropertyValues(
            "relay.server.app-key=demo",
            "relay.server.service-id=demo-service",
        ).run { context ->
            assertThat(context).doesNotHaveBean(RelayServer::class.java)
        }
    }
}
