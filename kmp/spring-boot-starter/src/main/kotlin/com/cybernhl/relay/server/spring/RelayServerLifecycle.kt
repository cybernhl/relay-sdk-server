package com.cybernhl.relay.server.spring

import com.cybernhl.relay.server.api.RelayServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.springframework.context.SmartLifecycle

/** Bridges the suspend SDK facade to the Spring application lifecycle only. */
class RelayServerLifecycle(
    private val server: RelayServer,
    private val autoStart: Boolean,
) : SmartLifecycle {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var running = false

    override fun start() {
        if (running || !autoStart) return
        running = true
        scope.launch { server.start() }
    }

    override fun stop() {
        if (!running) return
        running = false
        runBlocking { withTimeoutOrNull(5_000) { server.stop() } }
        scope.cancel()
    }

    override fun isRunning(): Boolean = running
    override fun isAutoStartup(): Boolean = autoStart
    override fun getPhase(): Int = SmartLifecycle.DEFAULT_PHASE
}
