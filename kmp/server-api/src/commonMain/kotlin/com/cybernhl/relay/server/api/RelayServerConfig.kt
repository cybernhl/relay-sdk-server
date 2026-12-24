package com.cybernhl.relay.server.api

/** Integrator configuration only: app key, service id, capabilities. No transport details. */
data class RelayServerConfig(
    val appKey: String,
    val serviceId: String,
    val maxPayloadBytes: Int = 256 * 1024,
    val maxConcurrentTxns: Int = 8,
)
