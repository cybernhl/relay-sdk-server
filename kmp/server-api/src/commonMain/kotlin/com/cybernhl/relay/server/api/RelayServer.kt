package com.cybernhl.relay.server.api

/**
 * Public server facade only. Matching, handshake, ack and completion
 * reporting are internal; integrators see start / session-ready / outcome.
 * Mirrors Python PoC RelayServerSdk (start/session_ready/match_outcome).
 */
interface RelayServer {
    suspend fun start()
    suspend fun awaitSessionReady(): Boolean
    fun matchOutcome(): MatchOutcome?
    suspend fun stop()
}

sealed interface MatchOutcome {
    data class Matched(val matchId: String) : MatchOutcome
    data class Voided(val reason: String) : MatchOutcome
}
