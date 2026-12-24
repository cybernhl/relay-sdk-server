package com.cybernhl.relay.server.api

/**
 * Integrator processing hooks only. The server side processes request and
 * response; it never contacts the target API itself.
 * KV form: headers/query as ordered name/value lists, body base64.
 */
interface ProcessingCallbacks {
    suspend fun onPrepareRequest(request: KvMessage): KvMessage
    suspend fun onProcessResponse(response: KvMessage): KvMessage
}

data class KvEntry(val name: String, val value: String)

data class KvMessage(
    val method: String = "",
    val url: String = "",
    val status: Int = 0,
    val headers: List<KvEntry> = emptyList(),
    val query: List<KvEntry> = emptyList(),
    val bodyB64: String = "",
)
