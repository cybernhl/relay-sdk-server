package com.cybernhl.relay.server.sample

import com.cybernhl.relay.server.api.KvEntry
import com.cybernhl.relay.server.api.KvMessage
import com.cybernhl.relay.server.api.ProcessingCallbacks
import org.springframework.stereotype.Component

/**
 * Integrator processing logic as a plain Spring bean. The starter picks
 * this bean up and registers the RelayServer around it. Secrets used for
 * signing/token injection belong in this bean (env/secret manager),
 * never in application.yml committed to git.
 */
@Component
class DemoProcessingCallbacks : ProcessingCallbacks {
    override suspend fun onPrepareRequest(request: KvMessage): KvMessage =
        request.copy(headers = request.headers + KvEntry("X-Processed", "1"))

    override suspend fun onProcessResponse(response: KvMessage): KvMessage =
        response.copy(headers = response.headers + KvEntry("X-Processed-Response", "1"))
}
