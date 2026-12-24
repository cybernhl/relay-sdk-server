package com.cybernhl.relay.server.api

import kotlin.test.Test
import kotlin.test.assertEquals

class ServerApiTest {
    @Test fun configDefaults() {
        val c = RelayServerConfig(appKey = "k", serviceId = "svc")
        assertEquals(8, c.maxConcurrentTxns)
    }
}
