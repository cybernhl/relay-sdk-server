import com.cybernhl.relay.server.api.KvEntry
import com.cybernhl.relay.server.api.KvMessage
import com.cybernhl.relay.server.api.ProcessingCallbacks
import com.cybernhl.relay.server.api.RelayServerConfig
import com.cybernhl.relay.server.runtime.DefaultRelayServer
import kotlinx.coroutines.runBlocking

/** Demo app import example: only the public server SDK surface is used. */
fun main() = runBlocking {
    val callbacks = object : ProcessingCallbacks {
        override suspend fun onPrepareRequest(request: KvMessage): KvMessage =
            request.copy(headers = request.headers + KvEntry("X-Processed", "1"))
        override suspend fun onProcessResponse(response: KvMessage): KvMessage = response
    }
    val server = DefaultRelayServer(
        RelayServerConfig(appKey = "demo", serviceId = "demo-service"), callbacks)
    println("demo server constructed; sessionReady=" + server.awaitSessionReady())
}
