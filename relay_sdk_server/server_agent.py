"""Server agent (MQTT client1): capability registration, prepare/process-response
processing examples, dedupe, signed receipts. Never calls target API."""
import base64, hashlib, hmac, json, threading, time

from .common import (CryptoFailure, Identity, decrypt_envelope, log,
                     make_encrypted_envelope, make_receipt, sign_obj)
from .peer import Peer, load_peer_cfg

PROCESSING_SECRET = b"poc-server-processing-secret"  # PoC only; real: KMS/HSM


class ServerAgent(Peer):
    role = "server"

    def __init__(self, cfg, ident_cfg):
        super().__init__(cfg, ident_cfg)
        self.dedupe = {}          # (txn_id, phase) -> response envelope
        self.prepared = {}        # txn_id -> prepared payload
        self.lock = threading.Lock()
        self.processed_count = 0

    def registration_payload(self):
        return {
            "id": self.id, "role": "server", "service": "api-processing",
            "platform": "android", "tier": "full", "availability": "always-on",
            "max_payload_bytes": 262144, "max_concurrent_txns": 8,
            "processing_ops": ["header-sign", "token-inject", "response-transform"],
            "crypto": ["ed25519", "hmac-sha256"],
        }

    def real_subscriptions(self):
        p, sid = self.prefix, self.id
        return [f"{p}/{sid}/prepare/req", f"{p}/{sid}/process-response/req",
                f"{p}/{self.handshake['peer_id']}/presence"]

    def on_real_msg(self, topic, payload, props):
        if topic.endswith("/prepare/req"):
            self.handle_phase(payload, "prepare-request", self.do_prepare, "prepared-request",
                              f"{self.prefix}/{self.handshake['peer_id']}/prepare/resp")
        elif topic.endswith("/process-response/req"):
            self.handle_phase(payload, "process-response", self.do_process_response,
                              "processed-response",
                              f"{self.prefix}/{self.handshake['peer_id']}/process-response/resp")

    def reset_session_state(self):
        with self.lock:
            self.dedupe.clear()
            self.prepared.clear()

    def handle_phase(self, raw_env, expect_phase, fn, resp_phase, resp_topic):
        # QoS1 transport duplicate: resend cached response without re-decrypting
        # (same seq would otherwise look like replay). No new processing occurs.
        with self.lock:
            cached = self.dedupe.get((raw_env.get("txn_id"), expect_phase))
        if cached is not None:
            log(self.id, f"dedupe hit {raw_env.get('txn_id')} {expect_phase}, resending cached")
            self.real_mqtt.publish(resp_topic, cached,
                                   correlation=f"{raw_env.get('txn_id')}:{resp_phase}")
            return
        try:
            env = decrypt_envelope(self.peer_identity, self.crypto, raw_env,
                                   expect_phase=expect_phase)
        except CryptoFailure as e:
            self.abort_crypto(e)
            return
        txn = env["txn_id"]
        with self.lock:
            result_payload, context = fn(txn, env)
            resp_env = make_encrypted_envelope(self.identity, self.crypto, txn, resp_phase,
                                               env["client_id"], env["server_id"],
                                               result_payload, context=context)
            self.dedupe[(txn, expect_phase)] = resp_env
            self.processed_count += 1
        self.real_mqtt.publish(resp_topic, resp_env, response_topic=None,
                               correlation=f"{txn}:{resp_phase}")
        log(self.id, f"{expect_phase} -> {resp_phase} txn={txn}")
        if expect_phase == "process-response":
            receipt = make_receipt(self.identity, self.handshake["match_id"], txn,
                                   self.prepared[txn], env["payload"])
            self.send_receipt(receipt)
            log(self.id, f"receipt sent txn={txn}")

    def do_prepare(self, txn, env):
        req = env["payload"]
        headers = {k: list(v) for k, v in req.get("headers", {}).items()}
        ts = str(int(time.time()))
        sig = hmac.new(PROCESSING_SECRET,
                       f"{req['method']}|{req['url']}|{req.get('body_b64','')}|{ts}".encode(),
                       hashlib.sha256).hexdigest()
        headers["X-Relay-Processed"] = [self.id]
        headers["X-Relay-Timestamp"] = [ts]
        headers["X-Relay-Signature"] = [sig]
        headers["Authorization"] = ["Bearer poc-injected-token"]
        query = {k: list(v) for k, v in req.get("query", {}).items()}
        query["relay"] = ["1"]
        prepared = {
            "method": req["method"], "url": req["url"], "headers": headers,
            "query": query, "body_b64": req.get("body_b64", ""),
            "execute_timeout_ms": 10000,
        }
        self.prepared[txn] = prepared
        context = self.identity.sign(f"context:{txn}".encode())
        return prepared, context

    def do_process_response(self, txn, env):
        resp = env["payload"]
        if resp.get("error"):
            body = json.dumps({"error": "upstream_execute_failed",
                               "detail": resp["error"],
                               "relay_processed": True}).encode()
            return {"status": 502,
                    "headers": {"Content-Type": ["application/json"],
                                "X-Relay-Response-Processed": ["1"]},
                    "body_b64": base64.b64encode(body).decode()}, None
        headers = {k: list(v) for k, v in resp.get("headers", {}).items()}
        headers["X-Relay-Response-Processed"] = ["1"]
        body = base64.b64decode(resp.get("body_b64", ""))
        try:
            obj = json.loads(body.decode())
            if isinstance(obj, dict):
                obj["relay_processed"] = True
                obj["processed_by"] = self.id
                body = json.dumps(obj).encode()
        except Exception:
            pass
        return {"status": resp["status"], "headers": headers,
                "body_b64": base64.b64encode(body).decode()}, None


def main():
    cfg, ident = load_peer_cfg("server-1")
    agent = ServerAgent(cfg, ident)
    agent.start_init()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
