"""Shared protocol core: canonical encoding, Ed25519 identity, envelope, MQTT wrapper, hello."""
import base64, hashlib, json, os, threading, time, uuid

import paho.mqtt.client as mqtt
from paho.mqtt.properties import Properties
from paho.mqtt.packettypes import PacketTypes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode())


class Identity:
    def __init__(self, ident_id, priv_raw_b64=None):
        self.id = ident_id
        if priv_raw_b64:
            self.priv = Ed25519PrivateKey.from_private_bytes(b64d(priv_raw_b64))
        else:
            self.priv = Ed25519PrivateKey.generate()
        self.pub_raw = self.priv.public_key().public_bytes_raw()

    @classmethod
    def from_pub(cls, ident_id, pub_raw_b64):
        obj = cls.__new__(cls)
        obj.id = ident_id
        obj.priv = None
        obj.pub_raw = b64d(pub_raw_b64)
        return obj

    @property
    def pub_b64(self):
        return b64e(self.pub_raw)

    @property
    def priv_b64(self):
        return b64e(self.priv.private_bytes_raw())

    @property
    def fingerprint(self):
        return sha256_hex(self.pub_raw)

    def sign(self, data: bytes) -> str:
        return b64e(self.priv.sign(data))

    def verify(self, data: bytes, sig_b64: str) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(self.pub_raw).verify(b64d(sig_b64), data)
            return True
        except (InvalidSignature, Exception):
            return False


def sign_obj(identity: Identity, obj: dict) -> dict:
    out = dict(obj)
    out.pop("sig", None)
    out["sig"] = identity.sign(canon(out))
    return out


def verify_obj(identity: Identity, obj: dict) -> bool:
    sig = obj.get("sig")
    if not sig:
        return False
    body = {k: v for k, v in obj.items() if k != "sig"}
    return identity.verify(canon(body), sig)


def make_envelope(identity, txn_id, phase, client_id, server_id, payload, context=None):
    env = {
        "v": 1, "txn_id": txn_id, "phase": phase,
        "client_id": client_id, "server_id": server_id,
        "deadline_ms": 30000, "ts": int(time.time() * 1000),
        "context": context, "payload": payload,
    }
    return sign_obj(identity, env)


def verify_envelope(peer: Identity, env: dict, expect_phase=None, now_ms=None) -> bool:
    if expect_phase and env.get("phase") != expect_phase:
        return False
    now_ms = now_ms or int(time.time() * 1000)
    if abs(now_ms - int(env.get("ts", 0))) > 60_000:
        return False
    return verify_obj(peer, env)


def receipt_hashes(prepared_payload: dict, raw_response: dict):
    prepared_hash = sha256_hex(canon(prepared_payload))
    resp_core = {k: raw_response.get(k) for k in ("status", "headers", "body_b64")}
    response_hash = sha256_hex(canon(resp_core))
    return prepared_hash, response_hash


def make_receipt(identity, match_id, txn_id, prepared_payload, raw_response):
    ph, rh = receipt_hashes(prepared_payload, raw_response)
    rec = {
        "match_id": match_id, "txn_id": txn_id,
        "prepared_hash": ph, "response_hash": rh,
        "status": raw_response.get("status"),
        "duration_ms": raw_response.get("duration_ms"),
        "signer": identity.id, "ts": int(time.time() * 1000),
    }
    return sign_obj(identity, rec)


class HelloSession:
    """Mutual challenge hello bound to match/identities/broker host/expiry (SPEC 1.5.6)."""

    def __init__(self, identity: Identity, peer: Identity, match_id, role,
                 client_id, server_id, broker_host, expires_at,
                 my_eph_pub=None, transcript_extra=None):
        self.identity, self.peer = identity, peer
        self.match_id, self.role = match_id, role
        self.client_id, self.server_id = client_id, server_id
        self.broker_host, self.expires_at = broker_host, expires_at
        self.my_challenge = b64e(os.urandom(32))
        self.peer_challenge = None
        self.my_eph_pub = my_eph_pub
        self.peer_eph_pub = None
        self.transcript_extra = transcript_extra or {}
        self.verified = False
        self.peer_ready = False
        self._pending = []  # response/ready seen before peer challenge (MQTT reorder)

    def _binding(self, client_ch, server_ch):
        client_eph = self.my_eph_pub if self.role == "client" else self.peer_eph_pub
        server_eph = self.peer_eph_pub if self.role == "client" else self.my_eph_pub
        return canon({
            "match_id": self.match_id, "client_id": self.client_id,
            "server_id": self.server_id, "broker_host": self.broker_host,
            "challenge_client": client_ch, "challenge_server": server_ch,
            "eph_client": client_eph, "eph_server": server_eph,
            "expires_at": self.expires_at, "transcript": self.transcript_extra,
        })

    def _challenges(self):
        if self.role == "client":
            return self.my_challenge, self.peer_challenge
        return self.peer_challenge, self.my_challenge

    def challenge_msg(self):
        return sign_obj(self.identity, {
            "type": "challenge", "match_id": self.match_id, "role": self.role,
            "peer_id": self.identity.id, "challenge": self.my_challenge,
            "eph_pub": self.my_eph_pub, "expires_at": self.expires_at,
        })

    def handle(self, msg: dict):
        """Return list of messages to publish back. Raises ValueError on verification failure."""
        if msg.get("match_id") != self.match_id:
            raise ValueError("hello match_id mismatch")
        if msg.get("peer_id") != self.peer.id:
            raise ValueError("hello peer_id mismatch")
        if not verify_obj(self.peer, msg):
            raise ValueError("hello signature invalid")
        out = []
        if msg["type"] in ("response", "ready") and self.peer_challenge is None:
            # Retained challenge vs live response can arrive out of order on
            # (re)subscribe; buffer and verify once the challenge lands.
            # Signature was already checked above; binding is checked on replay.
            self._pending.append(msg)
            return out
        if msg["type"] == "challenge":
            self.peer_challenge = msg["challenge"]
            self.peer_eph_pub = msg.get("eph_pub")
            client_ch, server_ch = self._challenges()
            out.append(sign_obj(self.identity, {
                "type": "response", "match_id": self.match_id, "role": self.role,
                "peer_id": self.identity.id,
                "binding_sig": self.identity.sign(self._binding(client_ch, server_ch)),
                "expires_at": self.expires_at,
            }))
            pending, self._pending = self._pending, []
            for p in pending:
                out.extend(self.handle(p))
        elif msg["type"] == "response":
            client_ch, server_ch = self._challenges()
            if not self.peer.verify(self._binding(client_ch, server_ch), msg.get("binding_sig", "")):
                raise ValueError("hello binding signature invalid")
            self.verified = True
            out.append(sign_obj(self.identity, {
                "type": "ready", "match_id": self.match_id, "role": self.role,
                "peer_id": self.identity.id,
                "binding_sig": self.identity.sign(self._binding(client_ch, server_ch)),
                "expires_at": self.expires_at,
            }))
        elif msg["type"] == "ready":
            client_ch, server_ch = self._challenges()
            if not self.peer.verify(self._binding(client_ch, server_ch), msg.get("binding_sig", "")):
                raise ValueError("hello ready binding invalid")
            self.peer_ready = True
            self.verified = True
        else:
            raise ValueError(f"unknown hello type {msg.get('type')}")
        return out

    @property
    def complete(self):
        return self.verified and self.peer_ready

    @property
    def transcript_hash(self):
        """Hash of the hello binding both sides verified (SPEC 18.6 step 7)."""
        client_ch, server_ch = self._challenges()
        return sha256_hex(self._binding(client_ch, server_ch))


class MqttConn:
    """Thin MQTT5 wrapper: exact-topic dispatch, QoS1 publish, optional TLS."""

    def __init__(self, client_id, host, port, username=None, password=None, ca_file=None, on_message=None, tls=False, on_connect_cb=None, on_disconnect_cb=None, will_topic=None, will_payload=None, will_qos=1, will_retain=True, keepalive=30):
        self.client_id = client_id
        self.on_message = on_message or (lambda topic, payload, props: None)
        self.connected = threading.Event()
        self.keepalive = keepalive
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                                  protocol=mqtt.MQTTv5)
        if will_topic:
            # Last Will (SPEC 19.6): broker publishes this if the connection
            # drops ungracefully -- the presence/LWT failure signal.
            payload = will_payload if isinstance(will_payload, (bytes, str)) \
                else canon(will_payload or {})
            self.client.will_set(will_topic, payload, qos=will_qos,
                                 retain=will_retain)
        if username:
            self.client.username_pw_set(username, password)
        if ca_file:
            self.client.tls_set(ca_certs=ca_file)
        elif tls:
            self.client.tls_set()  # system CA (e.g. HiveMQ Cloud)
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.client.on_message = self._on_msg
        self.host, self.port = host, port
        self.on_connect_cb = on_connect_cb
        self.on_disconnect_cb = on_disconnect_cb
        self._ever_connected = False

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        if getattr(reason_code, 'value', reason_code) == 0:
            reconnect = self._ever_connected
            self._ever_connected = True
            self.connected.set()
            if reconnect and self.on_connect_cb:
                try:
                    self.on_connect_cb()
                except Exception:
                    pass
        else:
            self.connect_error = str(reason_code)

    def _on_disconnect(self, client, userdata, disconnect_flags, reason_code, properties):
        self.connected.clear()
        if self.on_disconnect_cb:
            try:
                self.on_disconnect_cb()
            except Exception:
                pass

    @property
    def is_connected(self):
        return self.connected.is_set()

    def _on_msg(self, client, userdata, msg):
        try:
            payload = json.loads(msg.payload.decode()) if msg.payload else {}
        except Exception:
            payload = {"_raw": msg.payload.decode(errors="replace")}
        self.on_message(msg.topic, payload, msg.properties)

    def connect(self, timeout=10):
        self.client.connect(self.host, self.port, keepalive=self.keepalive)
        self.client.loop_start()
        if not self.connected.wait(timeout):
            raise ConnectionError(f"MQTT connect failed {self.host}:{self.port} "
                                  f"{getattr(self, 'connect_error', 'timeout')}")
        return self

    def subscribe(self, topic, qos=1):
        result, mid = self.client.subscribe(topic, qos=qos)
        return result

    def publish(self, topic, obj, qos=1, retain=False, response_topic=None, correlation=None):
        props = Properties(PacketTypes.PUBLISH)
        if response_topic:
            props.ResponseTopic = response_topic
        if correlation:
            props.CorrelationData = correlation.encode()
        info = self.client.publish(topic, canon(obj), qos=qos, retain=retain, properties=props)
        # NOTE: do not wait_for_publish here: publish is often called from the
        # paho callback thread, which must stay free to process PUBACKs.
        return info

    def disconnect(self):
        self.connected.clear()
        try:
            self.client.disconnect()
            self.client.loop_stop()
        except Exception:
            pass


def atomic_write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def load_json(path):
    with open(path) as f:
        return json.load(f)


def log(tag, msg):
    print(f"[{time.strftime('%H:%M:%S')}] [{tag}] {msg}", flush=True)


def new_id(prefix=""):
    return prefix + uuid.uuid4().hex[:16]


# ---------- E2E session crypto: X25519 ephemeral + HKDF + ChaCha20-Poly1305 (SPEC 16) ----------
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class CryptoFailure(Exception):
    def __init__(self, reason, seq=None, txn_id=None, ciphertext_hash=None):
        super().__init__(reason)
        self.reason, self.seq, self.txn_id = reason, seq, txn_id
        self.ciphertext_hash = ciphertext_hash


class SessionCrypto:
    """Per-match ephemeral X25519, HKDF bidirectional keys, AEAD envelope payloads.
    seq is nonce source; AD binds match_id+txn_id+phase+seq+direction."""

    def __init__(self, role, match_id, client_id, server_id):
        self.role, self.match_id = role, match_id
        self.client_id, self.server_id = client_id, server_id
        self.eph_priv = X25519PrivateKey.generate()
        self.eph_pub_b64 = b64e(self.eph_priv.public_key().public_bytes_raw())
        self.send_key = self.recv_key = None
        self.send_seq = 0
        self.seen_recv_seq = set()
        self.max_recv_seq = 0
        self.destroyed = False
        self._lock = threading.Lock()

    @property
    def direction_send(self):
        return "client->server" if self.role == "client" else "server->client"

    @property
    def direction_recv(self):
        return "server->client" if self.role == "client" else "client->server"

    def derive(self, peer_eph_pub_b64, transcript: dict):
        shared = self.eph_priv.exchange(
            X25519PublicKey.from_public_bytes(b64d(peer_eph_pub_b64)))
        salt = hashlib.sha256(canon(transcript)).digest()
        material = HKDF(algorithm=SHA256(), length=64, salt=salt,
                        info=b"relay-session-v1").derive(shared)
        c2s, s2c = material[:32], material[32:]
        if self.role == "client":
            self.send_key, self.recv_key = c2s, s2c
        else:
            self.send_key, self.recv_key = s2c, c2s

    def _ad(self, txn_id, phase, seq, direction):
        return canon({"match_id": self.match_id, "txn_id": txn_id, "phase": phase,
                      "seq": seq, "direction": direction})

    def encrypt(self, txn_id, phase, plaintext_obj):
        if self.destroyed or self.send_key is None:
            raise CryptoFailure("session_key_unavailable", txn_id=txn_id)
        with self._lock:
            self.send_seq += 1
            seq = self.send_seq
        nonce = seq.to_bytes(12, "big")
        ct = ChaCha20Poly1305(self.send_key).encrypt(
            nonce, canon(plaintext_obj), self._ad(txn_id, phase, seq, self.direction_send))
        return seq, b64e(ct)

    def decrypt(self, env):
        txn_id, phase, seq = env.get("txn_id"), env.get("phase"), env.get("seq")
        ct_b64 = env.get("ciphertext", "")
        ct_hash = sha256_hex(b64d(ct_b64)) if ct_b64 else None
        if self.destroyed or self.recv_key is None:
            raise CryptoFailure("session_key_destroyed", seq, txn_id, ct_hash)
        if not isinstance(seq, int) or seq < 1:
            raise CryptoFailure("bad_seq", seq, txn_id, ct_hash)
        with self._lock:
            if seq in self.seen_recv_seq or seq <= self.max_recv_seq - 4096:
                raise CryptoFailure("seq_replay", seq, txn_id, ct_hash)
            self.seen_recv_seq.add(seq)
            self.max_recv_seq = max(self.max_recv_seq, seq)
        try:
            pt = ChaCha20Poly1305(self.recv_key).decrypt(
                seq.to_bytes(12, "big"), b64d(ct_b64),
                self._ad(txn_id, phase, seq, self.direction_recv))
        except Exception:
            raise CryptoFailure("aead_verify_failed", seq, txn_id, ct_hash)
        return json.loads(pt.decode())

    def destroy(self):
        self.destroyed = True
        self.send_key = self.recv_key = None
        self.eph_priv = None


def make_encrypted_envelope(identity, crypto: SessionCrypto, txn_id, phase,
                            client_id, server_id, payload, context=None):
    seq, ct = crypto.encrypt(txn_id, phase, {"payload": payload, "context": context})
    env = {"v": 2, "match_id": crypto.match_id, "txn_id": txn_id, "phase": phase,
           "client_id": client_id, "server_id": server_id, "seq": seq,
           "direction": crypto.direction_send, "ciphertext": ct,
           "deadline_ms": 30000, "ts": int(time.time() * 1000)}
    return sign_obj(identity, env)


def decrypt_envelope(peer: Identity, crypto: SessionCrypto, env, expect_phase=None):
    """Verify Ed25519 sig + freshness, then AEAD decrypt. Any failure -> CryptoFailure."""
    txn_id, seq = env.get("txn_id"), env.get("seq")
    ct_hash = sha256_hex(b64d(env["ciphertext"])) if env.get("ciphertext") else None
    if expect_phase and env.get("phase") != expect_phase:
        raise CryptoFailure("phase_mismatch", seq, txn_id, ct_hash)
    if env.get("match_id") != crypto.match_id:
        raise CryptoFailure("match_mismatch", seq, txn_id, ct_hash)
    if abs(int(time.time() * 1000) - int(env.get("ts", 0))) > 60_000:
        raise CryptoFailure("stale_timestamp", seq, txn_id, ct_hash)
    if not verify_obj(peer, env):
        raise CryptoFailure("envelope_sig_invalid", seq, txn_id, ct_hash)
    inner = crypto.decrypt(env)
    env = dict(env)
    env["payload"] = inner["payload"]
    env["context"] = inner.get("context")
    return env


# ---------- topic1 entrance + passphrase proof + sealed match (SPEC 18.6) ----------
import hmac as _hmac

def derive_topic1(order_secret: bytes, listing_or_order_id: str):
    """Unguessable init topic1 + nonce from a per-listing secret.
    Topic never contains the plaintext listing/order id."""
    mac = _hmac.new(order_secret, f"topic1:{listing_or_order_id}".encode(),
                    hashlib.sha256).hexdigest()
    nonce = _hmac.new(order_secret, f"nonce:{listing_or_order_id}".encode(),
                      hashlib.sha256).hexdigest()[:32]
    return f"relay/topic1/{mac[:40]}", nonce


# Backwards-compatible alias (pre-18.6 name); new code uses derive_topic1.
derive_rendezvous = derive_topic1


def passphrase_hash(passphrase):
    """Backend stores only this hash (SPEC 18.9), never the passphrase."""
    return sha256_hex(passphrase.encode() if isinstance(passphrase, str)
                      else passphrase)


def passphrase_proof(passphrase, shop_order_id, match_id, role, purpose,
                     bound_hash=""):
    """Challenge-response proof of passphrase possession: HMAC keyed by
    sha256(passphrase), so the backend verifies from the stored hash
    alone. Passphrase never goes on the wire; proof is bound to
    order/match/role/purpose/hash. Possession is not identity."""
    key = bytes.fromhex(passphrase_hash(passphrase))
    msg = canon({"shop_order_id": shop_order_id, "match_id": match_id,
                 "role": role, "purpose": purpose, "bound_hash": bound_hash})
    return _hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_passphrase_proof(passphrase, msg, purpose, bound_hash="",
                            is_hash=False):
    if is_hash:
        key = bytes.fromhex(passphrase)
        mac_msg = canon({"shop_order_id": msg.get("shop_order_id"),
                         "match_id": msg.get("match_id"),
                         "role": msg.get("role"), "purpose": purpose,
                         "bound_hash": bound_hash})
        expect = _hmac.new(key, mac_msg, hashlib.sha256).hexdigest()
    else:
        expect = passphrase_proof(passphrase, msg.get("shop_order_id"),
                                  msg.get("match_id"), msg.get("role"),
                                  purpose, bound_hash)
    return _hmac.compare_digest(expect, str(msg.get("passphrase_proof", "")))


def init_ready_msg(identity, shop_order_id, match_id, role, passphrase, expires_at):
    """Peer is on topic1 holding the sealed init entrance (passphrase proof)."""
    return sign_obj(identity, {
        "type": "init-ready", "shop_order_id": shop_order_id,
        "match_id": match_id, "role": role, "peer_id": identity.id,
        "passphrase_proof": passphrase_proof(passphrase, shop_order_id,
                                             match_id, role, "init-ready"),
        "expires_at": expires_at, "ts": int(time.time() * 1000)})


def match_core(shop_order_id, match_id, broker_host, broker_port, topic_prefix,
               session, expires_at, seat_id=None, source=None):
    """The shared match data both sides ack (per-party credentials excluded)."""
    return {"shop_order_id": shop_order_id, "match_id": match_id,
            "broker_host": broker_host, "broker_port": broker_port,
            "topic_prefix": topic_prefix, "session": session,
            "expires_at": expires_at, "seat_id": seat_id, "source": source}


def match_msg_hash(core):
    return sha256_hex(canon(core))


def match_ack_msg(identity, shop_order_id, match_id, role, msg_hash,
                  passphrase, expires_at):
    """Ack of the topic1 match message: Ed25519 identity signature bound to
    the order + match-message hash, plus HMAC passphrase-possession proof."""
    return sign_obj(identity, {
        "type": "match-ack", "shop_order_id": shop_order_id,
        "match_id": match_id, "role": role, "peer_id": identity.id,
        "match_msg_hash": msg_hash,
        "passphrase_proof": passphrase_proof(passphrase, shop_order_id,
                                             match_id, role, "match-ack",
                                             msg_hash),
        "expires_at": expires_at, "ts": int(time.time() * 1000)})


CLOCK_SKEW_MS = 60_000   # SPEC 18.7: tolerate +/-60s clock skew


def _within_expiry(msg, now_ms):
    return (int(msg.get("expires_at", 0)) >= now_ms - CLOCK_SKEW_MS
            and int(msg.get("ts", now_ms)) <= now_ms + CLOCK_SKEW_MS)


def verify_match_ack(pub_identity, msg, shop_order_id, match_id, msg_hash,
                     passphrase, now_ms=None, is_hash=False):
    now_ms = now_ms or int(time.time() * 1000)
    return (msg.get("type") == "match-ack"
            and msg.get("shop_order_id") == shop_order_id
            and msg.get("match_id") == match_id
            and msg.get("peer_id") == pub_identity.id
            and msg.get("match_msg_hash") == msg_hash
            and _within_expiry(msg, now_ms)
            and verify_obj(pub_identity, msg)
            and verify_passphrase_proof(passphrase, msg, "match-ack", msg_hash, is_hash=is_hash))


def completion_report_msg(identity, shop_order_id, match_id, role,
                          transcript_hash, passphrase, expires_at):
    """Hello-complete report on init topic1, signed + bound to the hello
    transcript hash, with passphrase-possession proof."""
    return sign_obj(identity, {
        "type": "completion-report", "shop_order_id": shop_order_id,
        "match_id": match_id, "role": role, "peer_id": identity.id,
        "transcript_hash": transcript_hash,
        "passphrase_proof": passphrase_proof(passphrase, shop_order_id,
                                             match_id, role,
                                             "completion-report",
                                             transcript_hash),
        "expires_at": expires_at, "ts": int(time.time() * 1000)})


def verify_completion_report(pub_identity, msg, shop_order_id, match_id,
                             passphrase, now_ms=None, is_hash=False):
    now_ms = now_ms or int(time.time() * 1000)
    return (msg.get("type") == "completion-report"
            and msg.get("shop_order_id") == shop_order_id
            and msg.get("match_id") == match_id
            and msg.get("peer_id") == pub_identity.id
            and bool(msg.get("transcript_hash"))
            and _within_expiry(msg, now_ms)
            and verify_obj(pub_identity, msg)
            and verify_passphrase_proof(passphrase, msg, "completion-report",
                                        msg.get("transcript_hash", ""),
                                        is_hash=is_hash))


def init_entrance_payload(init_host, init_port, topic1, passphrase, role,
                          shop_order_id=None, match_id=None, peer_id=None,
                          peer_pub=None, listing_id=None, expires_at=None):
    """What the buyer purchases (sealed): init broker + topic1 + passphrase.
    Deliberately contains NO broker real configuration."""
    return {"type": "init-entrance", "role": role,
            "init_broker": {"host": init_host, "port": init_port},
            "topic1": topic1, "passphrase": passphrase,
            "shop_order_id": shop_order_id, "match_id": match_id,
            "peer_id": peer_id, "peer_pub": peer_pub,
            "listing_id": listing_id, "expires_at": expires_at}


def seal_obj(sender_identity, recipient_enc_pub_b64, recipient_id, obj, context):
    """Sealed envelope: ephemeral X25519 + HKDF + ChaCha20-Poly1305 to the
    recipient's encryption key, outer Ed25519 signature by sender (platform).
    Eavesdroppers on a public topic see ciphertext only."""
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(b64d(recipient_enc_pub_b64)))
    ad = canon({"recipient_id": recipient_id, **context})
    key = HKDF(algorithm=SHA256(), length=32,
               salt=hashlib.sha256(ad).digest(), info=b"relay-sealed-v1").derive(shared)
    ct = ChaCha20Poly1305(key).encrypt(b"\x00" * 12, canon(obj), ad)
    return sign_obj(sender_identity, {
        "type": "sealed-match", "recipient_id": recipient_id,
        "context": context, "eph_pub": b64e(eph.public_key().public_bytes_raw()),
        "ciphertext": b64e(ct), "ts": int(time.time() * 1000)})


def open_sealed(recipient_enc_priv, recipient_id, sealed, sender_pub_identity):
    if sealed.get("recipient_id") != recipient_id:
        raise ValueError("sealed envelope not addressed to me")
    if not verify_obj(sender_pub_identity, sealed):
        raise ValueError("sealed envelope sender signature invalid")
    shared = recipient_enc_priv.exchange(
        X25519PublicKey.from_public_bytes(b64d(sealed["eph_pub"])))
    ad = canon({"recipient_id": recipient_id, **sealed["context"]})
    key = HKDF(algorithm=SHA256(), length=32,
               salt=hashlib.sha256(ad).digest(), info=b"relay-sealed-v1").derive(shared)
    pt = ChaCha20Poly1305(key).decrypt(b"\x00" * 12, b64d(sealed["ciphertext"]), ad)
    return json.loads(pt.decode())


def heartbeat_msg(identity, listing_id, passphrase):
    """Seller online proof on topic1: identity sig + passphrase proof."""
    bound = sha256_hex(f"heartbeat:{listing_id}".encode())
    return sign_obj(identity, {
        "type": "seller-heartbeat", "listing_id": listing_id,
        "peer_id": identity.id, "role": "server",
        "shop_order_id": None, "match_id": None,
        "passphrase_proof": passphrase_proof(passphrase, None, None, "server",
                                             "seller-heartbeat", bound),
        "ts": int(time.time() * 1000)})


def verify_heartbeat(pub_identity, msg, listing_id, passphrase, now_ms=None, is_hash=False):
    now_ms = now_ms or int(time.time() * 1000)
    bound = sha256_hex(f"heartbeat:{listing_id}".encode())
    return (msg.get("type") == "seller-heartbeat"
            and msg.get("listing_id") == listing_id
            and msg.get("peer_id") == pub_identity.id
            and abs(now_ms - int(msg.get("ts", 0))) <= CLOCK_SKEW_MS + 120_000
            and verify_obj(pub_identity, msg)
            and verify_passphrase_proof(passphrase, msg, "seller-heartbeat",
                                        bound, is_hash=is_hash))


def message_dedupe_key(payload):
    """Idempotent resend dedupe: order + step + message hash (SPEC 18.7)."""
    return (payload.get("shop_order_id"), payload.get("type"),
            payload.get("peer_id"), sha256_hex(canon(payload)))


class PhaseTimer:
    """Per-step timeout with init-disconnect pause and a total cap.

    While paused (init broker down) the phase deadline is extended by the
    paused duration, but never beyond start + total_cap (SPEC 18.7)."""

    def __init__(self, timeout_s, total_cap_s=None, now=None):
        self.timeout_s = timeout_s
        self.total_cap_s = total_cap_s or timeout_s * 4
        now = time.time() if now is None else now
        self.start = now
        self.deadline = now + timeout_s
        self.paused_since = None
        self.paused_total = 0.0

    def reset_phase(self, now=None):
        now = time.time() if now is None else now
        self.deadline = now + self.timeout_s
        self.paused_since = None

    def pause(self, now=None):
        if self.paused_since is None:
            self.paused_since = time.time() if now is None else now

    def resume(self, now=None):
        if self.paused_since is not None:
            now = time.time() if now is None else now
            paused = max(0.0, now - self.paused_since)
            self.paused_total += paused
            self.deadline += paused
            self.paused_since = None

    def expired(self, now=None):
        now = time.time() if now is None else now
        if now >= self.start + self.total_cap_s:
            return True
        if self.paused_since is not None:
            return False
        return now >= self.deadline
