"""Server group & fault tolerance (SPEC section 19).

One relay-sdk-server serves many relay-sdk-clients; a seller may run a
primary + backup server group.  This module is the transport-agnostic core
(simulated/direct transport in PoC tests; MQTT presence/LWT wiring feeds the
same events in production):

1. Multi-client KV state: per client_id+session_id namespace, per-client
   concurrency cap, txn context / seq / quota / last-activity, isolation
   (client A cannot read client B's namespace, even for the same session_id).
2. Seller backup group: marketplace-signed member certificates
   (seller_id, server_id, server public key, role primary/backup, priority,
   expiry, group_id).  No certificate / forged / expired / revoked members
   are rejected.  Removing a member revokes its certificate and rotates the
   group key, so the old group key cannot open newly wrapped context.
   Session keys are never shared in plaintext inside the group: failover
   rekeys with a fresh ephemeral X25519 exchange (SPEC 16/19.3); only the
   txn context that must continue is synced wrapped under the group key.
3. Client holds the group list, talks to exactly one active server,
   detects a dead primary via presence/LWT marking plus low-frequency
   heartbeat consecutive-failure threshold, auto-switches to the next
   priority member, rekeys, and marks unfinished txns failed (never
   silently retried).
4. Epoch/lease fencing: the marketplace issues monotonically increasing
   epochs; switch announcements carry the epoch lease, stale-epoch
   announcements/messages are rejected, and a conflicting announcement at
   the same epoch (different server) is rejected (split-brain guard).
5. KV/JSON canonical encoding: envelopes are canonical JSON, headers/query
   are arrays of [key, value] pairs preserving order and duplicate keys,
   bodies are base64 (binary-safe), and special characters are escaped by
   the JSON serializer only (no hand-rolled escaping).  MD5 is a hash, not
   an encoding: it is NOT used for transport anywhere here -- integrity
   comes from the AEAD tag and Ed25519 signatures, never from MD5.
"""
import json
import os
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .common import (Identity, SessionCrypto, b64d, b64e, canon,
                     decrypt_envelope, make_encrypted_envelope, seal_obj,
                     sha256_hex, sign_obj, verify_obj)

CERT_TYPE = "server-group-member-cert"
LEASE_TYPE = "server-group-epoch-lease"
ANNOUNCE_TYPE = "server-group-switch-announce"
ROLES = ("primary", "backup")
DEFAULT_HEARTBEAT_INTERVAL_S = 30  # low frequency: do not spam the session


class ServerGroupError(ValueError):
    pass


class CertificateError(ServerGroupError):
    pass


class EpochError(ServerGroupError):
    pass


class QuotaExceeded(ServerGroupError):
    pass


def _now_ms(now_ms=None):
    return int(time.time() * 1000) if now_ms is None else int(now_ms)


# --------------------------------------------------------------------------
# 1. Multi-client KV state (SPEC 19.1)
# --------------------------------------------------------------------------
class MultiClientKVStore:
    """Server-side KV state for many clients, namespaced by
    client_id + session_id.  Every lookup is scoped by client_id, so one
    client can never address another client's state."""

    def __init__(self, max_concurrent_per_client=4, max_sessions_per_client=16):
        self.max_concurrent_per_client = max_concurrent_per_client
        self.max_sessions_per_client = max_sessions_per_client
        self._sessions = {}          # (client_id, session_id) -> state dict
        self._rr_cursor = 0          # fair-scheduling round-robin cursor
        self._lock = threading.Lock()

    @staticmethod
    def namespace_key(client_id, session_id):
        return f"{client_id}\x00{session_id}"

    def open_session(self, client_id, session_id, params=None, quota_total=None,
                     now_ms=None):
        with self._lock:
            mine = [k for k in self._sessions if k[0] == client_id]
            if (client_id, session_id) not in self._sessions \
                    and len(mine) >= self.max_sessions_per_client:
                raise QuotaExceeded(f"session cap for {client_id}")
            st = self._sessions.setdefault((client_id, session_id), {
                "client_id": client_id, "session_id": session_id,
                "params": dict(params or {}), "kv": {}, "txn_context": {},
                "active_txns": {}, "seq": 0,
                "quota_total": quota_total, "quota_used": 0,
                "last_activity_ms": _now_ms(now_ms),
            })
            if params:
                st["params"].update(params)
            if quota_total is not None:
                st["quota_total"] = quota_total
            st["last_activity_ms"] = _now_ms(now_ms)
            return self._copy(st)

    def _state(self, client_id, session_id):
        st = self._sessions.get((client_id, session_id))
        if st is None:
            # Isolation: another client's session under the same session_id
            # is indistinguishable from "does not exist" to this client.
            raise KeyError(f"no session {session_id} for {client_id}")
        return st

    @staticmethod
    def _copy(st):
        return json.loads(canon(st).decode())

    def get_state(self, client_id, session_id):
        with self._lock:
            return self._copy(self._state(client_id, session_id))

    def has_session(self, client_id, session_id):
        return (client_id, session_id) in self._sessions

    def put_kv(self, client_id, session_id, key, value, now_ms=None):
        with self._lock:
            st = self._state(client_id, session_id)
            st["kv"][key] = value
            st["last_activity_ms"] = _now_ms(now_ms)

    def get_kv(self, client_id, session_id, key, default=None):
        with self._lock:
            return self._state(client_id, session_id)["kv"].get(key, default)

    def set_txn_context(self, client_id, session_id, context, now_ms=None):
        with self._lock:
            st = self._state(client_id, session_id)
            st["txn_context"] = dict(context)
            st["last_activity_ms"] = _now_ms(now_ms)

    def next_seq(self, client_id, session_id, now_ms=None):
        with self._lock:
            st = self._state(client_id, session_id)
            st["seq"] += 1
            st["last_activity_ms"] = _now_ms(now_ms)
            return st["seq"]

    def active_txn_count(self, client_id):
        with self._lock:
            return sum(len(st["active_txns"])
                       for (cid, _), st in self._sessions.items()
                       if cid == client_id)

    def begin_txn(self, client_id, session_id, txn_id, context=None,
                  now_ms=None):
        """Enforce the per-client concurrency cap and quota across all of
        that client's sessions; other clients are unaffected."""
        with self._lock:
            st = self._state(client_id, session_id)
            if txn_id in st["active_txns"]:
                raise ServerGroupError(f"txn {txn_id} already active")
            active = sum(len(s["active_txns"])
                         for (cid, _), s in self._sessions.items()
                         if cid == client_id)
            if active >= self.max_concurrent_per_client:
                raise QuotaExceeded(
                    f"concurrency cap {self.max_concurrent_per_client} "
                    f"for {client_id}")
            if st["quota_total"] is not None \
                    and st["quota_used"] + active >= st["quota_total"]:
                raise QuotaExceeded(f"quota exhausted for {client_id}")
            st["seq"] += 1
            st["active_txns"][txn_id] = {
                "context": dict(context or {}), "seq": st["seq"],
                "started_ms": _now_ms(now_ms)}
            st["last_activity_ms"] = _now_ms(now_ms)
            return st["seq"]

    def finish_txn(self, client_id, session_id, txn_id, ok=True, now_ms=None):
        with self._lock:
            st = self._state(client_id, session_id)
            if st["active_txns"].pop(txn_id, None) is None:
                raise KeyError(f"txn {txn_id} not active")
            st["quota_used"] += 1
            st["last_activity_ms"] = _now_ms(now_ms)

    def snapshot(self, client_id, session_id):
        """Continuable state for wrapped group sync (no session keys)."""
        with self._lock:
            st = self._copy(self._state(client_id, session_id))
        st.pop("active_txns", None)  # unfinished txns fail, never resume
        return st

    def restore(self, snapshot):
        """Restore a snapshot (from wrapped group sync) on a backup server,
        continuing seq/quota/kv/txn_context instead of resetting them."""
        client_id, session_id = snapshot["client_id"], snapshot["session_id"]
        with self._lock:
            st = self._copy(snapshot)
            st["active_txns"] = {}
            self._sessions[(client_id, session_id)] = st
            return self._copy(st)

    def next_client_round_robin(self):
        """Fair scheduling helper: rotate over clients with active txns so
        one busy client cannot monopolise the server."""
        with self._lock:
            busy = sorted({cid for (cid, _), st in self._sessions.items()
                           if st["active_txns"]})
            if not busy:
                return None
            pick = busy[self._rr_cursor % len(busy)]
            self._rr_cursor += 1
            return pick


# --------------------------------------------------------------------------
# 2. Member certificates + group key (SPEC 19.3/19.4)
# --------------------------------------------------------------------------
def issue_member_certificate(market_identity, seller_id, server_id,
                             server_pub_b64, role, priority, group_id,
                             expires_at, endpoint=None, topic=None,
                             server_enc_pub_b64=None, now_ms=None):
    """Marketplace-signed group member certificate.  Issued only after
    seller-account authorisation + marketplace review/trial-connect
    (enforced by the marketplace API layer, SPEC 19.4)."""
    if role not in ROLES:
        raise CertificateError(f"bad role {role}")
    return sign_obj(market_identity, {
        "type": CERT_TYPE, "v": 1, "group_id": group_id,
        "seller_id": seller_id, "server_id": server_id,
        "server_pub": server_pub_b64, "server_enc_pub": server_enc_pub_b64,
        "role": role, "priority": int(priority),
        "endpoint": endpoint, "topic": topic,
        "issued_at": _now_ms(now_ms), "expires_at": int(expires_at),
        "issuer": market_identity.id,
    })


def verify_member_certificate(market_pub, cert, now_ms=None, group_id=None,
                              seller_id=None, revoked=()):
    """Return (ok, reason).  Rejects missing/forged/expired/revoked certs
    and group/seller mismatches; clients accept only certs passing this."""
    if not cert or not isinstance(cert, dict):
        return False, "missing_certificate"
    if cert.get("type") != CERT_TYPE:
        return False, "bad_certificate_type"
    for field in ("group_id", "seller_id", "server_id", "server_pub",
                  "role", "priority", "expires_at"):
        if cert.get(field) is None:
            return False, f"missing_field:{field}"
    if cert["role"] not in ROLES:
        return False, "bad_role"
    if not isinstance(cert["priority"], int) or cert["priority"] < 0:
        return False, "bad_priority"
    if group_id is not None and cert["group_id"] != group_id:
        return False, "group_mismatch"
    if seller_id is not None and cert["seller_id"] != seller_id:
        return False, "seller_mismatch"
    if cert["server_id"] in set(revoked):
        return False, "revoked"
    if int(cert["expires_at"]) <= _now_ms(now_ms):
        return False, "expired"
    if not verify_obj(market_pub, cert):
        return False, "bad_signature"
    return True, "ok"


def wrap_context(group_key, group_id, key_version, context):
    """Encrypt continuable txn context under the group key (AEAD)."""
    nonce = os.urandom(12)
    ad = canon({"group_id": group_id, "key_version": key_version,
                "kind": "wrapped-txn-context"})
    ct = ChaCha20Poly1305(group_key).encrypt(nonce, canon(context), ad)
    return {"type": "wrapped-context", "group_id": group_id,
            "key_version": key_version, "nonce": b64e(nonce),
            "ciphertext": b64e(ct)}


def unwrap_context(group_key, wrapped):
    ad = canon({"group_id": wrapped["group_id"],
                "key_version": wrapped["key_version"],
                "kind": "wrapped-txn-context"})
    try:
        pt = ChaCha20Poly1305(group_key).decrypt(
            b64d(wrapped["nonce"]), b64d(wrapped["ciphertext"]), ad)
    except Exception:
        raise ServerGroupError("wrapped context open failed (wrong/old "
                               "group key or tampered)")
    return json.loads(pt.decode())


class ServerGroup:
    """Seller server group as seen by marketplace/client: verified members,
    revocations, and the rotating group key for wrapped context sync."""

    def __init__(self, group_id, seller_id, market_pub):
        self.group_id, self.seller_id = group_id, seller_id
        self.market_pub = market_pub
        self.members = {}            # server_id -> cert
        self.revoked = set()
        self.group_key = os.urandom(32)
        self.group_key_version = 1
        self._lock = threading.Lock()

    def add_member(self, cert, now_ms=None):
        """New-member trust confirmation: only a valid marketplace-signed,
        unexpired, unrevoked certificate for this group/seller joins."""
        ok, reason = verify_member_certificate(
            self.market_pub, cert, now_ms=now_ms, group_id=self.group_id,
            seller_id=self.seller_id, revoked=self.revoked)
        if not ok:
            raise CertificateError(f"member rejected: {reason}")
        with self._lock:
            self.members[cert["server_id"]] = dict(cert)
        return cert["server_id"]

    def sorted_members(self):
        return sorted(self.members.values(),
                      key=lambda c: (c["priority"], c["server_id"]))

    def remove_member(self, server_id, market_identity=None):
        """Revoke the member's certificate and rotate the group key.
        Returns the new key version plus, for remaining members that
        published an encryption key, the new group key sealed to each of
        them (marketplace-signed).  The removed member gets nothing, and
        the old key cannot open context wrapped after rotation."""
        with self._lock:
            if server_id not in self.members:
                raise CertificateError(f"unknown member {server_id}")
            del self.members[server_id]
            self.revoked.add(server_id)
            self.group_key = os.urandom(32)
            self.group_key_version += 1
            distribution = {}
            if market_identity is not None:
                for cert in self.members.values():
                    if cert.get("server_enc_pub"):
                        distribution[cert["server_id"]] = seal_obj(
                            market_identity, cert["server_enc_pub"],
                            cert["server_id"],
                            {"group_id": self.group_id,
                             "key_version": self.group_key_version,
                             "group_key": b64e(self.group_key)},
                            {"kind": "group-key-rotation",
                             "group_id": self.group_id})
            return {"revoked": server_id,
                    "group_key_version": self.group_key_version,
                    "distribution": distribution}

    def wrap(self, context):
        return wrap_context(self.group_key, self.group_id,
                            self.group_key_version, context)

    def unwrap(self, wrapped):
        if wrapped.get("group_id") != self.group_id:
            raise ServerGroupError("wrapped context group mismatch")
        return unwrap_context(self.group_key, wrapped)


# --------------------------------------------------------------------------
# 4. Epoch / lease fencing (SPEC 19.6)
# --------------------------------------------------------------------------
class EpochAuthority:
    """Marketplace side: monotonic epoch issuance per group (arbitration
    after failure detection; the marketplace is the fencing authority)."""

    def __init__(self, market_identity):
        self.market = market_identity
        self._epoch = {}             # group_id -> current epoch
        self._holder = {}
        self._lock = threading.Lock()

    def issue_epoch(self, group_id, server_id, lease_ttl_ms=300_000,
                    now_ms=None):
        with self._lock:
            epoch = self._epoch.get(group_id, 0) + 1
            self._epoch[group_id] = epoch
            self._holder[group_id] = server_id
        now = _now_ms(now_ms)
        return sign_obj(self.market, {
            "type": LEASE_TYPE, "group_id": group_id, "server_id": server_id,
            "epoch": epoch, "issued_at": now,
            "expires_at": now + int(lease_ttl_ms), "issuer": self.market.id})

    def current_epoch(self, group_id):
        return self._epoch.get(group_id, 0)


def make_switch_announcement(server_identity, lease, prev_server_id=None,
                             now_ms=None):
    return sign_obj(server_identity, {
        "type": ANNOUNCE_TYPE, "group_id": lease["group_id"],
        "server_id": lease["server_id"], "prev_server_id": prev_server_id,
        "epoch": lease["epoch"], "lease": lease, "ts": _now_ms(now_ms)})


class EpochFence:
    """Client/backup side fencing state: accept only announcements whose
    marketplace lease is valid and whose epoch advances the fence; reject
    stale epochs and same-epoch conflicts from a different server."""

    def __init__(self, group_id, market_pub):
        self.group_id, self.market_pub = group_id, market_pub
        self.current_epoch = 0
        self.current_server = None
        self._lock = threading.Lock()

    def accept_announcement(self, announcement, server_pub, now_ms=None):
        if not announcement or announcement.get("type") != ANNOUNCE_TYPE:
            raise EpochError("bad announcement")
        lease = announcement.get("lease") or {}
        if lease.get("type") != LEASE_TYPE \
                or not verify_obj(self.market_pub, lease):
            raise EpochError("epoch lease signature invalid")
        if lease.get("group_id") != self.group_id \
                or announcement.get("group_id") != self.group_id:
            raise EpochError("epoch group mismatch")
        if lease.get("server_id") != announcement.get("server_id") \
                or lease.get("epoch") != announcement.get("epoch"):
            raise EpochError("announcement does not match lease")
        if int(lease.get("expires_at", 0)) <= _now_ms(now_ms):
            raise EpochError("epoch lease expired")
        if server_pub is None or server_pub.id != announcement["server_id"] \
                or not verify_obj(server_pub, announcement):
            raise EpochError("announcement signature invalid")
        epoch = int(announcement["epoch"])
        with self._lock:
            if epoch < self.current_epoch:
                raise EpochError(
                    f"stale epoch {epoch} < {self.current_epoch}")
            if epoch == self.current_epoch:
                if announcement["server_id"] != self.current_server:
                    raise EpochError(
                        f"epoch {epoch} conflict: {announcement['server_id']} "
                        f"vs {self.current_server}")
                return False         # idempotent duplicate, no switch
            self.current_epoch = epoch
            self.current_server = announcement["server_id"]
            return True

    def check_message_epoch(self, epoch, server_id):
        """Reject traffic from a fenced-off (old-epoch) server."""
        if int(epoch) < self.current_epoch:
            raise EpochError(f"stale epoch message {epoch}")
        if int(epoch) == self.current_epoch \
                and self.current_server is not None \
                and server_id != self.current_server:
            raise EpochError("same-epoch message from non-holder")
        return True


# --------------------------------------------------------------------------
# 5. KV / JSON canonical encoding (SPEC 19.7)
# --------------------------------------------------------------------------
def normalize_pairs(pairs, field="headers"):
    """Headers/query as arrays of [key, value]: order and duplicate keys
    are preserved (a JSON object would lose both)."""
    out = []
    for pair in pairs or []:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ServerGroupError(f"{field} entry must be [key, value]")
        key, value = pair
        if not isinstance(key, str) or not isinstance(value, str):
            raise ServerGroupError(f"{field} key/value must be strings")
        out.append([key, value])
    return out


def make_kv_payload(method, path, headers=None, query=None, body=b"",
                    extra=None):
    """Canonical KV payload.  Body is base64 (binary-safe); special
    characters in strings are escaped by the JSON serializer only.
    MD5 is never used to carry data (it is an irreversible hash)."""
    if isinstance(body, str):
        body = body.encode()
    payload = {"method": method, "path": path,
               "headers": normalize_pairs(headers, "headers"),
               "query": normalize_pairs(query, "query"),
               "body_b64": b64e(body)}
    if extra:
        payload.update(extra)
    return payload


def parse_kv_payload(payload):
    return {"method": payload.get("method"), "path": payload.get("path"),
            "headers": [tuple(p) for p in
                        normalize_pairs(payload.get("headers"), "headers")],
            "query": [tuple(p) for p in
                      normalize_pairs(payload.get("query"), "query")],
            "body": b64d(payload.get("body_b64", ""))}


def encode_envelope(obj):
    """Canonical JSON bytes (sorted keys, compact, UTF-8)."""
    return canon(obj)


def decode_envelope(data):
    if isinstance(data, (bytes, bytearray)):
        data = data.decode()
    return json.loads(data)


# --------------------------------------------------------------------------
# 3. Client group view + simulated transport nodes (SPEC 19.5)
# --------------------------------------------------------------------------
class SimulatedServerNode:
    """Direct-call stand-in for a relay-sdk-server in the group (PoC tests
    need no real MQTT): holds its own multi-client KV store and the
    server side of the current session crypto.  Killing it simulates a
    crashed primary; presence/LWT + heartbeat events are fed to the
    client view explicitly, exactly as broker callbacks would."""

    def __init__(self, identity, cert, group=None,
                 max_concurrent_per_client=4):
        self.identity, self.cert = identity, cert
        self.server_id = identity.id
        self.group = group
        self.store = MultiClientKVStore(max_concurrent_per_client)
        self.alive = True
        self.crypto = None
        self.client_id = None
        self.session_id = None
        self.epoch = 0

    def kill(self):
        self.alive = False
        if self.crypto:
            self.crypto.destroy()
            self.crypto = None

    def accept_connection(self, client_id, session_id, client_eph_pub,
                          match_id, epoch):
        if not self.alive:
            raise ServerGroupError(f"server {self.server_id} is down")
        self.client_id, self.session_id, self.epoch = \
            client_id, session_id, epoch
        if not self.store.has_session(client_id, session_id):
            self.store.open_session(client_id, session_id)
        self.crypto = SessionCrypto("server", match_id, client_id,
                                    self.server_id)
        transcript = {"group_id": self.cert["group_id"], "epoch": epoch,
                      "client_id": client_id, "server_id": self.server_id,
                      "session_id": session_id}
        self.crypto.derive(client_eph_pub, transcript)
        return self.crypto.eph_pub_b64

    def sync_wrapped_context(self, wrapped):
        """Backup receives continuable context wrapped under the group key
        (never the session key) and restores seq/quota/kv from it."""
        snapshot = self.group.unwrap(wrapped)
        return self.store.restore(snapshot)

    def handle_txn(self, client_pub, env):
        """Decrypt one client txn, run the (simulated) processing step,
        return an encrypted response envelope."""
        if not self.alive:
            raise ServerGroupError(f"server {self.server_id} is down")
        dec = decrypt_envelope(client_pub, self.crypto, env,
                               "prepare-request")
        payload = dec["payload"]
        seq = self.store.begin_txn(self.client_id, self.session_id,
                                   env["txn_id"],
                                   context={"path": payload.get("path")})
        self.store.set_txn_context(
            self.client_id, self.session_id,
            {"last_txn": env["txn_id"], "last_path": payload.get("path")})
        self.store.put_kv(self.client_id, self.session_id,
                          "last_txn", env["txn_id"])
        self.store.finish_txn(self.client_id, self.session_id,
                              env["txn_id"], ok=True)
        response = make_kv_payload(
            payload.get("method"), payload.get("path"),
            headers=payload.get("headers"), query=payload.get("query"),
            body=b64d(payload.get("body_b64", "")),
            extra={"status": 200, "server_id": self.server_id,
                   "state_seq": seq})
        return make_encrypted_envelope(
            self.identity, self.crypto, env["txn_id"], "process-response",
            self.client_id, self.server_id, response)


class GroupClient:
    """Client holding the server-group list, connected to exactly one
    active server at a time, with presence/LWT + heartbeat failover,
    epoch-fenced switch announcements, rekey on switch, and unfinished
    txns marked failed (never retried) across a switch."""

    def __init__(self, client_identity, group, session_id="session-1",
                 heartbeat_fail_threshold=3,
                 heartbeat_interval_s=DEFAULT_HEARTBEAT_INTERVAL_S):
        self.identity = client_identity
        self.client_id = client_identity.id
        self.group = group
        self.session_id = session_id
        self.heartbeat_fail_threshold = heartbeat_fail_threshold
        self.heartbeat_interval_s = heartbeat_interval_s
        self.nodes = {}              # server_id -> SimulatedServerNode
        self.down = set()            # presence/LWT or heartbeat-confirmed
        self._hb_failures = {}
        self.active_server = None    # exactly one, or None
        self.crypto = None
        self.fence = EpochFence(group.group_id, group.market_pub)
        self.pending_txns = {}       # txn_id -> "pending"
        self.failed_txns = {}        # txn_id -> reason (never retried)
        self.completed_txns = set()
        self.match_id = f"group-{group.group_id}-{self.client_id}"
        self._lock = threading.Lock()

    # -- membership --------------------------------------------------------
    def register_node(self, node, now_ms=None):
        """Trust confirmation on the client: a node without a valid
        marketplace member certificate never enters the group list."""
        ok, reason = verify_member_certificate(
            self.group.market_pub, getattr(node, "cert", None), now_ms=now_ms,
            group_id=self.group.group_id, seller_id=self.group.seller_id,
            revoked=self.group.revoked)
        if not ok:
            raise CertificateError(f"server {node.server_id} rejected: "
                                   f"{reason}")
        if node.cert["server_id"] != node.server_id \
                or node.cert["server_pub"] != node.identity.pub_b64:
            raise CertificateError("certificate does not bind this server")
        self.nodes[node.server_id] = node
        return node.server_id

    def group_list(self):
        """Priority-ordered member list the client holds."""
        return sorted((n.cert for n in self.nodes.values()),
                      key=lambda c: (c["priority"], c["server_id"]))

    def _next_candidate(self):
        for cert in self.group_list():
            sid = cert["server_id"]
            if sid != self.active_server and sid not in self.down \
                    and self.nodes[sid].alive:
                return sid
        return None

    # -- connection / rekey -------------------------------------------------
    def _connect(self, server_id, epoch):
        node = self.nodes[server_id]
        crypto = SessionCrypto("client", self.match_id, self.client_id,
                               server_id)
        server_eph = node.accept_connection(
            self.client_id, self.session_id, crypto.eph_pub_b64,
            self.match_id, epoch)
        transcript = {"group_id": self.group.group_id, "epoch": epoch,
                      "client_id": self.client_id, "server_id": server_id,
                      "session_id": self.session_id}
        crypto.derive(server_eph, transcript)
        if self.crypto:
            self.crypto.destroy()    # old session key destroyed on rekey
        self.crypto = crypto
        self.active_server = server_id
        return server_id

    def connect_initial(self, announcement=None, now_ms=None):
        first = self.group_list()[0]["server_id"]
        epoch = 1
        if announcement is not None:
            self.fence.accept_announcement(
                announcement,
                Identity.from_pub(announcement["server_id"],
                                  self.nodes[announcement["server_id"]]
                                  .identity.pub_b64), now_ms=now_ms)
            first, epoch = announcement["server_id"], announcement["epoch"]
        else:
            self.fence.current_epoch, self.fence.current_server = epoch, first
        return self._connect(first, epoch)

    @property
    def session_key_fingerprint(self):
        if not self.crypto or not self.crypto.send_key:
            return None
        return sha256_hex(self.crypto.send_key)

    # -- failure detection ---------------------------------------------------
    def mark_presence(self, server_id, online, source="presence"):
        """Broker presence/LWT callback.  An offline (LWT) mark on the
        active server makes it a failover candidate immediately; the
        switch itself still needs a fenced epoch announcement."""
        if online:
            self.down.discard(server_id)
            self._hb_failures[server_id] = 0
        else:
            self.down.add(server_id)
        return server_id in self.down

    def record_heartbeat(self, server_id, ok):
        """Low-frequency heartbeat result; consecutive failures reaching
        the threshold mark the server down (single blips do not)."""
        if ok:
            self._hb_failures[server_id] = 0
            return False
        self._hb_failures[server_id] = self._hb_failures.get(server_id, 0) + 1
        if self._hb_failures[server_id] >= self.heartbeat_fail_threshold:
            self.down.add(server_id)
            return True
        return False

    def active_is_down(self):
        return self.active_server in self.down or (
            self.active_server is not None
            and not self.nodes[self.active_server].alive)

    # -- failover --------------------------------------------------------------
    def failover(self, announcement, now_ms=None):
        """Switch to the announced next-priority server: verify the epoch
        fence, fail unfinished txns (no retry), destroy the old session
        key and rekey with a fresh ephemeral exchange."""
        target = announcement["server_id"]
        if target not in self.nodes:
            raise CertificateError(f"unknown server {target}")
        server_pub = Identity.from_pub(
            target, self.nodes[target].identity.pub_b64)
        switched = self.fence.accept_announcement(announcement, server_pub,
                                                  now_ms=now_ms)
        if not switched:
            return self.active_server
        if target in self.down or not self.nodes[target].alive:
            raise ServerGroupError(f"failover target {target} is down")
        with self._lock:
            for txn_id in list(self.pending_txns):
                self.failed_txns[txn_id] = "failover_unfinished_not_retried"
            self.pending_txns.clear()
        return self._connect(target, announcement["epoch"])

    def auto_failover(self, epoch_authority, now_ms=None):
        """Primary-down path: marketplace arbitrates and issues the next
        epoch to the next-priority alive member, which announces the
        switch; the client fences, fails pending txns and rekeys."""
        if not self.active_is_down():
            return self.active_server
        candidate = self._next_candidate()
        if candidate is None:
            raise ServerGroupError("no alive backup server")
        lease = epoch_authority.issue_epoch(self.group.group_id, candidate,
                                            now_ms=now_ms)
        announcement = make_switch_announcement(
            self.nodes[candidate].identity, lease,
            prev_server_id=self.active_server, now_ms=now_ms)
        return self.failover(announcement, now_ms=now_ms)

    # -- txns --------------------------------------------------------------------
    def begin_txn(self, txn_id):
        if txn_id in self.failed_txns:
            raise ServerGroupError(
                f"txn {txn_id} already failed; unfinished txns are not "
                f"retried after failover")
        if txn_id in self.pending_txns or txn_id in self.completed_txns:
            raise ServerGroupError(f"txn {txn_id} already used")
        self.pending_txns[txn_id] = "pending"

    def send_txn(self, txn_id, payload):
        """One txn against the single active server over the simulated
        transport, encrypted with the current (post-rekey) session key."""
        if self.active_server is None or self.crypto is None:
            raise ServerGroupError("not connected to any server")
        node = self.nodes[self.active_server]
        self.fence.check_message_epoch(node.epoch, self.active_server)
        self.begin_txn(txn_id)
        env = make_encrypted_envelope(
            self.identity, self.crypto, txn_id, "prepare-request",
            self.client_id, self.active_server, payload)
        try:
            resp_env = node.handle_txn(
                Identity.from_pub(self.client_id, self.identity.pub_b64), env)
        except Exception:
            self.pending_txns.pop(txn_id, None)
            self.failed_txns[txn_id] = "transport_failed_not_retried"
            raise
        dec = decrypt_envelope(
            Identity.from_pub(self.active_server, node.identity.pub_b64),
            self.crypto, resp_env, "process-response")
        self.pending_txns.pop(txn_id, None)
        self.completed_txns.add(txn_id)
        return dec["payload"]

    def sync_context_to_backups(self):
        """Wrap the active server's continuable state under the group key
        and restore it on every alive backup (state continuity)."""
        node = self.nodes[self.active_server]
        wrapped = self.group.wrap(
            node.store.snapshot(self.client_id, self.session_id))
        synced = []
        for sid, backup in self.nodes.items():
            if sid != self.active_server and backup.alive:
                backup.sync_wrapped_context(wrapped)
                synced.append(sid)
        return synced
