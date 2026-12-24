"""SPEC 18.10: SDK built-in initial init broker + backup init switching.

- Initial init broker config ships inside the SDK as an encoded blob and is
  decoded only in memory (never written to disk in plaintext, no public
  interface). PoC encoding is XOR+base64 obfuscation only -- production
  would use platform keystore / signed config; the point proven here is
  the loading shape and that no plaintext config file is needed.
- Backup init broker info is delivered by the marketplace over the initial
  init broker topic, platform-signed + sealed to the recipient. Unverified
  backup offers are rejected (anti-redirection to a malicious broker).
- Switch rule: backup verified + connectivity probe OK -> backup primary;
  backup failures (threshold + cooldown anti-flap) -> restore initial.
  Every switch increments attempt and rotates topic + passphrase.
"""
import base64, json, secrets, time

from .common import (Identity, canon, open_sealed, passphrase_hash, seal_obj,
                     sha256_hex, sign_obj, verify_obj)

_BOOTSTRAP_KEY = b"relay-sdk-bootstrap-v1"  # PoC obfuscation key (in-SDK)


def encode_bootstrap(brokers):
    """Encode initial init broker list for embedding in the SDK/config."""
    raw = canon({"v": 1, "initial_init_brokers": brokers})
    xored = bytes(b ^ _BOOTSTRAP_KEY[i % len(_BOOTSTRAP_KEY)]
                  for i, b in enumerate(raw))
    return base64.b64encode(xored).decode()


def decode_bootstrap(blob):
    """Decode in memory only; caller must not persist the result."""
    xored = base64.b64decode(blob.encode())
    raw = bytes(b ^ _BOOTSTRAP_KEY[i % len(_BOOTSTRAP_KEY)]
                for i, b in enumerate(xored))
    data = json.loads(raw.decode())
    brokers = data.get("initial_init_brokers") or []
    if not brokers:
        raise ValueError("bootstrap config has no initial init broker")
    return brokers


def load_initial_init_brokers(cfg):
    """SDK bootstrap loading: encoded blob first, plain cfg as PoC fallback."""
    blob = cfg.get("sdk_bootstrap_blob")
    if blob:
        return decode_bootstrap(blob)
    return [dict(cfg["init_broker"], source="initial")]


def backup_offer_payload(broker, attempt, expires_at, source="platform",
                         custom_backup_id=None, account_id=None, role=None,
                         topic=None, passphrase=None, key_id="platform-2026-1",
                         tls_fingerprint=None):
    """All fields below are covered by the platform inner signature (18.11):
    address/port/TLS fingerprint/topic/passphrase-hash/expiry/account
    binding/version/key_id. Changing any field invalidates the signature."""
    return {"type": "backup-init-offer",
            "broker": {"host": broker["host"], "port": int(broker["port"]),
                       "tls": bool(broker.get("tls", True)),
                       "source": source},
            "tls_fingerprint": tls_fingerprint or broker.get("tls_fingerprint"),
            "topic": topic or f"relay/topic1/backup-{secrets.token_hex(8)}",
            "passphrase_hash": passphrase_hash(passphrase)
            if passphrase else broker.get("passphrase_hash"),
            "account_id": account_id, "role": role,
            "attempt": attempt, "version": attempt,
            "key_id": key_id, "expires_at": expires_at,
            "custom_backup_id": custom_backup_id,
            "issued_at": int(time.time() * 1000),
            "ts": int(time.time() * 1000)}


def seal_backup_offer(platform_identity, recipient_enc_pub_b64, recipient_id,
                      payload):
    """Inner-sign ALL fields with platform key, then seal to recipient."""
    signed = sign_obj(platform_identity, payload)
    return seal_obj(platform_identity, recipient_enc_pub_b64, recipient_id,
                    signed, {"purpose": "backup-init-offer",
                             "attempt": payload["attempt"],
                             "key_id": payload.get("key_id")})


def open_backup_offer(enc_priv, recipient_id, sealed, platform_pub,
                      min_attempt=1, now_ms=None, pinned_keys=None,
                      revoked_key_ids=(), expect_role=None):
    """Verify sealed recipient binding + platform inner signature over all
    fields with the pinned key named by key_id (rotation: current + next
    pinned, revoked key_ids rejected) + version monotonic + expiry.
    Any failure raises ValueError; caller must not store or switch."""
    payload = open_sealed(enc_priv, recipient_id, sealed, platform_pub)
    now_ms = now_ms or int(time.time() * 1000)
    if payload.get("type") != "backup-init-offer":
        raise ValueError("not a backup-init-offer")
    key_id = payload.get("key_id")
    if key_id in set(revoked_key_ids or ()):
        raise ValueError("backup offer key revoked")
    verify_key = platform_pub
    if pinned_keys is not None:
        pub_b64 = pinned_keys.get(key_id)
        if not pub_b64:
            raise ValueError("backup offer unknown key_id")
        verify_key = Identity.from_pub("platform", pub_b64)
    if not verify_obj(verify_key, payload):
        raise ValueError("backup offer inner signature invalid (field tampered)")
    if payload.get("account_id") not in (None, recipient_id):
        raise ValueError("backup offer account binding mismatch")
    if expect_role and payload.get("role") not in (None, expect_role):
        raise ValueError("backup offer role binding mismatch")
    if int(payload.get("expires_at", 0)) < now_ms - 60_000:
        raise ValueError("backup offer expired")
    if int(payload.get("issued_at", now_ms)) > now_ms + 60_000:
        raise ValueError("backup offer issued in future")
    version = int(payload.get("version", payload.get("attempt", 0)))
    if version < min_attempt:
        raise ValueError("backup offer version stale/replay")
    broker = payload.get("broker") or {}
    if not broker.get("host") or not broker.get("port"):
        raise ValueError("backup offer missing broker address")
    if not payload.get("topic") or not payload.get("passphrase_hash"):
        raise ValueError("backup offer missing topic/passphrase hash")
    return payload


def tls_fingerprint_of(host, port, ca_file=None, timeout=5):
    """SHA256 fingerprint (hex) of the server TLS certificate DER."""
    import hashlib, socket, ssl
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file \
        else ssl.create_default_context()
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest()


def verify_tls_fingerprint(host, port, expected, ca_file=None, timeout=5):
    if not expected:
        return False
    try:
        return tls_fingerprint_of(host, port, ca_file, timeout) == expected
    except Exception:
        return False


class InitBrokerManager:
    """Initial/backup init broker switching with anti-flap (SPEC 18.10).

    Pure state machine (clock injectable) so unit tests can drive it.
    Each switch increments attempt and rotates rendezvous topic+passphrase.
    """

    def __init__(self, initial_broker, failure_threshold=3, cooldown_s=30):
        self.initial = dict(initial_broker, source="initial")
        self.active = self.initial
        self.backups = []
        self.attempt = 1
        self.failure_threshold = failure_threshold
        self.cooldown_s = cooldown_s
        self._consecutive_failures = 0
        self._last_switch_at = 0.0
        self.topic, self.passphrase = self._rotate()

    def _rotate(self):
        token = secrets.token_hex(16)
        topic = f"relay/topic1/{sha256_hex(token.encode())[:40]}"
        return topic, secrets.token_urlsafe(24)

    @property
    def on_backup(self):
        return self.active.get("source") != "initial"

    def _switch(self, broker, now):
        self.active = broker
        self.attempt += 1
        self.topic, self.passphrase = self._rotate()
        self._consecutive_failures = 0
        self._last_switch_at = now
        return broker

    def offer_backup(self, broker, probe_ok, now=None):
        """Verified offer + connectivity probe OK -> backup becomes primary.
        Probe failure: stay on current broker, offer kept for later retry."""
        now = time.time() if now is None else now
        broker = dict(broker)
        broker.setdefault("source", "backup")
        if broker not in self.backups:
            self.backups.append(broker)
        if not probe_ok:
            return None
        if self.active.get("host") == broker.get("host") and \
                int(self.active.get("port", 0)) == int(broker.get("port", 0)):
            return None
        return self._switch(broker, now)

    def record_failure(self, now=None):
        """Active broker failure. Returns initial broker when anti-flap
        rules say fall back (threshold reached + cooldown elapsed)."""
        now = time.time() if now is None else now
        if not self.on_backup:
            return None
        self._consecutive_failures += 1
        if self._consecutive_failures < self.failure_threshold:
            return None
        if now - self._last_switch_at < self.cooldown_s:
            return None
        return self._switch(self.initial, now)

    def record_success(self):
        self._consecutive_failures = 0

    def status(self):
        return {"init_source": self.active.get("source", "initial"),
                "init_host": self.active.get("host"),
                "init_port": int(self.active.get("port", 0)),
                "init_attempt": self.attempt,
                "consecutive_failures": self._consecutive_failures}


# ---------- SPEC 18.14 backup init import/export templates ----------
TEMPLATE_SOURCES = ("platform", "user", "public-test")
TEMPLATE_TRANSPORTS = ("tls", "wss")
_FORBIDDEN_TEMPLATE_KEYS = ("passphrase", "password", "secret", "token")


def validate_backup_template(entry, now_ms=None):
    """Validate one template entry. Returns (ok, neutral_code).
    Templates define the broker entrance only: no passphrase/password
    plaintext ever (passphrases are backend-generated, SPEC 18.9)."""
    now_ms = now_ms or int(time.time() * 1000)
    if not isinstance(entry, dict):
        return False, "template_invalid"
    for key in _FORBIDDEN_TEMPLATE_KEYS:
        if entry.get(key):
            return False, "template_secret_forbidden"
    if not entry.get("name") or not entry.get("host"):
        return False, "template_invalid"
    try:
        port = int(entry.get("port", 0))
    except (TypeError, ValueError):
        return False, "template_invalid"
    if not (1 <= port <= 65535):
        return False, "template_invalid"
    if entry.get("transport", "tls") not in TEMPLATE_TRANSPORTS:
        return False, "template_invalid"
    if entry.get("source", "user") not in TEMPLATE_SOURCES:
        return False, "template_invalid"
    if entry.get("expires_at") and int(entry["expires_at"]) < now_ms:
        return False, "template_expired"
    fp = entry.get("tls_fingerprint")
    if fp is not None and not (isinstance(fp, str) and len(fp) == 64):
        return False, "template_invalid"
    return True, None


def export_backup_templates(entries):
    """Export downloadable template JSON (no secrets)."""
    templates = []
    for e in entries:
        templates.append({
            "name": e.get("name"), "role": e.get("role", "backup"),
            "host": e.get("host"), "port": int(e.get("port", 8883)),
            "transport": e.get("transport", "tls"),
            "tls_fingerprint": e.get("tls_fingerprint"),
            "topic_prefix": e.get("topic_prefix", "relay/topic1/"),
            "priority": int(e.get("priority", 1)),
            "expires_at": e.get("expires_at"),
            "source": e.get("source", "user")})
    templates.sort(key=lambda t: t["priority"])
    return {"template_version": 1,
            "kind": "backup-init-broker-templates",
            "templates": templates}
