"""SPEC 18.16: Init cover traffic -- decoy messages on the init broker.

Periodically/randomly publish cover messages shaped like real match
messages (normal sealed-match shape, camouflage note, or codebook
phrases) with the same per-format size distribution, so an eavesdropper
cannot tell which message is the real match or when it happened.

Safety shape: every cover message is a real sealed envelope (AEAD to
the recipient, platform outer signature) whose inner payload carries a
platform-signed decoy marker. Receivers open, verify the marker
signature, and ignore. A forged decoy claim (marker without a valid
platform signature) is NOT treated as cover -- it goes down the tamper
report path (SPEC 18.12). Cover content is random padding; it contains
no order/identity information.

Cover only blurs timing/volume. Unguessable topics + sealed payloads
remain the security base, and a cover distribution that differs from
real traffic becomes a fingerprint of its own -- calibrate sizes and
intervals from real message statistics (SPEC 18.16).
"""
import hashlib
import os
import random
import secrets
import threading
import time

from .camouflage import wrap_obj
from .common import b64d, b64e, canon, open_sealed, seal_obj, sign_obj, verify_obj

KINDS = ("normal", "note", "codebook")

# Per-format outer-size profile of real match messages (bytes of the
# published JSON). Normal sealed-match ~0.7KB; camouflage note expands
# ~3.5x (SPEC 18.15); codebook phrases expand further. Cover sizes are
# drawn from the same profile so size alone does not separate them.
SIZE_PROFILE = {
    "normal": (760, 110, 580, 1150),
    "note": (2350, 220, 2150, 3100),
    "codebook": (6600, 500, 6200, 8200),
}
_BASE_SIZE = {"normal": 560, "note": 2100, "codebook": 6100}


class CoverTrafficError(ValueError):
    """Forged/invalid decoy claim -- caller routes to tamper report."""


# ---------- codebook phrases (查表句式) ----------
_CODEBOOK_A = ["see you", "thanks", "good luck", "take care", "well done",
               "nice work", "sounds good", "no worries", "of course",
               "by the way", "as usual", "once more", "right away",
               "for sure", "all set", "keep going"]
_CODEBOOK_B = ["soon", "again", "today", "tomorrow", "later", "now",
               "friend", "team", "everyone", "together", "always",
               "indeed", "truly", "kindly", "gladly", "surely"]
CODEBOOK = [f"{a} {b}" for a in _CODEBOOK_A for b in _CODEBOOK_B]
assert len(CODEBOOK) == 256 and len(set(CODEBOOK)) == 256
_CODEBOOK_INDEX = {p: i for i, p in enumerate(CODEBOOK)}


def codebook_encode(data: bytes) -> str:
    """Bytes -> common-phrase sentences, one phrase per byte (查表)."""
    phrases = [CODEBOOK[b] for b in data]
    sentences = []
    for i in range(0, len(phrases), 6):
        chunk = ", ".join(phrases[i:i + 6])
        sentences.append(chunk[:1].upper() + chunk[1:] + ".")
    return " ".join(sentences)


def codebook_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text.strip():
        raise CoverTrafficError("empty codebook text")
    out = bytearray()
    for sentence in text.split("."):
        sentence = sentence.strip().lower()
        if not sentence:
            continue
        for phrase in sentence.split(","):
            phrase = phrase.strip()
            if phrase not in _CODEBOOK_INDEX:
                raise CoverTrafficError(f"unknown codebook phrase: {phrase!r}")
            out.append(_CODEBOOK_INDEX[phrase])
    if not out:
        raise CoverTrafficError("no codebook phrases")
    return bytes(out)


def _recipient_tag(recipient_enc_pub_b64: str) -> bytes:
    return hashlib.sha256(
        b"cover-recipient:" + b64d(recipient_enc_pub_b64)).digest()[:8]


def _compact_sealed_bytes(sealed: dict, recipient_enc_pub_b64: str) -> bytes:
    """Binary form of a cover sealed envelope for codebook carriage:
    recipient_tag(8) + eph_pub(32) + outer sig(64) + ts(8 BE) +
    ciphertext. The tag lets the other party on the same topic tell
    "not addressed to me" apart from a forged decoy. Recipient and
    context are reconstructed by the receiver (context is fixed)."""
    ctx = sealed["context"]
    return (_recipient_tag(recipient_enc_pub_b64)
            + bytes.fromhex(ctx["shop_order_id"])
            + bytes.fromhex(ctx["match_id"])
            + b64d(sealed["eph_pub"]) + b64d(sealed["sig"])
            + int(sealed["ts"]).to_bytes(8, "big")
            + b64d(sealed["ciphertext"]))


def _expand_compact(data: bytes, recipient_id: str) -> dict:
    if len(data) < 8 + 16 + 32 + 64 + 8 + 16:
        raise CoverTrafficError("compact sealed frame too short")
    return {"type": "sealed-match", "recipient_id": recipient_id,
            "context": {"shop_order_id": data[8:16].hex(),
                        "match_id": data[16:24].hex(),
                        "kind": "match-message"},
            "eph_pub": b64e(data[24:56]), "sig": b64e(data[56:120]),
            "ts": int.from_bytes(data[120:128], "big"),
            "ciphertext": b64e(data[128:])}


# ---------- generator ----------
class CoverTrafficGenerator:
    def __init__(self, platform_identity, rng=None):
        self.identity = platform_identity
        self.rng = rng or random.Random()

    def sample_target_size(self, kind):
        mean, sd, lo, hi = SIZE_PROFILE[kind]
        return int(max(lo, min(hi, self.rng.gauss(mean, sd))))

    def _sealed_decoy(self, recipient_id, recipient_enc_pub, kind, pad_len):
        inner = sign_obj(self.identity, {
            "type": "cover-traffic", "decoy": True, "kind": kind,
            "nonce": secrets.token_hex(16),
            "pad": secrets.token_urlsafe(max(0, pad_len))[:pad_len]
                   if pad_len else "",
            "ts": int(time.time() * 1000)})
        # outer context mimics a real match message exactly; the decoy
        # marker lives only inside the sealed payload
        return seal_obj(self.identity, recipient_enc_pub, recipient_id,
                        inner, {"shop_order_id": secrets.token_hex(8),
                                "match_id": secrets.token_hex(8),
                                "kind": "match-message"})

    def _outer(self, sealed, kind, recipient_id, recipient_enc_pub):
        if kind == "normal":
            return sealed
        if kind == "note":
            return wrap_obj(sealed)
        return {"type": "phrase", "text": codebook_encode(
            _compact_sealed_bytes(sealed, recipient_enc_pub))}

    def make_cover(self, recipient_id, recipient_enc_pub, kind=None,
                   target_size=None):
        """One cover message dict, outer size aligned to the real
        per-format distribution (pad inside the sealed payload)."""
        kind = kind or self.rng.choice(KINDS)
        if kind not in KINDS:
            raise CoverTrafficError(f"unknown cover kind {kind}")
        target = target_size or self.sample_target_size(kind)
        expansion = {"normal": 1.33, "note": 4.7, "codebook": 15.0}[kind]
        pad_len = max(0, int((target - _BASE_SIZE[kind]) / expansion))
        payload = None
        for _ in range(4):
            sealed = self._sealed_decoy(recipient_id, recipient_enc_pub,
                                        kind, pad_len)
            payload = self._outer(sealed, kind, recipient_id, recipient_enc_pub)
            size = len(canon(payload))
            if abs(size - target) <= max(24, target * 0.04):
                break
            pad_len = max(0, pad_len + int((target - size) / expansion))
        return payload


def classify_cover(payload, recipient_enc_priv, recipient_id, platform_pub,
                   recipient_enc_pub_b64=None):
    """Classify an init-topic payload.

    Returns "cover" for a verified decoy (caller ignores it),
    "not-cover" for anything that makes no decoy claim (caller handles
    normally), and raises CoverTrafficError for a forged decoy claim
    (decoy marker without valid platform signature / undecodable
    cover-shaped frame addressed to us) -- caller tamper-reports it.
    """
    if not isinstance(payload, dict):
        return "not-cover"
    ptype = payload.get("type")
    if ptype == "cover-traffic" or payload.get("decoy"):
        # plaintext decoy claim: never valid, marker must be sealed+signed
        raise CoverTrafficError("unsigned plaintext decoy claim")
    sealed = None
    if ptype == "phrase":
        raw = codebook_decode(payload.get("text", ""))
        if recipient_enc_pub_b64 and len(raw) >= 8 and \
                raw[:8] != _recipient_tag(recipient_enc_pub_b64):
            return "not-cover"   # addressed to the other party
        sealed = _expand_compact(raw, recipient_id)
    elif ptype == "note":
        from .camouflage import CamouflageError, unwrap_obj
        try:
            sealed = unwrap_obj(payload)
        except (CamouflageError, ValueError):
            return "not-cover"   # peer's camouflage path reports tamper
        if not isinstance(sealed, dict):
            return "not-cover"
    elif ptype == "sealed-match":
        sealed = payload
    else:
        return "not-cover"
    if sealed.get("recipient_id") != recipient_id:
        return "not-cover"       # addressed to the other party
    try:
        inner = open_sealed(recipient_enc_priv, recipient_id, sealed,
                            platform_pub)
    except Exception as e:
        if ptype == "phrase" or (sealed.get("context") or {}).get(
                "kind") == "cover-traffic":
            raise CoverTrafficError(
                f"decoy envelope invalid: {e}") from None
        return "not-cover"   # peer's sealed-match path tamper-reports it
    if not (isinstance(inner, dict) and inner.get("type") == "cover-traffic"):
        return "not-cover"       # real match message
    if inner.get("decoy") is not True:
        raise CoverTrafficError("decoy marker missing inside sealed cover")
    if not verify_obj(platform_pub, inner):
        raise CoverTrafficError("decoy marker signature invalid")
    return "cover"


# ---------- Poisson scheduler with hard frequency cap ----------
class CoverScheduler:
    """Random-interval (Poisson) cover emission with a hard cap.

    rate_per_min: mean emission rate (exponential inter-arrival).
    max_per_min: sliding-60s-window hard cap, never exceeded even if
    the Poisson draw bursts. emit() is called with no arguments and
    returns True if a message was actually sent."""

    def __init__(self, emit, rate_per_min=1.0, max_per_min=6, rng=None,
                 clock=time.monotonic):
        if rate_per_min <= 0 or max_per_min <= 0:
            raise ValueError("cover rate/cap must be positive")
        self.emit = emit
        self.rate_per_min = float(rate_per_min)
        self.max_per_min = int(max_per_min)
        self.rng = rng or random.Random()
        self.clock = clock
        self.sent_at = []        # monotonic timestamps inside window
        self.next_due = None
        self._stop = threading.Event()
        self._thread = None

    def next_interval(self):
        """Poisson process inter-arrival: exponential, mean 60/rate s."""
        return self.rng.expovariate(self.rate_per_min / 60.0)

    def _prune(self, now):
        self.sent_at = [t for t in self.sent_at if now - t < 60.0]

    def try_emit(self, now=None):
        """Emit one cover message if the hard cap allows it."""
        now = self.clock() if now is None else now
        self._prune(now)
        if len(self.sent_at) >= self.max_per_min:
            return False
        if self.emit():
            self.sent_at.append(now)
            return True
        return False

    def run_due(self, now=None):
        """Emit everything due by `now` (deterministic test entry)."""
        now = self.clock() if now is None else now
        if self.next_due is None:
            self.next_due = now + self.next_interval()
            return 0
        sent = 0
        while now >= self.next_due:
            if self.try_emit(now):
                sent += 1
            self.next_due += self.next_interval()
            if self.next_due <= now - 3600:   # long stall: resync
                self.next_due = now + self.next_interval()
                break
        return sent

    def start(self):
        def _loop():
            self.next_due = self.clock() + self.next_interval()
            while not self._stop.is_set():
                wait = max(0.05, min(5.0, self.next_due - self.clock()))
                if self._stop.wait(wait):
                    break
                self.run_due()
        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()


def cover_traffic_enabled():
    return os.environ.get("RELAY_COVER_TRAFFIC", "").lower() in (
        "1", "true", "yes")


def cover_config_from_env():
    rate = float(os.environ.get("RELAY_COVER_RATE_PER_MIN", "1") or 1)
    cap = int(os.environ.get("RELAY_COVER_MAX_PER_MIN", "6") or 6)
    return rate, max(cap, 1)
