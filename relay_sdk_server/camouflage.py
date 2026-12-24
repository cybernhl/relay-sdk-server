"""SPEC 18.15: camouflage layer -- wrap sealed ciphertext as innocuous text.

Camouflage is NOT encryption. It only makes the outer shape of an
already-sealed (AEAD) payload look like ordinary words on a plaintext
broker, lowering traffic recognizability. Anyone who knows the scheme
can unwrap it; confidentiality/integrity come solely from the sealed
envelope inside (SPEC 16). Never put plaintext secrets through here
expecting protection.

Encoding: frame = version(1B) + length(3B BE) + payload + crc32(4B),
packed into 12-bit groups, each group mapped to one word from a
4096-word syllable-generated vocabulary, formatted as sentences.
Expansion is roughly 4x; that cost is the point of the demo.
"""
import json
import os
import re
import zlib

VERSION = 1
MAX_PAYLOAD = 0xFFFFFF  # 3-byte length field

_ONSETS = ["b", "br", "d", "dr", "f", "fl", "g", "gr",
           "k", "kr", "l", "m", "n", "p", "pl", "r"]
_VOWELS = ["a", "e", "i", "o", "u", "ai", "ea", "ou"]
_CODAS = ["b", "ck", "d", "f", "g", "l", "ld", "lf", "lk", "lm",
          "ln", "lp", "lt", "m", "mb", "mp", "n", "nd", "ng", "nk",
          "nt", "p", "r", "rd", "rf", "rk", "rm", "rn", "rp", "rt",
          "s", "st"]


def _build_vocab():
    words = []
    for onset in _ONSETS:
        for vowel in _VOWELS:
            for coda in _CODAS:
                words.append(onset + vowel + coda)
    assert len(words) == 4096 and len(set(words)) == 4096
    return words


VOCAB = _build_vocab()
_INDEX = {w: i for i, w in enumerate(VOCAB)}


class CamouflageError(ValueError):
    """Raised on any malformed/tampered camouflage text."""


def encode(data: bytes) -> str:
    """Wrap bytes (sealed ciphertext) as innocuous sentence-like text."""
    if not isinstance(data, (bytes, bytearray)):
        raise CamouflageError("camouflage input must be bytes")
    data = bytes(data)
    if len(data) > MAX_PAYLOAD:
        raise CamouflageError(f"payload too large: {len(data)} > {MAX_PAYLOAD}")
    frame = (bytes([VERSION]) + len(data).to_bytes(3, "big") + data
             + zlib.crc32(data).to_bytes(4, "big"))
    # pack frame bits into 12-bit groups, zero-pad the tail
    bits = int.from_bytes(frame, "big") << ((-len(frame) * 8) % 12)
    n_words = (len(frame) * 8 + 11) // 12
    words = [VOCAB[(bits >> (12 * (n_words - 1 - i))) & 0xFFF]
             for i in range(n_words)]
    sentences = []
    for i in range(0, len(words), 8):
        chunk = words[i:i + 8]
        chunk[0] = chunk[0].capitalize()
        sentences.append(" ".join(chunk) + ".")
    return " ".join(sentences)


def decode(text: str) -> bytes:
    """Unwrap camouflage text back to the exact sealed bytes.

    Rejects unknown words, wrong version, length mismatch and CRC
    mismatch -- tampering is caught here or, failing that, by the
    AEAD inside; it is never silently accepted.
    """
    if not isinstance(text, str) or not text.strip():
        raise CamouflageError("empty camouflage text")
    words = re.findall(r"[A-Za-z]+", text.lower())
    if not words:
        raise CamouflageError("no words in camouflage text")
    try:
        values = [_INDEX[w] for w in words]
    except KeyError as e:
        raise CamouflageError(f"unknown word: {e.args[0]}") from None
    bits = 0
    for v in values:
        bits = (bits << 12) | v
    total_bits = len(values) * 12
    frame_len = total_bits // 8
    frame = (bits >> (total_bits - frame_len * 8)).to_bytes(frame_len, "big")
    if len(frame) < 8:
        raise CamouflageError("frame too short")
    if frame[0] != VERSION:
        raise CamouflageError(f"unsupported camouflage version {frame[0]}")
    length = int.from_bytes(frame[1:4], "big")
    if len(frame) < 4 + length + 4:
        raise CamouflageError("length field exceeds frame")
    payload = frame[4:4 + length]
    crc = int.from_bytes(frame[4 + length:8 + length], "big")
    if zlib.crc32(payload) != crc:
        raise CamouflageError("crc32 mismatch (tampered or corrupted)")
    return payload


def wrap_obj(obj) -> dict:
    """Sealed dict -> innocuous JSON note carrying camouflage text."""
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False).encode()
    return {"type": "note", "text": encode(raw)}


def unwrap_obj(payload):
    """Inverse of wrap_obj; returns None if payload is not a note."""
    if not isinstance(payload, dict) or payload.get("type") != "note":
        return None
    return json.loads(decode(payload.get("text", "")).decode())


def camouflage_enabled() -> bool:
    return os.environ.get("RELAY_CAMOUFLAGE", "").lower() in ("1", "true", "yes")


def expansion_ratio(data: bytes) -> float:
    if not data:
        return float(len(encode(data)))
    return len(encode(data).encode()) / len(data)
