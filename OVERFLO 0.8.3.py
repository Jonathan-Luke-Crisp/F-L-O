import socket
import threading
import hashlib
import hmac
import os
import sys
import json
import time
import select
import base58
import ecdsa
import tty
import termios
from datetime import datetime

import requests
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


# ============================================================
# OVERFLO 0.8.3 - Revocable commitments + UI layer
# ============================================================
#
# 0.8.3 (Council review round: Qwen findings, adjudicated):
#   - sync adoption enforces the same validation as a live
#     propose; funding/terms only at n=1 (Qwen 3.3)
#   - $adopt requires signatures on all newly adopted
#     events - unsigned events are never adopted (Qwen 3.4)
#   - carve_fee raises on negative balances; all fee edges
#     guarded (Qwen 3.7, 4.6)
#   - txid-mismatch tripwires verify the chain tx before
#     adopting its txid; failure marks funding_invalid
#     (Qwen 3.6)
#   - funding verification failure hard-stops the channel:
#     status funding_invalid locks channel commands (Qwen 4.5)
#   - fundfail reset checks the chain first (Qwen 4.4)
#   - explorer amount expression fixed - Z.ai bug (Qwen 4.1)
#   - $tx ($explore): 64-hex shape checked before block-height digits
#     (Qwen 4.2)
#   - WIF scalar range validated on import (Qwen 3.10)
#   - pubkey point-on-curve validation, shared everywhere
#     (Qwen 3.9)
#   - pending ops carry a type + timestamp; expire after
#     PENDING_TIMEOUT; /cancel clears (Qwen 5.3/5.4)
#   - $open asks Open Fee and Close Fee separately; the
#     Close Fee is the agreed commitment/close/sweep/punish
#     fee, enforced on close_propose (user-ratified; Qwen 2)
#   - MAX_PACKET 2MB (Qwen 4.3 - band-aid; chunked sync is
#     the 0.9 fix)
#
# Rejected with rationale on record: counter-derived nonces
# (3.5/6.2 - random nonce + counter-in-AAD is safer under
# key-reuse operator error; collision odds ~1e-20), RFC6979
# for protocol sigs (6.1 - python-ecdsa sign_digest is
# already deterministic). Deferred: session-file encryption
# (3.1 - phone is the boundary; 0o600 taken now), multi-
# source chain data (3.2 - 0.9 headline), fee-rate selection
# (3.8 - no fee pressure to estimate against).
#
# Security model and mainnet proof citations unchanged.

VERSION = "0.8.3"
PROTOCOL = "OVERFLO/" + VERSION

FLO_ADDRESS_VERSION = 0x23
FLO_WIF_VERSION = 0xA3
FLO_MULTISIG_VERSION = 0x5E

CURVE = ecdsa.SECP256k1

ROLE_CONNECT = b"connect"
ROLE_LISTEN = b"listen"

AUTH_PREFIX = b"OVERFLO-auth:"
KDF_PREFIX = b"OVERFLO-key:"
AAD_PREFIX = b"OVERFLO-msg:"
CHANNEL_PREFIX = b"OVERFLO-channel-0.8:"   # signed content unchanged
EVENT_PREFIX = b"OVERFLO-event:"

MAX_PACKET = 2 << 20   # 2 MB - verify_full headroom ~6k events

DEFAULT_PORT = 9735
DEFAULT_TIMELOCK = 2160
BLOCK_SECONDS = 40
MIN_TIMELOCK = 1
MAX_TIMELOCK = 65535
FLO_DATA_LIMIT = 1040
DEFAULT_FEE_SATS = 1000
DUST_SATS = 546
PENDING_TIMEOUT = 120          # seconds before an unanswered
                              # proposal stops blocking commands

BLOCKBOOK_URL = "https://blockbook.flocard.app/api/v2"

session_lock = threading.RLock()

try:
    hashlib.new("ripemd160")
    _HASHLIB_RIPEMD160 = True
except Exception:
    _HASHLIB_RIPEMD160 = False


# ============================================================
# Hashing
# ============================================================

def sha256(data):
    return hashlib.sha256(data).digest()


def double_sha256(data):
    return sha256(sha256(data))


def ripemd160(data):
    if _HASHLIB_RIPEMD160:
        h = hashlib.new("ripemd160")
        h.update(data)
        return h.digest()
    from Crypto.Hash import RIPEMD160
    return RIPEMD160.new(data).digest()


def flo_txid(tx_hex):
    return double_sha256(bytes.fromhex(tx_hex))[::-1].hex()


def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ============================================================
# FLO identity keys
# ============================================================

def generate_private_key():
    curve_order = CURVE.order
    while True:
        private_key = os.urandom(32)
        if 1 <= int.from_bytes(private_key, "big") < curve_order:
            return private_key


def private_to_public(private_key):
    point = ecdsa.SigningKey.from_string(private_key, curve=CURVE) \
        .get_verifying_key().pubkey.point
    prefix = b"\x02" if point.y() % 2 == 0 else b"\x03"
    return prefix + point.x().to_bytes(32, "big")


def public_to_flo_address(public_key):
    payload = bytes([FLO_ADDRESS_VERSION]) + ripemd160(sha256(public_key))
    return base58.b58encode(payload + double_sha256(payload)[:4]).decode()


def wif_to_private(wif_string):
    try:
        raw = base58.b58decode(wif_string)
    except Exception:
        raise ValueError("Not valid base58 text")

    if len(raw) not in (37, 38):
        raise ValueError("Wrong length for a WIF key")

    payload, checksum = raw[:-4], raw[-4:]

    if double_sha256(payload)[:4] != checksum:
        raise ValueError("WIF checksum failed - typo or corruption")

    if payload[0] != FLO_WIF_VERSION:
        raise ValueError("Not a FLO private key (wrong version byte)")

    if len(payload) == 34 and payload[33] != 0x01:
        raise ValueError("Malformed WIF (bad compression flag)")

    private_key = payload[1:33]

    # Qwen 3.10: imported scalars are range-checked like
    # generated ones.
    value = int.from_bytes(private_key, "big")
    if not 1 <= value < CURVE.order:
        raise ValueError("Private key scalar out of range")

    return private_key


def is_valid_flo_address(address):
    try:
        raw = base58.b58decode(address)
    except Exception:
        return False
    if len(raw) != 25:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    return (payload[0] == FLO_ADDRESS_VERSION
            and double_sha256(payload)[:4] == checksum)


def short(address):
    if len(address) < 9:
        return address
    return address[1:5] + "/" + address[-4:]


def valid_compressed_pubkey(pub_bytes):
    return (isinstance(pub_bytes, (bytes, bytearray)) and len(pub_bytes) == 33
            and pub_bytes[0] in (2, 3))


def validate_pubkey_point(pub_bytes):
    # Qwen 3.9: full curve-membership check - format, x < p,
    # and y^2 = x^3 + 7 has a solution of the prefix parity.
    if not valid_compressed_pubkey(pub_bytes):
        return False
    x = int.from_bytes(bytes(pub_bytes)[1:], "big")
    p = CURVE.curve.p()
    if x >= p:
        return False
    alpha = (pow(x, 3, p) + 7) % p      # secp256k1: a=0, b=7
    beta = pow(alpha, (p + 1) // 4, p)
    if (beta * beta) % p != alpha:
        return False                    # not a quadratic residue
    if beta % 2 != pub_bytes[0] % 2:
        beta = p - beta
    return (beta * beta) % p == alpha


# ============================================================
# ECDSA (protocol signatures)
# ============================================================

def sign_bytes(private_key, data):
    signing_key = ecdsa.SigningKey.from_string(private_key, curve=CURVE)
    return signing_key.sign_digest(
        sha256(data), sigencode=ecdsa.util.sigencode_string)


def verify_bytes(public_key, data, signature):
    try:
        verifying_key = ecdsa.VerifyingKey.from_string(public_key, curve=CURVE)
        return verifying_key.verify_digest(
            signature, sha256(data), sigdecode=ecdsa.util.sigdecode_string)
    except Exception:
        return False


def canonical_bytes(packet):
    return json.dumps(packet, sort_keys=True, separators=(",", ":")).encode()


# ============================================================
# Identity
# ============================================================

class Identity:
    def __init__(self, private_key=None):
        self.private_key = private_key or generate_private_key()
        self.public_key = private_to_public(self.private_key)
        self.address = public_to_flo_address(self.public_key)

    def public_identity(self):
        return {
            "protocol": PROTOCOL,
            "address": self.address,
            "public_key": self.public_key.hex(),
        }


def load_identity():
    while True:
        entered = input("Key: ").strip()
        if not entered:
            return None
        try:
            return Identity(wif_to_private(entered))
        except ValueError as e:
            print("[!] Invalid key:", e)
            print("    Try again, or press ENTER to quit")


# ============================================================
# Timestamps
# ============================================================

def current_timestamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def format_display_timestamp(timestamp):
    try:
        return datetime.fromisoformat(timestamp).strftime("%m/%d/%y %H:%M:%S")
    except Exception:
        return str(timestamp)


def format_ago(timestamp):
    try:
        delta = datetime.now() - datetime.fromtimestamp(timestamp)
        total = max(0, int(delta.total_seconds()))
        minutes, seconds = divmod(total, 60)
        hours, minutes = divmod(minutes, 60)
        days, hours = divmod(hours, 24)
        years, days = divmod(days, 365)
        return str(years) + "y" + str(days) + "d" + str(hours) + "h" \
            + str(minutes) + "m Ago"
    except Exception:
        return "Unconfirmed"


# ============================================================
# Session JSON
# ============================================================

def default_channel():
    return {
        "status": "closed",          # closed|open|settled|force_closed|
                                     # funding_invalid
        "n": 0,
        "local_sats": 0,
        "remote_sats": 0,
        "timelock": DEFAULT_TIMELOCK,
        "sigs": {},
        "opened_at": None,
        "settled_at": None,
        "funding": None,
        "funding_tx_hex": None,
        "funder": None,
        "open_terms": None,          # {funding_fee_sats (Open Fee),
                                     #  commitment_fee_sats (Close Fee),
                                     #  flo_data}
        "states": [],
        "close_spec": None,
        "close_txid": None,
        "force_close_txid": None,
    }


def create_session(identity):
    return {
        "protocol": "OVERFLO",
        "version": VERSION,
        "local": {"address": identity.address},
        "remote": {"address": "", "ip": "", "port": None},
        "connection": {"role": "", "port": None},
        "channel": default_channel(),
        "events": [],
    }


def record_connection_endpoint(session, host, port):
    now = current_timestamp()
    with session_lock:
        history = session.setdefault("connection", {}).setdefault("history", [])
        for entry in history:
            try:
                entry_port = int(entry.get("port", 0))
            except (TypeError, ValueError):
                continue
            if entry.get("ip") == host and entry_port == int(port):
                entry["last_used"] = now
                break
        else:
            history.append({"ip": host, "port": int(port), "last_used": now})


def save_session(path, session):
    if not path:
        return
    with session_lock:
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        temp_path = path + ".tmp"
        # Qwen 3.1 (partial): restrictive permissions on the
        # file that holds punish secrets and signed specs.
        fd = os.open(temp_path,
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(session, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(temp_path, path)


def load_session(path):
    with open(path, "r", encoding="utf-8") as f:
        session = json.load(f)

    if session.get("protocol") != "OVERFLO":
        raise ValueError("This file is not an OVERFLO session")
    if session.get("version") != VERSION:
        raise ValueError("This is an OVERFLO " + str(session.get("version"))
                         + " session. Expected " + VERSION)

    channel = session.setdefault("channel", default_channel())
    for key, value in default_channel().items():
        channel.setdefault(key, value)

    session.setdefault("events", [])
    session.setdefault("local", {})
    session.setdefault("remote", {})
    session.setdefault("connection", {})
    return session


# ============================================================
# Session history
# ============================================================

def add_history_message(session, sender, text, message_timestamp=None, sig=None):
    event = {
        "timestamp": message_timestamp or current_timestamp(),
        "type": "message",
        "from": sender,
        "text": text,
    }
    if sig:
        event["sig"] = sig
    with session_lock:
        session.setdefault("events", []).append(event)


def add_history_channel(session, sender, text, state_n, state_hash,
                        event_timestamp, sig=None, fee_sats=None,
                        commitment_fee_sats=None, flo_data=None):
    event = {
        "timestamp": event_timestamp,
        "type": "channel",
        "from": sender,
        "text": text,
        "n": state_n,
        "hash": state_hash,
    }
    if fee_sats is not None:
        event["fee_sats"] = int(fee_sats)
    if commitment_fee_sats is not None:
        event["commitment_fee_sats"] = int(commitment_fee_sats)
    if flo_data:
        event["flo_data"] = str(flo_data)
    if sig:
        event["sig"] = sig
    with session_lock:
        session.setdefault("events", []).append(event)


def add_history_chain(session, sender, text, txid, event_timestamp, sig=None):
    event = {
        "timestamp": event_timestamp,
        "type": "chain",
        "from": sender,
        "text": text,
        "hash": txid,
    }
    if sig:
        event["sig"] = sig
    with session_lock:
        session.setdefault("events", []).append(event)


def display_history(session):
    found = False
    for event in session.get("events", []):
        if event.get("type") not in ("message", "channel", "chain"):
            continue
        found = True
        print("[" + format_display_timestamp(event.get("timestamp", "?")) + "]")
        print(" •" + short(event.get("from", "?")) + ": " + str(event.get("text", "")))
    if not found:
        print("(No previous messages)")
    print("-" * 60)


# ============================================================
# Event content, hashing, signatures
# ============================================================

def event_content_bytes(event):
    etype = event.get("type")

    if etype == "message":
        content = {
            "type": "message",
            "from": str(event.get("from", "")),
            "timestamp": str(event.get("timestamp", "")),
            "text": str(event.get("text", "")),
        }
    elif etype == "channel":
        content = {
            "type": "channel",
            "from": str(event.get("from", "")),
            "timestamp": str(event.get("timestamp", "")),
            "text": str(event.get("text", "")),
            "n": safe_int(event.get("n")),
            "hash": str(event.get("hash", "")),
        }
        if "fee_sats" in event:
            content["fee_sats"] = safe_int(event.get("fee_sats"))
        if "commitment_fee_sats" in event:
            content["commitment_fee_sats"] = safe_int(event.get("commitment_fee_sats"))
        if event.get("flo_data"):
            content["flo_data"] = str(event.get("flo_data"))
    else:
        content = {
            "type": str(etype),
            "from": str(event.get("from", "")),
            "timestamp": str(event.get("timestamp", "")),
            "text": str(event.get("text", "")),
            "hash": str(event.get("hash", "")),
        }

    sig = event.get("sig")
    if sig:
        content["sig"] = str(sig)

    return canonical_bytes(content)


def event_digest(event):
    return sha256(EVENT_PREFIX + event_content_bytes(event))


def event_hash_hex(event):
    return event_digest(event).hex()


def history_digest(events):
    digests = sorted(event_digest(event) for event in events)
    return sha256(b"".join(digests)).hex()


def chat_event_content(sender, timestamp, text):
    return canonical_bytes({
        "type": "message",
        "from": sender,
        "timestamp": timestamp,
        "text": text,
    })


def sign_chat_event(identity, sender, timestamp, text):
    return sign_bytes(identity.private_key,
                      EVENT_PREFIX + chat_event_content(sender, timestamp, text)).hex()


def verify_chat_event(public_key, sender, timestamp, text, sig_hex):
    try:
        signature = bytes.fromhex(sig_hex)
    except Exception:
        return False
    return verify_bytes(
        public_key,
        EVENT_PREFIX + chat_event_content(sender, timestamp, text),
        signature)


def channel_event_content(sender, timestamp, text, n, state_hash,
                          fee_sats=None, commitment_fee_sats=None, flo_data=None):
    content = {
        "type": "channel",
        "from": sender,
        "timestamp": timestamp,
        "text": text,
        "n": int(n),
        "hash": str(state_hash),
    }
    if fee_sats is not None:
        content["fee_sats"] = int(fee_sats)
    if commitment_fee_sats is not None:
        content["commitment_fee_sats"] = int(commitment_fee_sats)
    if flo_data:
        content["flo_data"] = str(flo_data)
    return canonical_bytes(content)


def sign_channel_event(identity, sender, timestamp, text, n, state_hash,
                       fee_sats=None, commitment_fee_sats=None, flo_data=None):
    return sign_bytes(
        identity.private_key,
        EVENT_PREFIX + channel_event_content(
            sender, timestamp, text, n, state_hash,
            fee_sats=fee_sats, commitment_fee_sats=commitment_fee_sats,
            flo_data=flo_data)).hex()


def verify_channel_event(public_key, sender, timestamp, text, n, state_hash,
                         sig_hex, fee_sats=None, commitment_fee_sats=None, flo_data=None):
    try:
        signature = bytes.fromhex(sig_hex)
    except Exception:
        return False
    return verify_bytes(
        public_key,
        EVENT_PREFIX + channel_event_content(
            sender, timestamp, text, n, state_hash,
            fee_sats=fee_sats, commitment_fee_sats=commitment_fee_sats,
            flo_data=flo_data),
        signature)


def chain_event_content(sender, timestamp, text, txid):
    return canonical_bytes({
        "type": "chain",
        "from": sender,
        "timestamp": timestamp,
        "text": text,
        "hash": str(txid),
    })


def sign_chain_event(identity, sender, timestamp, text, txid):
    return sign_bytes(
        identity.private_key,
        EVENT_PREFIX + chain_event_content(sender, timestamp, text, txid)).hex()


def verify_chain_event(public_key, sender, timestamp, text, txid, sig_hex):
    try:
        signature = bytes.fromhex(sig_hex)
    except Exception:
        return False
    return verify_bytes(
        public_key,
        EVENT_PREFIX + chain_event_content(sender, timestamp, text, txid),
        signature)


def verify_event(event, pubkey):
    # Full-event signature check for the tamper self-audit.
    # True/False, or None when unverifiable (no signature).
    if pubkey is None or not event.get("sig"):
        return None

    etype = event.get("type")

    if etype == "message":
        return verify_chat_event(
            pubkey, str(event.get("from", "")),
            str(event.get("timestamp", "")),
            str(event.get("text", "")), event["sig"])

    if etype == "channel":
        fee = event.get("fee_sats") if "fee_sats" in event else None
        cfee = (event.get("commitment_fee_sats")
                if "commitment_fee_sats" in event else None)
        fd = event.get("flo_data") if event.get("flo_data") else None
        return verify_channel_event(
            pubkey, str(event.get("from", "")),
            str(event.get("timestamp", "")),
            str(event.get("text", "")),
            safe_int(event.get("n")), str(event.get("hash", "")),
            event["sig"], fee_sats=fee, commitment_fee_sats=cfee, flo_data=fd)

    if etype == "chain":
        return verify_chain_event(
            pubkey, str(event.get("from", "")),
            str(event.get("timestamp", "")),
            str(event.get("text", "")),
            str(event.get("hash", "")), event["sig"])

    return None


# ============================================================
# FLO amounts and blocks
# ============================================================

def parse_amount(value):
    text = str(value).strip()
    if not text or text.startswith("-"):
        raise ValueError("Invalid FLO amount")
    if "." in text:
        whole, fraction = text.split(".", 1)
    else:
        whole, fraction = text, ""
    if not whole:
        whole = "0"
    if not whole.isdigit() or not fraction.isdigit():
        raise ValueError("Invalid FLO amount")
    if len(fraction) > 8:
        raise ValueError("Invalid FLO amount")
    fraction = fraction.ljust(8, "0")
    return int(whole) * 100000000 + int(fraction)


def format_amount(sats):
    sats = int(sats)
    return str(sats // 100000000) + "." + str(sats % 100000000).rjust(8, "0")


def format_timelock(blocks):
    seconds = int(blocks) * BLOCK_SECONDS
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    parts = []
    if days:
        parts.append(str(days) + "d")
    if hours:
        parts.append(str(hours) + "h")
    if minutes:
        parts.append(str(minutes) + "m")
    if not parts:
        return "under a minute"
    return "~" + " ".join(parts)


# ============================================================
# Chain info (Blockbook)
# ============================================================

def get_latest_height():
    try:
        res = requests.get(BLOCKBOOK_URL + "/", timeout=10).json()
        return res.get("blockbook", {}).get("bestHeight", "Unknown")
    except Exception:
        return "Unknown"


def get_utxos(address):
    try:
        resp = requests.get(BLOCKBOOK_URL + "/utxo/" + address, timeout=10)
        if resp.status_code != 200:
            return None
        utxos = resp.json()
        return utxos if isinstance(utxos, list) else None
    except Exception:
        return None


def get_address_balance_sats(address):
    utxos = get_utxos(address)
    if utxos is None:
        return None
    return sum(int(u["value"]) for u in utxos)


def get_tx(txid):
    try:
        resp = requests.get(BLOCKBOOK_URL + "/tx/" + txid, timeout=10)
        if resp.status_code != 200:
            return None
        return resp.json()
    except Exception:
        return None


def get_address_txs(address):
    try:
        resp = requests.get(
            BLOCKBOOK_URL + "/address/" + address + "?details=txs",
            timeout=15)
        if resp.status_code != 200:
            return None
        return resp.json().get("transactions", [])
    except Exception:
        return None


def broadcast_tx(tx_hex):
    try:
        resp = requests.post(BLOCKBOOK_URL + "/sendtx/", data=tx_hex, timeout=30)
        if resp.status_code == 200:
            try:
                return resp.json()
            except ValueError:
                return {"result": resp.text}
        return {"result": "rejected (" + str(resp.status_code) + "): " + resp.text}
    except Exception as e:
        return {"result": "failed: " + str(e)}


def broadcast_txid(result):
    if not isinstance(result, dict):
        return None
    value = result.get("result", "")
    if (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value)):
        return value
    return None


def txout_value_sats(vout):
    value = vout.get("value")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(round(value * 100000000))
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            try:
                return int(round(float(value) * 100000000))
            except Exception:
                return None
    return None


def vout_script_hex(vout):
    script = vout.get("hex")
    if not script:
        spk = vout.get("scriptPubKey")
        if isinstance(spk, dict):
            script = spk.get("hex")
    return str(script or "")


# ============================================================
# L1 transaction construction
# ============================================================

def le_hex(value, length):
    return int(value).to_bytes(length, "little").hex()


def varint_hex(n):
    n = int(n)
    if n < 0xFD:
        return le_hex(n, 1)
    if n <= 0xFFFF:
        return "fd" + le_hex(n, 2)
    if n <= 0xFFFFFFFF:
        return "fe" + le_hex(n, 4)
    return "ff" + le_hex(n, 8)


def address_to_pkh_hex(address):
    return base58.b58decode(address)[1:21].hex()


def p2pkh_script_hex(address):
    return "76a914" + address_to_pkh_hex(address) + "88ac"


def push_hex(data_hex):
    n = len(data_hex) // 2
    if n < 76:
        return le_hex(n, 1) + data_hex
    if n <= 255:
        return "4c" + le_hex(n, 1) + data_hex
    if n <= 65535:
        return "4d" + le_hex(n, 2) + data_hex
    return "4e" + le_hex(n, 4) + data_hex


def script_num(n):
    n = int(n)
    if n == 0:
        return b"\x00"
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    result = bytearray()
    absn = abs(n)
    while absn:
        result.append(absn & 0xFF)
        absn >>= 8
    if result[-1] & 0x80:
        result.append(0x80 if n < 0 else 0x00)
    elif n < 0:
        result[-1] |= 0x80
    return bytes([len(result)]) + bytes(result)


def read_varint_bytes(raw, i):
    n = raw[i]
    i += 1
    if n < 0xFD:
        return n, i
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(raw[i:i + size], "little"), i + size


def parse_legacy_tx(raw):
    if len(raw) < 10:
        return None
    if raw[4:6] == b"\x00\x01":
        return None
    try:
        i = 4
        n_in, i = read_varint_bytes(raw, i)
        if n_in < 1:
            return None
        for _ in range(n_in):
            i += 32
            i += 4
            slen, i = read_varint_bytes(raw, i)
            i += slen
            i += 4

        n_out, i = read_varint_bytes(raw, i)
        vouts = []
        for _ in range(n_out):
            value = int.from_bytes(raw[i:i + 8], "little")
            i += 8
            slen, i = read_varint_bytes(raw, i)
            vouts.append({"value": value, "script": raw[i:i + slen]})
            i += slen

        i += 4
        dlen, i = read_varint_bytes(raw, i)
        i += dlen

        if i != len(raw):
            return None
        return {"vouts": vouts}
    except Exception:
        return None


def validate_funding_tx(tx_hex, redeem, amount_sats, vout=0):
    try:
        raw = bytes.fromhex(tx_hex)
    except Exception:
        return (False, "not valid hex")
    parsed = parse_legacy_tx(raw)
    if parsed is None:
        return (False, "failed strict parse")
    vouts = parsed["vouts"]
    if vout >= len(vouts):
        return (False, "funding vout missing")
    if vouts[vout]["script"].hex() != p2sh_script_hex(redeem):
        return (False, "output script mismatch")
    if vouts[vout]["value"] != amount_sats:
        return (False, "output value mismatch")
    return (True, None)


def construct_fan_in_tx(private_key, sender_address, dest_address, amount_sats,
                        change_sats, flo_data, selected_utxos, dest_script_hex=None):
    sk = ecdsa.SigningKey.from_string(private_key, curve=CURVE)
    vk = sk.get_verifying_key()
    prefix = b"\x03" if int.from_bytes(vk.to_string()[32:], "big") % 2 else b"\x02"
    pub_key_hex = (prefix + vk.to_string()[:32]).hex()

    dest_script = dest_script_hex or p2pkh_script_hex(dest_address)
    my_script = p2pkh_script_hex(sender_address)

    out1 = le_hex(amount_sats, 8) + varint_hex(len(dest_script) // 2) + dest_script
    if change_sats > 0:
        out2 = le_hex(change_sats, 8) + varint_hex(len(my_script) // 2) + my_script
        outputs_hex = varint_hex(2) + out1 + out2
    else:
        outputs_hex = varint_hex(1) + out1

    locktime = "00000000"
    flo_bytes = flo_data.encode("utf-8")
    flo_data_field = varint_hex(len(flo_bytes)) + flo_bytes.hex()
    version = "02000000"
    sighash_type = "01000000"

    final_inputs_hex = varint_hex(len(selected_utxos))

    for i in range(len(selected_utxos)):
        inputs_for_sig_hex = varint_hex(len(selected_utxos))
        for j, utxo in enumerate(selected_utxos):
            txid_rev = bytes.fromhex(utxo["txid"])[::-1].hex()
            vout_hex = le_hex(utxo["vout"], 4)
            if i == j:
                inputs_for_sig_hex += (txid_rev + vout_hex
                                       + varint_hex(len(my_script) // 2)
                                       + my_script + "ffffffff")
            else:
                inputs_for_sig_hex += txid_rev + vout_hex + "00" + "ffffffff"

        raw_tx_to_hash = (version + inputs_for_sig_hex + outputs_hex
                          + locktime + flo_data_field + sighash_type)
        hash_to_sign = double_sha256(bytes.fromhex(raw_tx_to_hash))
        sig_der = sk.sign_digest(
            hash_to_sign, sigencode=ecdsa.util.sigencode_der_canonize)
        sig_with_hashcode = sig_der + b"\x01"
        script_sig = (varint_hex(len(sig_with_hashcode)) + sig_with_hashcode.hex()
                      + varint_hex(len(pub_key_hex) // 2) + pub_key_hex)

        txid_rev = bytes.fromhex(selected_utxos[i]["txid"])[::-1].hex()
        vout_hex = le_hex(selected_utxos[i]["vout"], 4)
        final_inputs_hex += (txid_rev + vout_hex
                             + varint_hex(len(script_sig) // 2) + script_sig
                             + "ffffffff")

    return version + final_inputs_hex + outputs_hex + locktime + flo_data_field


# ============================================================
# Multisig / P2SH / to-self scripts
# ============================================================

def multisig_redeem(pub_a, pub_b):
    first, second = sorted([bytes(pub_a), bytes(pub_b)])
    return b"\x52\x21" + first + b"\x21" + second + b"\x52\xae"


def p2sh_script_hex(redeem):
    return "a914" + ripemd160(sha256(redeem)).hex() + "87"


def p2sh_address(redeem):
    h160 = ripemd160(sha256(redeem))
    payload = bytes([FLO_MULTISIG_VERSION]) + h160
    return base58.b58encode(payload + double_sha256(payload)[:4]).decode()


def to_self_redeem(punish_pub, delay, owner_pub):
    # The exact shape proven on mainnet by 61ec8911 / 945ef6fa.
    punish_pub = bytes(punish_pub)
    owner_pub = bytes(owner_pub)
    if not valid_compressed_pubkey(punish_pub) \
            or not valid_compressed_pubkey(owner_pub):
        raise ValueError("to_self_redeem requires compressed pubkeys")
    return (b"\x63\x21" + punish_pub + b"\x67"
            + script_num(delay) + b"\xb2\x75"
            + b"\x21" + owner_pub + b"\x68\xac")


def valid_funding_info(funding):
    return (isinstance(funding, dict)
            and isinstance(funding.get("txid"), str)
            and len(funding["txid"]) == 64
            and all(c in "0123456789abcdef" for c in funding["txid"])
            and isinstance(funding.get("vout"), int)
            and not isinstance(funding.get("vout"), bool)
            and funding["vout"] >= 0
            and isinstance(funding.get("amount_sats"), int)
            and not isinstance(funding.get("amount_sats"), bool)
            and funding["amount_sats"] > 0
            and isinstance(funding.get("redeem_script"), str))


# ============================================================
# Output pairs
# ============================================================

def carve_fee(local_sats, remote_sats, fee_sats, funder_addr, local_addr):
    # Qwen 3.7: a fee that cannot be paid raises instead of
    # silently producing a negative balance.
    local_sats, remote_sats, fee_sats = int(local_sats), int(remote_sats), int(fee_sats)

    if funder_addr == local_addr:
        pay = min(local_sats, fee_sats)
        local_sats -= pay
        remote_sats -= (fee_sats - pay)
    else:
        pay = min(remote_sats, fee_sats)
        remote_sats -= pay
        local_sats -= (fee_sats - pay)

    if local_sats < 0 or remote_sats < 0:
        raise ValueError("fee exceeds available balance")

    return local_sats, remote_sats


def plain_pairs(local_addr, local_sats, remote_addr, remote_sats,
                fee_sats, funder_addr):
    local_sats, remote_sats = carve_fee(
        local_sats, remote_sats, fee_sats, funder_addr, local_addr)

    outs = []
    if local_sats > 0:
        outs.append([p2pkh_script_hex(local_addr), local_sats])
    if remote_sats > 0:
        outs.append([p2pkh_script_hex(remote_addr), remote_sats])

    outs.sort(key=lambda o: o[0])
    return outs


def agreed_close_fee_sats(channel):
    # The Close Fee agreed at open: commitment carve,
    # cooperative close, sweep, and punish all use it.
    cfee = channel.get("open_terms", {}).get("commitment_fee_sats")
    if isinstance(cfee, int) and not isinstance(cfee, bool) and cfee > 0:
        return cfee
    return DEFAULT_FEE_SATS


def commitment_pairs(broadcaster_addr, broadcaster_pub, broadcaster_punish,
                     broadcaster_sats, peer_addr, peer_sats,
                     fee_sats, funder_addr, delay):
    b_sats, p_sats = carve_fee(
        broadcaster_sats, peer_sats, fee_sats, funder_addr, broadcaster_addr)

    outs = []
    if b_sats > 0:
        redeem = to_self_redeem(broadcaster_punish, delay, broadcaster_pub)
        outs.append([p2sh_script_hex(redeem), b_sats])
    if p_sats > 0:
        outs.append([p2pkh_script_hex(peer_addr), p_sats])

    outs.sort(key=lambda o: o[0])
    return outs


def outputs_hex(outputs):
    out = varint_hex(len(outputs))
    for script, sats in outputs:
        out += le_hex(sats, 8) + varint_hex(len(script) // 2) + script
    return out


def delayed_output(pairs):
    for index, (script, sats) in enumerate(pairs):
        if script.startswith("a914"):
            return (index, sats)
    return (None, None)


# ============================================================
# Single-input P2SH transaction machinery
# ============================================================

def p2sh_input_sighash(prev_txid, vout, subscript, outputs, seq_hex):
    pre = ("02000000" + "01"
           + bytes.fromhex(prev_txid)[::-1].hex()
           + le_hex(vout, 4)
           + varint_hex(len(subscript)) + subscript.hex()
           + seq_hex
           + outputs_hex(outputs)
           + "00000000" + "00"
           + "01000000")
    return double_sha256(bytes.fromhex(pre))


def single_input_tx(prev_txid, vout, script_sig_hex, outputs, seq_hex):
    return ("02000000" + "01"
            + bytes.fromhex(prev_txid)[::-1].hex()
            + le_hex(vout, 4)
            + varint_hex(len(script_sig_hex) // 2) + script_sig_hex
            + seq_hex
            + outputs_hex(outputs)
            + "00000000" + "00")


def sign_commitment(private_key, sighash):
    sk = ecdsa.SigningKey.from_string(private_key, curve=CURVE)
    der = sk.sign_digest_deterministic(
        sighash, hashfunc=hashlib.sha256,
        sigencode=ecdsa.util.sigencode_der_canonize)
    return (der + b"\x01").hex()


def verify_commitment_sig(public_key, sighash, sig_hex):
    try:
        sig = bytes.fromhex(sig_hex)
        vk = ecdsa.VerifyingKey.from_string(public_key, curve=CURVE)
        return vk.verify_digest(sig[:-1], sighash,
                                sigdecode=ecdsa.util.sigdecode_der)
    except Exception:
        return False


def assemble_multisig_input_tx(prev_txid, vout, redeem, outputs,
                               sig_first_hex, sig_second_hex):
    script_sig = ("00"
                  + push_hex(sig_first_hex)
                  + push_hex(sig_second_hex)
                  + push_hex(redeem.hex()))
    return single_input_tx(prev_txid, vout, script_sig, outputs, "ffffffff")


def complete_multisig_tx(prev_txid, vout, redeem, outputs, sigs, pubkeys):
    if len(sigs) < 2:
        return None
    try:
        key_sig = {pubkeys[addr]: bytes.fromhex(sig) for addr, sig in sigs.items()}
    except Exception:
        return None
    keys = sorted(key_sig)
    return assemble_multisig_input_tx(
        prev_txid, vout, redeem, outputs,
        key_sig[keys[0]].hex(), key_sig[keys[1]].hex())


def verify_chain_funding(tx, redeem_script_hex, amount_sats):
    # Qwen 3.6: does this on-chain transaction actually carry
    # our P2SH funding output (script + amount)? Returns
    # (ok, vout_found).
    expected = p2sh_script_hex(bytes.fromhex(redeem_script_hex))
    for vout in tx.get("vout", []):
        if (vout_script_hex(vout) == expected
                and txout_value_sats(vout) == amount_sats):
            return (True, safe_int(vout.get("n")))
    return (False, None)


# ============================================================
# Channel state + revocation ledger
# ============================================================

def sorted_parties(address_a, sats_a, address_b, sats_b):
    parties = [{"address": str(address_a), "sats": int(sats_a)},
               {"address": str(address_b), "sats": int(sats_b)}]
    parties.sort(key=lambda party: party["address"])
    return parties


def normalize_parties(parties):
    normalized = [{"address": str(party["address"]), "sats": int(party["sats"])}
                  for party in parties]
    normalized.sort(key=lambda party: party["address"])
    return normalized


def channel_message(parties, n, timelock):
    return canonical_bytes({
        "protocol": "OVERFLO-channel",
        "n": int(n),
        "parties": parties,
        "timelock": int(timelock),
    })


def channel_state_hash(message):
    return sha256(CHANNEL_PREFIX + message).hex()


def sign_channel_state(identity, message):
    return sign_bytes(identity.private_key, CHANNEL_PREFIX + message).hex()


def verify_channel_state(public_key, signature_hex, message):
    try:
        signature = bytes.fromhex(signature_hex)
    except Exception:
        return False
    return verify_bytes(public_key, CHANNEL_PREFIX + message, signature)


def get_state(channel, n):
    for st in channel.get("states", []):
        if st.get("n") == n:
            return st
    return None


def put_state(channel, entry):
    ledger = channel.setdefault("states", [])
    for i, st in enumerate(ledger):
        if st.get("n") == entry["n"]:
            ledger[i] = entry
            return
    ledger.append(entry)
    ledger.sort(key=lambda s: s["n"])


def new_state_entry(n, local_sats, remote_sats):
    punish_priv = generate_private_key()
    return {
        "n": int(n),
        "local_sats": int(local_sats),
        "remote_sats": int(remote_sats),
        "my_punish_priv": punish_priv.hex(),
        "my_punish_pub": private_to_public(punish_priv).hex(),
        "peer_punish_pub": None,
        "ccsig_in": None,
        "ccsig_out": None,
        "peer_revoke_secret": None,
        "my_revealed": False,
    }


def handshake_complete(channel):
    n = int(channel.get("n", 0))
    if n < 1:
        return True
    st = get_state(channel, n)
    if not st:
        return False
    if not st.get("ccsig_in") or not st.get("ccsig_out"):
        return False
    if n > 1:
        prev = get_state(channel, n - 1)
        if (not prev or not prev.get("my_revealed")
                or not prev.get("peer_revoke_secret")):
            return False
    return True


# ============================================================
# Commitment construction
# ============================================================

def commitment_params(channel):
    funding = channel.get("funding")
    if not funding:
        return None
    cfee = channel.get("open_terms", {}).get("commitment_fee_sats")
    if not isinstance(cfee, int) or cfee <= 0:
        return None
    funder = channel.get("funder")
    if not funder:
        return None
    return {
        "funding": funding,
        "cfee": cfee,
        "funder": funder,
        "delay": int(channel["timelock"]),
        "redeem": bytes.fromhex(funding["redeem_script"]),
    }


def my_commitment_pairs(identity, peer_address, channel, st):
    p = commitment_params(channel)
    if not p:
        return None
    return commitment_pairs(
        identity.address, identity.public_key,
        bytes.fromhex(st["my_punish_pub"]),
        st["local_sats"], peer_address, st["remote_sats"],
        p["cfee"], p["funder"], p["delay"])


def peer_commitment_pairs(identity, peer_address, peer_public, channel, st):
    p = commitment_params(channel)
    if not p or not st.get("peer_punish_pub"):
        return None
    return commitment_pairs(
        peer_address, peer_public,
        bytes.fromhex(st["peer_punish_pub"]),
        st["remote_sats"], identity.address, st["local_sats"],
        p["cfee"], p["funder"], p["delay"])


def my_commitment_sighash(identity, peer_address, channel, st):
    p = commitment_params(channel)
    pairs = my_commitment_pairs(identity, peer_address, channel, st)
    if not p or pairs is None:
        return None
    return p2sh_input_sighash(
        p["funding"]["txid"], p["funding"]["vout"], p["redeem"],
        pairs, "ffffffff")


def peer_commitment_sighash(identity, peer_address, peer_public, channel, st):
    p = commitment_params(channel)
    pairs = peer_commitment_pairs(identity, peer_address, peer_public,
                                  channel, st)
    if not p or pairs is None:
        return None
    return p2sh_input_sighash(
        p["funding"]["txid"], p["funding"]["vout"], p["redeem"],
        pairs, "ffffffff")


def my_commitment_raw(identity, peer_address, peer_public, channel, st):
    p = commitment_params(channel)
    pairs = my_commitment_pairs(identity, peer_address, channel, st)
    if not p or pairs is None or not st.get("ccsig_in"):
        return None
    my_sig = sign_commitment(identity.private_key,
                             p2sh_input_sighash(
                                 p["funding"]["txid"], p["funding"]["vout"],
                                 p["redeem"], pairs, "ffffffff"))
    return complete_multisig_tx(
        p["funding"]["txid"], p["funding"]["vout"], p["redeem"], pairs,
        {identity.address: my_sig, peer_address: st["ccsig_in"]},
        {identity.address: identity.public_key, peer_address: peer_public})


# ============================================================
# Sweep / punish
# ============================================================

def build_sweep_tx(identity, channel, st, commit_txid, commit_pairs):
    p = commitment_params(channel)
    vout, amount = delayed_output(commit_pairs)
    if vout is None:
        return None
    fee = p["cfee"]
    if amount - fee < DUST_SATS:
        return None
    redeem = to_self_redeem(bytes.fromhex(st["my_punish_pub"]),
                            p["delay"], identity.public_key)
    outs = [[p2pkh_script_hex(identity.address), amount - fee]]
    seq_hex = le_hex(p["delay"], 4)
    sighash = p2sh_input_sighash(commit_txid, vout, redeem, outs, seq_hex)
    sig = sign_commitment(identity.private_key, sighash)
    script_sig = push_hex(sig) + "00" + push_hex(redeem.hex())
    return single_input_tx(commit_txid, vout, script_sig, outs, seq_hex)


def build_punish_tx(identity, peer_public, channel, st, breach_txid, breach_pairs):
    p = commitment_params(channel)
    vout, amount = delayed_output(breach_pairs)
    if vout is None:
        return None
    if not st.get("peer_revoke_secret") or not st.get("peer_punish_pub"):
        return None
    fee = p["cfee"]
    if amount - fee < DUST_SATS:
        return None
    redeem = to_self_redeem(bytes.fromhex(st["peer_punish_pub"]),
                            p["delay"], peer_public)
    outs = [[p2pkh_script_hex(identity.address), amount - fee]]
    sighash = p2sh_input_sighash(breach_txid, vout, redeem, outs, "ffffffff")
    sig = sign_commitment(bytes.fromhex(st["peer_revoke_secret"]), sighash)
    script_sig = push_hex(sig) + "51" + push_hex(redeem.hex())
    return single_input_tx(breach_txid, vout, script_sig, outs, "ffffffff")


# ============================================================
# Breach watch
# ============================================================

def find_funding_spender(channel):
    funding = channel.get("funding")
    if not funding:
        return ("unspent", None)
    redeem = bytes.fromhex(funding["redeem_script"])
    addr = p2sh_address(redeem)
    utxos = get_utxos(addr)
    if utxos is None:
        return ("unknown", None)
    for u in utxos:
        if (str(u.get("txid")) == funding["txid"]
                and safe_int(u.get("vout")) == funding["vout"]):
            return ("unspent", None)
    txs = get_address_txs(addr)
    if not txs:
        return ("spent_unknown", None)
    for tx in txs:
        for vin in tx.get("vin", []):
            if (str(vin.get("txid")) == funding["txid"]
                    and safe_int(vin.get("vout")) == funding["vout"]):
                return ("spent", tx)
    return ("spent_unknown", None)


def check_onchain_state(identity, peer, history_session):
    channel = history_session["channel"]
    state, spender = find_funding_spender(channel)

    if state == "unspent":
        return "funding unspent"
    if state == "unknown" or state == "spent_unknown":
        return "[!] funding spent but spender could not be identified - check manually"
    if state != "spent":
        return "funding " + state

    txid = str(spender.get("txid", ""))

    if channel.get("close_txid") == txid:
        return "closed (cooperative)"
    if channel.get("force_close_txid") == txid:
        return "force-closed (ours)"

    n = int(channel.get("n", 0))
    vouts = spender.get("vout", [])

    for st in channel.get("states", []):
        try:
            pairs = peer_commitment_pairs(
                identity, peer["address"],
                bytes.fromhex(peer["public_key"]), channel, st)
        except ValueError:
            continue
        if pairs is None:
            continue

        for vout in vouts:
            script = vout_script_hex(vout)
            value = txout_value_sats(vout)
            for pscript, pvalue in pairs:
                if script == pscript and value == pvalue:
                    if st.get("peer_revoke_secret"):
                        confirmations = safe_int(spender.get("confirmations"))
                        remaining = int(channel["timelock"]) - confirmations
                        return ("BREACH:" + str(st["n"]) + ":" + txid
                                + ":" + str(max(0, remaining)))
                    if st["n"] == n:
                        return "peer force-closed (current state " + str(n) + ")"
                    return ("[!] peer broadcast old UNREVOKED state "
                            + str(st["n"]) + " (" + txid[:16]
                            + "…) - residual-window case, see design doc 8.1")

    return "[!] funding spent by unrecognized transaction " + txid[:16] + "…"


# ============================================================
# Sync operations (reestablish)
# ============================================================

def build_sync_operation(identity, peer_address, history_session):
    with session_lock:
        channel = history_session["channel"]
        n = int(channel["n"])

        operation = {
            "op": "sync",
            "n": n,
            "parties": sorted_parties(identity.address, channel["local_sats"],
                                      peer_address, channel["remote_sats"]),
            "timelock": int(channel["timelock"]),
            "final": channel["status"] in ("settled", "force_closed"),
            "sigs": dict(channel["sigs"]),
            "open_terms": channel.get("open_terms"),
            "funder": channel.get("funder"),
            "funding": channel.get("funding"),
        }

        st = get_state(channel, n)
        if st:
            operation["punish_pub"] = st.get("my_punish_pub")
            if st.get("ccsig_out"):
                operation["ccsig"] = st["ccsig_out"]

        # Ledger-backed retransmission under the completion gate.
        revealed = {}
        for entry in channel.get("states", []):
            if entry["n"] >= n:
                continue
            nxt = get_state(channel, entry["n"] + 1)
            if not nxt or not nxt.get("ccsig_in"):
                continue
            revealed[str(entry["n"])] = entry.get("my_punish_priv")
            if not entry.get("my_revealed"):
                entry["my_revealed"] = True
        if revealed:
            operation["revealed"] = revealed

        return operation


def apply_sync_operation(identity, peer_address, peer_public, history_session,
                         session_path, envelope):
    # Adoption enforces the SAME validation as a live propose
    # (Qwen 3.3): timelock bounds, funding only at n=1 with
    # funder-balance/amount agreement, valid open terms, and
    # the post-carve dust rule. Sync reconciles facts that
    # already exist; it never manufactures a weaker transition.

    n = safe_int(envelope.get("n"))
    timelock = safe_int(envelope.get("timelock"), DEFAULT_TIMELOCK)
    sigs = envelope.get("sigs", {})
    peer_punish_pub = envelope.get("punish_pub")
    peer_ccsig = envelope.get("ccsig")
    revealed = envelope.get("revealed", {})
    my_address = identity.address

    if not isinstance(sigs, dict) or not isinstance(revealed, dict):
        return ("ignore", None)

    try:
        parties = normalize_parties(envelope.get("parties", []))
    except Exception:
        return ("ignore", None)
    if len(parties) != 2:
        return ("ignore", None)

    sats = {}
    for party in parties:
        sats[party["address"]] = party["sats"]

    message = channel_message(parties, n, timelock)
    changed = False

    def merge_revealed(channel):
        nonlocal changed
        current_n = int(channel["n"])
        for key, secret in revealed.items():
            rn = safe_int(key)
            if rn >= current_n:
                continue
            rst = get_state(channel, rn)
            if not rst or rst.get("peer_revoke_secret"):
                continue
            if not isinstance(secret, str):
                continue
            try:
                secret_bytes = bytes.fromhex(secret)
                derived = private_to_public(secret_bytes).hex()
            except Exception:
                continue
            if rst.get("peer_punish_pub") and derived == rst["peer_punish_pub"]:
                rst["peer_revoke_secret"] = secret
                changed = True

    with session_lock:
        channel = history_session["channel"]

        if n < int(channel["n"]):
            return ("ignore", None)

        if n == int(channel["n"]):
            mine = channel_message(
                sorted_parties(my_address, channel["local_sats"],
                               peer_address, channel["remote_sats"]),
                n, channel["timelock"])
            if mine != message:
                return ("mismatch", str(n))

            peer_funding = envelope.get("funding")
            if bool(peer_funding) != bool(channel.get("funding")):
                return ("mismatch", str(n))

            st = get_state(channel, n)
            if st:
                if (peer_punish_pub and not st.get("peer_punish_pub")
                        and isinstance(peer_punish_pub, str)):
                    try:
                        if validate_pubkey_point(bytes.fromhex(peer_punish_pub)):
                            st["peer_punish_pub"] = peer_punish_pub
                            changed = True
                    except Exception:
                        pass
                if peer_ccsig and not st.get("ccsig_in"):
                    sh = my_commitment_sighash(identity, peer_address,
                                               channel, st)
                    if sh and verify_commitment_sig(peer_public, sh, peer_ccsig):
                        st["ccsig_in"] = peer_ccsig
                        changed = True
            merge_revealed(channel)
            if changed:
                save_session(session_path, history_session)
                return ("merged", str(n))
            return ("equal", None)

        if n != int(channel["n"]) + 1:
            return ("ignore", None)

        # ---- adoption: full propose-equivalent validation ----

        if channel.get("status") == "funding_invalid":
            return ("ignore", None)

        if not (MIN_TIMELOCK <= timelock <= MAX_TIMELOCK):
            return ("ignore", None)

        pubkeys = {my_address: identity.public_key, peer_address: peer_public}
        if set(sats) != {my_address, peer_address}:
            return ("ignore", None)
        if set(sigs) != {my_address, peer_address}:
            return ("ignore", None)
        for address, signature in sigs.items():
            if not isinstance(signature, str):
                return ("invalid", None)
            if not verify_channel_state(pubkeys[address], signature, message):
                return ("invalid", None)

        peer_funding = envelope.get("funding")
        peer_funder = envelope.get("funder")
        peer_terms = envelope.get("open_terms")
        peer_cfee = None

        if peer_funding is not None:
            # Funding may only ride a state-1 adoption (the open).
            if n != 1:
                return ("ignore", None)
            if not valid_funding_info(peer_funding):
                return ("ignore", None)
            if peer_funding["redeem_script"] != multisig_redeem(
                    identity.public_key, peer_public).hex():
                return ("invalid", None)
            if peer_funder not in (my_address, peer_address):
                return ("ignore", None)
            # Funding amount must equal the funder's balance, and
            # the non-funder must hold zero at open.
            if peer_funding["amount_sats"] != sats[peer_funder]:
                return ("invalid", None)
            other = (peer_address if peer_funder == my_address
                     else my_address)
            if sats[other] != 0:
                return ("invalid", None)
            # Open terms are required and must be valid.
            if not isinstance(peer_terms, dict):
                return ("ignore", None)
            peer_cfee = peer_terms.get("commitment_fee_sats")
            if (not isinstance(peer_cfee, int) or isinstance(peer_cfee, bool)
                    or peer_cfee <= 0):
                return ("ignore", None)
            if peer_funding["amount_sats"] < peer_cfee + DUST_SATS:
                return ("ignore", None)
        else:
            if n == 1:
                return ("ignore", None)   # state 1 must be the funded open
            # Past the open, local funding/terms are required -
            # sync never rewrites them (data loss = stop).
            if not channel.get("funding") or not channel.get("open_terms"):
                return ("ignore", None)

        # Post-carve dust: identical rule to handle_propose.
        cfee = (peer_cfee if n == 1
                else channel["open_terms"].get("commitment_fee_sats"))
        funder_addr = (peer_funder if n == 1 else channel.get("funder"))
        try:
            post_local, post_remote = carve_fee(
                sats[my_address], sats[peer_address], cfee,
                funder_addr, my_address)
        except ValueError:
            return ("ignore", None)
        for value in (post_local, post_remote):
            if 0 < value < DUST_SATS:
                return ("ignore", None)

        # ---- apply ----

        channel["n"] = n
        channel["local_sats"] = sats[my_address]
        channel["remote_sats"] = sats[peer_address]
        channel["timelock"] = timelock
        channel["sigs"] = dict(sigs)
        if channel["opened_at"] is None:
            channel["opened_at"] = current_timestamp()

        if peer_funding is not None:
            channel["funding"] = {
                "txid": peer_funding["txid"],
                "vout": peer_funding["vout"],
                "amount_sats": peer_funding["amount_sats"],
                "redeem_script": peer_funding["redeem_script"],
                "confirmed_at": None,
                "broadcast": True,
            }
            channel["funder"] = peer_funder
            channel["open_terms"] = {
                "funding_fee_sats": peer_terms.get("funding_fee_sats"),
                "commitment_fee_sats": peer_cfee,
                "flo_data": str(peer_terms.get("flo_data") or ""),
            }

        # Reuse the persisted ledger entry if it exists (its
        # punish key is what the peer countersigned).
        st = get_state(channel, n)
        if not st:
            st = new_state_entry(n, sats[my_address], sats[peer_address])
            put_state(channel, st)
        if (peer_punish_pub and not st.get("peer_punish_pub")
                and isinstance(peer_punish_pub, str)):
            try:
                if validate_pubkey_point(bytes.fromhex(peer_punish_pub)):
                    st["peer_punish_pub"] = peer_punish_pub
            except Exception:
                pass
        if peer_ccsig and not st.get("ccsig_in"):
            sh = my_commitment_sighash(identity, peer_address, channel, st)
            if sh and verify_commitment_sig(peer_public, sh, peer_ccsig):
                st["ccsig_in"] = peer_ccsig
        psh = peer_commitment_sighash(identity, peer_address, peer_public,
                                      channel, st)
        if psh and st.get("peer_punish_pub"):
            st["ccsig_out"] = sign_commitment(identity.private_key, psh)

        merge_revealed(channel)
        save_session(session_path, history_session)

    return ("adopted", str(n))


def build_verify_operation(identity, peer_address, history_session):
    with session_lock:
        events = history_session.get("events", [])
        channel = history_session["channel"]
        state_hash = channel_state_hash(channel_message(
            sorted_parties(identity.address, channel["local_sats"],
                           peer_address, channel["remote_sats"]),
            int(channel["n"]), int(channel["timelock"])))
        return {
            "op": "verify",
            "count": len(events),
            "digest": history_digest(events),
            "state_n": int(channel["n"]),
            "state_hash": state_hash,
        }


def compare_verify_operation(identity, peer_address, history_session, envelope):
    peer_count = safe_int(envelope.get("count"))
    peer_digest = str(envelope.get("digest", ""))
    peer_state_n = safe_int(envelope.get("state_n"))
    peer_state_hash = str(envelope.get("state_hash", ""))

    with session_lock:
        events = history_session.get("events", [])
        my_count = len(events)
        my_digest = history_digest(events)
        channel = history_session["channel"]
        my_state_n = int(channel["n"])
        my_state_hash = channel_state_hash(channel_message(
            sorted_parties(identity.address, channel["local_sats"],
                           peer_address, channel["remote_sats"]),
            my_state_n, int(channel["timelock"])))

    return {
        "matched": my_digest == peer_digest,
        "my_count": my_count,
        "peer_count": peer_count,
        "my_state_n": my_state_n,
        "peer_state_n": peer_state_n,
        "state_n_equal": my_state_n == peer_state_n,
        "state_hash_equal": my_state_hash == peer_state_hash,
    }


# ============================================================
# Packet transport
# ============================================================

def send_packet(sock, packet):
    data = json.dumps(packet, separators=(",", ":")).encode()
    if len(data) > MAX_PACKET:
        raise Exception("Message too large")
    sock.sendall(len(data).to_bytes(4, "big") + data)


def receive_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def receive_packet(sock):
    header = receive_exact(sock, 4)
    if not header:
        return None
    length = int.from_bytes(header, "big")
    if not (0 < length <= MAX_PACKET):
        raise Exception("Protocol violation: packet length " + str(length))
    data = receive_exact(sock, length)
    if not data:
        return None
    try:
        return json.loads(data.decode())
    except Exception:
        raise Exception("Protocol violation: packet is not JSON")


# ============================================================
# Ephemeral ECDH
# ============================================================

def generate_ephemeral_key():
    return generate_private_key()


def ephemeral_public(private_key):
    return private_to_public(private_key)


def ecdh_shared_secret(private_key, peer_public_key):
    try:
        if len(peer_public_key) != 33:
            raise ValueError("Invalid compressed public key length")
        prefix = peer_public_key[0]
        if prefix not in (2, 3):
            raise ValueError("Invalid compressed public key prefix")

        x = int.from_bytes(peer_public_key[1:], "big")
        if x >= CURVE.curve.p():
            raise ValueError("Invalid public key")

        p = CURVE.curve.p()
        a = CURVE.curve.a()
        b = CURVE.curve.b()

        alpha = (pow(x, 3, p) + a * x + b) % p
        beta = pow(alpha, (p + 1) // 4, p)
        if (beta * beta) % p != alpha:
            raise ValueError("Point is not on the curve")
        if beta % 2 != prefix % 2:
            beta = p - beta

        point = ecdsa.ellipticcurve.Point(CURVE.curve, x, beta, CURVE.order)
        private_value = int.from_bytes(private_key, "big")
        shared_point = private_value * point

        if shared_point == ecdsa.ellipticcurve.INFINITY:
            raise ValueError("Invalid ECDH shared point")

        return shared_point.x().to_bytes(32, "big")
    except Exception as e:
        raise Exception("ECDH failed: " + str(e))


# ============================================================
# HKDF-SHA256
# ============================================================

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    output = b""
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]),
                            hashlib.sha256).digest()
        output += previous
        counter += 1
    return output[:length]


def derive_session_keys(shared_secret, transcript_hash):
    prk = hkdf_extract(transcript_hash, shared_secret)
    connector_to_listener = hkdf_expand(prk, KDF_PREFIX + b"connector-to-listener", 32)
    listener_to_connector = hkdf_expand(prk, KDF_PREFIX + b"listener-to-connector", 32)
    return connector_to_listener, listener_to_connector


# ============================================================
# Authentication transcript
# ============================================================

def build_auth_transcript(connector_identity, listener_identity,
                          connector_ephemeral, listener_ephemeral,
                          connector_challenge, listener_challenge):
    transcript = {
        "protocol": PROTOCOL,
        "connector": {
            "address": connector_identity["address"],
            "public_key": connector_identity["public_key"],
            "ephemeral": connector_ephemeral.hex(),
        },
        "listener": {
            "address": listener_identity["address"],
            "public_key": listener_identity["public_key"],
            "ephemeral": listener_ephemeral.hex(),
        },
        "connector_challenge": connector_challenge.hex(),
        "listener_challenge": listener_challenge.hex(),
        "connector_role": ROLE_CONNECT.decode(),
        "listener_role": ROLE_LISTEN.decode(),
    }
    return AUTH_PREFIX + canonical_bytes(transcript)


# ============================================================
# Session authentication
# ============================================================

def establish_session(sock, identity, connector, expected_address=None):
    ephemeral_private = generate_ephemeral_key()
    ephemeral_public_key = ephemeral_public(ephemeral_private)
    local_challenge = os.urandom(32)
    local_identity = identity.public_identity()

    if connector:
        # CONNECTOR

        send_packet(sock, {
            "type": "hello",
            "identity": local_identity,
            "ephemeral": ephemeral_public_key.hex(),
            "challenge": local_challenge.hex(),
        })

        packet = receive_packet(sock)
        if not packet or packet.get("type") != "hello":
            raise Exception("Expected listener HELLO")

        remote_identity = packet["identity"]
        if remote_identity.get("protocol") != PROTOCOL:
            raise Exception("Protocol mismatch: peer speaks '"
                            + str(remote_identity.get("protocol"))
                            + "', we speak '" + PROTOCOL)

        remote_address = remote_identity["address"]
        remote_public_key = bytes.fromhex(remote_identity["public_key"])
        remote_ephemeral = bytes.fromhex(packet["ephemeral"])
        remote_challenge = bytes.fromhex(packet["challenge"])

        if public_to_flo_address(remote_public_key) != remote_address:
            raise Exception("Public key does not match claimed FLO address")

        if expected_address is not None and remote_address != expected_address:
            raise Exception(
                "WRONG NODE\n"
                "    Connected to : " + remote_address + "\n"
                "    You expected : " + expected_address + "\n"
                "    Wrong IP, typo in Receiver, or man-in-the-middle")

        transcript = build_auth_transcript(
            local_identity, remote_identity, ephemeral_public_key,
            remote_ephemeral, local_challenge, remote_challenge)

        signature = sign_bytes(identity.private_key, transcript)
        send_packet(sock, {"type": "auth", "signature": signature.hex()})

        result = receive_packet(sock)
        if not result or result.get("type") != "auth":
            raise Exception("Expected listener authentication")
        if result.get("success") is False:
            raise Exception(result.get("reason", "Listener rejected authentication"))

        listener_signature = bytes.fromhex(result["signature"])
        if not verify_bytes(remote_public_key, transcript, listener_signature):
            raise Exception("Listener failed cryptographic authentication")

        shared_secret = ecdh_shared_secret(ephemeral_private, remote_ephemeral)
        transcript_hash = sha256(transcript)
        c2l, l2c = derive_session_keys(shared_secret, transcript_hash)

        return remote_identity, {
            "send_key": c2l,
            "receive_key": l2c,
            "send_counter": 0,
            "receive_counter": 0,
            "transcript_hash": transcript_hash,
        }

    # LISTENER

    packet = receive_packet(sock)
    if not packet or packet.get("type") != "hello":
        raise Exception("Expected connector HELLO")

    remote_identity = packet["identity"]
    if remote_identity.get("protocol") != PROTOCOL:
        raise Exception("Protocol mismatch: peer speaks '"
                        + str(remote_identity.get("protocol"))
                        + "', we speak '" + PROTOCOL)

    remote_address = remote_identity["address"]
    remote_public_key = bytes.fromhex(remote_identity["public_key"])
    remote_ephemeral = bytes.fromhex(packet["ephemeral"])
    remote_challenge = bytes.fromhex(packet["challenge"])

    if public_to_flo_address(remote_public_key) != remote_address:
        send_packet(sock, {
            "type": "auth",
            "success": False,
            "reason": "key does not match claimed address",
        })
        raise Exception("Public key does not match claimed FLO address")

    send_packet(sock, {
        "type": "hello",
        "identity": local_identity,
        "ephemeral": ephemeral_public_key.hex(),
        "challenge": local_challenge.hex(),
    })

    transcript = build_auth_transcript(
        remote_identity, local_identity, remote_ephemeral,
        ephemeral_public_key, remote_challenge, local_challenge)

    auth_packet = receive_packet(sock)
    if not auth_packet or auth_packet.get("type") != "auth":
        raise Exception("Expected connector authentication")

    connector_signature = bytes.fromhex(auth_packet["signature"])
    if not verify_bytes(remote_public_key, transcript, connector_signature):
        send_packet(sock, {
            "type": "auth",
            "success": False,
            "reason": "invalid signature",
        })
        raise Exception("Remote node failed cryptographic authentication")

    listener_signature = sign_bytes(identity.private_key, transcript)
    send_packet(sock, {
        "type": "auth",
        "success": True,
        "signature": listener_signature.hex(),
    })

    shared_secret = ecdh_shared_secret(ephemeral_private, remote_ephemeral)
    transcript_hash = sha256(transcript)
    c2l, l2c = derive_session_keys(shared_secret, transcript_hash)

    return remote_identity, {
        "send_key": l2c,
        "receive_key": c2l,
        "send_counter": 0,
        "receive_counter": 0,
        "transcript_hash": transcript_hash,
    }


# ============================================================
# Encrypted payloads
# ============================================================

def encrypt_payload(crypto_session, identity, payload, timestamp=None):
    crypto_session["send_counter"] += 1
    counter = crypto_session["send_counter"]
    message_time = timestamp or current_timestamp()

    envelope = {"from": identity.address, "counter": counter, "timestamp": message_time}
    envelope.update(payload)

    plaintext = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    nonce = os.urandom(12)
    aad = (AAD_PREFIX + crypto_session["transcript_hash"]
           + counter.to_bytes(8, "big"))

    cipher = ChaCha20Poly1305(crypto_session["send_key"])
    ciphertext = cipher.encrypt(nonce, plaintext, aad)

    return {
        "type": "encrypted",
        "counter": counter,
        "nonce": nonce.hex(),
        "data": ciphertext.hex(),
    }, message_time


def decrypt_message(crypto_session, packet, peer):
    if packet.get("type") != "encrypted":
        raise ValueError("Unexpected packet type")

    counter = int(packet["counter"])
    if counter <= crypto_session["receive_counter"]:
        raise ValueError("Replayed message")

    nonce = bytes.fromhex(packet["nonce"])
    ciphertext = bytes.fromhex(packet["data"])
    if len(nonce) != 12:
        raise ValueError("Invalid encryption nonce")

    aad = (AAD_PREFIX + crypto_session["transcript_hash"]
           + counter.to_bytes(8, "big"))

    cipher = ChaCha20Poly1305(crypto_session["receive_key"])
    plaintext = cipher.decrypt(nonce, ciphertext, aad)
    envelope = json.loads(plaintext.decode())

    if envelope.get("from") != peer["address"]:
        raise ValueError("Sender does not match authenticated peer")
    if int(envelope.get("counter")) != counter:
        raise ValueError("Counter mismatch")

    kind = envelope.get("kind", "chat")

    if kind == "chat":
        if not isinstance(envelope.get("body"), str):
            raise ValueError("Invalid message body")
        sig = envelope.get("sig")
        if sig is not None and not isinstance(sig, str):
            raise ValueError("Invalid event signature")

    elif kind == "chain":
        if not isinstance(envelope.get("text"), str):
            raise ValueError("Invalid chain event text")
        if not isinstance(envelope.get("txid"), str):
            raise ValueError("Invalid chain txid")
        sig = envelope.get("sig")
        if sig is not None and not isinstance(sig, str):
            raise ValueError("Invalid event signature")

    elif kind == "channel":
        if not isinstance(envelope.get("op"), str):
            raise ValueError("Invalid channel operation")

    else:
        raise ValueError("Unknown payload kind")

    crypto_session["receive_counter"] = counter
    return envelope


# ============================================================
# Preflight (reestablish)
# ============================================================

def preflight_exchange(sock, identity, peer, crypto_session,
                       history_session, session_path):
    peer_public = bytes.fromhex(peer["public_key"])

    def send_fields(fields, timestamp=None):
        payload = {"kind": "channel"}
        payload.update(fields)
        packet, _ = encrypt_payload(crypto_session, identity, payload,
                                    timestamp=timestamp)
        send_packet(sock, packet)

    send_fields(build_sync_operation(identity, peer["address"], history_session))
    send_fields(build_verify_operation(identity, peer["address"], history_session))

    lines = []
    got_sync = False
    got_verify = False

    sock.settimeout(60)
    try:
        while not (got_sync and got_verify):
            packet = receive_packet(sock)
            if not packet:
                lines.append("[!] Peer disconnected during verification")
                break

            try:
                envelope = decrypt_message(crypto_session, packet, peer)
            except Exception as e:
                lines.append("[!] Verification packet rejected: " + str(e))
                continue

            if envelope.get("kind") != "channel":
                continue

            op = envelope.get("op")

            if op == "sync" and not got_sync:
                got_sync = True
                status, detail = apply_sync_operation(
                    identity, peer["address"], peer_public,
                    history_session, session_path, envelope)

                if status == "adopted":
                    lines.append("(channel synced to state " + detail + ")")
                elif status == "merged":
                    lines.append("(state " + detail + " completed from ledger)")
                elif status == "mismatch":
                    lines.append("[!] Channel state mismatch with peer at n="
                                 + detail)
                elif status == "invalid":
                    lines.append("[!] Peer channel state failed verification")

                if status in ("adopted", "merged"):
                    send_fields(build_sync_operation(
                        identity, peer["address"], history_session))

            elif op == "verify" and not got_verify:
                got_verify = True
                result = compare_verify_operation(
                    identity, peer["address"], history_session, envelope)

                if result["matched"]:
                    lines.append("Verified")
                else:
                    lines.append("[!] History differs with peer (you: "
                                 + str(result["my_count"]) + ", peer: "
                                 + str(result["peer_count"]) + ")")
                    if not result["state_n_equal"]:
                        lines.append("    Channel n differs (you: "
                                     + str(result["my_state_n"]) + ", peer: "
                                     + str(result["peer_state_n"]) + ")")
                    lines.append("    Run $verify then $adopt after connecting")
    finally:
        try:
            sock.settimeout(None)
        except Exception:
            pass

    with session_lock:
        channel = history_session["channel"]

    if int(channel.get("n", 0)) >= 1 and not handshake_complete(channel):
        lines.append("[!] Channel DEGRADED - state " + str(channel["n"])
                     + " incomplete. No new channel commands until it heals")
        lines.append("    (Reconnect with the peer to complete it.)")

    if channel.get("funding") and int(channel.get("n", 0)) >= 1 \
            and channel.get("status") != "funding_invalid":
        report = check_onchain_state(identity, peer, history_session)
        if report and report != "funding unspent":
            if report.startswith("BREACH:"):
                parts = report.split(":")
                lines.append("[!!] BREACH DETECTED - peer broadcast revoked "
                             "state " + parts[1])
                if safe_int(parts[3]) > 0:
                    lines.append("    " + parts[3] + " blocks remain to punish")
                else:
                    lines.append("    Punish window may be closing - ACT NOW")
                lines.append("    Run $punish immediately")
            else:
                lines.append("(chain: " + report + ")")

        # Funding-broadcast recovery (funder crashed after the
        # peer countersigned but before broadcasting).
        funding = channel.get("funding")
        if (channel.get("funder") == identity.address and funding
                and not funding.get("broadcast")
                and channel.get("funding_tx_hex")
                and handshake_complete(channel)):

            raw = channel["funding_tx_hex"]
            result = broadcast_tx(raw)
            txid = broadcast_txid(result)

            if txid is not None:
                computed = flo_txid(raw)
                if txid != computed:
                    # Qwen 3.6: verify before adopting.
                    chain_tx = get_tx(txid)
                    ok2, found_vout = (False, None)
                    if chain_tx is not None:
                        ok2, found_vout = verify_chain_funding(
                            chain_tx, funding["redeem_script"],
                            funding["amount_sats"])
                    if ok2 and found_vout == funding["vout"]:
                        with session_lock:
                            f2 = history_session["channel"].get("funding")
                            if f2:
                                f2["txid"] = txid
                                f2["broadcast"] = True
                            save_session(session_path, history_session)
                        lines.append("[!] TXID MISMATCH on recovered funding - "
                                     "verified and adopted: " + txid)
                    else:
                        with session_lock:
                            history_session["channel"]["status"] = "funding_invalid"
                            save_session(session_path, history_session)
                        lines.append("[!!] TXID MISMATCH on recovered funding "
                                     "and verification FAILED - channel marked "
                                     "funding_invalid. Do not transact")
                else:
                    with session_lock:
                        history_session["channel"]["funding"]["broadcast"] = True
                        save_session(session_path, history_session)
                lines.append("(recovered funding broadcast: " + txid + ")")
            elif ("already" in str(result).lower()
                    or "mempool" in str(result).lower()):
                with session_lock:
                    history_session["channel"]["funding"]["broadcast"] = True
                    save_session(session_path, history_session)
                lines.append("(funding already known to network)")

    for line in lines:
        print(line)
    print("-" * 60)


# ============================================================
# Terminal
# ============================================================

def read_message():
    if not sys.stdin.isatty():
        return input()

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)

    try:
        tty.setraw(fd)
        buffer = []

        while True:
            char = sys.stdin.read(1)

            if char in ("\r", "\n"):
                sys.stdout.write("\r\033[2K")
                sys.stdout.flush()
                return "".join(buffer)

            if char in ("\x7f", "\b"):
                if buffer:
                    buffer.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue

            if char == "\x03":
                raise KeyboardInterrupt
            if char == "\x04":
                raise EOFError

            buffer.append(char)
            sys.stdout.write(char)
            sys.stdout.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


# ============================================================
# Embedded explorer ($explore)
# ============================================================

def wrap_indent(text, indent="  ", width=58):
    # Indent the first line and every wrapped continuation.
    # 58 = 60-column terminal minus the 2-space indent.
    words = []
    for i in range(0, len(text), width):
        words.append(text[i:i + width])
    return ("\r\n" + indent).join(words)


def explorer_header_line(line):
    # Height/time and hash lines for a BLOCK header: two-space
    # indent, hash truncated to fit a 60-column screen on one
    # line (block hashes carry no copy-paste value).
    print("  " + line)


def explorer_txid_line(txid):
    # Txid lines keep the full value (copy-paste for $tx) with
    # wrapped continuations aligned to the same indent.
    print(wrap_indent("  " + txid))


def explorer_aligned(label, items):
    if not items:
        return
    print("  " + (label + ":").ljust(9) + items[0])
    for item in items[1:]:
        print("           " + item)


def explorer_flodata(tx):
    return (tx.get("floData")
            or tx.get("coinSpecificData", {}).get("floData") or "")


def explorer_time(timestamp):
    if not timestamp:
        return "Unconfirmed"
    return datetime.fromtimestamp(timestamp).strftime("%I:%M:%S %p %m/%d/%y")


def explorer_render_tx(tx):
    val_in = safe_int(tx.get("valueIn")) / 100000000
    val_out = safe_int(tx.get("value")) / 100000000
    fees = safe_int(tx.get("fees")) / 100000000

    from_addresses = []
    for vin in tx.get("vin", []):
        if vin.get("coinbase"):
            if "Coinbase" not in from_addresses:
                from_addresses.append("Coinbase")
        else:
            for addr in vin.get("addresses", []):
                if addr not in from_addresses:
                    from_addresses.append(addr)
    if not from_addresses:
        from_addresses = ["Unknown"]

    to_addresses = []
    change_addresses = []
    amount_transferred = 0.0
    is_self_tx = True

    for vout in tx.get("vout", []):
        # Qwen 4.1 fix (Z.ai bug): plain per-output value.
        val = safe_int(vout.get("value")) / 100000000
        addrs = vout.get("addresses", [])
        is_change = any(addr in from_addresses for addr in addrs)
        if is_change:
            for addr in addrs:
                if addr not in change_addresses:
                    change_addresses.append(addr)
        else:
            amount_transferred += val
            is_self_tx = False
            for addr in addrs:
                if addr not in to_addresses:
                    to_addresses.append(addr)

    if is_self_tx and tx.get("vout"):
        amount_transferred = safe_int(tx.get("vout")[0].get("value")) / 100000000
        to_addresses = [from_addresses[0]]
        change_addresses = [from_addresses[0]]
    if not to_addresses:
        to_addresses = ["Unknown"]

    tx_time = tx.get("blockTime", tx.get("time"))
    bh = str(tx.get("blockHeight") or "Unconfirmed")

    explorer_header_line(bh + " | " + explorer_time(tx_time))
    explorer_txid_line(str(tx.get("txid")))
    print("·" * 60)
    print("  Amount:  {:.8f} FLO".format(amount_transferred))
    explorer_aligned("From", from_addresses)
    explorer_aligned("To", to_addresses)
    explorer_aligned("Change", change_addresses)
    print("  In:      {:.8f} FLO".format(val_in))
    print("  Out:     {:.8f} FLO".format(val_out))
    print("  Fees:    {:.8f} FLO".format(fees))
    print()
    print("  " + str(safe_int(tx.get("confirmations"))) + " Confirmations")
    print("  " + format_ago(tx_time))
    size = safe_int(tx.get("size"))
    if size > 0:
        print("  " + str(size) + " Bytes  ({:.2f} s/B)".format(
            fees * 100000000 / size))
    flo = explorer_flodata(tx)
    if flo:
        print()
        print("  " + flo)


def explorer_tx(txid):
    tx = get_tx(txid)
    if tx is None or tx.get("error"):
        return False
    explorer_render_tx(tx)
    return True


def explorer_block(query):
    try:
        resp = requests.get(
            BLOCKBOOK_URL + "/block/" + str(query) + "?details=txs",
            timeout=15)
        if resp.status_code != 200:
            return False
        res = resp.json()
    except Exception:
        return False

    block_time = res.get("time")

    # Height/time line fits; hash wraps with aligned continuation.
    explorer_header_line(str(res.get("height")) + " | " + explorer_time(block_time))
    explorer_txid_line(str(res.get("hash")))

    print("  " + "·" * 60)
    print("  " + str(safe_int(res.get("txCount"))) + " TXs")
    print("  " + str(safe_int(res.get("size"))) + " Bytes")
    print("  " + str(safe_int(res.get("confirmations"))) + " Confirmations")
    print("  " + format_ago(block_time))

    for tx in res.get("txs", []):
        print()
        explorer_render_tx(tx)
    return True


def explorer_address(address):
    try:
        resp = requests.get(
            BLOCKBOOK_URL + "/address/" + address + "?details=txs",
            timeout=15)
        if resp.status_code != 200:
            return False
        res = resp.json()
    except Exception:
        return False

    explorer_txid_line(str(res.get("address")))
    print("·" * 60)
    print("  Balance: {:.8f} FLO".format(safe_int(res.get("balance")) / 100000000))
    print("  In:      {:.8f} FLO".format(safe_int(res.get("totalReceived")) / 100000000))
    print("  Out:     {:.8f} FLO".format(safe_int(res.get("totalSent")) / 100000000))
    pages = safe_int(res.get("totalPages"), 1)
    if pages > 1:
        print("  (first page of " + str(pages) + ")")

    for tx in res.get("transactions", []):
        print()
        explorer_render_tx(tx)
    return True


# ============================================================
# Messaging loop
# ============================================================

def messaging_loop(sock, identity, peer, crypto_session,
                   history_session, session_path):

    terminal_lock = threading.Lock()
    send_lock = threading.Lock()
    pending = {}                 # {"type": "state"|"close", "n"/..., "ts": ...}
    peer_events = {"events": None}
    poll_state = {"running": False}
    peer_public = bytes.fromhex(peer["public_key"])

    def send_envelope(payload, timestamp=None):
        with send_lock:
            packet, _ = encrypt_payload(crypto_session, identity, payload,
                                        timestamp=timestamp)
            send_packet(sock, packet)

    def draw_prompt():
        sys.stdout.write("\r\033[2K •" + short(identity.address) + ": ")
        sys.stdout.flush()

    def persist():
        try:
            save_session(session_path, history_session)
        except Exception as e:
            with terminal_lock:
                print("\r\033[2K", end="")
                print("[!] Could not save history:", e)
                draw_prompt()

    def display_line(timestamp, sender, text):
        with terminal_lock:
            sys.stdout.write("\r\033[2K[" + format_display_timestamp(timestamp) + "]\r\n")
            sys.stdout.write(" •" + short(sender) + ": " + text + "\r\n")
            draw_prompt()
            sys.stdout.flush()

    def note(text):
        with terminal_lock:
            sys.stdout.write("\r\033[2K(" + text + ")\r\n")
            draw_prompt()
            sys.stdout.flush()

    def send_channel_op(fields, timestamp=None):
        payload = {"kind": "channel"}
        payload.update(fields)
        send_envelope(payload, timestamp=timestamp)

    def share_chain_event(text, txid):
        timestamp = current_timestamp()
        sig = sign_chain_event(identity, identity.address, timestamp, text, txid)
        add_history_chain(history_session, identity.address, text, txid,
                          timestamp, sig)
        persist()
        display_line(timestamp, identity.address, text)
        try:
            send_envelope({"kind": "chain", "text": text, "txid": txid,
                           "sig": sig}, timestamp=timestamp)
        except Exception:
            pass

    def pending_blocks():
        # Qwen 5.3/5.4: pending operations expire after
        # PENDING_TIMEOUT; an unresponsive peer stops blocking
        # commands. The ledger holds the durable half; sync
        # heals it on reconnect.
        now = time.time()

        if "close" in pending:
            if now - pending["close"].get("ts", 0) > PENDING_TIMEOUT:
                pending.pop("close", None)
                note("pending close expired - peer never responded")
            else:
                return True

        if pending.get("type") == "state":
            if now - pending.get("ts", 0) > PENDING_TIMEOUT:
                n = pending.get("n")
                pending.clear()
                note("pending state " + str(n) + " expired - sync will heal "
                     "on reconnect")
            else:
                return True

        return bool(pending)

    # --------------------------------------------------------
    # Funding confirmation
    # --------------------------------------------------------

    def verify_funding_vout(tx, funding):
        for vout in tx.get("vout", []):
            if safe_int(vout.get("n")) != funding["vout"]:
                continue
            script = vout_script_hex(vout)
            expected = p2sh_script_hex(bytes.fromhex(funding["redeem_script"]))
            value = txout_value_sats(vout)
            if script != expected:
                return (False, "funding output script mismatch - expected "
                               + expected)
            if value != funding["amount_sats"]:
                return (False, "funding amount mismatch: " + str(value)
                               + " != " + str(funding["amount_sats"]))
            return (True, None)
        return (False, "funding vout not found")

    def mark_funding_confirmed(tx):
        with session_lock:
            channel = history_session["channel"]
            funding = channel.get("funding")
            if not funding or funding.get("confirmed_at"):
                return

            ok, detail = verify_funding_vout(tx, funding)
            if not ok:
                # Qwen 4.5: verification failure hard-stops the
                # channel - funding_invalid locks channel
                # commands; $watch/$explore stay available.
                channel["status"] = "funding_invalid"
                save_session(session_path, history_session)
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("[!!] FUNDING VERIFICATION FAILED: " + detail)
                    print("    Channel marked funding_invalid")
                    print("    All channel commands locked. Use $watch/$explore "
                          "to investigate")
                    draw_prompt()
                return

            funding["confirmed_at"] = safe_int(tx.get("blockHeight"))
            save_session(session_path, history_session)
            height = funding["confirmed_at"]

        with terminal_lock:
            sys.stdout.write("\r\033[2K(funding confirmed at height "
                             + str(height) + ")\r\n")
            draw_prompt()
            sys.stdout.flush()

    def check_funding_now():
        with session_lock:
            funding = history_session["channel"].get("funding")
        if not funding or funding.get("confirmed_at"):
            return
        tx = get_tx(funding["txid"])
        if tx and safe_int(tx.get("confirmations")) >= 1:
            mark_funding_confirmed(tx)

    def start_funding_poller():
        if poll_state["running"]:
            return
        with session_lock:
            funding = history_session["channel"].get("funding")
        if not funding or funding.get("confirmed_at"):
            return

        poll_state["running"] = True
        txid = funding["txid"]

        def run():
            try:
                for _ in range(90):
                    time.sleep(20)
                    tx = get_tx(txid)
                    if tx and safe_int(tx.get("confirmations")) >= 1:
                        mark_funding_confirmed(tx)
                        return
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("[!] Funding still unconfirmed after 30 min - "
                          "check $balance later")
                    draw_prompt()
            finally:
                poll_state["running"] = False

        threading.Thread(target=run, daemon=True).start()

    # --------------------------------------------------------
    # HANDSHAKE: propose out (proposer)
    # --------------------------------------------------------

    def propose_state(n, my_sats, peer_sats, text, timelock=None,
                      open_terms=None, funding=None, funding_tx_hex=None):
        with session_lock:
            channel = history_session["channel"]
            if timelock is None:
                timelock = int(channel["timelock"])
            opens = channel["status"] == "closed"

            fee_sats = None
            commitment_fee_sats = None
            flo_data = None
            if open_terms is not None:
                fee_sats = int(open_terms.get("funding_fee_sats", DEFAULT_FEE_SATS))
                commitment_fee_sats = int(open_terms.get("commitment_fee_sats",
                                                        DEFAULT_FEE_SATS))
                flo_data = str(open_terms.get("flo_data") or "")

            if not opens:
                commitment_fee_sats = channel.get("open_terms", {}).get(
                    "commitment_fee_sats")

            parties = sorted_parties(identity.address, my_sats,
                                     peer["address"], peer_sats)
            message = channel_message(parties, n, timelock)
            signature = sign_channel_state(identity, message)
            timestamp = current_timestamp()
            state_hash = channel_state_hash(message)

            event_sig = sign_channel_event(
                identity, identity.address, timestamp, text, n, state_hash,
                fee_sats=(fee_sats if opens else None),
                commitment_fee_sats=(commitment_fee_sats if opens else None),
                flo_data=((flo_data or None) if opens else None))

            # Per-state punish keypair + funding hex, persisted
            # BEFORE the propose leaves. The ledger entry is
            # REUSED if present (its punish key is durable for
            # state n - a re-propose after expiry must not
            # replace a key the peer may have countersigned).
            st = get_state(channel, n)
            if not st:
                st = new_state_entry(n, my_sats, peer_sats)
                put_state(channel, st)
            else:
                st["local_sats"] = my_sats
                st["remote_sats"] = peer_sats
            if funding_tx_hex is not None:
                channel["funding_tx_hex"] = funding_tx_hex
            persist()

            pending.clear()
            pending.update({
                "type": "state",
                "ts": time.time(),
                "n": n, "message": message, "sig": signature,
                "hash": state_hash, "event_sig": event_sig,
                "text": text, "timestamp": timestamp,
                "opens": opens, "timelock": timelock,
                "fee_sats": fee_sats,
                "commitment_fee_sats": commitment_fee_sats,
                "flo_data": flo_data,
                "funding": funding, "funding_tx_hex": funding_tx_hex,
            })

            fields = {
                "op": "propose", "n": n, "parties": parties,
                "timelock": timelock, "sig": signature,
                "text": text, "event_sig": event_sig,
                "punish_pub": st["my_punish_pub"],
            }
            if opens:
                fields["fee_sats"] = fee_sats
                fields["commitment_fee_sats"] = commitment_fee_sats
                if flo_data:
                    fields["flo_data"] = flo_data
                fields["redeem_script"] = funding["redeem_script"]
                fields["funding"] = {
                    "txid": funding["txid"], "vout": funding["vout"],
                    "amount_sats": funding["amount_sats"],
                }

        try:
            send_channel_op(fields, timestamp=timestamp)
        except Exception:
            with session_lock:
                pending.clear()
            raise

    # --------------------------------------------------------
    # HANDSHAKE: propose in (acceptor)
    # --------------------------------------------------------

    def handle_propose(envelope):
        n = int(envelope["n"])
        timelock = int(envelope["timelock"])
        signature = envelope["sig"]
        event_sig = envelope.get("event_sig")
        text = str(envelope.get("text", ""))
        timestamp = envelope["timestamp"]
        punish_pub = envelope.get("punish_pub")

        fee_sats = envelope.get("fee_sats")
        commitment_fee_sats = envelope.get("commitment_fee_sats")
        flo_data = envelope.get("flo_data")
        redeem_hex = envelope.get("redeem_script")
        funding = envelope.get("funding")

        my_address = identity.address
        peer_address = peer["address"]

        reason = None

        try:
            parties = normalize_parties(envelope["parties"])
        except Exception:
            parties = []

        message = channel_message(parties, n, timelock)
        sats = {}

        with session_lock:
            for party in parties:
                sats[party["address"]] = party["sats"]
            channel = history_session["channel"]

            if len(parties) != 2:
                reason = "bad_parties"
            elif set(sats) != {my_address, peer_address}:
                reason = "bad_parties"
            elif any(value < 0 for value in sats.values()):
                reason = "negative_balance"
            elif channel["status"] == "funding_invalid":
                reason = "funding_invalid"
            elif channel["status"] != "closed" and not handshake_complete(channel):
                reason = "handshake_incomplete"
            elif channel["status"] == "settled":
                reason = "channel_settled"
            elif pending.get("type") == "state":
                reason = "conflict"
            elif channel["status"] == "closed":
                if n != 1:
                    reason = "bad_open"
                elif sats[my_address] != 0:
                    reason = "not_funded_by_peer"
                elif sats[peer_address] <= 0:
                    reason = "empty_channel"
            elif channel["status"] != "open":
                reason = "channel_closed"
            else:
                old_local = int(channel["local_sats"])
                old_remote = int(channel["remote_sats"])
                new_local = sats[my_address]
                new_remote = sats[peer_address]

                if n != int(channel["n"]) + 1:
                    reason = "bad_n"
                elif timelock != int(channel["timelock"]):
                    reason = "timelock_changed"
                elif new_local + new_remote != old_local + old_remote:
                    reason = "not_conserved"
                elif new_remote > old_remote:
                    reason = "bad_direction"
                elif new_local < old_local:
                    reason = "bad_direction"

            if reason is None:
                opening = channel["status"] == "closed"
                if opening:
                    if not valid_funding_info({
                            **(funding if isinstance(funding, dict) else {}),
                            "redeem_script": (redeem_hex
                                              if isinstance(redeem_hex, str)
                                              else None)}):
                        reason = "bad_funding"
                    elif redeem_hex != multisig_redeem(
                            identity.public_key, peer_public).hex():
                        reason = "bad_redeem"
                    elif funding["amount_sats"] != sats[peer_address]:
                        reason = "bad_funding"
                    elif (not isinstance(fee_sats, int)
                          or isinstance(fee_sats, bool) or fee_sats <= 0):
                        reason = "bad_fee"
                    elif (not isinstance(commitment_fee_sats, int)
                          or isinstance(commitment_fee_sats, bool)
                          or commitment_fee_sats <= 0):
                        reason = "bad_fee"
                    elif funding["amount_sats"] < commitment_fee_sats + DUST_SATS:
                        reason = "bad_fee"
                    elif flo_data is not None:
                        if not isinstance(flo_data, str):
                            reason = "bad_flodata"
                        elif len(flo_data.encode("utf-8")) > FLO_DATA_LIMIT:
                            reason = "bad_flodata"
                else:
                    if (fee_sats is not None or flo_data is not None
                            or commitment_fee_sats is not None
                            or redeem_hex is not None or funding is not None):
                        reason = "bad_terms"

            if reason is None:
                if not isinstance(punish_pub, str):
                    reason = "bad_punish"
                else:
                    try:
                        if not validate_pubkey_point(bytes.fromhex(punish_pub)):
                            reason = "bad_punish"
                    except Exception:
                        reason = "bad_punish"

            if reason is None and not (MIN_TIMELOCK <= timelock <= MAX_TIMELOCK):
                reason = "bad_timelock"

            if (reason is None
                    and not verify_channel_state(peer_public, signature, message)):
                reason = "bad_signature"

            if reason is None and not (
                    isinstance(event_sig, str)
                    and verify_channel_event(
                        peer_public, peer_address, timestamp, text, n,
                        channel_state_hash(message), event_sig,
                        fee_sats=fee_sats,
                        commitment_fee_sats=commitment_fee_sats,
                        flo_data=(flo_data or None))):
                reason = "bad_event_sig"

            # Post-carve dust and fee-solvability (Qwen 3.7:
            # carve_fee raises when the fee cannot be paid).
            if reason is None:
                opening = channel["status"] == "closed"
                if opening:
                    cfee = commitment_fee_sats
                    funder_addr = peer_address
                else:
                    cfee = channel.get("open_terms", {}).get("commitment_fee_sats")
                    funder_addr = channel.get("funder")
                try:
                    post_local, post_remote = carve_fee(
                        sats[my_address], sats[peer_address], cfee,
                        funder_addr, my_address)
                except ValueError:
                    reason = "insufficient_for_fee"
                else:
                    for value in (post_local, post_remote):
                        if 0 < value < DUST_SATS:
                            reason = "dust_output"

            my_signature = None
            my_ccsig = None
            my_st = None

            if reason is None:
                opening = channel["status"] == "closed"

                channel["n"] = n
                channel["local_sats"] = sats[my_address]
                channel["remote_sats"] = sats[peer_address]
                channel["timelock"] = timelock
                channel["sigs"] = {peer_address: signature}

                my_signature = sign_channel_state(identity, message)
                channel["sigs"][my_address] = my_signature

                if opening:
                    channel["status"] = "open"
                    channel["opened_at"] = current_timestamp()
                    channel["funding"] = {
                        "txid": funding["txid"], "vout": funding["vout"],
                        "amount_sats": funding["amount_sats"],
                        "redeem_script": redeem_hex,
                        "confirmed_at": None, "broadcast": False,
                    }
                    channel["funder"] = peer_address
                    channel["open_terms"] = {
                        "funding_fee_sats": fee_sats,
                        "commitment_fee_sats": commitment_fee_sats,
                        "flo_data": flo_data or "",
                    }

                my_st = new_state_entry(n, sats[my_address], sats[peer_address])
                my_st["peer_punish_pub"] = punish_pub
                put_state(channel, my_st)

                psh = peer_commitment_sighash(
                    identity, peer_address, peer_public, channel, my_st)
                if psh:
                    my_ccsig = sign_commitment(identity.private_key, psh)
                    my_st["ccsig_out"] = my_ccsig

                add_history_channel(
                    history_session, peer_address, text, n,
                    channel_state_hash(message), timestamp,
                    sig=event_sig, fee_sats=fee_sats,
                    commitment_fee_sats=(commitment_fee_sats if opening else None),
                    flo_data=(flo_data if opening else None))
                persist()

        if reason is not None:
            send_channel_op({"op": "reject", "n": n, "reason": reason})
            return

        ack = {
            "op": "ack", "n": n, "sig": my_signature,
            "punish_pub": my_st["my_punish_pub"],
        }
        if my_ccsig is not None:
            ack["ccsig"] = my_ccsig
        send_channel_op(ack)

        display_line(timestamp, peer_address, text)
        note("state " + str(n) + " accepted - awaiting confirm")

    # --------------------------------------------------------
    # HANDSHAKE: ack in (proposer)
    # --------------------------------------------------------

    def handle_ack(envelope):
        n = int(envelope["n"])
        signature = envelope["sig"]
        punish_pub = envelope.get("punish_pub")
        ccsig = envelope.get("ccsig")

        broadcast_hex = None
        was_open = False

        with session_lock:
            if pending.get("type") != "state" or pending.get("n") != n:
                return
            if not verify_channel_state(peer_public, signature,
                                        pending["message"]):
                return

            channel = history_session["channel"]

            if not isinstance(punish_pub, str):
                pending.clear()
                return

            st = get_state(channel, n)
            if not st:
                pending.clear()
                return

            try:
                if not validate_pubkey_point(bytes.fromhex(punish_pub)):
                    pending.clear()
                    return
            except Exception:
                pending.clear()
                return

            st["peer_punish_pub"] = punish_pub

            if not isinstance(ccsig, str):
                pending.clear()
                note("ack missing commitment signature - not applied")
                return
            my_sh = my_commitment_sighash(identity, peer["address"], channel, st)
            if not my_sh or not verify_commitment_sig(peer_public, my_sh, ccsig):
                pending.clear()
                note("peer commitment signature invalid - not applied")
                return
            st["ccsig_in"] = ccsig

            # Ledger entry is the source of truth for balances.
            channel["n"] = n
            channel["local_sats"] = st["local_sats"]
            channel["remote_sats"] = st["remote_sats"]
            channel["sigs"] = {identity.address: pending["sig"],
                               peer["address"]: signature}

            was_open = pending["opens"]

            if was_open:
                channel["status"] = "open"
                channel["opened_at"] = current_timestamp()
                new_funding = pending.get("funding")
                channel["funding"] = {
                    "txid": new_funding["txid"],
                    "vout": new_funding["vout"],
                    "amount_sats": new_funding["amount_sats"],
                    "redeem_script": new_funding["redeem_script"],
                    "confirmed_at": None, "broadcast": False,
                }
                channel["funder"] = identity.address
                channel["open_terms"] = {
                    "funding_fee_sats": pending["fee_sats"],
                    "commitment_fee_sats": pending["commitment_fee_sats"],
                    "flo_data": pending.get("flo_data") or "",
                }
                broadcast_hex = pending.get("funding_tx_hex")

            psh = peer_commitment_sighash(identity, peer["address"],
                                          peer_public, channel, st)
            my_ccsig = None
            if psh:
                my_ccsig = sign_commitment(identity.private_key, psh)
                st["ccsig_out"] = my_ccsig

            add_history_channel(
                history_session, identity.address, pending["text"], n,
                pending["hash"], pending["timestamp"],
                sig=pending["event_sig"],
                fee_sats=pending.get("fee_sats"),
                commitment_fee_sats=(pending.get("commitment_fee_sats")
                                     if was_open else None),
                flo_data=(pending.get("flo_data") if was_open else None))
            persist()

            timestamp = pending["timestamp"]
            text = pending["text"]
            pending.clear()

        send_channel_op({"op": "confirm", "n": n, "ccsig": my_ccsig})

        revoke_payload = None
        with session_lock:
            channel = history_session["channel"]
            if n > 1:
                prev = get_state(channel, n - 1)
                if prev and not prev.get("my_revealed"):
                    revoke_payload = {"op": "revoke", "n": n - 1,
                                      "secret": prev["my_punish_priv"]}
                    prev["my_revealed"] = True
                    persist()
        if revoke_payload:
            send_channel_op(revoke_payload)

        if was_open and broadcast_hex:
            result = broadcast_tx(broadcast_hex)
            txid = broadcast_txid(result)

            if txid is not None:
                computed = flo_txid(broadcast_hex)
                if txid != computed:
                    # Qwen 3.6: verify the chain's transaction
                    # before adopting its txid - never blind.
                    with session_lock:
                        funding_rec = history_session["channel"].get("funding")
                    chain_tx = get_tx(txid)
                    ok2, found_vout = (False, None)
                    if chain_tx is not None and funding_rec:
                        ok2, found_vout = verify_chain_funding(
                            chain_tx, funding_rec["redeem_script"],
                            funding_rec["amount_sats"])
                    if ok2 and found_vout == funding_rec["vout"]:
                        with session_lock:
                            f2 = history_session["channel"].get("funding")
                            if f2:
                                f2["txid"] = txid
                            persist()
                        with terminal_lock:
                            print("\r\033[2K", end="")
                            print("[!] TXID MISMATCH: chain says " + txid + ",")
                            print("    we computed " + computed)
                            print("    Verified against the chain and adopted -"
                                  " report this")
                            draw_prompt()
                    else:
                        with session_lock:
                            history_session["channel"]["status"] = "funding_invalid"
                            persist()
                        with terminal_lock:
                            print("\r\033[2K", end="")
                            print("[!!] TXID MISMATCH and verification FAILED:")
                            print("    chain says " + txid
                                  + ", we computed " + computed)
                            print("    Channel marked funding_invalid - "
                                  "do not transact")
                            draw_prompt()

                with session_lock:
                    f3 = history_session["channel"].get("funding")
                    if f3:
                        f3["broadcast"] = True
                    persist()

                with terminal_lock:
                    sys.stdout.write("\r\033[2K(funding broadcast: "
                                     + txid + ")\r\n")
                    draw_prompt()
                    sys.stdout.flush()
                start_funding_poller()
            else:
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("[!] Funding broadcast failed - resetting channel:")
                    print("   ", result)
                    draw_prompt()
                with session_lock:
                    history_session["channel"] = default_channel()
                    persist()
                try:
                    send_channel_op({"op": "fundfail"})
                except Exception:
                    pass

        display_line(timestamp, identity.address, text)
        note("state " + str(n) + " confirmed")

    # --------------------------------------------------------
    # HANDSHAKE: confirm / revoke in (acceptor)
    # --------------------------------------------------------

    def handle_confirm(envelope):
        n = int(envelope["n"])
        ccsig = envelope.get("ccsig")

        revoke_payload = None

        with session_lock:
            channel = history_session["channel"]
            if int(channel["n"]) != n:
                return
            st = get_state(channel, n)
            if not st or st.get("ccsig_in"):
                return

            my_sh = my_commitment_sighash(identity, peer["address"], channel, st)
            if not my_sh or not isinstance(ccsig, str):
                return
            if not verify_commitment_sig(peer_public, my_sh, ccsig):
                note("confirm signature invalid - not applied")
                return

            st["ccsig_in"] = ccsig
            persist()

            if n > 1:
                prev = get_state(channel, n - 1)
                if prev and not prev.get("my_revealed"):
                    revoke_payload = {"op": "revoke", "n": n - 1,
                                      "secret": prev["my_punish_priv"]}
                    prev["my_revealed"] = True
                    persist()

        if revoke_payload:
            send_channel_op(revoke_payload)

        note("state " + str(n) + " confirmed")

    def handle_revoke(envelope):
        n = safe_int(envelope.get("n"))
        secret = envelope.get("secret")

        with session_lock:
            channel = history_session["channel"]

            if n >= int(channel["n"]):
                return

            st = get_state(channel, n)
            if not st or st.get("peer_revoke_secret"):
                return
            if not isinstance(secret, str) or not st.get("peer_punish_pub"):
                return

            try:
                derived = private_to_public(bytes.fromhex(secret)).hex()
            except Exception:
                return
            if derived != st["peer_punish_pub"]:
                note("revoke secret for state " + str(n) + " does not match "
                     "the recorded punish key - ignored")
                return

            st["peer_revoke_secret"] = secret
            persist()

            now_complete = handshake_complete(channel)
            current_n = int(channel["n"])

        if now_complete:
            note("state " + str(current_n) + " established - revocations "
                 "complete for state " + str(n))

    # --------------------------------------------------------
    # Close (cooperative)
    # --------------------------------------------------------

    def handle_close_propose(envelope):
        outputs = envelope.get("outputs")
        fee_sats = envelope.get("fee_sats")
        sig = envelope.get("sig")
        text = str(envelope.get("text", ""))
        timestamp = envelope.get("timestamp")
        event_sig = envelope.get("event_sig")

        my_address = identity.address
        peer_address = peer["address"]

        with session_lock:
            channel = history_session["channel"]

            if channel["status"] != "open":
                send_channel_op({"op": "reject", "n": 0,
                                "reason": "channel_closed"})
                return
            if not handshake_complete(channel):
                send_channel_op({"op": "reject", "n": 0,
                                "reason": "handshake_incomplete"})
                return

            funding = channel.get("funding")
            funder = channel.get("funder")
            local = int(channel["local_sats"])
            remote = int(channel["remote_sats"])
            current_n = int(channel["n"])

            # The close must use the Close Fee agreed at open
            # (Qwen 2 / user-ratified): both sides construct
            # identical outputs from the shared ledger.
            agreed = agreed_close_fee_sats(channel)
            if not isinstance(fee_sats, int) or fee_sats != agreed:
                send_channel_op({"op": "reject", "n": 0, "reason": "bad_close"})
                return

            d_local = local if local >= DUST_SATS else 0
            d_remote = remote if remote >= DUST_SATS else 0
            try:
                expected = plain_pairs(my_address, d_local, peer_address,
                                       d_remote, agreed, funder)
            except ValueError:
                send_channel_op({"op": "reject", "n": 0, "reason": "bad_close"})
                return
            if not expected:
                # Qwen 4.6: a close with no outputs is invalid.
                send_channel_op({"op": "reject", "n": 0, "reason": "bad_close"})
                return

            if (not isinstance(outputs, list)
                    or sorted(outputs) != sorted(expected)):
                send_channel_op({"op": "reject", "n": 0, "reason": "bad_close"})
                return

            p = commitment_params(channel)
            sh = p2sh_input_sighash(
                funding["txid"], funding["vout"], p["redeem"],
                expected, "ffffffff")
            if not isinstance(sig, str) or not verify_commitment_sig(
                    peer_public, sh, sig):
                send_channel_op({"op": "reject", "n": 0,
                                "reason": "bad_close"})
                return

            state_hash = channel_state_hash(channel_message(
                sorted_parties(my_address, channel["local_sats"],
                               peer_address, channel["remote_sats"]),
                current_n, int(channel["timelock"])))
            if not (isinstance(event_sig, str)
                    and verify_channel_event(
                        peer_public, peer_address, timestamp, text,
                        current_n, state_hash, event_sig)):
                send_channel_op({"op": "reject", "n": 0,
                                "reason": "bad_close"})
                return

            my_sig = sign_commitment(identity.private_key, sh)
            raw = complete_multisig_tx(
                funding["txid"], funding["vout"], p["redeem"], expected,
                {my_address: my_sig, peer_address: sig},
                {my_address: identity.public_key, peer_address: peer_public})
            close_txid = flo_txid(raw)

            channel["status"] = "settled"
            channel["settled_at"] = current_timestamp()
            channel["close_txid"] = close_txid
            channel["close_spec"] = {
                "outputs": expected,
                "my_sig": my_sig,
                "peer_sig": sig,
                "txid": close_txid,
            }

            add_history_channel(
                history_session, peer_address, text,
                current_n, state_hash, timestamp, sig=event_sig)
            persist()

        send_channel_op({"op": "close_ack", "sig": my_sig})
        note("close agreed - txid " + close_txid[:16]
             + "… (peer broadcasts; $force recovers if needed)")

    def handle_close_ack(envelope):
        sig = envelope.get("sig")

        with session_lock:
            channel = history_session["channel"]
            funding = channel.get("funding")
            pending_close = pending.get("close")

            if pending_close is None or not funding:
                return

            outputs = pending_close["outputs"]
            my_sig = pending_close["sig"]
            p = commitment_params(channel)

            sh = p2sh_input_sighash(
                funding["txid"], funding["vout"], p["redeem"],
                outputs, "ffffffff")
            if not isinstance(sig, str) or not verify_commitment_sig(
                    peer_public, sh, sig):
                note("close signature invalid - not applied")
                return

            raw = complete_multisig_tx(
                funding["txid"], funding["vout"], p["redeem"], outputs,
                {identity.address: my_sig, peer["address"]: sig},
                {identity.address: identity.public_key,
                 peer["address"]: peer_public})
            close_txid = flo_txid(raw)

            channel["close_spec"] = {
                "outputs": outputs,
                "my_sig": my_sig,
                "peer_sig": sig,
                "txid": close_txid,
            }
            channel["status"] = "settled"
            channel["settled_at"] = current_timestamp()
            channel["close_txid"] = close_txid
            persist()

            pending.clear()

        result = broadcast_tx(raw)
        txid = broadcast_txid(result)

        if txid is None:
            text_err = str(result)
            if "already" in text_err.lower() or "mempool" in text_err.lower():
                note("close already known to network")
                return
            with terminal_lock:
                print("\r\033[2K", end="")
                print("[!] Close broadcast failed:")
                print("   ", result)
                print("    Retry with $force")
                draw_prompt()
            return

        share_chain_event("$close • " + txid, txid)

    # --------------------------------------------------------
    # Reject / fundfail / sync / chain / verify handlers
    # --------------------------------------------------------

    def handle_reject(envelope):
        n = int(envelope["n"])
        reason = str(envelope.get("reason", "rejected"))

        with session_lock:
            if pending.get("type") == "state" and pending.get("n") == n:
                pending.clear()
            elif "close" in pending and reason:
                pending.pop("close", None)
        with terminal_lock:
            print("\r\033[2K", end="")
            print("[!] Command rejected by peer:", reason)
            draw_prompt()

    def handle_fundfail(envelope):
        # Qwen 4.4: never reset a channel whose funding might
        # actually be on chain - check the network first.
        with session_lock:
            channel = history_session["channel"]
            funding = channel.get("funding")
            if (int(channel["n"]) == 1 and funding
                    and not funding.get("broadcast")):

                tx = get_tx(funding["txid"])
                if tx is not None and not tx.get("error"):
                    # The funding is known to the network - the
                    # peer's "failure" was a parse issue on
                    # their side. Do not reset.
                    funding["broadcast"] = True
                    persist()
                    with terminal_lock:
                        print("\r\033[2K", end="")
                        print("(fundfail received, but funding is on chain - "
                              "channel kept)")
                        draw_prompt()
                    return

                history_session["channel"] = default_channel()
                persist()
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("(funding failed - channel reset)")
                    draw_prompt()

    def handle_sync(envelope):
        status, detail = apply_sync_operation(
            identity, peer["address"], peer_public,
            history_session, session_path, envelope)

        if status in ("adopted", "merged"):
            with terminal_lock:
                if status == "adopted":
                    sys.stdout.write("\r\033[2K(channel synced to state "
                                     + detail + ")\r\n")
                draw_prompt()
                sys.stdout.flush()
            if history_session["channel"].get("funding"):
                start_funding_poller()
        elif status == "mismatch":
            with terminal_lock:
                print("\r\033[2K", end="")
                print("[!] Channel state mismatch with peer at n=" + detail)
                draw_prompt()
        elif status == "invalid":
            with terminal_lock:
                print("\r\033[2K", end="")
                print("[!] Peer channel state failed verification")
                draw_prompt()

    def handle_chain_event(envelope):
        text = envelope["text"]
        txid = envelope["txid"]
        timestamp = envelope["timestamp"]
        sig = envelope.get("sig")

        if sig and not verify_chain_event(peer_public, peer["address"],
                                          timestamp, text, txid, sig):
            with terminal_lock:
                print("\r\033[2K", end="")
                print("[!] Chain event signature failed - rejected")
                draw_prompt()
            return

        add_history_chain(history_session, peer["address"], text, txid,
                          timestamp, sig=sig)
        persist()
        display_line(timestamp, peer["address"], text)

        if text.startswith("$close • "):
            with session_lock:
                channel = history_session["channel"]
                if channel["status"] == "open":
                    channel["status"] = "settled"
                    channel["settled_at"] = current_timestamp()
                    channel["close_txid"] = txid
                    persist()

    def handle_verify(envelope):
        result = compare_verify_operation(identity, peer["address"],
                                          history_session, envelope)

        with terminal_lock:
            sys.stdout.write("\r\033[2K")
            if result["matched"]:
                sys.stdout.write("[✓] Histories match: "
                                 + str(result["my_count"]) + " events\r\n")
            else:
                sys.stdout.write("[!] History differs with peer (you: "
                                 + str(result["my_count"]) + ", peer: "
                                 + str(result["peer_count"]) + ")\r\n")
            if not result["state_n_equal"]:
                sys.stdout.write("    Channel n differs (you: "
                                 + str(result["my_state_n"]) + ", peer: "
                                 + str(result["peer_state_n"]) + ")\r\n")
            if not result["matched"]:
                sys.stdout.write("    Exchanging histories...\r\n")
            draw_prompt()
            sys.stdout.flush()

        if not result["matched"]:
            with session_lock:
                events_copy = list(history_session.get("events", []))
            send_channel_op({"op": "verify_full", "events": events_copy})

    def handle_verify_full(envelope):
        raw_list = envelope.get("events", [])
        peer_list = [event for event in raw_list
                     if isinstance(event, dict)
                     and event.get("type") in ("message", "channel", "chain")]

        with session_lock:
            my_events = list(history_session.get("events", []))

        my_hashes = {}
        for event in my_events:
            my_hashes.setdefault(event_hash_hex(event), event)

        peer_hashes = {}
        for event in peer_list:
            peer_hashes.setdefault(event_hash_hex(event), event)

        missing_on_me = [event for digest, event in peer_hashes.items()
                         if digest not in my_hashes]
        missing_on_peer = [event for digest, event in my_hashes.items()
                           if digest not in peer_hashes]

        peer_events["events"] = peer_list

        with terminal_lock:
            sys.stdout.write("\r\033[2K")
            if not missing_on_me and not missing_on_peer:
                sys.stdout.write("[✓] Histories match\r\n")
            else:
                if missing_on_me:
                    sys.stdout.write("Peer has " + str(len(missing_on_me))
                                     + " events you lack:\r\n")
                    for event in missing_on_me[:10]:
                        text = str(event.get("text", ""))
                        if len(text) > 40:
                            text = text[:40] + "..."
                        sys.stdout.write("    ["
                                         + format_display_timestamp(
                                             event.get("timestamp", "?"))
                                         + "] " + short(event.get("from", "?"))
                                         + ": " + text + "\r\n")
                    if len(missing_on_me) > 10:
                        sys.stdout.write("    (and "
                                         + str(len(missing_on_me) - 10)
                                         + " more)\r\n")
                if missing_on_peer:
                    sys.stdout.write("You have " + str(len(missing_on_peer))
                                     + " events the peer lacks"
                                     " (they can $adopt)\r\n")
                sys.stdout.write("Run $adopt (requires signatures; discards "
                                 "provably-tampered local events),\r\n")
                sys.stdout.write("then $verify to confirm\r\n")
            draw_prompt()
            sys.stdout.flush()

    # --------------------------------------------------------
    # RECEIVE
    # --------------------------------------------------------

    def receive_messages():
        while True:
            try:
                packet = receive_packet(sock)
            except Exception as e:
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("[!] Receive error:", e)
                    draw_prompt()
                break

            if not packet:
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("-" * 60)
                    print("Disconnected")
                break

            if packet.get("type") != "encrypted":
                continue

            try:
                envelope = decrypt_message(crypto_session, packet, peer)
            except Exception as e:
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("[!] Encrypted message rejected:", e)
                    draw_prompt()
                continue

            if envelope.get("kind") == "channel":
                try:
                    op = envelope.get("op")
                    if op == "propose":
                        handle_propose(envelope)
                    elif op == "ack":
                        handle_ack(envelope)
                    elif op == "confirm":
                        handle_confirm(envelope)
                    elif op == "revoke":
                        handle_revoke(envelope)
                    elif op == "reject":
                        handle_reject(envelope)
                    elif op == "fundfail":
                        handle_fundfail(envelope)
                    elif op == "close_propose":
                        handle_close_propose(envelope)
                    elif op == "close_ack":
                        handle_close_ack(envelope)
                    elif op == "sync":
                        handle_sync(envelope)
                    elif op == "verify":
                        handle_verify(envelope)
                    elif op == "verify_full":
                        handle_verify_full(envelope)
                except Exception as e:
                    with terminal_lock:
                        print("\r\033[2K", end="")
                        print("[!] Channel error:", e)
                        draw_prompt()
                continue

            if envelope.get("kind") == "chain":
                try:
                    handle_chain_event(envelope)
                except Exception as e:
                    with terminal_lock:
                        print("\r\033[2K", end="")
                        print("[!] Chain event error:", e)
                        draw_prompt()
                continue

            body = envelope["body"]
            timestamp = envelope["timestamp"]
            sig = envelope.get("sig")

            if sig and not verify_chat_event(peer_public, peer["address"],
                                             timestamp, body, sig):
                with terminal_lock:
                    print("\r\033[2K", end="")
                    print("[!] Message signature failed - rejected")
                    draw_prompt()
                continue

            add_history_message(history_session, peer["address"], body,
                                timestamp, sig=sig)
            persist()
            display_line(timestamp, peer["address"], body)

    # --------------------------------------------------------
    # Commands
    # --------------------------------------------------------

    def event_pubkey(sender):
        if sender == peer["address"]:
            return peer_public
        if sender == identity.address:
            return identity.public_key
        return None

    def command_send_l1():
        receiver = input("  Receiver: ").strip()
        if not receiver:
            receiver = peer["address"]
        if not is_valid_flo_address(receiver):
            print("  [!] Not a valid FLO address")
            return

        amount_text = input("  Amount: ").strip()
        try:
            amount_sats = parse_amount(amount_text)
        except ValueError:
            print("  [!] Invalid FLO amount")
            return
        if amount_sats <= 0:
            print("  [!] Amount must be greater than zero")
            return

        fee_text = input("  Fee: ").strip()
        if fee_text:
            try:
                fee_sats = parse_amount(fee_text)
            except ValueError:
                print("  [!] Invalid fee")
                return
            if fee_sats <= 0:
                print("  [!] Fee must be greater than zero")
                return
        else:
            fee_sats = DEFAULT_FEE_SATS

        flo_data = input("  floData: ")
        data_bytes = len(flo_data.encode("utf-8"))
        print("  " + str(data_bytes) + "/" + str(FLO_DATA_LIMIT))
        if data_bytes > FLO_DATA_LIMIT:
            print("  [!] Exceeds floData limit")
            return

        print("·" * 60)

        utxos = get_utxos(identity.address)
        if utxos is None:
            print("  [!] Could not reach Blockbook")
            return
        if not utxos:
            print("  [!] Address has no UTXOs")
            return

        balance_sats = sum(int(u["value"]) for u in utxos)
        total_needed = amount_sats + fee_sats
        if balance_sats < total_needed:
            print("  [!] Insufficient funds: have " + format_amount(balance_sats)
                  + ", need " + format_amount(total_needed))
            return

        print("  Receiver: " + receiver)
        print("  Amount:   " + format_amount(amount_sats))
        print("  Fee:      " + format_amount(fee_sats))
        print("  Total:    " + format_amount(total_needed))
        print("  Balance:  " + format_amount(balance_sats))
        print("  floData:  " + (str(data_bytes) + " bytes" if flo_data else "(empty)"))

        answer = input("  Confirm (Y/N): ").strip().lower()
        if answer != "y":
            print("  [ABORTED]")
            return

        selected = []
        collected = 0
        for utxo in utxos:
            selected.append(utxo)
            collected += int(utxo["value"])
            if collected >= total_needed or len(selected) >= 200:
                break
        if collected < total_needed:
            print("  [!] Insufficient funds")
            return

        change_sats = collected - total_needed
        if 0 < change_sats < DUST_SATS:
            change_sats = 0

        try:
            tx_hex = construct_fan_in_tx(identity.private_key, identity.address,
                                        receiver, amount_sats, change_sats,
                                        flo_data, selected)
        except Exception as e:
            print("  [!] Transaction construction failed:", e)
            return

        result = broadcast_tx(tx_hex)
        txid = broadcast_txid(result)
        if txid is None:
            print("  [!] Broadcast failed:")
            print("   ", result)
            return

        if txid != flo_txid(tx_hex):
            print("  [!] TXID MISMATCH: chain says " + txid
                  + ", we computed " + flo_txid(tx_hex))
            print("      Event records the chain txid - report this")

        timestamp = current_timestamp()
        text = ("$send " + format_amount(amount_sats) + " FLO -> " + receiver)
        sig = sign_chain_event(identity, identity.address, timestamp, text, txid)

        add_history_chain(history_session, identity.address, text, txid,
                          timestamp, sig)
        persist()
        display_line(timestamp, identity.address, text)

        try:
            send_envelope({"kind": "chain", "text": text, "txid": txid,
                           "sig": sig}, timestamp=timestamp)
        except Exception:
            print("  [!] Could not send event to peer - heal with $adopt later")

    def command_send_l2():
        with session_lock:
            channel = history_session["channel"]
            if channel["status"] == "funding_invalid":
                print("  [!] Channel funding_invalid - commands locked")
                return
            if channel["status"] != "open":
                print("  [!] No channel is open")
                return
            if pending_blocks():
                print("  [!] Another command is still pending "
                      "(/cancel to clear)")
                return
            if not handshake_complete(channel):
                print("  [!] Channel degraded - state " + str(channel["n"])
                      + " incomplete. Reconnect to heal")
                return
            if channel.get("funding") and not channel["funding"].get("confirmed_at"):
                print("  [!] Funding not confirmed yet")
                return
            available = int(channel["local_sats"])
            remote = int(channel["remote_sats"])
            current_n = int(channel["n"])
            cfee = channel.get("open_terms", {}).get("commitment_fee_sats")
            funder = channel.get("funder")

        amount_text = input("  Amount: ").strip()
        try:
            amount_sats = parse_amount(amount_text)
        except ValueError:
            print("  [!] Invalid FLO amount")
            return

        if amount_sats <= 0:
            print("  [!] Amount must be greater than zero")
            return
        if amount_sats > available:
            print("  [!] Insufficient channel balance")
            print("      Balance: " + format_amount(available) + " FLO")
            return

        try:
            post_local, post_remote = carve_fee(
                available - amount_sats, remote + amount_sats, cfee,
                funder, identity.address)
        except ValueError:
            print("  [!] The Close Fee (" + format_amount(cfee)
                  + " FLO) cannot be paid from the remaining balances")
            return
        for value in (post_local, post_remote):
            if 0 < value < DUST_SATS:
                print("  [!] That send would leave a sub-dust output ("
                      + format_amount(value) + " FLO)")
                print("      Send your entire balance or leave at least "
                      + format_amount(DUST_SATS) + " FLO")
                return

        print("·" * 60)
        print("Amount:  " + format_amount(amount_sats) + " FLO")
        print("Balance: " + format_amount(available) + " -> "
              + format_amount(available - amount_sats) + " FLO")

        answer = input("  Confirm (Y/N): ").strip().lower()
        if answer != "y":
            print("  Cancelled")
            return

        propose_state(current_n + 1, available - amount_sats,
                      remote + amount_sats,
                      "$send " + format_amount(amount_sats) + " FLO")

    def command_send():
        layer = input("  Layer (1/2): ").strip()
        if layer == "1":
            command_send_l1()
        elif layer == "2":
            command_send_l2()
        else:
            print("  [!] Enter 1 (on-chain) or 2 (channel)")

    def command_open():
        with session_lock:
            channel = history_session["channel"]
            if channel["status"] != "closed":
                print("  [!] Channel is already " + channel["status"])
                return
            if pending_blocks():
                print("  [!] Another command is still pending "
                      "(/cancel to clear)")
                return

        timelock_text = input("  Timelock (ENTER = "
                              + str(DEFAULT_TIMELOCK) + "): ").strip()
        if timelock_text:
            if not timelock_text.isdigit():
                print("  [!] Timelock must be a whole number of blocks")
                return
            timelock = int(timelock_text)
        else:
            timelock = DEFAULT_TIMELOCK
        if not (MIN_TIMELOCK <= timelock <= MAX_TIMELOCK):
            print("  [!] Timelock must be " + str(MIN_TIMELOCK) + " to "
                  + str(MAX_TIMELOCK) + " blocks (BIP68 limit)")
            return

        amount_text = input("  Amount: ").strip()
        try:
            amount_sats = parse_amount(amount_text)
        except ValueError:
            print("  [!] Invalid FLO amount")
            return
        if amount_sats <= 0:
            print("  [!] Amount must be greater than zero")
            return

        # Open Fee: the funding transaction's fee, paid by the
        # funder from their own UTXOs (additive).
        open_fee_text = input("  Open Fee (ENTER = "
                              + format_amount(DEFAULT_FEE_SATS) + "): ").strip()
        if open_fee_text:
            try:
                open_fee_sats = parse_amount(open_fee_text)
            except ValueError:
                print("  [!] Invalid fee")
                return
            if open_fee_sats <= 0:
                print("  [!] Fee must be greater than zero")
                return
        else:
            open_fee_sats = DEFAULT_FEE_SATS

        # Close Fee: the agreed fee carved from the channel for
        # every commitment, the cooperative close, sweep, and
        # punish.
        close_fee_text = input("  Close Fee (ENTER = "
                               + format_amount(DEFAULT_FEE_SATS) + "): ").strip()
        if close_fee_text:
            try:
                close_fee_sats = parse_amount(close_fee_text)
            except ValueError:
                print("  [!] Invalid fee")
                return
            if close_fee_sats <= 0:
                print("  [!] Fee must be greater than zero")
                return
        else:
            close_fee_sats = DEFAULT_FEE_SATS

        flo_data = input("  floData (ENTER = empty): ")
        data_bytes = len(flo_data.encode("utf-8"))
        print("  " + str(data_bytes) + "/" + str(FLO_DATA_LIMIT))
        if data_bytes > FLO_DATA_LIMIT:
            print("  [!] Exceeds floData limit")
            return

        if amount_sats < close_fee_sats + DUST_SATS:
            print("  [!] Amount must be at least Close Fee + dust ("
                  + format_amount(close_fee_sats + DUST_SATS) + " FLO)")
            return

        print("·" * 60)

        redeem = multisig_redeem(identity.public_key, peer_public)
        msig_address = p2sh_address(redeem)

        utxos = get_utxos(identity.address)
        if utxos is None:
            print("  [!] Could not reach Blockbook")
            return
        if not utxos:
            print("  [!] Address has no UTXOs")
            return

        balance_sats = sum(int(u["value"]) for u in utxos)
        total_needed = amount_sats + open_fee_sats
        if balance_sats < total_needed:
            print("  [!] Insufficient funds: have " + format_amount(balance_sats)
                  + ", need " + format_amount(total_needed)
                  + " (amount + Open Fee)")
            return

        selected = []
        collected = 0
        for utxo in utxos:
            selected.append(utxo)
            collected += int(utxo["value"])
            if collected >= total_needed or len(selected) >= 200:
                break
        if collected < total_needed:
            print("  [!] Insufficient funds")
            return

        change_sats = collected - total_needed
        if 0 < change_sats < DUST_SATS:
            change_sats = 0

        try:
            funding_tx_hex = construct_fan_in_tx(
                identity.private_key, identity.address, None, amount_sats,
                change_sats, flo_data, selected,
                dest_script_hex=p2sh_script_hex(redeem))
        except Exception as e:
            print("  [!] Funding transaction construction failed:", e)
            return

        ok, detail = validate_funding_tx(funding_tx_hex, redeem, amount_sats, 0)
        if not ok:
            print("  [!] Funding transaction failed validation: " + str(detail))
            return

        funding_txid = flo_txid(funding_tx_hex)

        print("Amount:      " + format_amount(amount_sats) + " FLO")
        print("Timelock:    " + str(timelock) + " blocks ("
              + format_timelock(timelock) + ")")
        print("Multisig:    " + msig_address)
        print("Open Fee:    " + format_amount(open_fee_sats)
              + "  (funding transaction)")
        print("Close Fee:   " + format_amount(close_fee_sats)
              + "  (commitments, close, sweep, punish)")
        print("floData:     " + (str(data_bytes) + " bytes" if flo_data else "(empty)"))
        print("Total debit: " + format_amount(total_needed))
        print("Balance:     " + format_amount(balance_sats))
        print("Funding txid:" + funding_txid)

        answer = input("  Confirm (Y/N): ").strip().lower()
        if answer != "y":
            print("  Cancelled")
            return

        propose_state(
            1, amount_sats, 0,
            "$open " + format_amount(amount_sats) + " FLO " + str(timelock)
            + " • " + funding_txid[:16],
            timelock=timelock,
            open_terms={
                "funding_fee_sats": open_fee_sats,
                "commitment_fee_sats": close_fee_sats,
                "flo_data": flo_data,
            },
            funding={
                "txid": funding_txid,
                "vout": 0,
                "amount_sats": amount_sats,
                "redeem_script": redeem.hex(),
            },
            funding_tx_hex=funding_tx_hex)

    def command_settle():
        with session_lock:
            channel = history_session["channel"]
            if channel["status"] == "funding_invalid":
                print("  [!] Channel funding_invalid - commands locked")
                return
            if channel["status"] != "open":
                print("  [!] No channel is open")
                return
            if pending_blocks():
                print("  [!] Another command is still pending "
                      "(/cancel to clear)")
                return
            if not handshake_complete(channel):
                print("  [!] Channel degraded - state " + str(channel["n"])
                      + " incomplete. Reconnect to heal")
                return
            if channel.get("funding") and not channel["funding"].get("confirmed_at"):
                print("  [!] Funding not confirmed yet")
                return

            local = int(channel["local_sats"])
            remote = int(channel["remote_sats"])
            funding = channel.get("funding")
            funder = channel.get("funder")
            current_n = int(channel["n"])
            timelock = int(channel["timelock"])
            close_fee = agreed_close_fee_sats(channel)

        d_local = local if local >= DUST_SATS else 0
        d_remote = remote if remote >= DUST_SATS else 0
        notes = []
        if 0 < local < DUST_SATS:
            notes.append(format_amount(local) + " FLO dust -> miners")
        if 0 < remote < DUST_SATS:
            notes.append(format_amount(remote) + " FLO peer dust -> miners")

        try:
            outputs = plain_pairs(identity.address, d_local, peer["address"],
                                  d_remote, close_fee, funder)
        except ValueError:
            print("  [!] The Close Fee (" + format_amount(close_fee)
                  + " FLO) exceeds the channel balance - cannot close")
            return
        if not outputs:
            print("  [!] Nothing remains after dust disposal and fee - "
                  "cannot close")
            return

        print("Local:     " + format_amount(d_local) + " FLO")
        print("Remote:    " + format_amount(d_remote) + " FLO")
        for n_ in notes:
            print("    • " + n_)
        print("Close Fee: " + format_amount(close_fee))

        answer = input("  Confirm (Y/N): ").strip().lower()
        if answer != "y":
            print("  Close cancelled")
            return

        p = commitment_params(history_session["channel"])
        sh = p2sh_input_sighash(funding["txid"], funding["vout"], p["redeem"],
                                outputs, "ffffffff")
        my_sig = sign_commitment(identity.private_key, sh)

        text = "$close"
        for n_ in notes:
            text += " • " + n_

        timestamp = current_timestamp()
        state_hash = channel_state_hash(channel_message(
            sorted_parties(identity.address, local,
                           peer["address"], remote),
            current_n, timelock))
        event_sig = sign_channel_event(identity, identity.address, timestamp,
                                       text, current_n, state_hash)

        pending.clear()
        pending["close"] = {"outputs": outputs, "sig": my_sig,
                            "ts": time.time()}

        send_channel_op({
            "op": "close_propose",
            "outputs": outputs,
            "fee_sats": close_fee,
            "sig": my_sig,
            "text": text,
            "event_sig": event_sig,
        }, timestamp=timestamp)

        add_history_channel(history_session, identity.address, text,
                            current_n, state_hash, timestamp, sig=event_sig)
        persist()
        note("close proposed - awaiting peer signature")

    def command_force():
        with session_lock:
            channel = history_session["channel"]

            # Cooperative-close recovery: either side can
            # rebroadcast a fully-signed close whose proposer
            # vanished before broadcasting.
            if channel["status"] == "settled" and channel.get("close_spec"):
                spec = dict(channel["close_spec"])
                funding = channel.get("funding")

                existing = get_tx(spec["txid"])
                if existing is not None:
                    print("  (close already on chain: " + spec["txid"] + ")")
                    return

                print("  A signed close transaction exists but is not on chain")
                answer = input("  Broadcast it (Y/N): ").strip().lower()
                if answer != "y":
                    return

                raw = complete_multisig_tx(
                    funding["txid"], funding["vout"],
                    bytes.fromhex(funding["redeem_script"]), spec["outputs"],
                    {identity.address: spec["my_sig"],
                     peer["address"]: spec["peer_sig"]},
                    {identity.address: identity.public_key,
                     peer["address"]: peer_public})
                if raw is None:
                    print("  [!] Close could not be reconstructed")
                    return
                result = broadcast_tx(raw)
                txid = broadcast_txid(result)
                if txid is None:
                    print("  [!] Close broadcast failed:")
                    print("   ", result)
                    return
                share_chain_event("$close • " + txid, txid)
                return

            if channel["status"] == "funding_invalid":
                print("  [!] Channel funding_invalid - force-close locked")
                print("      Use $watch/$explore to investigate the funding tx")
                return
            if channel["status"] != "open":
                print("  [!] No channel is open")
                return
            if not channel.get("funding"):
                print("  [!] Channel is not funded")
                return
            n = int(channel["n"])
            st = get_state(channel, n)
            if not st or not st.get("ccsig_in"):
                print("  [!] Commitment incomplete - cannot force-close safely")
                return
            delay = int(channel["timelock"])

        # Force-close deliberately does NOT require
        # handshake_complete - per design doc 8.1, in the
        # degraded window state N is the correct broadcast.
        try:
            raw = my_commitment_raw(identity, peer["address"], peer_public,
                                    history_session["channel"], st)
        except ValueError as e:
            print("  [!] Commitment could not be assembled: " + str(e))
            return
        if not raw:
            print("  [!] Commitment could not be assembled")
            return

        print("  Force-closing broadcasts YOUR commitment transaction:")
        print("      your output is locked for " + str(delay) + " blocks ("
              + format_timelock(delay) + ")")
        print("      the peer's output is immediately spendable by them")

        answer = input("  Confirm (Y/N): ").strip().lower()
        if answer != "y":
            print("  Cancelled")
            return

        result = broadcast_tx(raw)
        txid = broadcast_txid(result)
        if txid is None:
            text_err = str(result)
            if "already" in text_err.lower() or "mempool" in text_err.lower():
                print("  (commitment already known to network)")
                return
            print("  [!] Commitment broadcast failed:")
            print("   ", result)
            return

        with session_lock:
            history_session["channel"]["status"] = "force_closed"
            history_session["channel"]["force_close_txid"] = txid
            persist()

        share_chain_event("$force • " + txid, txid)
        print("  Run $sweep after " + str(delay) + " confirmations to recover "
              "your output")

    def command_sweep():
        with session_lock:
            channel = history_session["channel"]
            if channel["status"] != "force_closed":
                print("  [!] Channel is not force-closed")
                return
            txid = channel.get("force_close_txid")
            n = int(channel["n"])
            st = get_state(channel, n)
            delay = int(channel["timelock"])
            cfee = channel.get("open_terms", {}).get("commitment_fee_sats")

        if not txid or not st:
            print("  [!] No force-close commitment recorded")
            return

        try:
            pairs = my_commitment_pairs(identity, peer["address"],
                                        history_session["channel"], st)
        except ValueError as e:
            print("  [!] Commitment spec unavailable: " + str(e))
            return
        if pairs is None:
            print("  [!] Commitment spec unavailable")
            return

        vout, amount = delayed_output(pairs)
        if vout is None or amount is None:
            print("  [!] No delayed output found in commitment spec")
            return
        if amount - cfee < DUST_SATS:
            print("  [!] Delayed output (" + format_amount(amount)
                  + " FLO) is too small to sweep after fee "
                  + format_amount(cfee))
            return

        tx = get_tx(txid)
        if tx is None:
            print("  [!] Force-close transaction not found on chain")
            return
        confirmations = safe_int(tx.get("confirmations"))
        if confirmations < delay:
            remaining = delay - confirmations
            print("  [!] Lock not mature: " + str(confirmations) + "/"
                  + str(delay) + " confirmations")
            print("      ~" + str(remaining * 40 // 60 + 1)
                  + " more minutes, then rerun")
            return

        raw = build_sweep_tx(identity, history_session["channel"], st,
                             txid, pairs)
        if not raw:
            print("  [!] Sweep could not be built")
            return

        result = broadcast_tx(raw)
        sweep_txid = broadcast_txid(result)
        if sweep_txid is None:
            print("  [!] Sweep broadcast failed:")
            print("   ", result)
            return

        share_chain_event("$sweep • " + sweep_txid, sweep_txid)

    def command_punish():
        report = check_onchain_state(identity, peer, history_session)
        if not report.startswith("BREACH:"):
            print("  No breach detected")
            print("  (chain: " + str(report) + ")")
            return

        parts = report.split(":")
        breach_n = safe_int(parts[1])
        breach_txid = parts[2]
        remaining = safe_int(parts[3])

        if remaining <= 0:
            print("  [!!] Punish window for state " + str(breach_n)
                  + " may have closed - attempting anyway")

        with session_lock:
            channel = history_session["channel"]
            st = get_state(channel, breach_n)
            cfee = channel.get("open_terms", {}).get("commitment_fee_sats")

        if not st:
            print("  [!] No ledger entry for state " + str(breach_n))
            return

        breach_tx = get_tx(breach_txid)
        if breach_tx is None:
            print("  [!] Breach transaction not found")
            return

        try:
            with session_lock:
                pairs = peer_commitment_pairs(identity, peer["address"],
                                              peer_public,
                                              history_session["channel"], st)
        except ValueError as e:
            print("  [!] Cannot reconstruct their commitment: " + str(e))
            return
        if pairs is None:
            print("  [!] Cannot reconstruct their commitment for state "
                  + str(breach_n))
            return

        vout, amount = delayed_output(pairs)
        if vout is None or amount is None:
            print("  [!] No delayed output found in their commitment")
            return
        if amount - cfee < DUST_SATS:
            print("  [!] Their delayed output (" + format_amount(amount)
                  + " FLO) is too small to punish after fee")
            return

        raw = build_punish_tx(identity, peer_public, history_session["channel"],
                              st, breach_txid, pairs)
        if not raw:
            print("  [!] Punish transaction could not be built")
            return

        print("  [!!] Breach of revoked state " + str(breach_n)
              + " - punishing takes their delayed output")
        answer = input("  Confirm (Y/N): ").strip().lower()
        if answer != "y":
            print("  Cancelled. The window closes when their delay matures")
            return

        result = broadcast_tx(raw)
        punish_txid = broadcast_txid(result)
        if punish_txid is None:
            print("  [!] Punish broadcast failed:")
            print("   ", result)
            return

        share_chain_event("$punish • state " + str(breach_n) + " • "
                          + punish_txid, punish_txid)

    def command_watch():
        report = check_onchain_state(identity, peer, history_session)
        if report.startswith("BREACH:"):
            parts = report.split(":")
            print("  [!!] BREACH - peer broadcast revoked state " + parts[1])
            print("      " + parts[2])
            print("      " + parts[3] + " blocks remain - run $punish NOW")
        else:
            print("  " + report)

    def command_balance():
        check_funding_now()
        with session_lock:
            channel = history_session["channel"]
            status = channel["status"]
            n = int(channel["n"])
            local = format_amount(channel["local_sats"])
            remote = format_amount(channel["remote_sats"])
            funding = channel.get("funding")
            complete = handshake_complete(channel)
            st = get_state(channel, n)
            revoked = 0
            for entry in channel.get("states", []):
                if entry.get("peer_revoke_secret") and entry["n"] < n:
                    revoked += 1

        print("  Channel: " + status)
        print("  State:   n=" + str(n)
              + ("  (established)" if complete and n >= 1
                 else "  (DEGRADED)" if n >= 1 else ""))
        print("  Local:   " + local + " FLO")
        print("  Remote:  " + remote + " FLO")

        if n >= 1:
            print("  Revoked: " + str(revoked) + "/" + str(max(0, n - 1))
                  + " peer states" + ("  (all)" if revoked == max(0, n - 1)
                                      else ""))
        if funding:
            confirmed = funding.get("confirmed_at")
            if confirmed:
                print("  Funding:  " + funding["txid"][:24]
                      + "… confirmed @ " + str(confirmed))
            else:
                print("  Funding:  " + funding["txid"][:24]
                      + "… awaiting confirmation")
            print("     Multisig: "
                  + p2sh_address(bytes.fromhex(funding["redeem_script"])))
            if st and st.get("ccsig_in"):
                print("  Commit:   n=" + str(n) + " dual-signed (mine)")
            else:
                print("  Commit:   incomplete")
        if channel.get("close_txid"):
            print("  Close:    " + channel["close_txid"][:24] + "…")
        if channel.get("force_close_txid"):
            print("  ForceCls: " + channel["force_close_txid"][:24] + "…")

    def command_timelock():
        with session_lock:
            channel = history_session["channel"]
            delay = int(channel["timelock"])
            status = channel["status"]
            fc_txid = channel.get("force_close_txid")

        if status != "force_closed" or not fc_txid:
            print("  " + str(delay) + " blocks (" + format_timelock(delay) + ")")
            return

        tx = get_tx(fc_txid)
        if tx is None:
            print("  " + str(delay) + " blocks (" + format_timelock(delay) + ")")
            return

        confs = safe_int(tx.get("confirmations"))
        remaining = max(0, delay - confs)
        static_line = ("  " + str(remaining) + " blocks ("
                       + format_timelock(remaining) + ") remain - then $sweep")

        # Live countdown: ticks every second, refreshes from the
        # chain every ~40s, any key returns.
        try:
            if not sys.stdin.isatty():
                print(static_line)
                return

            fd = sys.stdin.fileno()
            old = termios.tcgetattr(fd)
            tty.setraw(fd)
            try:
                print("  Force-close lock - any key to return", end="")
                sys.stdout.flush()
                refreshed = time.time()
                ticks = 0
                while ticks < 3600:
                    now = time.time()
                    if now - refreshed > 40:
                        fresh = get_tx(fc_txid)
                        if fresh is not None:
                            confs = safe_int(fresh.get("confirmations"))
                            refreshed = now
                    est = confs + (now - refreshed) / BLOCK_SECONDS
                    remaining = max(0, delay - est)
                    line = ("  " + str(int(remaining)) + " blocks ("
                            + format_timelock(int(remaining))
                            + ") remain - then $sweep")
                    sys.stdout.write("\r\033[K" + line)
                    sys.stdout.flush()
                    ready, _, _ = select.select([sys.stdin], [], [], 1.0)
                    if ready:
                        sys.stdin.read(1)
                        break
                    ticks += 1
                sys.stdout.write("\r\n")
                sys.stdout.flush()
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
        except Exception:
            print(static_line)

    def command_explore():
        query = input("  Search: ").strip()
        if not query:
            return

        print("·" * 60)

        # Qwen 4.2: txid shape is checked BEFORE the all-digit
        # block-height branch - an all-digit 64-char txid is a
        # txid, not a height.
        if (len(query) == 64 and " " not in query
                and all(c in "0123456789abcdefABCDEF" for c in query)):
            if explorer_tx(query.lower()):
                return
            if explorer_block(query.lower()):
                return
            print("  No match")
            return

        if query.isdigit():
            if not explorer_block(query):
                print("  No match")
            return

        if is_valid_flo_address(query):
            if explorer_address(query):
                return
            print("  No match")
            return

        print("  No match")

    def command_verify():
        send_channel_op(build_verify_operation(identity, peer["address"],
                                               history_session))
        print("Sent")

    def command_adopt():
        if peer_events.get("events") is None:
            print("  [!] No peer history received yet")
            return

        # Tamper self-audit: any local event whose signature
        # fails verification is provably corrupted or forged -
        # discard before adopting.
        discarded = 0
        with session_lock:
            events = history_session.get("events", [])
            kept = []
            for event in events:
                result = verify_event(event, event_pubkey(
                    str(event.get("from", ""))))
                if result is False:
                    discarded += 1
                    continue
                kept.append(event)
            if discarded:
                history_session["events"] = kept

            my_hashes = set(event_hash_hex(event) for event in kept)
            current_n = int(history_session["channel"]["n"])

        adopted = 0
        rejected = 0

        for event in peer_events["events"]:
            digest = event_hash_hex(event)
            if digest in my_hashes:
                continue

            etype = event.get("type")

            # Qwen 3.4: newly adopted events MUST be signed -
            # unsigned history is never adopted, regardless of
            # the claimed sender.
            if not event.get("sig"):
                rejected += 1
                continue

            if etype == "message":
                sig = event.get("sig")
                sender = str(event.get("from", ""))
                public_key = event_pubkey(sender)
                if (public_key is None
                        or not verify_chat_event(public_key, sender,
                                                 event.get("timestamp", ""),
                                                 event.get("text", ""), sig)):
                    rejected += 1
                    continue
                new_event = {
                    "timestamp": event.get("timestamp", current_timestamp()),
                    "type": "message", "from": sender,
                    "text": event.get("text", ""), "synced": True,
                    "sig": sig,
                }
                with session_lock:
                    history_session["events"].append(new_event)
                my_hashes.add(event_hash_hex(new_event))
                adopted += 1

            elif etype == "channel":
                n = safe_int(event.get("n"))
                if n > current_n:
                    rejected += 1
                    continue
                sig = event.get("sig")
                sender = str(event.get("from", ""))
                fee_sats = event.get("fee_sats") if "fee_sats" in event else None
                cfee = (event.get("commitment_fee_sats")
                        if "commitment_fee_sats" in event else None)
                flo_data = event.get("flo_data") if event.get("flo_data") else None
                public_key = event_pubkey(sender)
                if (public_key is None
                        or not verify_channel_event(
                            public_key, sender, event.get("timestamp", ""),
                            event.get("text", ""), n, event.get("hash", ""),
                            sig, fee_sats=fee_sats,
                            commitment_fee_sats=cfee, flo_data=flo_data)):
                    rejected += 1
                    continue
                new_event = {
                    "timestamp": event.get("timestamp", current_timestamp()),
                    "type": "channel", "from": sender,
                    "text": event.get("text", ""), "n": n,
                    "hash": event.get("hash", ""), "synced": True,
                    "sig": sig,
                }
                if fee_sats is not None:
                    new_event["fee_sats"] = fee_sats
                if cfee is not None:
                    new_event["commitment_fee_sats"] = cfee
                if flo_data:
                    new_event["flo_data"] = flo_data
                with session_lock:
                    history_session["events"].append(new_event)
                my_hashes.add(event_hash_hex(new_event))
                adopted += 1

            elif etype == "chain":
                sig = event.get("sig")
                sender = str(event.get("from", ""))
                public_key = event_pubkey(sender)
                if (public_key is None
                        or not verify_chain_event(public_key, sender,
                                                  event.get("timestamp", ""),
                                                  event.get("text", ""),
                                                  event.get("hash", ""), sig)):
                    rejected += 1
                    continue
                new_event = {
                    "timestamp": event.get("timestamp", current_timestamp()),
                    "type": "chain", "from": sender,
                    "text": event.get("text", ""),
                    "hash": event.get("hash", ""), "synced": True,
                    "sig": sig,
                }
                with session_lock:
                    history_session["events"].append(new_event)
                my_hashes.add(event_hash_hex(new_event))
                adopted += 1

        if adopted or discarded:
            persist()

        if discarded:
            print("  Discarded " + str(discarded)
                  + " provably-tampered local events")
        print("  Adopted " + str(adopted) + " events")
        if rejected:
            print("  [!] Rejected " + str(rejected)
                  + " unsigned or unverifiable events")
        print("  Run $verify to confirm histories match")

    def execute_command(command_line):
        parts = command_line.split()
        command = parts[0].lower()

        if command == "$send":
            command_send()
        elif command == "$open":
            command_open()
        elif command == "$settle":
            command_settle()
        elif command == "$force":
            command_force()
        elif command == "$sweep":
            command_sweep()
        elif command == "$watch":
            command_watch()
        elif command == "$punish":
            command_punish()
        elif command == "$balance":
            command_balance()
        elif command == "$timelock":
            command_timelock()
        elif command == "$explore":
            command_explore()
        elif command == "$verify":
            command_verify()
        elif command == "$adopt":
            command_adopt()
        elif command == "$":
            print("COMMANDS")
            print("  $send")
            print("  $open")
            print("  $settle")
            print("  $force")
            print("  $sweep")
            print("  $watch")
            print("  $punish")
            print("  $balance")
            print("  $timelock")
            print("  $explore")
            print("  $verify")
            print("  $adopt")
        else:
            print("  [!] Unknown command: " + command)
            print("      Type $ for the command list")

    # --------------------------------------------------------
    # Threads and input loop
    # --------------------------------------------------------

    threading.Thread(target=receive_messages, daemon=True).start()
    start_funding_poller()

    with terminal_lock:
        print("=" * 60)
        draw_prompt()

    while True:
        try:
            message = read_message()

            if message == "/quit":
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()
                with terminal_lock:
                    print("\r\033[2KDisconnected")
                return "quit"
                
            # In the input loop, after the /quit branch:

            if message == "/relisten":
                # End this session, return to Listening
                # (listener) or retry loop (connector) without
                # exiting the process.
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()
                with terminal_lock:
                    print("\r\033[2KSession ended - returning to "
                          "Listening")
                return "disconnect"

            if message == "/cancel":
                # Qwen 5.4: escape hatch for an unresponsive
                # peer. The ledger keeps the durable half; sync
                # heals it on reconnect.
                if pending:
                    pending.clear()
                    note("pending operation cancelled - sync will heal "
                         "on reconnect")
                else:
                    note("nothing pending")
                continue

            if not message:
                with terminal_lock:
                    draw_prompt()
                continue

            if message.startswith("$"):
                with terminal_lock:
                    sys.stdout.write("\r\033[2K •"
                                     + short(identity.address)
                                     + ": " + message + "\r\n")
                    sys.stdout.write("·" * 60 + "\r\n")
                    sys.stdout.flush()
                execute_command(message)
                with terminal_lock:
                    sys.stdout.write("·" * 60 + "\r\n")
                    draw_prompt()
                    sys.stdout.flush()
                continue

            message_time = current_timestamp()
            sig = sign_chat_event(identity, identity.address,
                                  message_time, message)
            send_envelope({"kind": "chat", "body": message, "sig": sig},
                          timestamp=message_time)
            add_history_message(history_session, identity.address,
                                message, message_time, sig=sig)
            persist()
            display_line(message_time, identity.address, message)

        except (KeyboardInterrupt, EOFError):
            return "disconnect"

        except Exception as e:
            with terminal_lock:
                print("\r\033[2K", end="")
                print("[!] Input error:", e)
                draw_prompt()

    return "disconnect"


# ============================================================
# Server (indefinite listen)
# ============================================================

def run_server(identity, port, history_session, session_path):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(1)

    try:
        while True:
            print("Listening")
            print("-" * 60)

            try:
                connection, address = server.accept()
            except KeyboardInterrupt:
                print("\n[Stopped]")
                break

            connection.settimeout(60)

            try:
                peer, crypto_session = establish_session(
                    connection, identity, connector=False)
            except Exception as e:
                print("[!] Authentication failed:", e)
                connection.close()
                continue

            connection.settimeout(None)

            history_session["remote"] = {
                "address": peer["address"],
                "ip": address[0],
                "port": address[1],
            }
            history_session["connection"] = {"role": "listen", "port": int(port)}
            save_session(session_path, history_session)

            try:
                preflight_exchange(connection, identity, peer, crypto_session,
                                   history_session, session_path)
            except Exception as e:
                print("[!] Verification failed:", e)
                connection.close()
                continue

            print("Connected")

            try:
                result = messaging_loop(connection, identity, peer,
                                        crypto_session, history_session,
                                        session_path)
            except Exception as e:
                print("\n[!] Session error:", e)
                result = "disconnect"
            finally:
                connection.close()

            if result == "quit":
                break
    finally:
        server.close()


# ============================================================
# Client (auto-retry)
# ============================================================

def run_client(identity, host, port, expected_address, history_session, session_path):
    while True:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(120)

        try:
            sock.connect((host, port))
        except KeyboardInterrupt:
            sock.close()
            return
        except Exception as e:
            print("[!] Could not connect:", e)
            print("   (retrying every 5s - Ctrl+C to quit)")
            sock.close()
            try:
                time.sleep(5)
            except KeyboardInterrupt:
                return
            continue

        sock.settimeout(60)

        try:
            peer, crypto_session = establish_session(
                sock, identity, connector=True,
                expected_address=expected_address)
        except KeyboardInterrupt:
            sock.close()
            return
        except Exception as e:
            print("\n[!] Connection failed:", e)
            print("   (retrying in 5s - Ctrl+C to quit)")
            sock.close()
            try:
                time.sleep(5)
            except KeyboardInterrupt:
                return
            continue

        sock.settimeout(None)

        history_session["remote"] = {
            "address": peer["address"],
            "ip": host,
            "port": port,
        }
        history_session["connection"] = {"role": "connect", "port": int(port)}
        record_connection_endpoint(history_session, host, port)
        save_session(session_path, history_session)

        try:
            preflight_exchange(sock, identity, peer, crypto_session,
                               history_session, session_path)
        except Exception as e:
            print("\n[!] Verification failed:", e)
            sock.close()
            try:
                time.sleep(5)
            except KeyboardInterrupt:
                return
            continue

        print("Connected")

        try:
            result = messaging_loop(sock, identity, peer, crypto_session,
                                    history_session, session_path)
        except Exception as e:
            print("\n[!] Session error:", e)
            result = "disconnect"
        finally:
            sock.close()

        if result == "quit":
            return

        print("(reconnecting in 5s - Ctrl+C to quit)")
        try:
            time.sleep(5)
        except KeyboardInterrupt:
            return


# ============================================================
# Connection details / session setup
# ============================================================

def enter_connection_details(selected_role, saved_receiver=""):
    receiver = saved_receiver
    host = ""

    if selected_role == "connect":
        if not receiver:
            while True:
                receiver = input("Peer: ").strip()
                if is_valid_flo_address(receiver):
                    break
                if receiver:
                    print("[!] Not a valid FLO address - check for typos")
        host = input("IP: ").strip()
        port_text = input("Port: ").strip()
        port = int(port_text) if port_text else DEFAULT_PORT
    else:
        port_text = input("Port: ").strip()
        port = int(port_text) if port_text else DEFAULT_PORT

    print("-" * 60)
    return receiver, host, port


def setup_session(identity):
    session = None
    session_path = None

    load_path = input("Load: ").strip()
    print("-" * 60)

    if load_path:
        try:
            session = load_session(load_path)
            stored_address = session.get("local", {}).get("address", "")
            if stored_address and stored_address != identity.address:
                print("[!] Warning:")
                print("    Session belongs to:")
                print("   ", stored_address)
                print("    Current identity:")
                print("   ", identity.address)
                answer = input("Load anyway? (Y/N): ").strip().lower()
                if answer != "y":
                    raise ValueError("Session load cancelled")
            session["local"] = {"address": identity.address}
            session_path = load_path
        except Exception as e:
            print("[!] Could not load session:", e)
            print("    Starting a new session")

    if session is None:
        session = create_session(identity)
        filename = input("Save: ").strip()
        print("-" * 60)
        if not filename:
            filename = "OVERFLO_session.json"
        if not filename.lower().endswith(".json"):
            filename += ".json"
        session_path = filename
        save_session(session_path, session)

    return session, session_path


# ============================================================
# Main
# ============================================================

def main():
    print("--- O V E R F L O  " + VERSION + " ---")
    print("Height:", get_latest_height())
    print()
    print("=" * 60)

    try:
        identity = load_identity()
    except Exception as e:
        print("[!] Key error:", e)
        return
    if identity is None:
        return

    print("·" * 60)
    print("Address:", identity.address)
    balance_sats = get_address_balance_sats(identity.address)
    if balance_sats is None:
        print("Balance: Unknown")
    else:
        print("Balance:", format_amount(balance_sats))
    print("-" * 60)

    try:
        history_session, session_path = setup_session(identity)
    except Exception as e:
        print("[!] Session setup error:", e)
        return

    saved_remote = history_session.get("remote", {})
    saved_connection = history_session.get("connection", {})
    saved_receiver = saved_remote.get("address", "")
    saved_ip = saved_remote.get("ip", "")
    saved_port = saved_connection.get("port")
    saved_role = saved_connection.get("role", "")

    choice = input("Connect or Listen (1/2): ").strip()
    print("-" * 60)

    if choice == "1":
        selected_role = "connect"
    elif choice == "2":
        selected_role = "listen"
    else:
        print("Invalid selection")
        return

    saved_matches_role = (saved_role == selected_role
                          and is_valid_flo_address(saved_receiver)
                          and bool(saved_ip) and bool(saved_port))

    if saved_matches_role:
        print("Peer:", saved_receiver)
        print("IP:", saved_ip)
        print("Port:", saved_port)
        print("-" * 60)
        if selected_role == "listen":
            change = input("Change Port (Y/N): ").strip().lower()
        else:
            change = input("Change IP/Port (Y/N): ").strip().lower()
        print("-" * 60)
        if change == "y":
            receiver, host, port = enter_connection_details(selected_role,
                                                            saved_receiver)
        else:
            receiver = saved_receiver
            host = saved_ip
            port = saved_port
    else:
        receiver, host, port = enter_connection_details(selected_role)

    has_messages = any(event.get("type") in ("message", "channel", "chain")
                       for event in history_session.get("events", []))
    if has_messages:
        display_history(history_session)
        answer = input("Resume (Y/N): ").strip().lower()
        print("-" * 60)
        if answer != "y":
            return

    if selected_role == "connect":
        run_client(identity, host, int(port), receiver,
                   history_session, session_path)
    else:
        run_server(identity, int(port), history_session, session_path)


if __name__ == "__main__":
    main()
