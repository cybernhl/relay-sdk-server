"""Shared peer logic: init registration, SPEC 18.6 topic1 entrance/ack/
completion-report + init detach, broker-real connect, hello."""
import os, secrets, threading, time

from .common import (CryptoFailure, HelloSession, Identity, MqttConn, canon,
                     SessionCrypto, atomic_write_json, b64e,
                     completion_report_msg, heartbeat_msg, init_ready_msg,
                     load_json, log, match_ack_msg, open_sealed, sha256_hex, sign_obj,
                     verify_obj)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from .camouflage import CamouflageError, unwrap_obj
from .cover_traffic import CoverTrafficError, classify_cover
from .init_brokers import (InitBrokerManager, load_initial_init_brokers,
                           open_backup_offer, verify_tls_fingerprint)

RUNTIME = os.path.join(os.path.dirname(__file__), "..", "runtime")
SDK_VERSION = "relay-sdk-poc-0.3"


class Peer:
    role = "peer"

    def __init__(self, cfg, ident_cfg):
        self.cfg = cfg
        self.id = ident_cfg["id"]
        self.identity = Identity(self.id, ident_cfg["priv"])
        self.ident_cfg = ident_cfg
        self.platform_pub = Identity.from_pub("platform", cfg["platform"]["pub"])
        self.ca = cfg.get("tls_ca")
        self.handshake = None
        self.peer_identity = None
        self.hello = None
        self.session_ready = threading.Event()
        self.session_closed = threading.Event()
        self.settlement = None
        self.init_mqtt = None
        self.real_mqtt = None
        self.prefix = None
        self.crypto = None
        self.aborted = False
        # X25519 encryption key for sealed entrance/match messages (18.6)
        self.enc_priv = X25519PrivateKey.generate()
        self.enc_pub_b64 = b64e(self.enc_priv.public_key().public_bytes_raw())
        self.match_ctx = None        # sealed init entrance (topic1/passphrase)
        self.pending_handshake = None  # sealed match msg, acked not yet connected
        self.init_detached = False
        self.queued_receipts = []
        self.end_sent = False
        # test hooks: comma sequence consumed per match, e.g.
        # RELAY_MATCH_FAIL_SEQUENCE=bad-passphrase,skip-ack
        self._fail_sequence = [x for x in os.environ.get(
            "RELAY_MATCH_FAIL_SEQUENCE", "").split(",") if x]
        self._fail_mode = None
        self._completion_delay_s = float(
            os.environ.get("RELAY_DELAY_COMPLETION_S", "0") or 0)
        self._last_topic1_msg = None    # for idempotent resend on reconnect
        self._heartbeat_topic = None
        self._peer_last_seen = None
        self._presence_hb_started = False
        self._handled_failed = set()
        # SPEC 18.10: SDK built-in initial init broker (decoded in memory
        # only) + backup switching state machine, no public interface
        initial = load_initial_init_brokers(cfg)[0]
        self.init_mgr = InitBrokerManager(
            initial,
            failure_threshold=int(cfg.get("init_failure_threshold", 3)),
            cooldown_s=float(cfg.get("init_switch_cooldown_s", 5)))
        self._intentional_init_detach = False
        self._init_failure_thread = None
        # pinned platform keys current+next (18.11), decoded with SDK config
        plat = cfg.get("platform") or {}
        self._pinned_platform_keys = {
            plat.get("key_id", "platform-2026-1"): plat.get("pub"),
            plat.get("next_key_id", "platform-2026-2"): plat.get("next_pub")}
        self._pinned_platform_keys = {k: v for k, v in
                                      self._pinned_platform_keys.items() if v}
        self._revoked_key_ids = plat.get("revoked_key_ids") or []
        self._last_backup_version = 0
        self._tamper_queue = self._load_tamper_queue()
        self.cover_ignored = 0   # SPEC 18.16 verified decoys ignored

    # ---------- SPEC 18.12 tamper reporting ----------
    def _tamper_queue_path(self):
        return os.path.join(RUNTIME, f"{self.id}-tamper-queue.json")

    def _load_tamper_queue(self):
        try:
            return load_json(self._tamper_queue_path())
        except Exception:
            return []

    def _save_tamper_queue(self):
        try:
            atomic_write_json(self._tamper_queue_path(), self._tamper_queue)
        except Exception:
            pass

    def report_tamper(self, failure, content, shop_order_id=None,
                      attempt=None):
        """Verification failure must be reported: failure type, tampered
        content hash, time, SDK version, order/attempt, device identity
        signature. Via current init private/control topic; offline queued
        in internal storage and flushed on reconnect, never dropped.
        Hash + type only, no plaintext, no counterparty identity."""
        ctx = self.match_ctx or {}
        report = sign_obj(self.identity, {
            "type": "tamper-report", "peer_id": self.id, "role": self.role,
            "failure": str(failure),
            "content_hash": sha256_hex(canon(content)),
            "ts": int(time.time() * 1000), "sdk_version": SDK_VERSION,
            "shop_order_id": shop_order_id or ctx.get("shop_order_id"),
            "attempt": attempt if attempt is not None
            else self.init_mgr.attempt})
        if self.init_connected:
            self.init_mqtt.publish(
                f"relay/init/control/{self.id}/tamper-report", report)
            log(self.id, f"tamper report sent: {failure} "
                         f"hash={report['content_hash'][:12]}")
        else:
            self._tamper_queue.append(report)
            self._save_tamper_queue()
            log(self.id, f"tamper report queued offline: {failure} "
                         f"(queue={len(self._tamper_queue)})")
        return report

    def flush_tamper_queue(self):
        if not self.init_connected or not self._tamper_queue:
            return 0
        queued, self._tamper_queue = self._tamper_queue, []
        for report in queued:
            self.init_mqtt.publish(
                f"relay/init/control/{self.id}/tamper-report", report)
        self._save_tamper_queue()
        log(self.id, f"flushed {len(queued)} queued tamper report(s)")
        return len(queued)


    def registration_payload(self):
        raise NotImplementedError

    def _reg(self):
        payload = self.registration_payload()
        payload["init_status"] = self.init_mgr.status()
        payload["enc_pub"] = self.enc_pub_b64
        return sign_obj(self.identity, payload)

    def _connect_init(self):
        broker = self.init_mgr.active
        self.init_mqtt = MqttConn(
            f"init-{self.id}", broker["host"], int(broker["port"]),
            self.ident_cfg["init_username"], self.ident_cfg["init_password"],
            ca_file=self.ca, on_message=self.on_init_msg,
            on_connect_cb=self._on_init_reconnect,
            on_disconnect_cb=self._on_init_disconnect)
        self.init_mqtt.connect()
        self.init_detached = False
        self._intentional_init_detach = False
        self.init_mgr.record_success()
        # subscribe private inbox BEFORE registering so messages cannot be missed
        for suffix in ("handshake", "session-closed", "init-entrance",
                       "match-failed", "backup-init"):
            self.init_mqtt.subscribe(f"relay/init/private/{self.id}/{suffix}")
        if self.match_ctx and self.match_ctx.get("topic1"):
            self.init_mqtt.subscribe(self.match_ctx["topic1"])
        self.flush_tamper_queue()

    def _on_init_disconnect(self):
        """Backup init failure: anti-flap fallback to initial (18.10).
        Intentional detach (after completion report) is not a failure."""
        if self._intentional_init_detach or not self.init_mgr.on_backup:
            return
        def _watch():
            # consecutive failures while backup stays unreachable
            for _ in range(self.init_mgr.failure_threshold + 2):
                if self._intentional_init_detach or self.init_connected:
                    return
                target = self.init_mgr.record_failure()
                if target is not None:
                    log(self.id, "backup init broker failed (threshold+"
                                 "cooldown): falling back to initial init "
                                 f"broker attempt={self.init_mgr.attempt} "
                                 "new topic+passphrase")
                    try:
                        self._connect_init()
                        self.init_mqtt.publish(
                            f"relay/init/register/{self.id}", self._reg())
                        if self.match_ctx and self.match_ctx.get("topic1"):
                            self.init_mqtt.subscribe(self.match_ctx["topic1"])
                        self.save_status("registered")
                    except Exception as e:
                        log(self.id, f"initial init fallback failed: {e}")
                    return
                time.sleep(1)
        if self._init_failure_thread and self._init_failure_thread.is_alive():
            return
        self._init_failure_thread = threading.Thread(target=_watch, daemon=True)
        self._init_failure_thread.start()

    def handle_backup_offer(self, sealed):
        """SPEC 18.11: verify ALL of platform inner signature (pinned key
        by key_id), sealed recipient+account/role binding, version
        monotonic+expiry, TLS fingerprint pinning, and marketplace
        challenge-response on the backup broker. Any failure: do not
        store, do not switch, stay on current init, report hash+type."""
        def reject(reason):
            log(self.id, f"REJECT backup init offer: {reason}; staying on "
                         f"{self.init_mgr.active.get('source')} init")
            self.save_status("backup-offer-rejected")
            self.report_tamper(f"backup_offer:{reason}", sealed)
            return False
        try:
            offer = open_backup_offer(
                self.enc_priv, self.id, sealed, self.platform_pub,
                min_attempt=self._last_backup_version + 1,
                pinned_keys=self._pinned_platform_keys or None,
                revoked_key_ids=self._revoked_key_ids,
                expect_role=self.role)
        except Exception as e:
            return reject(str(e))
        broker = offer["broker"]
        if not verify_tls_fingerprint(broker["host"], broker["port"],
                                      offer.get("tls_fingerprint"),
                                      ca_file=self.ca):
            return reject("tls_fingerprint_mismatch")
        # connectivity probe: challenge on backup topic, marketplace must
        # answer with platform-signed response before we switch
        nonce = secrets.token_hex(16)
        topic = offer["topic"]
        responses = []
        probe_ok = False
        try:
            probe = MqttConn(f"init-{self.id}", broker["host"],
                             int(broker["port"]),
                             self.ident_cfg["init_username"],
                             self.ident_cfg["init_password"],
                             ca_file=self.ca,
                             on_message=lambda t, pl, pr: responses.append(pl))
            probe.connect(timeout=5)
            probe.subscribe(topic)
            time.sleep(0.3)   # let SUBACK land before challenge/response
            challenge = sign_obj(self.identity, {
                "type": "backup-challenge", "account_id": self.id,
                "nonce": nonce, "ts": int(time.time() * 1000)})
            probe.publish(topic, challenge)
            deadline = time.time() + float(
                self.cfg.get("backup_challenge_timeout_s", 5))
            last_pub = time.time()
            while time.time() < deadline:
                if time.time() - last_pub > 1:
                    probe.publish(topic, challenge)   # idempotent resend
                    last_pub = time.time()
                for r in responses:
                    if r.get("type") == "backup-challenge-response" and \
                            r.get("nonce") == nonce and \
                            r.get("account_id") == self.id and \
                            verify_obj(self.platform_pub, r):
                        probe_ok = True
                        break
                if probe_ok:
                    break
                time.sleep(0.1)
            probe.disconnect()
        except Exception as e:
            log(self.id, f"backup init probe error: {e}")
        if not probe_ok:
            return reject("challenge_no_response")
        self._last_backup_version = int(offer["version"])
        switched = self.init_mgr.offer_backup(broker, True)
        if switched is None:
            return False
        log(self.id, f"backup init verified (sig/fingerprint/challenge): "
                     f"switching primary to {broker['host']}:{broker['port']} "
                     f"source={broker.get('source')} "
                     f"attempt={self.init_mgr.attempt} new topic+passphrase")
        old = self.init_mqtt
        self._intentional_init_detach = True
        try:
            if old:
                old.disconnect()
        except Exception:
            pass
        self._connect_init()
        self.init_mqtt.publish(f"relay/init/register/{self.id}", self._reg())
        if self.match_ctx and self.match_ctx.get("topic1"):
            self.init_mqtt.subscribe(self.match_ctx["topic1"])
        self.save_status("registered")
        return True

    def _on_init_reconnect(self):
        """Init broker reconnect: resubscribe + idempotent resend of the
        current step message (platform dedupes by order+step+hash)."""
        for suffix in ("handshake", "session-closed", "init-entrance",
                       "match-failed", "backup-init"):
            self.init_mqtt.subscribe(f"relay/init/private/{self.id}/{suffix}")
        if self.match_ctx and self.match_ctx.get("topic1"):
            self.init_mqtt.subscribe(self.match_ctx["topic1"])
            if self._last_topic1_msg is not None:
                self.init_mqtt.publish(self.match_ctx["topic1"],
                                       self._last_topic1_msg)
                log(self.id, "init reconnected: resent current step message "
                             "(idempotent)")

    def start_init(self):
        self._connect_init()
        reg = self._reg()
        self.init_mqtt.publish(f"relay/init/register/{self.id}", reg)
        log(self.id, "registered on init broker, waiting init entrance/handshake")
        self.save_status("registered")

    def reconnect_init(self):
        """Temporarily detached peers reconnect init for receipts/session
        end/dispute/crypto-failure reporting (SPEC 18.6)."""
        if self.init_mqtt and self.init_mqtt.is_connected:
            return
        self._connect_init()
        log(self.id, "reconnected init broker (receipts/session-end/report)")
        self.flush_receipts()

    def detach_init(self):
        self._intentional_init_detach = True
        if self.init_mqtt:
            self.init_mqtt.disconnect()
        self.init_detached = True
        log(self.id, "detached from init broker (data plane on broker real only)")

    @property
    def init_connected(self):
        return bool(self.init_mqtt and self.init_mqtt.is_connected)

    def on_init_msg(self, topic, payload, props):
        if topic.startswith("relay/topic1/"):
            self.on_topic1_msg(topic, payload)
        elif topic.endswith("/backup-init"):
            self.handle_backup_offer(payload)
        elif topic.endswith("/init-entrance"):
            self.handle_init_entrance(payload)
        elif topic.endswith("/match-failed"):
            if payload.get("match_id") in self._handled_failed:
                return   # retained notice replay dedupe
            if verify_obj(self.platform_pub, payload):
                self._handled_failed.add(payload.get("match_id"))
                log(self.id, f"match failed: {payload.get('reason')}, "
                             "escrow refunded, entrance invalidated, re-registering")
                # peer may be detached from init (already reported): notify
                # it over broker real presence so it reconnects/re-registers
                try:
                    if self.real_mqtt and self.prefix and self.handshake:
                        self.real_mqtt.publish(
                            f"{self.prefix}/{self.id}/presence",
                            sign_obj(self.identity,
                                     {"type": "match-failed-notice",
                                      "match_id": self.handshake["match_id"],
                                      "reason": payload.get("reason")}))
                except Exception:
                    pass
                self.match_ctx = None
                self.pending_handshake = None
                self.save_status("match-failed")
                self.init_mqtt.publish(f"relay/init/register/{self.id}", self._reg())
        elif topic.endswith("/handshake"):
            self.handle_handshake(payload)
        elif topic.endswith("/session-closed"):
            if verify_obj(self.platform_pub, payload):
                self.settlement = payload.get("settlement")
                self.session_closed.set()
                self.session_ready.clear()
                reason = payload.get("reason")
                log(self.id, f"session closed by platform reason={reason}")
                self.save_status("closed")
                if self.crypto:
                    self.crypto.destroy()
                if reason == "crypto_failure":
                    # re-pairing must be a NEW match with new keys (SPEC 16.3)
                    self.reset_for_rematch()
                    reg = self._reg()
                    self.init_mqtt.publish(f"relay/init/register/{self.id}", reg)
                    log(self.id, "re-registered for new match after crypto abort")
                elif self.match_ctx and self.match_ctx.get("shop_order_id"):
                    # marketplace session done: register again for next seat
                    self.reset_for_rematch()
                    self.init_mqtt.publish(f"relay/init/register/{self.id}",
                                           self._reg())
                    log(self.id, "re-registered after marketplace session")

    # ---------- SPEC 18.6: init entrance -> topic1 match -> ack ----------
    def handle_init_entrance(self, sealed):
        try:
            entrance = open_sealed(self.enc_priv, self.id, sealed,
                                   self.platform_pub)
        except Exception as e:
            log(self.id, f"REJECT sealed init entrance: {e}")
            self.report_tamper(f"sealed_entrance:{e}", sealed)
            return
        if entrance.get("role") != self.role:
            return
        self.match_ctx = entrance
        self.init_mqtt.subscribe(entrance["topic1"])
        if self.role == "server":
            self._start_heartbeat(entrance)
        if not entrance.get("shop_order_id"):
            # seller standby: listed, waiting on topic1 for a buyer
            log(self.id, "standby on init topic1 (broker real config hosted, "
                         "not public)")
            self.save_status("standby-topic1")
            return
        self._fail_mode = self._fail_sequence.pop(0) if self._fail_sequence else None
        passphrase = entrance["passphrase"]
        if self._fail_mode == "bad-passphrase":
            passphrase = "wrong-passphrase-for-test"
            log(self.id, "TEST: init-ready with wrong passphrase proof")
        ready = init_ready_msg(self.identity, entrance["shop_order_id"],
                               entrance["match_id"], self.role, passphrase,
                               entrance["expires_at"])
        self._last_topic1_msg = ready
        self.init_mqtt.publish(entrance["topic1"], ready)
        log(self.id, "init entrance opened (init broker+topic1+passphrase only, "
                     "no broker real yet); init-ready sent on topic1")
        self.save_status("init-entrance")

    def _start_heartbeat(self, entrance):
        """Seller online proof: periodic signed heartbeat on topic1."""
        topic = entrance["topic1"]
        if self._heartbeat_topic == topic:
            return
        self._heartbeat_topic = topic
        listing_id = entrance.get("listing_id")
        passphrase = entrance["passphrase"]
        def _beat():
            while self._heartbeat_topic == topic:
                if self.init_connected:
                    try:
                        self.init_mqtt.publish(
                            topic, heartbeat_msg(self.identity, listing_id,
                                                 passphrase))
                    except Exception:
                        pass
                time.sleep(2)
        threading.Thread(target=_beat, daemon=True).start()
        # immediate first beat so present/order checks see online quickly
        try:
            self.init_mqtt.publish(topic, heartbeat_msg(
                self.identity, listing_id, passphrase))
        except Exception:
            pass

    def on_topic1_msg(self, topic, payload):
        ctx = self.match_ctx
        if not ctx or topic != ctx.get("topic1"):
            return
        # SPEC 18.16: verified decoy cover -> ignore, no state change.
        # Forged decoy claim -> tamper report, never treated as cover.
        try:
            if classify_cover(payload, self.enc_priv, self.id,
                              self.platform_pub,
                              self.enc_pub_b64) == "cover":
                self.cover_ignored += 1
                return
        except CoverTrafficError as e:
            log(self.id, f"REJECT forged decoy cover: {e}")
            self.report_tamper(f"forged_decoy:{e}", payload)
            return
        if payload.get("type") == "note":
            # SPEC 18.15 camouflage wrap around the sealed envelope
            try:
                payload = unwrap_obj(payload)
            except (CamouflageError, ValueError) as e:
                log(self.id, f"REJECT camouflage match message: {e}")
                self.report_tamper(f"camouflage_match:{e}", payload)
                return
        if payload.get("type") == "sealed-match" \
                and payload.get("recipient_id") == self.id:
            try:
                hs = open_sealed(self.enc_priv, self.id, payload,
                                 self.platform_pub)
            except Exception as e:
                log(self.id, f"REJECT sealed match message: {e}")
                self.report_tamper(f"sealed_match:{e}", payload)
                return
            # Do NOT connect broker real yet: ack first (SPEC 18.6 step 5).
            self.pending_handshake = hs
            if self._fail_mode == "skip-ack":
                log(self.id, "TEST: sealed match received, skipping ack")
                self.save_status("match-sent-no-ack")
                return
            ack = match_ack_msg(self.identity, ctx["shop_order_id"],
                                ctx["match_id"], self.role,
                                hs["match_msg_hash"], ctx["passphrase"],
                                ctx["expires_at"])
            self._last_topic1_msg = ack
            self.init_mqtt.publish(topic, ack, retain=True)
            if self._fail_mode == "duplicate-ack":
                self.init_mqtt.publish(topic, ack, retain=True)
                log(self.id, "TEST: duplicate ack resent (must dedupe)")
            log(self.id, "sealed match message opened; match-ack sent "
                         "(identity sig + msg hash + passphrase proof), "
                         "not connecting broker real before both ack")
            self.save_status("match-acked")
        elif payload.get("type") == "proceed-handshake":
            if not verify_obj(self.platform_pub, payload):
                log(self.id, "REJECT proceed-handshake: platform sig invalid")
                return
            if not self.pending_handshake or \
                    payload.get("match_id") != ctx.get("match_id") or \
                    payload.get("match_msg_hash") != \
                    self.pending_handshake.get("match_msg_hash"):
                log(self.id, "REJECT proceed-handshake: no acked match message")
                return
            log(self.id, "both acked; proceeding to broker real hello")
            hs, self.pending_handshake = self.pending_handshake, None
            self.handle_handshake(hs)

    def report_completion_and_detach(self):
        """SPEC 18.6 steps 7-8: signed completion report on init topic1,
        then temporarily detach from init. Data plane stays on broker real."""
        ctx = self.match_ctx
        transcript_hash = self.hello.transcript_hash
        def _report():
            delay = self._completion_delay_s
            if self._fail_mode == "delay-report":
                delay += 8
                log(self.id, "TEST: delaying completion report (single-report "
                             "timeout scenario)")
            if delay:
                time.sleep(delay)
            if self.match_ctx is not ctx:
                return   # match already voided/reset; do not report stale
            report = completion_report_msg(
                self.identity, ctx["shop_order_id"], ctx["match_id"], self.role,
                transcript_hash, ctx["passphrase"],
                ctx["expires_at"])
            self._last_topic1_msg = report
            info = self.init_mqtt.publish(ctx["topic1"], report, retain=True)
            try:
                info.wait_for_publish(timeout=5)
            except Exception:
                pass
            log(self.id, "completion report sent on init topic1 "
                         "(sig bound to order + hello transcript hash)")
            self.detach_init()
            self.save_status("ready")
        threading.Thread(target=_report, daemon=True).start()

    def handle_handshake(self, hs):
        if not verify_obj(self.platform_pub, hs):
            log(self.id, "REJECT handshake: platform signature invalid")
            self.report_tamper("handshake_sig_invalid", hs)
            return
        if hs["role"] != self.role:
            log(self.id, "REJECT handshake: role mismatch")
            return
        peer = Identity.from_pub(hs["peer_id"], hs["peer_pub"])
        if peer.fingerprint != hs["peer_fingerprint"]:
            log(self.id, "REJECT handshake: peer fingerprint mismatch")
            return
        self.handshake = hs
        self.peer_identity = peer
        self.prefix = hs["broker_real"]["topic_prefix"]
        log(self.id, f"handshake verified match={hs['match_id']} peer={hs['peer_id']} "
                     f"broker_real={hs['broker_real']['host']}:{hs['broker_real']['port']}")
        self.connect_real()

    def real_subscriptions(self):
        raise NotImplementedError

    def on_real_msg(self, topic, payload, props):
        raise NotImplementedError

    def connect_real(self):
        hs = self.handshake
        br = hs["broker_real"]
        self.real_mqtt = MqttConn(
            f"{hs['match_id']}-{self.role}", br["host"], br["port"],
            br["username"], br["password"],
            ca_file=br.get("tls_ca", self.ca), tls=br.get("tls", True),
            on_message=self._real_dispatch)
        self.real_mqtt.connect()
        peer_role = "server" if self.role == "client" else "client"
        client_id = self.id if self.role == "client" else hs["peer_id"]
        server_id = hs["peer_id"] if self.role == "client" else self.id
        self.crypto = SessionCrypto(self.role, hs["match_id"], client_id, server_id)
        self.aborted = False
        self.session_ready.clear()
        self.session_closed.clear()
        transcript = {"handshake_nonce": hs["nonce"], "session": hs["session"],
                      "broker_host": br["host"], "expires_at": hs["expires_at"]}
        self._transcript = transcript
        self.hello = HelloSession(self.identity, self.peer_identity, hs["match_id"], self.role,
                                  client_id, server_id, br["host"], hs["expires_at"],
                                  my_eph_pub=self.crypto.eph_pub_b64,
                                  transcript_extra=transcript)
        # subscribe only after hello exists: a retained peer challenge
        # delivered earlier would be dropped by _real_dispatch
        self.real_mqtt.subscribe(f"{self.prefix}/hello/{peer_role}")
        for t in self.real_subscriptions():
            self.real_mqtt.subscribe(t)
        challenge = self.hello.challenge_msg()
        if self._fail_mode == "bad-hello":
            challenge = dict(challenge)
            challenge["challenge"] = "AAAA" + challenge["challenge"][4:]
            log(self.id, "TEST: sending tampered hello challenge "
                         "(handshake failure scenario)")
        self.real_mqtt.publish(f"{self.prefix}/hello/{self.role}", challenge, retain=True)
        self._start_presence_heartbeat()
        log(self.id, "connected broker real, hello challenge sent")
        self.save_status("verifying")

    def _real_dispatch(self, topic, payload, props):
        if not self.prefix or not topic.startswith(self.prefix + "/") or self.hello is None:
            return  # stale connection from previous match
        peer_role = "server" if self.role == "client" else "client"
        if topic == f"{self.prefix}/hello/{peer_role}":
            try:
                replies = self.hello.handle(payload)
            except ValueError as e:
                log(self.id, f"HELLO FAILED: {e}")
                self.save_status("hello-failed")
                return
            if self.hello.peer_eph_pub and self.crypto.send_key is None:
                self.crypto.derive(self.hello.peer_eph_pub, self._transcript)
                log(self.id, "session keys derived (X25519+HKDF)")
            for r in replies:
                self.real_mqtt.publish(f"{self.prefix}/hello/{self.role}", r)
            if self.hello.complete and not self.session_ready.is_set():
                self.session_ready.set()
                log(self.id, "hello verified both ways, session READY")
                self.save_status("ready")
                if self.match_ctx and self.match_ctx.get("shop_order_id"):
                    self.report_completion_and_detach()
                else:
                    self.init_mqtt.publish(
                        f"relay/init/control/{self.id}/ready",
                        sign_obj(self.identity, {"match_id": self.handshake["match_id"],
                                                 "id": self.id}))
                self.on_session_ready()
            return
        if topic.endswith("/presence"):
            self.on_presence(payload)
            return
        self.on_real_msg(topic, payload, props)

    def _start_presence_heartbeat(self):
        """Broker-real session heartbeat after init detach (SPEC 18.7):
        peer silence beyond the timeout ends the session for settlement."""
        if self._presence_hb_started:
            return
        self._presence_hb_started = True
        self._peer_last_seen = time.time()
        timeout_s = float(self.cfg.get("session_heartbeat_timeout_s", 30))
        def _beat():
            while True:
                time.sleep(5)
                if not self.session_ready.is_set() or not self.real_mqtt \
                        or not self.prefix or not self.handshake:
                    continue
                try:
                    self.real_mqtt.publish(
                        f"{self.prefix}/{self.id}/presence",
                        sign_obj(self.identity,
                                 {"type": "presence-heartbeat",
                                  "match_id": self.handshake["match_id"]}))
                except Exception:
                    pass
                if self._peer_last_seen and \
                        time.time() - self._peer_last_seen > timeout_s:
                    log(self.id, "peer presence heartbeat timeout; "
                                 "ending session for settlement")
                    self.session_ready.clear()
                    self.end_session_via_init("peer_heartbeat_timeout")
                    self._peer_last_seen = time.time()
        threading.Thread(target=_beat, daemon=True).start()

    def on_presence(self, payload):
        """Broker-real presence notices (session end / crypto abort) so a
        detached peer reconnects init for receipts and session-closed."""
        if payload.get("type") == "match-result":
            # SDK-internal outcome: integrator sees success or timeout-void
            if not verify_obj(self.platform_pub, payload):
                return
            if payload.get("match_id") != (self.handshake or {}).get("match_id"):
                return
            if payload.get("result") == "completed":
                log(self.id, "SDK: match completed confirmed by marketplace")
                self.save_status("ready")
            else:
                if payload.get("match_id") in self._handled_failed:
                    return
                self._handled_failed.add(payload.get("match_id"))
                log(self.id, f"SDK: match void ({payload.get('reason')}), "
                             "refund to account balance; re-registering")
                self.session_ready.clear()
                self.reset_for_rematch()
                self.reconnect_init()
                self.init_mqtt.publish(f"relay/init/register/{self.id}",
                                       self._reg())
                self.save_status("match-failed")
            return
        if not self.peer_identity or not verify_obj(self.peer_identity, payload):
            return
        if payload.get("match_id") != (self.handshake or {}).get("match_id"):
            return
        self._peer_last_seen = time.time()
        if payload.get("type") == "presence-heartbeat":
            return
        if payload.get("type") == "match-failed-notice":
            log(self.id, "match failed notice via broker real presence; "
                         "reconnecting init and re-registering")
            self.session_ready.clear()
            self.reset_for_rematch()
            self.reconnect_init()
            self.init_mqtt.publish(f"relay/init/register/{self.id}", self._reg())
            self.save_status("match-failed")
            return
        if payload.get("type") == "session-end-notice":
            self.end_session_via_init(payload.get("reason", "peer_session_end"))
        elif payload.get("type") == "crypto-abort-notice":
            log(self.id, "peer crypto abort notice; reconnecting init")
            self.reconnect_init()

    def end_session_via_init(self, reason):
        if self.end_sent:
            return
        self.end_sent = True
        def _send():
            time.sleep(0.3)   # let final receipts queue first
            self.reconnect_init()
            self.flush_receipts()
            self.init_mqtt.publish(
                f"relay/init/control/{self.id}/session-end",
                sign_obj(self.identity, {"match_id": self.handshake["match_id"],
                                         "reason": reason}))
            log(self.id, f"session-end sent via init ({reason})")
        threading.Thread(target=_send, daemon=True).start()

    def reset_for_rematch(self):
        self.handshake = None
        self.hello = None
        self.crypto = None
        self.match_ctx = None
        self.pending_handshake = None
        self.end_sent = False
        self.session_ready.clear()
        self.session_closed.clear()
        self.reset_session_state()

    def reset_session_state(self):
        pass

    def abort_crypto(self, failure: CryptoFailure):
        """Zero tolerance (SPEC 16.3): abort session, destroy keys, report platform."""
        if self.aborted:
            return
        self.aborted = True
        direction = self.crypto.direction_recv if self.crypto else "unknown"
        log(self.id, f"CRYPTO FAILURE {failure.reason} dir={direction} seq={failure.seq} "
                     f"txn={failure.txn_id} -> aborting session, destroying keys")
        match_id = self.handshake["match_id"] if self.handshake else None
        if self.crypto:
            self.crypto.destroy()
        self.session_ready.clear()
        self.save_status("crypto-aborted", {"failure": failure.reason})
        report = sign_obj(self.identity, {
            "match_id": match_id, "reporter": self.id, "direction": direction,
            "seq": failure.seq, "txn_id": failure.txn_id,
            "failure": failure.reason, "ciphertext_hash": failure.ciphertext_hash,
        })
        try:
            if self.real_mqtt and self.prefix:
                self.real_mqtt.publish(
                    f"{self.prefix}/{self.id}/presence",
                    sign_obj(self.identity, {"type": "crypto-abort-notice",
                                             "match_id": match_id}))
        except Exception:
            pass
        try:
            self.reconnect_init()
            self.init_mqtt.publish(f"relay/init/control/{self.id}/crypto-failure", report)
        except Exception as e:
            log(self.id, f"crypto-failure report failed: {e}")
        if self.real_mqtt:
            self.real_mqtt.disconnect()

    def on_session_ready(self):
        pass

    def send_receipt(self, receipt):
        if self.init_connected:
            self.init_mqtt.publish(f"relay/init/receipt/{self.id}", receipt)
        else:
            # detached from init during session: buffer for reconciliation
            self.queued_receipts.append(receipt)

    def flush_receipts(self):
        queued, self.queued_receipts = self.queued_receipts, []
        for receipt in queued:
            self.init_mqtt.publish(f"relay/init/receipt/{self.id}", receipt)
        if queued:
            log(self.id, f"flushed {len(queued)} queued receipt(s) via init")

    def save_status(self, state, extra=None):
        data = {"id": self.id, "role": self.role, "state": state,
                "match_id": self.handshake["match_id"] if self.handshake else None,
                "init_connected": self.init_connected,
                "init_detached": self.init_detached,
                **self.init_mgr.status()}
        if extra:
            data.update(extra)
        atomic_write_json(os.path.join(RUNTIME, f"{self.id}-status.json"), data)


def load_peer_cfg(ident_id):
    cfg = load_json(os.path.join(RUNTIME, "config.json"))
    ident = next(i for i in cfg["identities"] if i["id"] == ident_id)
    return cfg, ident
