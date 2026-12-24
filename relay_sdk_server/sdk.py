"""Server SDK facade: ack/handshake/completion handled internally;
integrators only see session state. Processing callbacks are the
prepare-request / process-response hooks in server_agent."""
from .server_agent import ServerAgent

class RelayServerSdk:
    def __init__(self, cfg, ident_cfg):
        self._peer = ServerAgent(cfg, ident_cfg)
    def start(self):
        self._peer.start_init(); return self
    @property
    def session_ready(self):
        return self._peer.session_ready.is_set()
    @property
    def match_outcome(self):
        return "ready" if self.session_ready else getattr(self._peer, "_sdk_state", "pending")
