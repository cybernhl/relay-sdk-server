import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from relay_sdk_server.sdk import RelayServerSdk  # noqa
from relay_sdk_server.server_agent import ServerAgent  # noqa
from relay_sdk_server.common import Identity
from relay_sdk_server.server_group import (
    CertificateError, MultiClientKVStore, QuotaExceeded, ServerGroup,
    issue_member_certificate)

def test_multi_client_isolation_and_cap():
    # SPEC 19.1: one server, many clients, namespaced KV + concurrency cap
    store = MultiClientKVStore(max_concurrent_per_client=1)
    store.open_session("client-A", "s1", quota_total=10)
    store.open_session("client-B", "s1", quota_total=10)
    store.put_kv("client-A", "s1", "secret", "A-only")
    assert store.get_kv("client-B", "s1", "secret") is None  # isolation
    store.begin_txn("client-A", "s1", "t1")
    try:
        store.begin_txn("client-A", "s1", "t2")
        raise AssertionError("cap not enforced")
    except QuotaExceeded:
        pass
    store.begin_txn("client-B", "s1", "t1")  # other client unaffected

def test_member_cert_required():
    # SPEC 19.4: no/forged certificate cannot join the seller group
    now, far = 1_800_000_000_000, 1_800_086_400_000
    market, srv = Identity("marketplace"), Identity("server-1")
    group = ServerGroup("group-1", "seller-1",
                        Identity.from_pub("marketplace", market.pub_b64))
    group.add_member(issue_member_certificate(
        market, "seller-1", "server-1", srv.pub_b64, "primary", 0,
        "group-1", far, now_ms=now), now_ms=now)
    for bad in (None, issue_member_certificate(
            srv, "seller-1", "server-9", srv.pub_b64, "backup", 1,
            "group-1", far, now_ms=now)):
        try:
            group.add_member(bad, now_ms=now)
            raise AssertionError("bad cert accepted")
        except CertificateError:
            pass

if __name__ == "__main__":
    test_multi_client_isolation_and_cap(); test_member_cert_required()
    print("ok")
