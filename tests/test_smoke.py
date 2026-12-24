import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from relay_sdk_server.sdk import RelayServerSdk  # noqa
from relay_sdk_server.server_agent import ServerAgent  # noqa
print("ok")
