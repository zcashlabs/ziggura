"""Wait for the signed discovery exchange on a private session."""
import time

from tools.support.node import LIMIT


def discovery(api, inbound, expected, known=1, imported=0):
    end = time.monotonic() + LIMIT
    while time.monotonic() < end:
        peers = api.call("getpeerinfo")
        for peer in peers:
            if peer["addr"] != f"127.0.0.1:{expected.udp}" or peer["inbound"] != inbound:
                continue
            d = peer.get("discovery")
            if (d and d["hello_verified"] and d["peers_received"] and d["services_received"]
                    and d["known_peers"] >= known and d["records_imported"] >= imported):
                assert d["remote_sequence"] > 0
                return d
        time.sleep(0.025)
    raise TimeoutError(f"signed discovery did not complete on {api.udp}: {peers}")
