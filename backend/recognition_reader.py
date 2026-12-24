"""Private Step 59 template reader for transport-verified camera jobs."""

from datetime import datetime, timezone
from time import monotonic

from psycopg_pool import ConnectionPool

from .activation_runtime import serve
from .device_tls import DevicePeer
from .initial_admin_activation import ActivationDatabase

RECOGNITION_SNAPSHOT_LIMIT = 2 * 1024 * 1024


class RecognitionReader:
    def __init__(self, connect):
        self._database = ActivationDatabase(connect, "recognition_reader", scalar=True)

    @staticmethod
    def _binding(peer):
        # The caller supplies the peer injected by the existing verified TLS transport.
        if not isinstance(peer, DevicePeer) or not peer.not_before <= datetime.now(timezone.utc) < peer.expires:
            return None
        return peer.organization, peer.device, bytes.fromhex(peer.fingerprint), peer.expires

    def snapshot(self, peer, *, statement_timeout_ms=None):
        binding = self._binding(peer)
        if binding is None:
            return None
        return self._database.call("snapshot_facial_recognition", *binding, statement_timeout_ms=statement_timeout_ms)

    def revalidate(self, peer, snapshot, *, statement_timeout_ms=None):
        binding = self._binding(peer)
        return binding is not None and self._database.call(
            "revalidate_facial_recognition", *binding, snapshot, statement_timeout_ms=statement_timeout_ms) is True


def run_recognition_reader(connection, db_options):
    """Serve only the verified peer handoff over the private orchestrator pipe."""
    with ConnectionPool(kwargs=db_options, min_size=0, max_size=1, timeout=2, num_workers=1, open=True,
                        check=ConnectionPool.check_connection) as pool:
        reader = RecognitionReader(pool.connection)

        def dispatch(operation, *, peer, deadline, snapshot=None):
            timeout = int((deadline-monotonic())*1000)
            if timeout <= 0:
                return None
            device = DevicePeer(peer["organization"], peer["device"], peer["fingerprint"],
                                datetime.fromisoformat(peer["not_before"]), datetime.fromisoformat(peer["expires"]))
            if operation == "snapshot" and snapshot is None:
                return reader.snapshot(device, statement_timeout_ms=timeout)
            if operation == "revalidate" and isinstance(snapshot, str):
                return reader.revalidate(device, snapshot, statement_timeout_ms=timeout)
            return None

        serve(connection, dispatch, response_limit=RECOGNITION_SNAPSHOT_LIMIT)
