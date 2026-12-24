"""Private Step 59 template reader for transport-verified camera jobs."""

from datetime import datetime, timezone

from .device_tls import DevicePeer
from .initial_admin_activation import ActivationDatabase


class RecognitionReader:
    def __init__(self, connect):
        self._database = ActivationDatabase(connect, "recognition_reader", scalar=True)

    @staticmethod
    def _binding(peer):
        # The caller supplies the peer injected by the existing verified TLS transport.
        if not isinstance(peer, DevicePeer) or not peer.not_before <= datetime.now(timezone.utc) < peer.expires:
            return None
        return peer.organization, peer.device, bytes.fromhex(peer.fingerprint), peer.expires

    def snapshot(self, peer):
        binding = self._binding(peer)
        if binding is None:
            return None
        return self._database.call("snapshot_facial_recognition", *binding)

    def revalidate(self, peer, snapshot):
        binding = self._binding(peer)
        return binding is not None and self._database.call("revalidate_facial_recognition", *binding, snapshot) is True
