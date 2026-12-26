"""Private, same-host diagnostics for the isolated gate simulator."""

from dataclasses import dataclass
from threading import Lock
from time import monotonic_ns
from uuid import UUID

from psycopg import Error as DatabaseError

from .activation_crypto import VerificationUnavailable


BUFFER_LIMIT = 8
RECENT_LIMIT = 16
LIFETIME_NS = 5_000_000_000
RETRY_NS = 250_000_000
MAX_ATTEMPTS = 3
OBSERVATIONS = frozenset({"PASSAGE_DETECTED", "OBSTACLE_DETECTED", "EMERGENCY_EGRESS"})


@dataclass(frozen=True)
class Observation:
    event_id: UUID
    kind: str
    sampled_ns: int

    def current(self, now):
        return (isinstance(self.event_id, UUID) and self.event_id.int != 0
                and isinstance(self.kind, str) and self.kind in OBSERVATIONS
                and type(self.sampled_ns) is int and 0 <= self.sampled_ns <= now < self.sampled_ns + LIFETIME_NS)


class ControllerDiagnostics:
    """One controller, one communications pump and a nonblocking bounded input buffer."""

    def __init__(self, peer, probe, record, clock=monotonic_ns):
        self._peer, self._probe, self._record, self._clock = peer, probe, record, clock
        self._pending = {}
        self._recent = {}
        self._lock = Lock()
        self._link = "UNKNOWN"
        self._next_probe = 0
        self._probe_failures = 0

    def offer(self, event):
        now = self._clock()
        if not event.current(now) or not self._lock.acquire(blocking=False):
            return False
        try:
            self._expire(now)
            if (event.event_id in self._recent or len(self._recent) >= RECENT_LIMIT
                    or len(self._pending) >= BUFFER_LIMIT):
                return False
            self._recent[event.event_id] = event.sampled_ns + LIFETIME_NS
            self._pending[event.event_id] = (event, 0)
            return True
        finally:
            self._lock.release()

    def health(self):
        with self._lock:
            self._expire(self._clock())
            return {"link": self._link, "pending": len(self._pending)}

    def _expire(self, now):
        for event_id, deadline in tuple(self._recent.items()):
            if now >= deadline:
                self._recent.pop(event_id)
                self._pending.pop(event_id, None)

    def pump(self):
        """Call from the single communications workload. Sends at most one observation."""
        now = self._clock()
        with self._lock:
            self._expire(now)
            if now < self._next_probe:
                return
            head = next(iter(self._pending.values()), None)

        try:
            peer = self._probe()
        except (OSError, VerificationUnavailable):
            peer = None
        expected = self._peer
        verified = (type(peer) is dict and peer.get("device_type") == "GATE_CONTROLLER"
                    and (peer.get("organization_id"), peer.get("device_id"), peer.get("access_point_id"))
                    == expected)
        if not verified:
            with self._lock:
                self._failed(self._clock(), "DENIED" if peer is not None else "OFFLINE")
                if peer is not None:
                    self._pending.clear()
            return

        success = True
        if head:
            event, attempts = head
            if event.current(self._clock()):
                try:
                    success = self._record(event)
                except (OSError, DatabaseError, VerificationUnavailable):
                    success = None
        with self._lock:
            now = self._clock()
            self._expire(now)
            if head and self._pending.get(event.event_id) == head:
                if success is not None or attempts + 1 >= MAX_ATTEMPTS:
                    self._pending.pop(event.event_id)
                else:
                    self._pending[event.event_id] = (event, attempts + 1)
            if success is None:
                self._failed(now, "OFFLINE")
            else:
                self._link = "ONLINE"
                self._probe_failures = 0
                self._next_probe = now + RETRY_NS

    def _failed(self, now, state):
        self._link = state
        self._probe_failures = min(self._probe_failures + 1, MAX_ATTEMPTS)
        self._next_probe = now + RETRY_NS * 2**(self._probe_failures - 1)
