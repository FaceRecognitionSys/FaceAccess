"""Deterministic isolated gate simulation. This module has no hardware transport."""

from dataclasses import dataclass
from time import monotonic
from uuid import UUID, uuid4

from .activation_crypto import VerificationUnavailable
from .device_tls import DevicePeer
from .initial_admin_activation import ActivationTransactionError


@dataclass(frozen=True)
class SimulationOutcome:
    command: UUID
    start: UUID
    event: UUID
    result: str


class GateSimulation:
    """One synthetic point. The caller serializes commands and sensor observations."""

    def __init__(self, database, peer: DevicePeer, clock=monotonic):
        self._db, self._clock = database, clock
        self._peer = (peer.organization, peer.device, bytes.fromhex(peer.fingerprint), peer.expires)
        self.state = "CLOSED"
        self._clear = None
        self._movement = None

    def _finish(self, result):
        _, command, start, _ = self._movement
        self._movement = None
        return (SimulationOutcome(command, start, uuid4(), result),) if command is not None else ()

    def begin(self, command):
        started = self._clock()
        start = uuid4()
        try:
            receipt = self._db.call("start_gate_simulation", *self._peer, command, start)
        except (ActivationTransactionError, VerificationUnavailable):
            return False, ()
        if receipt is None or self._clock() >= started + receipt["remaining_us"] / 1_000_000:
            return False, ()
        operation = receipt["operation"]
        if operation == "STOP":
            outcomes = self._finish("STOPPED") if self._movement is not None else ()
            self.state = "STOPPED"
            return True, (*outcomes, SimulationOutcome(command, start, uuid4(), "STOPPED"))
        if self._movement is not None or self.state == "FAULT":
            return False, (SimulationOutcome(command, start, uuid4(), "BUSY" if self._movement else "FAULT"),)
        if operation == "CLOSE" and self._clear is not True:
            return False, (SimulationOutcome(command, start, uuid4(), "OBSTACLE"),)
        self.state = "OPENING" if operation == "OPEN" else "CLOSING"
        self._movement = (operation, command, start, self._clock() + .2)
        return True, ()

    def advance(self):
        if self._movement is None or self._clock() < self._movement[3]:
            return ()
        self.state = "OPEN" if self._movement[0] == "OPEN" else "CLOSED"
        return self._finish("OPENED" if self.state == "OPEN" else "CLOSED")

    def obstacle(self, present):
        self._clear = None if present is None else not present
        if self.state == "CLOSING" and self._clear is not True:
            self.state = "STOPPED"
            return self._finish("OBSTACLE")
        return ()

    def passage(self):
        if self.state == "OPEN" and self._clear is True and self._movement is None:
            self.state = "CLOSING"
            self._movement = ("CLOSE", None, None, self._clock() + .2)

    def fault(self):
        self._clear = None
        self.state = "FAULT"
        return self._finish("FAULT") if self._movement is not None else ()

    def emergency_egress(self):
        """Inject a local simulation observation without consulting any remote service."""
        outcomes = self._finish("STOPPED") if self._movement is not None else ()
        self._clear = None
        self.state = "OPEN"
        return outcomes

    def record(self, outcome):
        return self._db.call("finish_gate_simulation", *self._peer, outcome.command, outcome.start, outcome.event, outcome.result)

    def record_observation(self, event, kind):
        return self._db.call("record_gate_simulation_observation", *self._peer, event, kind)
