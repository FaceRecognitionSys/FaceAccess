"""Deterministic delivery contracts without network, custody or database access."""
import math
import unittest
from unittest.mock import Mock, patch

from backend.notification_delivery import Delivery, NotificationDelivery


class Limits(unittest.TestCase):
    def setUp(self):
        self.db, self.custody = Mock(), Mock()
        self.routes = {name: Mock(route=name) for name in ("EMAIL", "WHATSAPP")}
        self.worker = NotificationDelivery(self.db, {1: self.routes}, self.custody, Mock(), locales={1: "fr_FR"})

    def test_bounds(self):
        for limit in (0, 21, True, False):
            with self.assertRaises(ValueError):
                self.worker.tick(1, limit=limit)
        self.db.call.assert_not_called()
        for limit in (1, 20):
            calls = []
            def skip(operation, *args):
                calls.append(operation)
                if operation == "claim_notification":
                    return {"notification_id": len(calls)}
            self.db.call.side_effect = skip
            self.assertEqual(self.worker.tick(1, limit=limit), 0)
            self.assertEqual(calls, ["generate_notifications"] +
                             ["claim_notification", "prepare_notification"] * limit)
        self.custody.call.assert_not_called()
        for adapter in self.routes.values():
            adapter.send.assert_not_called()

    def test_handoff(self):
        for channel in self.routes:
            for delay, failure, expected in (
                (math.nextafter(10., 0.), None, "ACCEPTED"),
                (10., None, "RETRY"),
                (math.nextafter(10., math.inf), None, "RETRY"),
                (0., "variables", "REJECTED"),
                (0., "custody", "RETRY"),
            ):
                with self.subTest(channel=channel, delay=delay, failure=failure):
                    self.custody.reset_mock()
                    for adapter in self.routes.values():
                        adapter.reset_mock()
                        adapter.send.return_value = Delivery("ACCEPTED")
                    job = dict(channel=channel, event_type="ACCESS_GRANTED", correlation="fixture",
                               user_id=1, envelope="private-envelope")
                    if failure == "variables":
                        job.update(event_type="SUBSCRIPTION_EXPIRING", expires_on="invalid")
                    self.db.call.side_effect = [None, {"notification_id": 1}, job, True]
                    with patch("backend.notification_delivery.time.monotonic", return_value=0.) as clock:
                        def open_contact(*args, **kwargs):
                            clock.return_value = delay
                            if failure == "custody":
                                raise OSError("private-envelope")
                            return "private-contact"
                        self.custody.call.side_effect = open_contact
                        with self.assertNoLogs(level="DEBUG"):
                            self.assertEqual(self.worker.tick(1, limit=1), 1)
                    self.assertEqual(self.db.call.call_args.args[0], "finish_notification")
                    self.assertEqual(self.db.call.call_args.args[-2], expected)
                    self.assertEqual(self.custody.call.call_count, int(failure != "variables"))
                    for name, adapter in self.routes.items():
                        self.assertEqual(adapter.send.call_count, int(name == channel and expected == "ACCEPTED"))
