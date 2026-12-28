"""Shared Step 160 checks before and after isolated exercises."""
from contextlib import contextmanager

from backend.offline_configuration import SWITCHES, _baseline, review


def check_holds():
    baseline = _baseline()
    if len(SWITCHES) != 7:
        raise AssertionError("Switch count")
    for changes, code in [({},None), (dict.fromkeys(SWITCHES,False),None),
                          *(({name:True},"switches") for name in SWITCHES)]:
        result = review(dict(baseline,switches=changes) if changes else baseline)
        if result.error != code or result.release != "BLOCKED" or result.enabled:
            raise AssertionError("Release hold")


@contextmanager
def held():
    check_holds()
    try:
        yield
    finally:
        check_holds()
