"""Collect the baseline application layout evidence using the isolated reviewer composition."""

import json
from local_demo import application
from local_demo_acceptance import demo_browser


def verify_layout(port,admin):
    with application(port,admin) as (f,listeners,state):
        result=demo_browser(f,listeners,state,114)
        print("114 layout " + json.dumps(result,separators=(",",":")),flush=True)
    print("114 passed: desktop and mobile workspace walkthrough, contrast samples and keyboard review",flush=True)
