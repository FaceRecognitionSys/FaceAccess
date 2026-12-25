"""Real-browser acceptance with independently authenticated disposable workers."""

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from hashlib import sha256

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from activation_concurrency import require
from user_management_api_smoke import api_fixture, tls_server
from backend.administrator_web import create_administrator_web


FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


def browser(f, step, *, clients=None, scenario=None):
    services = f.clients if clients is None else clients

    def app(origin):
        return create_administrator_web(origin,FRONTEND / "dist",**services)

    with tls_server(app,f.root,export_cert=True) as (origin,certificate):
        key = x509.load_pem_x509_certificate(certificate.encode("ascii")).public_key()
        pin = base64.b64encode(sha256(key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).digest()).decode("ascii")
        remaining = 30 - time.time() % 30
        if remaining < 8:
            time.sleep(remaining+.1)
        data = dict(origin=origin, organization=f.org, foreign=f.foreign.organization_id, password=f.phrase,
                    code=f.otp.now(), step=step, scenario=scenario or {}, certificate_pin=pin)
        env = {key:value for key,value in os.environ.items() if key not in {"PGPASSFILE","PGPASSWORD"}}
        result = subprocess.run(["node","tests/browser.mjs"],input=json.dumps(data),text=True,env=env,
                                cwd=FRONTEND,timeout=90)
        require(result.returncode == 0,f"Browser acceptance failed at Step {step}")


def run(port, admin, step):
    require(step == 66,"Browser checkpoint is unavailable")
    with api_fixture(port,admin,login=False) as f:
        browser(f,step)


if __name__ == "__main__":
    run(int(sys.argv[1]),sys.argv[2],int(sys.argv[3]))
