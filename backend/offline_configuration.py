"""Offline comparison of synthetic descriptors only. Never starts or enables a service."""
from dataclasses import dataclass
from pathlib import Path

from .initial_admin_activation import _ROUTINES

SWITCHES = ("production_admission", "organization_lifecycle", "physical_camera", "real_enrollment",
            "biometric_authorization", "external_delivery", "hardware_dispatch")
PURPOSES = ("signing", "mfa", "contact", "biometric", "email", "whatsapp", "webhook",
            "database", "tls", "recovery")
ALERTS = ("authentication", "dependency", "latency", "queue_age", "uncertain_delivery", "recovery", "safety")
ENTRIES = ("administrator", "subject", "notifications", "terminal")
GRANTS = {**_ROUTINES, "provisioning": {"provision_organization"},
          "gate_simulator": {"acknowledge_simulated_open"},
          "manual_gate_simulator": {"acknowledge_simulated_manual"}}


@dataclass(frozen=True)
class Review:
    error: str | None

    @property
    def enabled(self):
        return ()

    @property
    def release(self):
        return "BLOCKED"


def _baseline():
    # Read only version-controlled pins relative to this module. No input paths.
    packages = {}
    for filename in ("requirements.txt", "requirements-activation.txt", "requirements-vision-win64.txt"):
        file = Path(__file__).with_name(filename)
        for line in file.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                name, version = line.split()[0].split("==")
                if name in packages:
                    raise ValueError
                packages[name] = version
    if not {"fastapi", "uvicorn", "psycopg[binary]", "opencv-python-headless"} <= packages.keys():
        raise ValueError
    return {
        "profile": "synthetic-offline",
        "runtime": {"python": "3.11.9", "packages": packages, "react": "19.3.1",
                    "yunet": "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
                    "sface": "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79"},
        "origins": {entry: f"https://{entry}.invalid" for entry in ENTRIES},
        "transport": {"verify_hostname": True, "verify_expiry": True, "web_trust": "synthetic-web",
                      "database_trust": "synthetic-database", "client_trust": "synthetic-client",
                      "device_trust": "synthetic-devices", "device_tls": "1.3", "verify_client": True,
                      "secure": True, "http_only": True, "same_site": "strict"},
        "identity": {"privileged_mfa": True, "live_revocation": True, "trusted_clock": True,
                     "source_limit": 30, "window_seconds": 300, "password_slots": 2},
        "references": {p: f"synthetic-ref/{p}/v1" for p in PURPOSES},
        "recovery": {"rotation": "review-required", "revocation": "deny", "dependency_loss": "fail-closed",
                     "restore": "quarantined"},
        "database": {"postgres": "17.12", "vector": "1.0.0", "btree_gist": "1.7",
                     "head": "0034_organization_profile.sql", "isolated_cohort": False,
                     "lifecycle_writes": False, "tls": "verify-full",
                     "bootstrap": "fixture-bootstrap", "migration": "fixture-migration",
                     "owner": "faceaccess_owner", "owner_login": False, "forced_rls_tables": 23,
                     "context": "transaction-local", "direct_rights": False, "bypass_rls": False,
                     "superuser": False, "pool_max_per_worker": 1,
                     "workers": {k: {"identity": "fixture-" + k, "execute": sorted(v)}
                                 for k, v in GRANTS.items()}},
        "observability": {"readiness": "redacted", "audit": "redacted",
                          "alerts": {k: "synthetic-alert/" + k for k in ALERTS}},
    }


def _matches(value, expected):
    # Exact shape and scalar type. In particular 0/1 must never stand in for a boolean.
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return (len(value) == len(expected) and all(type(k) is str for k in value)
                and value.keys() == expected.keys() and all(_matches(value[k], v) for k, v in expected.items()))
    if type(expected) is list:
        return len(value) == len(expected) and all(_matches(a, b) for a, b in zip(value, expected))
    return value == expected


def review(descriptor):
    """Return a bounded section code only. Even a valid fixture has no release authority."""
    try:
        baseline = _baseline()
    except (ValueError, OSError, IndexError):
        return Review("pins")
    if (type(descriptor) is not dict or len(descriptor) > len(baseline)+1
            or any(type(k) is not str or k not in baseline and k != "switches" for k in descriptor)):
        return Review("shape")
    for section, contract in baseline.items():
        if not _matches(descriptor.get(section), contract):
            return Review(section)
    flags = descriptor.get("switches", {})
    if (type(flags) is not dict or len(flags) > len(SWITCHES)
            or any(type(k) is not str or k not in SWITCHES or v is not False for k, v in flags.items())):
        return Review("switches")
    return Review(None)
