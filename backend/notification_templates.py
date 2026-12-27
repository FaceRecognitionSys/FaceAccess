"""Versioned, allowlisted notification text and local provider templates."""

import re
from dataclasses import dataclass
from datetime import date


CATALOG_VERSION = 1
DEFAULT_LOCALE = "en_US"
FRENCH_LOCALE = "fr_FR"
_LOCALES = frozenset((DEFAULT_LOCALE, FRENCH_LOCALE))
_LOCALE_CODE = re.compile(r"[a-z]{2,3}_[A-Z]{2}")

# Provider names are declared explicitly. Language variants share a provider template name.
_CONTENT = {
    "SUBSCRIPTION_EXPIRING": (
        "Your access subscription is due to expire soon.",
        "Votre abonnement d’accès expire le {expiry_date} (UTC).",
        "faceaccess_subscription_expiring",
    ),
    "SUBSCRIPTION_EXPIRED": (
        "Your access subscription has expired.", "Votre abonnement d’accès a expiré.",
        "faceaccess_subscription_expired",
    ),
    "SUBSCRIPTION_RENEWED": (
        "Your access subscription was renewed.", "Votre abonnement d’accès a été renouvelé.",
        "faceaccess_subscription_renewed",
    ),
    "ACCESS_GRANTED": (
        "An access request was granted.", "Une demande d’accès a été autorisée.", "faceaccess_access_granted",
    ),
    "ACCESS_DENIED": (
        "An access request was denied.", "Une demande d’accès a été refusée.", "faceaccess_access_denied",
    ),
    "SUSPICIOUS_ACCESS": (
        "A suspicious access event was recorded.", "Un événement d’accès suspect a été enregistré.",
        "faceaccess_suspicious_access",
    ),
    "SPOOFING_DETECTED": (
        "A presentation-attack alert was recorded.", "Une alerte d’attaque par présentation a été enregistrée.",
        "faceaccess_spoofing_detected",
    ),
    "GATE_FAULT": (
        "A gate fault was recorded.", "Une panne de portail a été enregistrée.", "faceaccess_gate_fault",
    ),
}


@dataclass(frozen=True)
class Template:
    content: str
    variables: tuple[str, ...]


_CATALOG = {}
for event, (english, french, name) in _CONTENT.items():
    fields = ("expiry_date",) if event == "SUBSCRIPTION_EXPIRING" else ()
    _CATALOG[event, "EMAIL", DEFAULT_LOCALE] = Template(english, ())
    _CATALOG[event, "EMAIL", FRENCH_LOCALE] = Template(french, fields)
    _CATALOG[event, "WHATSAPP", DEFAULT_LOCALE] = Template(name, ())
    _CATALOG[event, "WHATSAPP", FRENCH_LOCALE] = Template(name, fields)


def notification_locale(locale):
    if not isinstance(locale, str) or not _LOCALE_CODE.fullmatch(locale):
        raise ValueError("Invalid notification locale")
    return locale if locale in _LOCALES else DEFAULT_LOCALE


def _template(event, channel, locale):
    entry = _CATALOG.get((event, channel, locale))
    if entry is None or not entry.content:
        raise ValueError("Notification template unavailable")
    return entry


def notification_variables(event, channel, locale, expires_on):
    entry = _template(event, channel, notification_locale(locale))
    if not entry.variables:
        return {}
    if not isinstance(expires_on, str) or len(expires_on) != 10:
        raise ValueError("Invalid notification expiry date")
    parsed = date.fromisoformat(expires_on)
    if parsed.isoformat() != expires_on:
        raise ValueError("Invalid notification expiry date")
    return {"expiry_date": parsed}


def render_notification(event, channel, locale, variables):
    locale = notification_locale(locale)
    entry = _template(event, channel, locale)
    if (type(variables) is not dict or variables.keys() != set(entry.variables) or
            any(type(value) is not date for value in variables.values())):
        raise ValueError("Invalid notification template variables")
    values = {name: variables[name].isoformat() for name in entry.variables}
    if channel == "EMAIL":
        subject = "Notification FaceAccess" if locale == FRENCH_LOCALE else "FaceAccess notification"
        return subject, entry.content.format(**values)
    payload = {"name": entry.content, "language": {"code": locale}}
    if values:
        payload["components"] = [{"type": "body", "parameters": [
            {"type": "text", "text": value} for value in values.values()
        ]}]
    return payload
