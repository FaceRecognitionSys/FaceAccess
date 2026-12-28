"""TLS client for the isolated software controller. Credentials are disposable."""
import ssl


def controller_context(trust, certificate, key, *, trusted_time):
    # The test host supplies the clock-health signal. Never disable certificate
    # validity or hostname checks when a clock or key is unavailable.
    if trusted_time is not True or not all((trust, certificate, key)):
        raise ValueError("Controller prerequisites unavailable")
    context = ssl.create_default_context(cafile=trust)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certificate, key)
    return context
