from urllib.parse import urlparse


def is_authorized(target):
    """Acepta cualquier objetivo http/https con hostname válido."""
    try:
        parsed = urlparse(target if "://" in target else "http://" + target)
        return parsed.scheme in ("http", "https") and bool(parsed.hostname)
    except ValueError:
        return False
