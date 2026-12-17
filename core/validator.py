
from urllib.parse import urlparse
import ipaddress
import re


def validate_target(target):
    target = target.strip()

    if not target:
        return False, "Target cannot be empty."

    if any(char.isspace() for char in target):
        return False, "Spaces are not allowed in target."

    if "://" not in target:
        target = "https://" + target

    parsed = urlparse(target)

    if parsed.scheme not in ("http", "https"):
        return False, "Only HTTP and HTTPS are supported."

    if not parsed.hostname:
        return False, "Invalid hostname."

    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError:
        hostname = parsed.hostname

        if len(hostname) > 253:
            return False, "Hostname is too long."

        if not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?",
            hostname
        ):
            return False, "Invalid domain name."

    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        return False, "Invalid port."

    if parsed.username or parsed.password:
        return False, "Credentials in URLs are not allowed."

    return True, target
