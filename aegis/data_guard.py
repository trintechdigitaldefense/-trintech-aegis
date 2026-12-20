"""Reject common client-sensitive identifiers and secrets from plaintext workspace fields."""
import ipaddress
import re


class SensitiveDataError(ValueError):
    pass


_EMAIL = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}", re.I)
_PHONE = re.compile(r"(?<!\\d)(?:\\+?\\d{1,3}[\\s.-]?)?(?:\\(?\\d{3}\\)?[\\s.-]?)\\d{3}[\\s.-]?\\d{4}(?!\\d)")
_SECRET = re.compile(r"(?i)\\b(password|passwd|api[_-]?key|secret|access[_-]?token|refresh[_-]?token|bearer)\\s*[:=]\\s*[^\\s,;]+")
_IPV4 = re.compile(r"(?<![\\d.])(?:\\d{1,3}\\.){3}\\d{1,3}(?:/\\d{1,2})?(?![\\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:.]{0,}(?:/\\d{1,3})?(?![0-9A-Fa-f:])")
_PRIVATE = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_PRIVATE_V6 = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_PRIVATE_KEY_MARKER = "-----BEGIN " + "PRIVATE KEY-----"


def validate_plaintext(value):
    if not isinstance(value, str):
        return value
    if _EMAIL.search(value):
        raise SensitiveDataError("Email addresses cannot be stored in plaintext AEGIS workspace fields.")
    if _PHONE.search(value):
        raise SensitiveDataError("Phone numbers cannot be stored in plaintext AEGIS workspace fields.")
    if _SECRET.search(value) or _PRIVATE_KEY_MARKER in value:
        raise SensitiveDataError("Credentials and private keys cannot be stored in plaintext AEGIS workspace fields.")
    for candidate in _IPV4.findall(value):
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        if any(network.subnet_of(private) for private in _PRIVATE):
            raise SensitiveDataError("Private network addresses cannot be stored in plaintext AEGIS workspace fields.")
    for candidate in _IPV6.findall(value):
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        if network.version == 6 and any(network.subnet_of(private) for private in _PRIVATE_V6):
            raise SensitiveDataError("Private IPv6 network addresses cannot be stored in plaintext AEGIS workspace fields.")
    return value
