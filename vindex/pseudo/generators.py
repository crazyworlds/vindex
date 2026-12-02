"""Deterministic, format-preserving pseudonym generators.

Each generator takes the *original* value and a scan-stable ``counter`` (the
per-category sequence number assigned by :class:`~vindex.pseudo.store.MappingStore`)
and returns a replacement that *looks like* the original type, so an LLM can
still reason about structure (emails look like emails, IPs look like IPs).

Generators must be:

* **deterministic** — the same ``(original, counter)`` always yields the same
  token, which is what makes a scan's pseudonyms stable and reversible;
* **format-preserving** — private IPs stay in RFC1918 space, IPv6 stays IPv6,
  credit cards stay Luhn-valid, and so on;
* **cheap** — they run once per unique value, never per match.
"""

from __future__ import annotations

import ipaddress

__all__ = ["Generators"]


def _luhn_check_digit(payload: str) -> str:
    """Return the Luhn check digit for a numeric ``payload`` string."""

    digits = [int(ch) for ch in payload]
    # The check digit will be appended; double every second digit from the right
    # of the final number, which corresponds to odd indices of the payload
    # counting from the right once the check digit is added.
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - (total % 10)) % 10)


class Generators:
    """Namespace of deterministic pseudonym generators."""

    @staticmethod
    def email(original: str, counter: int) -> str:
        """``user_12@corp_7.tld`` — stable per original value."""

        return f"user_{counter}@corp_{counter}.tld"

    @staticmethod
    def ipv4(original: str, counter: int) -> str:
        """Keep the private/public class, swap the host.

        Private addresses map into ``10.0.0.0/8`` (RFC1918); public addresses
        map into the ``198.51.100.0/24`` documentation range (TEST-NET-2) so a
        pseudonym can never be confused with a real routable host.
        """

        try:
            address = ipaddress.IPv4Address(original)
        except ValueError:
            return f"10.{(counter >> 16) & 255}.{(counter >> 8) & 255}.{counter & 255}"
        if address.is_private:
            return f"10.{(counter >> 16) & 255}.{(counter >> 8) & 255}.{counter & 255}"
        return f"198.51.100.{counter % 254 + 1}"

    @staticmethod
    def ipv6(original: str, counter: int) -> str:
        """Map IPv6 into the ``2001:db8::/32`` documentation range."""

        return f"2001:db8::{counter:x}"

    @staticmethod
    def fqdn(original: str, counter: int) -> str:
        """``host_34.env_2.corp_7.local``."""

        return f"host_{counter}.env_{counter % 5}.corp_{counter}.local"

    @staticmethod
    def unix_path(original: str, counter: int) -> str:
        """``/home/user_12/.ssh/key_7`` — keeps a leading slash and depth."""

        depth = max(1, original.count("/"))
        tail = "/".join(f"seg_{counter}_{i}" for i in range(depth))
        return f"/home/user_{counter}/{tail}"

    @staticmethod
    def win_path(original: str, counter: int) -> str:
        """``C:\\Users\\user_12\\file_7``."""

        return f"C:\\Users\\user_{counter}\\file_{counter}"

    @staticmethod
    def url(original: str, counter: int) -> str:
        """``https://host_12.corp_12.local/path_12``."""

        scheme = "https"
        lowered = original.lower()
        if lowered.startswith("http://"):
            scheme = "http"
        return f"{scheme}://host_{counter}.corp_{counter}.local/path_{counter}"

    @staticmethod
    def credit_card(original: str, counter: int) -> str:
        """A Luhn-valid 16-digit Visa-like number."""

        digits = original.replace(" ", "").replace("-", "")
        prefix = digits[:1] if digits and digits[0].isdigit() else "4"
        if prefix == "0":
            prefix = "4"
        body = f"{prefix}{(counter * 7919) % 10**14:014d}"[:15]
        return body + _luhn_check_digit(body)

    @staticmethod
    def iban(original: str, counter: int) -> str:
        """A format-valid IBAN-shaped token (not checksum-valid)."""

        return f"IT{counter:02d}{counter:011d}"[:15]

    @staticmethod
    def ssn(original: str, counter: int) -> str:
        """``123-45-6789`` shaped US SSN."""

        area = counter % 899 + 100
        group = (counter // 899) % 89 + 1
        serial = (counter * 37) % 9999 + 1
        return f"{area:03d}-{group:02d}-{serial:04d}"

    @staticmethod
    def pk(original: str, counter: int) -> str:
        """``pk_104729`` — stable primary-key token within a scan."""

        return f"pk_{counter}"

    @staticmethod
    def table(original: str, counter: int) -> str:
        """``table_7`` — stable table-name token within a scan."""

        return f"table_{counter}"

    @staticmethod
    def generic(original: str, counter: int) -> str:
        """Fallback token for custom types without a working generator."""

        return f"anon_{counter}"