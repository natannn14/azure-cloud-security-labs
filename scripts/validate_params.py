#!/usr/bin/env python3
"""Validate lab deployment parameters before what-if/deploy.

Bicep `assert` is experimental, so this is the guard: it refuses an
internet-wide admin prefix and invalid storage account names.
Usage: validate_params.py <adminSourcePrefix> <storageAccountName>
"""
import ipaddress
import re
import sys

INTERNET = {"0.0.0.0/0", "*", "internet", "any", "::/0"}


def validate_admin_source_prefix(admin_prefix: str) -> list[str]:
    """Reject internet-wide sources and CIDRs broader than /24 (IPv4) or /48 (IPv6)."""
    errors = []
    if admin_prefix.strip().lower() in INTERNET:
        errors.append(f"adminSourcePrefix {admin_prefix!r} is internet-wide; use your IP /32")
    else:
        try:
            net = ipaddress.ip_network(admin_prefix, strict=False)
            limit = 24 if net.version == 4 else 48
            if net.prefixlen < limit:
                errors.append(f"adminSourcePrefix {admin_prefix!r} broader than /{limit}")
        except ValueError:
            errors.append(f"adminSourcePrefix {admin_prefix!r} is not a valid CIDR")
    return errors


def validate(admin_prefix: str, storage_name: str) -> list[str]:
    errors = validate_admin_source_prefix(admin_prefix)
    if not re.fullmatch(r"[a-z0-9]{3,24}", storage_name):
        errors.append("storageAccountName must be 3-24 lowercase letters/numbers")
    return errors


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    errors = validate(sys.argv[1], sys.argv[2])
    for e in errors:
        print(f"ERROR: {e}")
    print("OK" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
