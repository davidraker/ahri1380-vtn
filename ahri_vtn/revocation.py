"""
Certificate revocation for both listeners.

OpenSSL's own CRL check (VERIFY_CRL_CHECK_LEAF) refuses every certificate whose issuer has no CRL
loaded, which would lock out vendor CAs and self-signed device certificates in the trust bundle
that publish no CRL. The tool therefore checks revocation itself, after the handshake, on every
request: the client certificate is revoked when a configured CRL from its issuer lists its serial
number. Refusals are logged and recorded as findings instead of disappearing as handshake errors.

CRLs are verified against the trust bundle of the listener (a CRL whose issuer is not a trusted CA,
or whose signature does not verify, is a start-up error) and reloaded when a file changes, so
`ahri-vtn certs revoke` takes effect within `check_interval` seconds without a restart.
"""
from __future__ import annotations

import datetime
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography import x509

logger = logging.getLogger("ahri_vtn.revocation")


class RevocationError(Exception):
    """A configured CRL cannot be used (missing, unreadable, not from a trusted CA, bad signature)."""


@dataclass(frozen=True)
class Revoked:
    serial: str             # hex, upper case
    issuer: str
    reason: Optional[str]
    revoked_at: Optional[datetime.datetime]
    crl_file: str

    def as_dict(self) -> dict:
        return {"serial": self.serial, "issuer": self.issuer, "reason": self.reason,
                "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None, "crl_file": self.crl_file}


@dataclass
class CrlInfo:
    path: str
    issuer: str
    entries: int
    last_update: Optional[datetime.datetime]
    next_update: Optional[datetime.datetime]

    @property
    def stale(self) -> bool:
        return bool(self.next_update and self.next_update < datetime.datetime.now(datetime.timezone.utc))

    def as_dict(self) -> dict:
        return {"path": self.path, "issuer": self.issuer, "entries": self.entries,
                "last_update": self.last_update.isoformat() if self.last_update else None,
                "next_update": self.next_update.isoformat() if self.next_update else None, "stale": self.stale}


def serial_hex(serial: int) -> str:
    return format(serial, "X")


def reason_name(entry: x509.RevokedCertificate) -> Optional[str]:
    try:
        return entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
    except x509.ExtensionNotFound:
        return None


def load_crl(path: str | os.PathLike) -> x509.CertificateRevocationList:
    data = Path(path).read_bytes()
    try:
        return x509.load_pem_x509_crl(data) if b"-----BEGIN" in data else x509.load_der_x509_crl(data)
    except ValueError as err:
        raise RevocationError(f"{path} is not a PEM or DER certificate revocation list: {err}") from None


def _stamp(path: Path) -> tuple:
    """Change detection: `certs revoke` replaces the file (new inode), editors may keep the mtime tick."""
    st = path.stat()
    return st.st_mtime_ns, st.st_size, st.st_ino


def _trusted_certs(trust_file: Optional[str]) -> list[x509.Certificate]:
    if not trust_file or not Path(trust_file).exists():
        return []
    return x509.load_pem_x509_certificates(Path(trust_file).read_bytes())


class RevocationList:
    """The revoked certificates of one listener, from its configured CRL files."""

    def __init__(self, crl_files: list[str], trust_file: Optional[str], label: str, check_interval: float = 5.0):
        self.files = [str(f) for f in crl_files]
        self.trust_file = trust_file
        self.label = label
        self.check_interval = check_interval
        self._revoked: dict[tuple[bytes, int], Revoked] = {}
        self._info: list[CrlInfo] = []
        self._stamps: dict[str, tuple] = {}
        self._last_check = 0.0
        if self.files:
            self.load()

    @property
    def enabled(self) -> bool:
        return bool(self.files)

    @property
    def crls(self) -> list[CrlInfo]:
        return list(self._info)

    def _read(self) -> tuple[dict, list, dict]:
        trusted = _trusted_certs(self.trust_file)
        revoked, info, stamps = {}, [], {}
        for path in self.files:
            p = Path(path)
            if not p.exists():
                raise RevocationError(f"{self.label} crl_files: {path} does not exist "
                                      "(create it with `ahri-vtn certs crl`)")
            stamps[path] = _stamp(p)
            crl = load_crl(p)
            issuers = [c for c in trusted if c.subject == crl.issuer]
            if not issuers:
                raise RevocationError(f"{self.label} crl_files: {path} is issued by {crl.issuer.rfc4514_string()}, "
                                      f"which is not a CA in {self.trust_file}")
            if not any(crl.is_signature_valid(c.public_key()) for c in issuers):
                raise RevocationError(f"{self.label} crl_files: the signature of {path} does not verify against "
                                      f"{crl.issuer.rfc4514_string()}")
            issuer_der = crl.issuer.public_bytes()
            for entry in crl:
                revoked[(issuer_der, entry.serial_number)] = Revoked(
                    serial=serial_hex(entry.serial_number), issuer=crl.issuer.rfc4514_string(), reason=reason_name(entry),
                    revoked_at=entry.revocation_date_utc, crl_file=path)
            info.append(CrlInfo(path, crl.issuer.rfc4514_string(), len(crl), crl.last_update_utc, crl.next_update_utc))
        return revoked, info, stamps

    def load(self):
        """Load every CRL; raises RevocationError (used at start-up, where a bad CRL must stop the VTN)."""
        self._revoked, self._info, self._stamps = self._read()
        self._last_check = time.monotonic()
        for crl in self._info:
            if crl.stale:
                logger.warning(f"{self.label}: CRL {crl.path} is past its next update ({crl.next_update:%Y-%m-%d}); "
                               "it is still enforced. Re-sign it with `ahri-vtn certs crl`.")

    def maybe_reload(self):
        """Pick up changed CRL files. A file that became unusable keeps the previous list in force."""
        if not self.files:
            return
        now = time.monotonic()
        if now - self._last_check < self.check_interval:
            return
        self._last_check = now
        try:
            changed = any(_stamp(Path(p)) != self._stamps.get(p) for p in self.files)
        except OSError as err:
            logger.error(f"{self.label}: cannot read a CRL file ({err}); keeping the previous revocation list")
            return
        if not changed:
            return
        try:
            self._revoked, self._info, self._stamps = self._read()
        except (RevocationError, OSError, ValueError) as err:
            logger.error(f"{self.label}: reloading the CRLs failed ({err}); keeping the previous revocation list")
            return
        logger.info(f"{self.label}: CRLs reloaded, {len(self._revoked)} revoked certificate(s)")

    def check(self, der: Optional[bytes]) -> Optional[Revoked]:
        """The revocation entry of this client certificate (DER), or None if it is not revoked."""
        if not der or not self.files:
            return None
        self.maybe_reload()
        if not self._revoked:
            return None
        cert = x509.load_der_x509_certificate(der)
        return self._revoked.get((cert.issuer.public_bytes(), cert.serial_number))
