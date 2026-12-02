"""
Lab PKI: `ahri-vtn certs ...` creates the certificate authority, VTN server certificates (RSA
and ECC, OpenADR 2.0b rule 68), VEN client certificates for the simulator and prototypes,
operator certificates for the UI, signs certificate signing requests (CSRs) for keys generated
on a device, revokes certificates (one signed CRL per CA), and maintains the VEN trust bundle.

Everything is built with `cryptography`; private keys are written with mode 0600.
"""
from __future__ import annotations

import contextlib
import datetime
import functools
import getpass
import ipaddress
import json
import os
import re
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    import fcntl
except ImportError:          # Windows: no inter-process lock (single-user workstation use)
    fcntl = None

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .revocation import load_crl, reason_name, serial_hex

from .tls import inspect_pem_file, normalize_fingerprint, pem_certificates

DEFAULT_DIR = Path("certs")
CA_DAYS = 3650
LEAF_DAYS = 825          # browsers reject longer-lived leaf certificates
CRL_DAYS = 365           # next update of a CRL; `certs crl` re-signs it
MIN_RSA_BITS = 2048      # OpenADR 2.0b rule 68 key sizes for signed CSRs
EC_CURVES = (ec.SECP256R1, ec.SECP384R1)
REASONS = {"unspecified": x509.ReasonFlags.unspecified, "key-compromise": x509.ReasonFlags.key_compromise,
           "superseded": x509.ReasonFlags.superseded, "cessation-of-operation": x509.ReasonFlags.cessation_of_operation,
           "affiliation-changed": x509.ReasonFlags.affiliation_changed,
           "certificate-hold": x509.ReasonFlags.certificate_hold}
KINDS = {"ven": "lab-ca", "operator": "operator-ca", "vtn": "lab-ca"}     # certificate kind -> issuing CA stem
INVENTORY = "inventory.json"
AUDIT_LOG = "ca-audit.jsonl"
LOCK_FILE = ".lock"
# Files that may be handed out (the UI's downloads, the agent's /v1/files): never keys or PKCS#12
PUBLIC_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.(crt|crl|pem)$")

README = """\
AHRI 1380 VTN lab certificates
==============================

lab-ca.crt / lab-ca.key         Lab certificate authority for VTN and VEN certificates.
operator-ca.crt / operator-ca.key  Separate CA for operator (browser / script) certificates.
vtn-rsa.crt / vtn-rsa.key       VTN server certificate, RSA 2048  (TLS_RSA_WITH_AES_128_CBC_SHA256)
vtn-ecc.crt / vtn-ecc.key       VTN server certificate, ECC P-256 (TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256)
ven-trust.pem                   Trust bundle for VEN client certificates: the lab CA plus any
                                vendor CA or self-signed device certificate added with
                                `ahri-vtn certs bundle add <pem>`.
ven-<name>.crt / .key / .p12    VEN client certificates (simulator, prototypes). Signed from a
                                CSR (`certs sign`): only the .crt, the key stays on the device.
operator-<name>.crt / .key / .p12  Operator certificates; import the .p12 into the browser.
lab-ca.crl / operator-ca.crl    Revocation lists of the two CAs (`certs revoke`, `certs crl`),
                                listed in [tls] / [ui] crl_files and checked on every request.

Give the vendor:   lab-ca.crt (so the unit trusts the VTN), or vtn-rsa.crt / vtn-ecc.crt if the
                   unit pins a certificate, plus the VTN URL. Never a .key file.
Ask the vendor for: the unit's certificate (or its CA certificate) and the unit's certificate
                   fingerprint (OpenADR 2.0b 10.5.1), and pin it on the VEN page.
"""


class CertsError(RuntimeError):
    pass


NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def safe_name(name: str) -> str:
    """Certificate names become file names: letters, digits, dot, underscore, dash only."""
    if not NAME_RE.match(name or "") or ".." in name:
        raise CertsError(f"Invalid name {name!r}: use letters, digits, '.', '_' or '-' (no path separators)")
    return name


# ---------------------------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------------------------

def _name(cn: str, org: str = "AHRI 1380 test tool") -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _rsa(bits: int):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _ecc():
    return ec.generate_private_key(ec.SECP256R1())


_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _write_key(path: Path, key, passphrase: Optional[str] = None):
    enc = serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption()
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o600)


def _write_public(path: Path, data: bytes):
    """Certificates, the trust bundle and the README are public: 0644 whatever the umask (a hardened
    root umask of 077 would otherwise hide them from the service user, 007 make them group-writable)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o644)


def _write_cert(path: Path, cert: x509.Certificate):
    _write_public(path, cert.public_bytes(serialization.Encoding.PEM))


def _load_key(path: Path, passphrase: Optional[str] = None):
    return serialization.load_pem_private_key(path.read_bytes(), passphrase.encode() if passphrase else None)


def _load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def _validity(days: int):
    now = datetime.datetime.now(datetime.timezone.utc)
    return now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=days)


def _ca_cert(key, cn: str, days: int = CA_DAYS) -> x509.Certificate:
    nb, na = _validity(days)
    name = _name(cn)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))


def _leaf(public_key, cn: str, ca_key, ca_cert: x509.Certificate, *, server: bool, sans: Optional[list] = None,
          days: int = LEAF_DAYS, subject: Optional[x509.Name] = None) -> x509.Certificate:
    """A server or client certificate for `public_key`. Extensions are always the tool's own (a CSR's
    requested extensions are never copied)."""
    nb, na = _validity(days)
    builder = (x509.CertificateBuilder().subject_name(subject or _name(cn)).issuer_name(ca_cert.subject)
               .public_key(public_key).serial_number(x509.random_serial_number())
               .not_valid_before(nb).not_valid_after(na)
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=isinstance(public_key, rsa.RSAPublicKey),
                                            content_commitment=False, data_encipherment=False, key_agreement=False,
                                            key_cert_sign=False, crl_sign=False, encipher_only=False,
                                            decipher_only=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server
                                                     else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if sans:
        entries = []
        for san in sans:
            try:
                entries.append(x509.IPAddress(ipaddress.ip_address(san)))
            except ValueError:
                entries.append(x509.DNSName(san))
        builder = builder.add_extension(x509.SubjectAlternativeName(entries), critical=False)
    return builder.sign(ca_key, hashes.SHA256())


def _p12_bytes(name: str, key, cert: x509.Certificate, ca_cert: x509.Certificate, password: str) -> bytes:
    return pkcs12.serialize_key_and_certificates(name.encode(), key, cert, [ca_cert],
                                                 serialization.BestAvailableEncryption(password.encode()))


def _p12(path: Path, name: str, key, cert: x509.Certificate, ca_cert: x509.Certificate, password: str):
    data = _p12_bytes(name, key, cert, ca_cert, password)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _build_crl(ca_key, ca_cert: x509.Certificate, entries: list, number: int, days: int = CRL_DAYS):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
               .last_update(now - datetime.timedelta(minutes=5)).next_update(now + datetime.timedelta(days=days))
               .add_extension(x509.CRLNumber(number), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    for entry in entries:
        builder = builder.add_revoked_certificate(entry)
    return builder.sign(ca_key, hashes.SHA256())


def _revoked_entry(serial: int, reason: x509.ReasonFlags, when: Optional[datetime.datetime] = None):
    builder = (x509.RevokedCertificateBuilder().serial_number(serial)
               .revocation_date(when or datetime.datetime.now(datetime.timezone.utc)))
    if reason is not x509.ReasonFlags.unspecified:
        builder = builder.add_extension(x509.CRLReason(reason), critical=False)
    return builder.build()


def _write_public_atomic(path: Path, data: bytes):
    """Replace a file that a running VTN may be reading (CRLs): write a sibling, then rename."""
    tmp = path.with_name(f".{path.name}.tmp")
    _write_public(tmp, data)
    os.replace(tmp, path)


def _issued_by(cert: x509.Certificate, ca: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def check_csr_key(public_key) -> str:
    """Key types a signed CSR may carry: RSA >= 2048 bits or ECC P-256 / P-384. Returns a description."""
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < MIN_RSA_BITS:
            raise CertsError(f"The CSR's RSA key has {public_key.key_size} bits; at least {MIN_RSA_BITS} are required")
        return f"RSA {public_key.key_size}"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if not isinstance(public_key.curve, EC_CURVES):
            raise CertsError(f"The CSR's EC key uses curve {public_key.curve.name}; use P-256 (secp256r1) or P-384")
        return f"ECC {public_key.curve.name}"
    raise CertsError(f"The CSR's key type {type(public_key).__name__} is not supported; use RSA 2048+ or ECC P-256")


# ---------------------------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------------------------

def _mutation(method):
    """Serialise changes to the PKI directory between the CLI and the certificate agent."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._locked():
            return method(self, *args, **kwargs)
    return wrapper


@dataclass
class Issued:
    """Result of signing a CSR or issuing with a generated key (agent and UI)."""
    info: object                          # CertInfo
    cert: x509.Certificate
    path: Path
    kind: str
    name: str
    ignored_extensions: list = field(default_factory=list)
    p12: Optional[bytes] = None           # generated key only: the bundle, never written to disk
    p12_password: Optional[str] = None

    @property
    def serial(self) -> str:
        return serial_hex(self.cert.serial_number)

    @property
    def cert_pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)


def _current_actor() -> str:
    try:
        return f"cli:{getpass.getuser()}"
    except Exception:    # noqa: BLE001
        return f"cli:uid {os.getuid() if hasattr(os, 'getuid') else '?'}"


class LabPki:
    def __init__(self, directory: Path = DEFAULT_DIR, out=None, actor: Optional[str] = None):
        self.dir = Path(directory)
        self.out = out          # None: whatever sys.stdout is at call time
        self.actor = actor or _current_actor()      # recorded in the inventory and the audit log
        self._lock_depth = 0
        self._lock_fd = None

    # ------------------------------------------------------------------ locking, inventory, audit

    @contextlib.contextmanager
    def _locked(self):
        if self._lock_depth or fcntl is None or not self.dir.exists():
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1
            return
        fd = os.open(self.dir / LOCK_FILE, os.O_RDONLY | os.O_CREAT | _NOFOLLOW, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self._lock_depth = 1
            try:
                yield
            finally:
                self._lock_depth = 0
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _read_inventory(self) -> list:
        path = self.dir / INVENTORY
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            return []
        return list(data.get("certificates", []))

    def _record_issued(self, cert: x509.Certificate, kind: str, name: str, path: Path, key_origin: str):
        info = inspect_pem_bytes(cert)
        record = {"serial": serial_hex(cert.serial_number), "issuer": KINDS[kind], "kind": kind, "name": name,
                  "subject": info.subject, "fingerprint": info.fingerprint, "sha256": info.sha256,
                  "key_type": f"{info.key_type} {info.key_bits}", "not_before": info.not_before.isoformat(),
                  "not_after": info.not_after.isoformat(), "file": path.name,
                  "issued_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                  "issued_by": self.actor, "key_origin": key_origin}
        records = [r for r in self._read_inventory()
                   if not (r.get("serial") == record["serial"] and r.get("issuer") == record["issuer"])]
        records.append(record)
        _write_public_atomic(self.dir / INVENTORY, json.dumps({"version": 1, "certificates": records},
                                                              indent=1).encode())
        self.audit("issue", kind=kind, name=name, serial=record["serial"], fingerprint=info.fingerprint,
                   key_origin=key_origin)

    def audit(self, action: str, **details):
        """Append to ca-audit.jsonl. Never fatal: a CLI run as another user may lack write access."""
        entry = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                 "actor": self.actor, "action": action, **details}
        try:
            fd = os.open(self.dir / AUDIT_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW, 0o640)
            with os.fdopen(fd, "a") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
        except OSError as err:
            print(f"warning: could not append to {self.dir / AUDIT_LOG}: {err}", file=sys.stderr)

    def inventory(self) -> list[dict]:
        """
        Every leaf certificate issued by the two lab CAs, with its current status. Read-only: the
        recorded issuances (inventory.json) are merged with any *.crt found in the directory that
        predates the inventory, and the status comes from the CRLs and the validity dates.
        """
        records = {(r["issuer"], r["serial"]): dict(r) for r in self._read_inventory() if "serial" in r}
        cas = {}
        for stem in ("lab-ca", "operator-ca"):
            if (self.dir / f"{stem}.crt").exists():
                cas[stem] = _load_cert(self.dir / f"{stem}.crt")
        for path in sorted(self.dir.glob("*.crt")):
            if path.name.endswith("-ca.crt"):
                continue
            try:
                cert = _load_cert(path)
            except (OSError, ValueError):
                continue
            stem = next((s for s, ca in cas.items() if _issued_by(cert, ca)), None)
            if stem is None:
                continue
            key = (stem, serial_hex(cert.serial_number))
            if key in records:
                continue
            info = inspect_pem_bytes(cert)
            kind = path.name.split("-", 1)[0] if path.name.split("-", 1)[0] in KINDS else "unknown"
            records[key] = {"serial": key[1], "issuer": stem, "kind": kind,
                            "name": path.stem.split("-", 1)[1] if "-" in path.stem else path.stem,
                            "subject": info.subject, "fingerprint": info.fingerprint, "sha256": info.sha256,
                            "key_type": f"{info.key_type} {info.key_bits}", "not_before": info.not_before.isoformat(),
                            "not_after": info.not_after.isoformat(), "file": path.name, "issued_at": None,
                            "issued_by": "unknown (found on disk)", "key_origin": "unknown"}
        revoked = {}
        for stem in ("lab-ca", "operator-ca"):
            if (self.dir / f"{stem}.crl").exists():
                try:
                    for e in load_crl(self.dir / f"{stem}.crl"):
                        revoked[(stem, serial_hex(e.serial_number))] = (e.revocation_date_utc, reason_name(e))
                except Exception:    # noqa: BLE001  (listing must not fail on an unreadable CRL)
                    pass
        now = datetime.datetime.now(datetime.timezone.utc)
        result = []
        for key, r in records.items():
            not_after = datetime.datetime.fromisoformat(r["not_after"])
            r["file_present"] = bool(r.get("file")) and (self.dir / r["file"]).exists()
            if key in revoked:
                r["status"], r["revoked_at"], r["revocation_reason"] = "revoked", revoked[key][0].isoformat(), \
                    revoked[key][1] or "unspecified"
            elif not_after < now:
                r["status"] = "expired"
            elif not_after < now + datetime.timedelta(days=30):
                r["status"] = "expiring"
            else:
                r["status"] = "valid"
            result.append(r)
        result.sort(key=lambda r: (r.get("issued_at") or "", r["not_before"]), reverse=True)
        return result

    def crl_status(self) -> list[dict]:
        rows = []
        for stem in ("lab-ca", "operator-ca"):
            path = self.dir / f"{stem}.crl"
            if not path.exists():
                rows.append({"ca": stem, "file": path.name, "present": False})
                continue
            crl = load_crl(path)
            rows.append({"ca": stem, "file": path.name, "present": True, "entries": len(crl),
                         "last_update": crl.last_update_utc.isoformat(),
                         "next_update": crl.next_update_utc.isoformat() if crl.next_update_utc else None})
        return rows

    def public_file(self, name: str) -> Path:
        """A file from the directory that may be handed out; CertsError for anything else."""
        if not PUBLIC_FILE_RE.match(name or "") or ".." in name:
            raise CertsError(f"{name!r} is not a public certificate file")
        path = self.dir / name
        if not path.is_file() or path.is_symlink():
            raise CertsError(f"{name} does not exist")
        return path

    def _say(self, text: str):
        print(text, file=self.out or sys.stdout)

    def _require(self, name: str) -> Path:
        path = self.dir / name
        if not path.exists():
            raise CertsError(f"{path} does not exist; run `ahri-vtn certs init-ca` first")
        return path

    @_mutation
    def init_ca(self, name: str = "AHRI 1380 Lab CA", ecc: bool = False, force: bool = False):
        if not self.dir.exists():
            # A new directory is private; an existing one keeps its mode and group (a service
            # deployment gives it root:<service group> 0750, see the user guide).
            self.dir.mkdir(parents=True, mode=0o700)
            try:
                os.chmod(self.dir, 0o700)
            except OSError:
                pass
        for stem, cn in (("lab-ca", name), ("operator-ca", f"{name} operators")):
            crt, key_path = self.dir / f"{stem}.crt", self.dir / f"{stem}.key"
            if crt.exists() and not force:
                self._say(f"{crt} exists, keeping it (use --force to replace)")
                continue
            key = _ecc() if ecc else _rsa(3072)
            _write_key(key_path, key)
            _write_cert(crt, _ca_cert(key, cn))
            self._say(f"created {crt} ({'ECC P-256' if ecc else 'RSA 3072'}, {CA_DAYS} days)")
        bundle = self.dir / "ven-trust.pem"
        if not bundle.exists() or force:
            _write_public(bundle, (self.dir / "lab-ca.crt").read_bytes())
            self._say(f"created {bundle} (contains the lab CA)")
        for stem in ("lab-ca", "operator-ca"):
            if not (self.dir / f"{stem}.crl").exists() or force:
                self._write_crl(stem, [])
        _write_public(self.dir / "README.txt", README.encode())
        return self.dir

    @_mutation
    def vtn(self, sans: list, days: int = LEAF_DAYS):
        ca_key = _load_key(self._require("lab-ca.key"))
        ca_cert = _load_cert(self._require("lab-ca.crt"))
        sans = list(dict.fromkeys(sans or ["localhost", "127.0.0.1"]))
        results = {}
        for stem, key in (("vtn-rsa", _rsa(2048)), ("vtn-ecc", _ecc())):
            cert = _leaf(key.public_key(), sans[0], ca_key, ca_cert, server=True, sans=sans, days=days)
            _write_key(self.dir / f"{stem}.key", key)
            _write_cert(self.dir / f"{stem}.crt", cert)
            self._record_issued(cert, "vtn", stem[4:], self.dir / f"{stem}.crt", "generated-on-host")
            info = inspect_pem_file(self.dir / f"{stem}.crt")
            results[stem] = info
            self._say(f"created {self.dir / (stem + '.crt')}: {info.key_type} {info.key_bits} bits, "
                      f"SAN {', '.join(info.sans)}, fingerprint {info.fingerprint}")
        return results

    @_mutation
    def ven(self, name: str, ecc: bool = False, p12_password: Optional[str] = None, days: int = LEAF_DAYS):
        name = safe_name(name)
        ca_key = _load_key(self._require("lab-ca.key"))
        ca_cert = _load_cert(self._require("lab-ca.crt"))
        key = _ecc() if ecc else _rsa(2048)
        cert = _leaf(key.public_key(), name, ca_key, ca_cert, server=False, days=days)
        stem = f"ven-{name}"
        _write_key(self.dir / f"{stem}.key", key)
        _write_cert(self.dir / f"{stem}.crt", cert)
        self._record_issued(cert, "ven", name, self.dir / f"{stem}.crt", "generated-on-host")
        info = inspect_pem_file(self.dir / f"{stem}.crt")
        if p12_password is not None:
            _p12(self.dir / f"{stem}.p12", name, key, cert, ca_cert, p12_password)
        self._say(f"created {self.dir / (stem + '.crt')}: {info.key_type} {info.key_bits} bits; "
                  f"OpenADR fingerprint {info.fingerprint}")
        return info

    @_mutation
    def operator(self, name: str, p12_password: Optional[str] = None, days: int = LEAF_DAYS):
        name = safe_name(name)
        ca_key = _load_key(self._require("operator-ca.key"))
        ca_cert = _load_cert(self._require("operator-ca.crt"))
        key = _rsa(2048)
        cert = _leaf(key.public_key(), name, ca_key, ca_cert, server=False, days=days)
        stem = f"operator-{name}"
        _write_key(self.dir / f"{stem}.key", key)
        _write_cert(self.dir / f"{stem}.crt", cert)
        self._record_issued(cert, "operator", name, self.dir / f"{stem}.crt", "generated-on-host")
        password = p12_password if p12_password is not None else secrets.token_urlsafe(9)
        _p12(self.dir / f"{stem}.p12", name, key, cert, ca_cert, password)
        info = inspect_pem_file(self.dir / f"{stem}.crt")
        self._say(f"created {self.dir / (stem + '.crt')} and {stem}.p12 (import password: {password})\n"
                  f"fingerprint for [ui] operator_fingerprints: {info.fingerprint}")
        return info, password

    # ------------------------------------------------------------------ CSRs

    def parse_csr(self, data: bytes, source: str = "the request") -> x509.CertificateSigningRequest:
        """Load a PEM or DER CSR and check its signature and key; CertsError otherwise."""
        try:
            csr = (x509.load_pem_x509_csr(data) if b"-----BEGIN" in data else x509.load_der_x509_csr(data))
        except ValueError as err:
            raise CertsError(f"{source} is not a PEM or DER certificate signing request: {err}") from None
        if not csr.is_signature_valid:
            raise CertsError(f"The signature of {source} does not verify: the request was altered or is not "
                             "signed with the key it carries")
        check_csr_key(csr.public_key())
        return csr

    @staticmethod
    def csr_summary(csr: x509.CertificateSigningRequest) -> dict:
        """What signing would produce, for a preview (UI) before anything is issued."""
        cns = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        try:
            ignored = [e.oid._name for e in csr.extensions]
        except Exception:    # noqa: BLE001  (unparseable requested extensions are ignored as well)
            ignored = ["(unparseable)"]
        return {"subject": csr.subject.rfc4514_string(), "common_name": cns[0].value if cns else None,
                "key": check_csr_key(csr.public_key()), "ignored_extensions": ignored}

    @_mutation
    def sign_bytes(self, data: bytes, kind: str = "ven", name: Optional[str] = None, days: int = LEAF_DAYS,
                   force: bool = False, source: str = "the request") -> Issued:
        """
        Issue a client certificate for a key generated elsewhere (on the unit, in a browser or an OS
        key store). The CSR's signature and key strength are checked; its subject is kept, its
        requested extensions are ignored (the certificate always gets clientAuth, no CA rights).
        """
        if kind not in ("ven", "operator"):
            raise CertsError("--kind must be ven or operator")
        csr = self.parse_csr(data, source)
        summary = self.csr_summary(csr)
        name = safe_name(name or (summary["common_name"] or ""))
        crt = self.dir / f"{kind}-{name}.crt"
        if crt.exists() and not force:
            raise CertsError(f"{crt} exists; choose another name, or force a replacement (revoke the old "
                             "certificate first if it is no longer to be trusted)")
        ca = KINDS[kind]
        ca_key = _load_key(self._require(f"{ca}.key"))
        ca_cert = _load_cert(self._require(f"{ca}.crt"))
        subject = csr.subject if len(csr.subject) else _name(name)
        cert = _leaf(csr.public_key(), name, ca_key, ca_cert, server=False, days=days, subject=subject)
        _write_cert(crt, cert)
        self._record_issued(cert, kind, name, crt, "csr")
        info = inspect_pem_file(crt)
        ignored = summary["ignored_extensions"]
        self._say(f"created {crt}: {summary['key']}, subject {info.subject}, serial {serial_hex(cert.serial_number)}, "
                  f"expires {info.not_after:%Y-%m-%d}\n"
                  f"OpenADR fingerprint {info.fingerprint}"
                  + (f"\nrequested extensions ignored: {', '.join(ignored)}" if ignored else "")
                  + (f"\nGive the unit {crt.name} and lab-ca.crt; pin the fingerprint on the dashboard."
                     if kind == "ven" else
                     f"\nGive the operator {crt.name}; it logs in with the key it generated. "
                     "Fingerprint for [ui] operator_fingerprints as above."))
        return Issued(info, cert, crt, kind, name, ignored_extensions=ignored)

    def sign(self, csr_path: str, kind: str = "ven", name: Optional[str] = None, days: int = LEAF_DAYS,
             force: bool = False):
        """`certs sign --csr FILE`: see sign_bytes."""
        try:
            data = Path(csr_path).read_bytes()
        except OSError as err:
            raise CertsError(f"{csr_path} cannot be read: {err}") from None
        return self.sign_bytes(data, kind=kind, name=name, days=days, force=force, source=csr_path).info

    @_mutation
    def issue_generated(self, kind: str, name: str, key_type: str = "rsa", days: int = LEAF_DAYS) -> Issued:
        """
        A new key and certificate, the key returned once inside a password-protected PKCS#12 and
        never written to disk (the certificate agent's one-time downloads). Only the .crt is kept.
        """
        if kind not in ("ven", "operator"):
            raise CertsError("kind must be ven or operator")
        if key_type not in ("rsa", "ecc"):
            raise CertsError("key type must be rsa or ecc")
        name = safe_name(name)
        crt = self.dir / f"{kind}-{name}.crt"
        if crt.exists():
            raise CertsError(f"{crt.name} exists; choose another name (revoke the old certificate first if it is "
                             "being replaced)")
        ca = KINDS[kind]
        ca_key = _load_key(self._require(f"{ca}.key"))
        ca_cert = _load_cert(self._require(f"{ca}.crt"))
        key = _ecc() if key_type == "ecc" else _rsa(2048)
        cert = _leaf(key.public_key(), name, ca_key, ca_cert, server=False, days=days)
        _write_cert(crt, cert)
        self._record_issued(cert, kind, name, crt, "generated-not-stored")
        password = secrets.token_urlsafe(12)
        p12 = _p12_bytes(name, key, cert, ca_cert, password)
        return Issued(inspect_pem_file(crt), cert, crt, kind, name, p12=p12, p12_password=password)

    # ------------------------------------------------------------------ revocation

    def _ca_of(self, cert: x509.Certificate) -> str:
        # By signature, not by name: every lab PKI uses the same default CA names.
        for stem in ("lab-ca", "operator-ca"):
            path = self.dir / f"{stem}.crt"
            if path.exists() and _issued_by(cert, _load_cert(path)):
                return stem
        raise CertsError(f"{cert.subject.rfc4514_string()} was issued by {cert.issuer.rfc4514_string()}, not by "
                         "the lab or operator CA in this directory; a vendor certificate is revoked by its own CA "
                         "(or removed from ven-trust.pem / un-pinned on the VEN page)")

    def _read_crl(self, stem: str):
        path = self.dir / f"{stem}.crl"
        if not path.exists():
            return [], 0
        crl = load_crl(path)
        try:
            number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        except x509.ExtensionNotFound:
            number = 0
        return list(crl), number

    def _write_crl(self, stem: str, entries: list, number: Optional[int] = None, days: int = CRL_DAYS):
        ca_key = _load_key(self._require(f"{stem}.key"))
        ca_cert = _load_cert(self._require(f"{stem}.crt"))
        if number is None:
            number = self._read_crl(stem)[1] + 1
        crl = _build_crl(ca_key, ca_cert, entries, number, days)
        path = self.dir / f"{stem}.crl"
        _write_public_atomic(path, crl.public_bytes(serialization.Encoding.PEM))
        return path, crl

    def find_certificate(self, *, cert_path: Optional[str] = None, name: Optional[str] = None,
                         kind: Optional[str] = None, fingerprint: Optional[str] = None) -> x509.Certificate:
        """Resolve the certificate to revoke from a file, a name (ven-/operator-/vtn- file) or a fingerprint."""
        if cert_path:
            try:
                return x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
            except (OSError, ValueError) as err:
                raise CertsError(f"{cert_path} is not a readable PEM certificate: {err}") from None
        if name:
            name = safe_name(name)
            kinds = [kind] if kind else ["ven", "operator", "vtn"]
            found = [self.dir / f"{k}-{name}.crt" for k in kinds if (self.dir / f"{k}-{name}.crt").exists()]
            if not found:
                raise CertsError(f"No certificate named {name!r} in {self.dir} (looked for "
                                 f"{', '.join(f'{k}-{name}.crt' for k in kinds)})")
            if len(found) > 1:
                raise CertsError(f"{' and '.join(f.name for f in found)} exist; add --kind ven, operator or vtn")
            return _load_cert(found[0])
        if fingerprint:
            from .tls import normalize_fingerprint
            fp = normalize_fingerprint(fingerprint)
            for path in sorted(self.dir.glob("*.crt")):
                for info in pem_certificates(path):
                    if info.fingerprint == fp:
                        return _load_cert(path)
            raise CertsError(f"No certificate with fingerprint {fp} in {self.dir}; revoke by serial number instead "
                             "(--serial, --ca)")
        raise CertsError("Say which certificate: --name, --cert, --fingerprint, or --serial with --ca")

    @_mutation
    def revoke(self, *, cert_path: Optional[str] = None, name: Optional[str] = None, kind: Optional[str] = None,
               fingerprint: Optional[str] = None, serial: Optional[str] = None, ca: Optional[str] = None,
               reason: str = "unspecified"):
        """Add a certificate to its CA's CRL and re-sign the CRL. Returns the CRL path."""
        if reason not in REASONS:
            raise CertsError(f"--reason must be one of {', '.join(REASONS)}")
        if serial is not None:
            if ca not in ("lab", "operator"):
                raise CertsError("--serial needs --ca lab or --ca operator")
            try:
                number = int(serial.replace(":", ""), 16)
            except ValueError:
                raise CertsError(f"--serial {serial!r} is not a hexadecimal serial number") from None
            stem, label = f"{ca}-ca", f"serial {serial_hex(number)}"
        else:
            cert = self.find_certificate(cert_path=cert_path, name=name, kind=kind, fingerprint=fingerprint)
            stem = self._ca_of(cert)
            number = cert.serial_number
            label = f"{cert.subject.rfc4514_string()} (serial {serial_hex(number)})"
        entries, _ = self._read_crl(stem)
        if any(e.serial_number == number for e in entries):
            self._say(f"{label} is already revoked in {stem}.crl")
            return self.dir / f"{stem}.crl"
        entries.append(_revoked_entry(number, REASONS[reason]))
        path, crl = self._write_crl(stem, entries)
        self.audit("revoke", ca=stem, serial=serial_hex(number), reason=reason)
        self._say(f"revoked {label}, reason {reason}\n"
                  f"{path}: {len(crl)} revoked certificate(s), next update {crl.next_update_utc:%Y-%m-%d}\n"
                  "A running VTN with this file in crl_files refuses the certificate within seconds.")
        return path

    @_mutation
    def unrevoke(self, *, serial: str, ca: str):
        """Remove an entry again (only meaningful for reason certificate-hold or a mistake)."""
        if ca not in ("lab", "operator"):
            raise CertsError("--ca must be lab or operator")
        try:
            number = int(serial.replace(":", ""), 16)
        except ValueError:
            raise CertsError(f"--serial {serial!r} is not a hexadecimal serial number") from None
        stem = f"{ca}-ca"
        entries, _ = self._read_crl(stem)
        kept = [e for e in entries if e.serial_number != number]
        if len(kept) == len(entries):
            raise CertsError(f"serial {serial_hex(number)} is not in {stem}.crl")
        path, crl = self._write_crl(stem, kept)
        self.audit("unrevoke", ca=stem, serial=serial_hex(number))
        self._say(f"removed serial {serial_hex(number)} from {path} ({len(crl)} revoked certificate(s) remain)")
        return path

    @_mutation
    def crl(self, days: int = CRL_DAYS):
        """Create missing CRLs and re-sign existing ones with a new next-update date; list their entries."""
        paths = []
        for stem in ("lab-ca", "operator-ca"):
            if not (self.dir / f"{stem}.key").exists():
                continue
            entries, _ = self._read_crl(stem)
            path, crl = self._write_crl(stem, entries, days=days)
            self.audit("crl", ca=stem, entries=len(crl), next_update=crl.next_update_utc.isoformat())
            paths.append(path)
            self._say(f"{path}: {len(crl)} revoked certificate(s), next update {crl.next_update_utc:%Y-%m-%d}")
            for e in crl:
                self._say(f"    serial {serial_hex(e.serial_number)}  revoked {e.revocation_date_utc:%Y-%m-%d}  "
                          f"{reason_name(e) or 'unspecified'}")
        if not paths:
            raise CertsError(f"No CA keys in {self.dir}; run `ahri-vtn certs init-ca` first")
        return paths

    def revoked_serials(self) -> dict:
        """{(issuer DER, serial): reason} of the lab and operator CRLs, for `certs show`."""
        result = {}
        for stem in ("lab-ca", "operator-ca"):
            path = self.dir / f"{stem}.crl"
            if path.exists():
                crl = load_crl(path)
                for e in crl:
                    result[(crl.issuer.public_bytes(), e.serial_number)] = True
        return result

    # ------------------------------------------------------------------ trust bundle

    @_mutation
    def bundle_add(self, pem_path: str):
        bundle = self.dir / "ven-trust.pem"
        if not bundle.exists():
            raise CertsError(f"{bundle} does not exist; run `ahri-vtn certs init-ca` first")
        certs = pem_certificates(pem_path)
        if not certs:
            raise CertsError(f"{pem_path} contains no PEM certificate")
        existing = {c.sha256 for c in pem_certificates(bundle)}
        added = 0
        with bundle.open("ab") as fh:
            for cert in x509.load_pem_x509_certificates(Path(pem_path).read_bytes()):
                info = inspect_pem_bytes(cert)
                if info.sha256 in existing:
                    self._say(f"already in the bundle: {info.subject}")
                    continue
                fh.write(b"\n" + cert.public_bytes(serialization.Encoding.PEM))
                added += 1
                self.audit("bundle-add", subject=info.subject, fingerprint=info.fingerprint)
                self._say(f"added {info.subject} (OpenADR fingerprint {info.fingerprint}, expires {info.not_after:%Y-%m-%d})")
        return added

    def fingerprint(self, pem_path: str):
        for info in pem_certificates(pem_path):
            self._say(f"{info.subject}\n  OpenADR fingerprint: {info.fingerprint}\n  SHA-256:             {info.sha256}")
        return [c.fingerprint for c in pem_certificates(pem_path)]

    def show(self, config=None):
        rows = []
        try:
            revoked = self.revoked_serials()
        except Exception:    # noqa: BLE001  (an unreadable CRL must not hide the listing)
            revoked = {}
        paths = sorted(self.dir.glob("*.crt")) + sorted(self.dir.glob("*.pem"))
        if config is not None:
            extra = [config.tls.cert, config.tls.ecc_cert, config.tls.client_ca_file, config.ui.cert,
                     config.ui.operator_ca_file, config.signatures.cert]
            paths += [Path(p) for p in extra if p and Path(p).exists() and Path(p) not in paths]
        for path in paths:
            certs_in_file = x509.load_pem_x509_certificates(path.read_bytes())
            for info, cert in zip(pem_certificates(path), certs_in_file):
                flag = "EXPIRED" if info.expired else ("expiring soon" if info.expires_within(30) else "")
                if (cert.issuer.public_bytes(), cert.serial_number) in revoked:
                    flag = "REVOKED"
                rows.append((str(path), info))
                self._say(f"{path}: {info.subject}  {info.key_type} {info.key_bits}  "
                          f"{info.not_before:%Y-%m-%d}..{info.not_after:%Y-%m-%d} {flag}\n"
                          f"    SAN {', '.join(info.sans) or '-'}  fingerprint {info.fingerprint}")
        return rows

    @_mutation
    def quickstart(self, sans: list, operator: str = "lab", ven: str = "sim-hvac", force: bool = False):
        """Everything a development bench needs in one go."""
        self.init_ca(force=force)
        self.vtn(sans)
        self.ven(ven)
        info, password = self.operator(operator)
        self._say("\nConfiguration snippet (config.toml):\n")
        self._say(config_snippet(self.dir, operator_fingerprint=info.fingerprint))
        return password


def inspect_pem_bytes(cert: x509.Certificate):
    from .tls import _inspect, _DER
    return _inspect(cert, cert.public_bytes(_DER))


def config_snippet(directory: Path, operator_fingerprint: Optional[str] = None) -> str:
    d = str(directory).rstrip("/")
    fp = f'operator_fingerprints = ["{operator_fingerprint}"]' if operator_fingerprint else "operator_fingerprints = []"
    return f"""[tls]
mode = "mutual"
cert = "{d}/vtn-rsa.crt"
key  = "{d}/vtn-rsa.key"
ecc_cert = "{d}/vtn-ecc.crt"
ecc_key  = "{d}/vtn-ecc.key"
client_ca_file = "{d}/ven-trust.pem"
crl_files = ["{d}/lab-ca.crl"]

[ui]
operator_ca_file = "{d}/operator-ca.crt"
crl_files = ["{d}/operator-ca.crl"]
{fp}
basic_auth_user = "lab"
# basic_auth_password_hash = "...   (ahri-vtn hash-password)"
"""


def validate_fingerprint_input(value: str) -> str:
    """Normalise an operator-supplied fingerprint (29-char OpenADR form or SHA-256)."""
    return normalize_fingerprint(value)
