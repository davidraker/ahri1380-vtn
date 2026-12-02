"""
Certificate administration for the operator UI and API.

Reading is local and always available: the inventory, CRL status and public files come straight
from the lab PKI directory, which the VTN may read but not write. Changing anything (signing a
CSR, issuing with a generated key, revoking, re-signing CRLs) goes to the certificate agent over
its Unix socket, and exists only while the agent is running (`[ca] agent_socket`). The VTN never
holds a CA key. See planning/ui_certificate_management_design.md.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as _dt
import io
import logging
import os
import secrets
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import aiohttp
from cryptography.hazmat.primitives.serialization import Encoding
from sqlalchemy import select

from .certs import CertsError, LabPki
from .db import models
from .util import utcnow

logger = logging.getLogger("ahri_vtn.certadmin")


class CaUnavailable(Exception):
    """The agent is not configured or not running: CA actions do not exist right now."""


class CaRefused(Exception):
    """The agent (or the VTN's own guard) refused the request; the message says why."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------------------------
# Agent client
# ---------------------------------------------------------------------------------------------

class CaClient:
    def __init__(self, socket_path: str, probe_seconds: float = 3.0, timeout: float = 60.0):
        self.socket_path = socket_path
        self.probe_seconds = probe_seconds
        self.timeout = timeout
        self._status: Optional[dict] = None
        self._checked = 0.0
        self._reachable: Optional[bool] = None

    def _session(self) -> aiohttp.ClientSession:
        return aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=self.socket_path),
                                     timeout=aiohttp.ClientTimeout(total=self.timeout))

    def _observe(self, reachable: bool, detail: str = ""):
        if reachable != self._reachable:
            if reachable:
                logger.info(f"certificate agent reachable on {self.socket_path}: CA administration enabled")
            elif self._reachable is not None:
                logger.info(f"certificate agent no longer reachable ({detail}): CA administration disabled")
        self._reachable = reachable

    async def status(self, fresh: bool = False) -> Optional[dict]:
        """The agent's /v1/status, or None while it is not running. Cached for probe_seconds."""
        now = time.monotonic()
        if not fresh and now - self._checked < self.probe_seconds:
            return self._status
        self._checked = now
        try:
            async with self._session() as http:
                async with http.get("http://agent/v1/status",
                                    timeout=aiohttp.ClientTimeout(total=3)) as r:
                    self._status = await r.json() if r.status == 200 else None
                    detail = f"HTTP {r.status}"
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError, ValueError) as err:
            self._status, detail = None, err.__class__.__name__
        self._observe(self._status is not None, detail)
        return self._status

    async def call(self, path: str, payload: dict) -> dict:
        try:
            async with self._session() as http:
                async with http.post(f"http://agent{path}", json=payload) as r:
                    try:
                        body = await r.json()
                    except ValueError:
                        body = {"error": await r.text()}
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError) as err:
            self._checked = 0.0
            raise CaUnavailable(f"the certificate agent is not reachable ({err.__class__.__name__})") from None
        if r.status != 200:
            raise CaRefused(body.get("error") or f"agent answered HTTP {r.status}", status=r.status)
        return body


# ---------------------------------------------------------------------------------------------
# One-time downloads
# ---------------------------------------------------------------------------------------------

@dataclass
class _Download:
    filename: str
    data: bytes
    principal: str
    expires: float


class OneTimeDownloads:
    """Generated key bundles held in memory only, for one download or ttl seconds."""

    def __init__(self, ttl: float):
        self.ttl = ttl
        self._items: dict[str, _Download] = {}

    def _expire(self):
        now = time.monotonic()
        for token in [t for t, d in self._items.items() if d.expires < now]:
            del self._items[token]

    def put(self, filename: str, data: bytes, principal: str) -> str:
        self._expire()
        token = secrets.token_urlsafe(32)
        self._items[token] = _Download(filename, data, principal, time.monotonic() + self.ttl)
        return token

    def take(self, token: str, principal: str) -> Optional[_Download]:
        """The bundle, once, and only for the administrator who issued it."""
        self._expire()
        item = self._items.get(token)
        if item is None or not secrets.compare_digest(item.principal, principal):
            return None
        del self._items[token]
        return item


# ---------------------------------------------------------------------------------------------
# The service used by the UI and the API
# ---------------------------------------------------------------------------------------------

class CertificateAdmin:
    def __init__(self, vtn):
        self.vtn = vtn
        cfg = vtn.config.ca
        self.cfg = cfg
        self.dir = Path(cfg.certs_dir)
        self.client = CaClient(cfg.agent_socket, cfg.probe_seconds) if cfg.agent_socket else None
        self.downloads = OneTimeDownloads(cfg.download_ttl_seconds)

    @property
    def configured(self) -> bool:
        return self.client is not None

    def _pki(self) -> LabPki:
        return LabPki(self.dir, out=open(os.devnull, "w"), actor="vtn (read-only)")

    async def agent_status(self, fresh: bool = False) -> Optional[dict]:
        return await self.client.status(fresh) if self.client else None

    async def enabled(self) -> bool:
        """Whether CA actions exist right now (agent configured and running)."""
        return await self.agent_status() is not None

    # ------------------------------------------------------------------ reading (always available)

    async def inventory(self) -> list[dict]:
        if not self.dir.is_dir():
            return []
        try:
            rows = await asyncio.to_thread(self._pki().inventory)
        except (OSError, CertsError, ValueError) as err:
            logger.warning(f"cannot read the certificate inventory in {self.dir}: {err}")
            return []
        vens = await self.vtn.db.run(self._ven_fingerprints)
        for row in rows:
            row["ven"] = vens.get(row.get("fingerprint"))
            row["admin"] = row.get("fingerprint") in self.vtn.config.ui.admin_fingerprints
        return rows

    def _ven_fingerprints(self) -> dict:
        with self.vtn.db.session() as s:
            return {fp: {"id": pk, "name": name} for pk, name, fp in
                    s.execute(select(models.Ven.id, models.Ven.ven_name, models.Ven.fingerprint)
                              .where(models.Ven.fingerprint.is_not(None)))}

    async def certificate_for_fingerprint(self, fingerprint: Optional[str]) -> Optional[dict]:
        if not fingerprint:
            return None
        return next((r for r in await self.inventory() if r.get("fingerprint") == fingerprint), None)

    async def warnings(self) -> list[str]:
        """Dashboard notices: CRLs and issued certificates close to their dates."""
        days = self.vtn.config.tls.expiry_warning_days
        horizon = utcnow() + _dt.timedelta(days=days)
        notes = []
        for crl in await self.crl_status():
            if crl.get("present") and crl.get("next_update") and _dt.datetime.fromisoformat(crl["next_update"]) < horizon:
                notes.append(f"{crl['file']} must be re-signed before {crl['next_update'][:10]} (Certificates page, or "
                             "`ahri-vtn certs crl`)")
        expiring = [r for r in await self.inventory() if r["status"] == "expiring"
                    or (r["status"] == "valid" and _dt.datetime.fromisoformat(r["not_after"]) < horizon)]
        if expiring:
            names = ", ".join(f"{r['kind']}-{r['name']}" for r in expiring[:5]) + (" ..." if len(expiring) > 5 else "")
            notes.append(f"{len(expiring)} issued certificate(s) expire within {days} days: {names}")
        return notes

    async def crl_status(self) -> list[dict]:
        try:
            return await asyncio.to_thread(self._pki().crl_status)
        except (OSError, ValueError) as err:
            logger.warning(f"cannot read the CRLs in {self.dir}: {err}")
            return []

    def ca_certificates(self) -> list[dict]:
        from .tls import inspect_pem_file
        rows = []
        for stem in ("lab-ca", "operator-ca"):
            path = self.dir / f"{stem}.crt"
            if path.exists():
                info = inspect_pem_file(path)
                rows.append({"ca": stem, "file": path.name, "subject": info.subject,
                             "not_after": info.not_after.isoformat(), "fingerprint": info.fingerprint})
        return rows

    def public_files(self) -> list[dict]:
        if not self.dir.is_dir():
            return []
        order = ["lab-ca.crt", "vtn-rsa.crt", "vtn-ecc.crt", "ven-trust.pem", "lab-ca.crl", "operator-ca.crt",
                 "operator-ca.crl"]
        rows = []
        for name in order:
            try:
                path = self._pki().public_file(name)
            except CertsError:
                continue
            rows.append({"name": name, "bytes": path.stat().st_size})
        return rows

    async def public_file(self, name: str) -> tuple[str, bytes]:
        path = self._pki().public_file(name)          # CertsError for keys, .p12, traversal, absent files
        return path.name, await asyncio.to_thread(path.read_bytes)

    def vendor_bundle(self) -> bytes:
        """lab-ca.crt, both VTN certificates and a README with the URL and fingerprints."""
        from .tls import inspect_pem_file
        cfg = self.vtn.config
        lines = ["AHRI 1380 VTN: connection details for the equipment under test", "",
                 f"VTN URL: {cfg.openadr_url}", f"VTN ID:  {cfg.vtn_id}", "",
                 "lab-ca.crt  the CA that issued the VTN certificates; install it as the trusted CA on the unit.",
                 "vtn-*.crt   the VTN's own certificates, for units that pin the server certificate.", ""]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name in ("lab-ca.crt", "vtn-rsa.crt", "vtn-ecc.crt"):
                try:
                    path = self._pki().public_file(name)
                except CertsError:
                    continue
                zf.write(path, name)
                if name.startswith("vtn-"):
                    info = inspect_pem_file(path)
                    lines.append(f"{name}: {info.key_type} {info.key_bits}, SAN {', '.join(info.sans)}, "
                                 f"OpenADR fingerprint {info.fingerprint}, expires {info.not_after:%Y-%m-%d}")
            lines += ["", "Send back: the unit's certificate signing request (CSR), or its certificate and the CA",
                      "that issued it. Never send a private key."]
            zf.writestr("README.txt", "\n".join(lines) + "\n")
        return buf.getvalue()

    async def preview_csr(self, data: bytes) -> dict:
        if len(data) > self.cfg.max_csr_bytes:
            raise CaRefused(f"the request is larger than {self.cfg.max_csr_bytes} bytes")
        try:
            csr = self._pki().parse_csr(data, "the uploaded request")
        except CertsError as err:
            raise CaRefused(str(err)) from None
        summary = LabPki.csr_summary(csr)
        summary["pem"] = csr.public_bytes(Encoding.PEM).decode()
        return summary

    # ------------------------------------------------------------------ changing (agent only)

    async def _agent(self, path: str, payload: dict, principal, remote: Optional[str], action: str,
                     **record) -> dict:
        if not await self.enabled():
            raise CaUnavailable("certificate administration is not available (the agent is not running)")
        payload = {**payload, "requested_by": str(principal)}
        try:
            result = await self.client.call(path, payload)
        except CaRefused as err:
            await self._record(principal, remote, action, "refused", str(err), **record)
            raise
        except CaUnavailable as err:
            await self._record(principal, remote, action, "error", str(err), **record)
            raise
        await self._record(principal, remote, action, "ok", None,
                           **{**record, "serial": result.get("serial") or record.get("serial"),
                              "fingerprint": result.get("fingerprint") or record.get("fingerprint"),
                              "name": result.get("name") or record.get("name")})
        return result

    async def _record(self, principal, remote, action, result, detail, **fields):
        def write():
            with self.vtn.db.session() as s:
                s.add(models.CaAction(ts=utcnow(), principal=str(principal)[:128], remote=(remote or "")[:64],
                                      action=action, kind=fields.get("kind"), name=(fields.get("name") or None),
                                      serial=fields.get("serial"), fingerprint=fields.get("fingerprint"),
                                      result=result, detail=detail))
        try:
            await self.vtn.db.run(write)
        except Exception as err:   # noqa: BLE001  (the agent's audit log is the authoritative record)
            logger.error(f"could not record the certificate action: {err}")
        logger.info(f"certificate action {action} by {principal} from {remote}: {result}"
                    + (f" ({detail})" if detail else "") + (f" serial {fields['serial']}" if fields.get("serial") else ""))

    async def recent_actions(self, limit: int = 30) -> list[dict]:
        def read():
            with self.vtn.db.session() as s:
                rows = s.scalars(select(models.CaAction).order_by(models.CaAction.id.desc()).limit(limit)).all()
                return [{"ts": r.ts, "principal": r.principal, "remote": r.remote, "action": r.action, "kind": r.kind,
                         "name": r.name, "serial": r.serial, "result": r.result, "detail": r.detail} for r in rows]
        return await self.vtn.db.run(read)

    async def sign(self, principal, remote, *, kind: str, name: Optional[str], days, csr_pem: str) -> dict:
        return await self._agent("/v1/sign", {"kind": kind, "name": name or None, "days": days, "csr_pem": csr_pem},
                                 principal, remote, "sign", kind=kind, name=name)

    async def issue(self, principal, remote, *, kind: str, name: str, key_type: str, days,
                    one_time_download: bool = True) -> dict:
        """
        Issue with a generated key. For the UI the bundle goes into the one-time download store and
        the answer carries its token; for API callers (one_time_download=False) it is returned inline.
        """
        result = await self._agent("/v1/issue", {"kind": kind, "name": name, "key_type": key_type, "days": days},
                                   principal, remote, "issue", kind=kind, name=name)
        if one_time_download:
            p12 = base64.b64decode(result.pop("p12_b64"))
            result["download_token"] = self.downloads.put(f"{result['kind']}-{result['name']}.p12", p12,
                                                          str(principal))
        return result

    async def revoke(self, principal, remote, *, serial: str, ca: str, reason: str) -> dict:
        await self._guard_last_admin(serial, ca)
        return await self._agent("/v1/revoke", {"serial": serial, "ca": ca, "reason": reason}, principal, remote,
                                 "revoke", serial=serial)

    async def unrevoke(self, principal, remote, *, serial: str, ca: str) -> dict:
        return await self._agent("/v1/unrevoke", {"serial": serial, "ca": ca}, principal, remote, "unrevoke",
                                 serial=serial)

    async def resign_crls(self, principal, remote, days=None) -> dict:
        return await self._agent("/v1/crl", {"days": days}, principal, remote, "crl")

    async def _guard_last_admin(self, serial: str, ca: str):
        """Refuse to revoke the last valid administrator certificate (lock-out guard; the CLI can)."""
        admins = set(self.vtn.config.ui.admin_fingerprints)
        if not admins:
            return
        rows = await self.inventory()
        stem = ca if ca.endswith("-ca") else f"{ca}-ca"
        wanted = serial.upper().replace(":", "").lstrip("0") or "0"
        target = next((r for r in rows if r["issuer"] == stem and r["serial"] == wanted), None)
        if target is None or target.get("fingerprint") not in admins:
            return
        remaining = [r for r in rows if r.get("fingerprint") in admins and r["status"] in ("valid", "expiring")
                     and r is not target]
        if not remaining:
            raise CaRefused("this is the last valid administrator certificate; revoking it from the UI would lock "
                            "every administrator out (use `ahri-vtn certs revoke` on the host if you mean it)")
