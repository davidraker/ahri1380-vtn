"""
The certificate agent: signs, issues and revokes for the operator UI without the VTN ever holding
a CA key.

`ahri-vtn ca-agent` runs as its own user (`ahri-vtn-ca`), owns the lab PKI directory and the two
CA keys, and serves a small JSON API on a Unix socket only (no network). The VTN process talks to
it; the agent decides on its own what it will do (kinds, validity, key strength, rates) and keeps
an audit log the VTN cannot rewrite. It is normally off: started for an administration session
and stopped again, by default automatically after four hours (`--max-runtime`). While it is not
running nothing on the host can sign, and the UI shows no CA actions.
"""
from __future__ import annotations

import asyncio
import base64
import datetime
import logging
import os
import re
import signal
import socket
import stat
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from aiohttp import web

from .certs import LEAF_DAYS, REASONS, CertsError, LabPki

logger = logging.getLogger("ahri_vtn.ca_agent")

API_VERSION = 1
MAX_REQUEST_BYTES = 64 * 1024


def parse_duration(value) -> Optional[float]:
    """'4h', '90m', '45s', '3600' -> seconds; 'infinity', 'none', '0', '' -> None (no limit)."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("", "0", "infinity", "inf", "none", "unlimited"):
        return None
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smhd]?)", text)
    if not m:
        raise ValueError(f"{value!r} is not a duration (e.g. 4h, 90m, 3600, infinity)")
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


@dataclass
class Policy:
    max_days: int = LEAF_DAYS
    issue_per_hour: int = 20
    revoke_per_hour: int = 50
    allow_operator_issuance: bool = True
    allow_generated_keys: bool = True

    def as_dict(self) -> dict:
        return {"kinds": ["ven"] + (["operator"] if self.allow_operator_issuance else []),
                "max_days": self.max_days, "issue_per_hour": self.issue_per_hour,
                "revoke_per_hour": self.revoke_per_hour, "generated_keys": self.allow_generated_keys}


class Refused(Exception):
    """A request outside the agent's policy (HTTP 403) or over its rate (429)."""

    def __init__(self, message: str, status: int = 403):
        super().__init__(message)
        self.status = status


@dataclass
class _Window:
    limit: int
    events: deque = field(default_factory=deque)

    def check(self, what: str):
        """Refuse when the hour's quota is used; only successful operations count (record())."""
        now = time.monotonic()
        while self.events and now - self.events[0] > 3600:
            self.events.popleft()
        if len(self.events) >= self.limit:
            raise Refused(f"rate limit: at most {self.limit} {what} per hour", 429)

    def record(self):
        self.events.append(time.monotonic())


def peer_credentials(request: web.Request) -> Optional[tuple[int, int, int]]:
    """(pid, uid, gid) of the process on the other end of the Unix socket (Linux SO_PEERCRED)."""
    sock = request.transport.get_extra_info("socket") if request.transport else None
    if sock is None or not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    except OSError:
        return None
    return struct.unpack("3i", data)


class CaAgent:
    def __init__(self, directory: str | os.PathLike, policy: Optional[Policy] = None,
                 allowed_uids: Optional[set] = None, allowed_gids: Optional[set] = None,
                 max_runtime: Optional[float] = None):
        self.dir = Path(directory)
        self.policy = policy or Policy()
        # Default peers: root, the agent's own user, and processes whose primary group is the
        # agent's group (the VTN service runs with Group=ahri-vtn, like the agent).
        self.allowed_uids = {0, os.getuid()} if allowed_uids is None else set(allowed_uids)
        self.allowed_gids = {os.getgid()} if allowed_gids is None else set(allowed_gids)
        self.max_runtime = max_runtime
        self.started = datetime.datetime.now(datetime.timezone.utc)
        self._issue_window = _Window(self.policy.issue_per_hour)
        self._revoke_window = _Window(self.policy.revoke_per_hour)
        self._stop: Optional[asyncio.Event] = None
        if not (self.dir / "lab-ca.key").exists():
            raise CertsError(f"{self.dir} holds no lab CA (lab-ca.key); run `ahri-vtn certs init-ca` first")

    # ------------------------------------------------------------------ helpers

    @property
    def expires_at(self) -> Optional[datetime.datetime]:
        if self.max_runtime is None:
            return None
        return self.started + datetime.timedelta(seconds=self.max_runtime)

    def _pki(self, request: web.Request, requested_by: Optional[str]) -> LabPki:
        uid = request.get("peer_uid")
        who = str(requested_by)[:120] if requested_by else "unspecified"
        return LabPki(self.dir, out=open(os.devnull, "w"), actor=f"agent(uid {uid}) for {who}")

    def _audit_refusal(self, request: web.Request, action: str, data: dict, reason: str):
        safe = {k: v for k, v in data.items() if k in ("kind", "name", "days", "key_type", "serial", "ca", "reason")}
        self._pki(request, data.get("requested_by")).audit("refused", request=action, why=reason, **safe)

    def _check_kind(self, kind: str):
        if kind not in ("ven", "operator"):
            raise Refused(f"the agent issues only VEN and operator certificates (not {kind!r})")
        if kind == "operator" and not self.policy.allow_operator_issuance:
            raise Refused("operator certificates are not issued by the agent (--no-operator-issuance)")

    def _check_days(self, days) -> int:
        try:
            days = int(days if days not in (None, "") else self.policy.max_days)
        except (TypeError, ValueError):
            raise CertsError("days must be a whole number") from None
        if not 1 <= days <= self.policy.max_days:
            raise Refused(f"validity must be between 1 and {self.policy.max_days} days")
        return days

    # ------------------------------------------------------------------ middleware

    @web.middleware
    async def _guard(self, request: web.Request, handler):
        creds = peer_credentials(request)
        if creds is None:
            return web.json_response({"error": "peer credentials unavailable; refusing"}, status=403)
        pid, uid, gid = creds
        if uid not in self.allowed_uids and gid not in self.allowed_gids:
            logger.warning(f"refused connection from pid {pid} uid {uid} gid {gid}")
            return web.json_response({"error": "this process may not use the certificate agent"}, status=403)
        request["peer_uid"] = uid
        try:
            return await handler(request)
        except Refused as err:
            data = request.get("json_body") or {}
            self._audit_refusal(request, request.path, data, str(err))
            logger.warning(f"refused {request.path} for {data.get('requested_by')}: {err}")
            return web.json_response({"error": str(err)}, status=err.status)
        except CertsError as err:
            return web.json_response({"error": str(err)}, status=400)

    async def _json(self, request: web.Request) -> dict:
        if request.content_length and request.content_length > MAX_REQUEST_BYTES:
            raise CertsError("request too large")
        try:
            data = await request.json()
        except ValueError:
            raise CertsError("the request body must be JSON") from None
        if not isinstance(data, dict):
            raise CertsError("the request body must be a JSON object")
        request["json_body"] = data
        return data

    # ------------------------------------------------------------------ handlers

    async def status(self, request):
        pki = LabPki(self.dir, out=open(os.devnull, "w"))
        cas = {}
        for stem in ("lab-ca", "operator-ca"):
            from .tls import inspect_pem_file
            if (self.dir / f"{stem}.crt").exists():
                info = inspect_pem_file(self.dir / f"{stem}.crt")
                cas[stem] = {"subject": info.subject, "not_after": info.not_after.isoformat()}
        expires = self.expires_at
        return web.json_response({
            "api": API_VERSION, "started_at": self.started.isoformat(timespec="seconds"),
            "mode": "time-limited" if expires else "continuous",
            "expires_at": expires.isoformat(timespec="seconds") if expires else None,
            "policy": self.policy.as_dict(), "cas": cas, "crls": await asyncio.to_thread(pki.crl_status)})

    async def certificates(self, request):
        pki = LabPki(self.dir, out=open(os.devnull, "w"))
        return web.json_response({"certificates": await asyncio.to_thread(pki.inventory)})

    async def files(self, request):
        pki = LabPki(self.dir, out=open(os.devnull, "w"))
        try:
            path = pki.public_file(request.match_info["name"])
        except CertsError as err:
            return web.json_response({"error": str(err)}, status=404)
        return web.Response(body=path.read_bytes(), content_type="application/octet-stream")

    async def sign(self, request):
        data = await self._json(request)
        kind = data.get("kind") or "ven"
        self._check_kind(kind)
        days = self._check_days(data.get("days"))
        csr = data.get("csr_pem")
        if not isinstance(csr, str) or not csr.strip():
            raise CertsError("csr_pem is required")
        self._issue_window.check("issuances")
        pki = self._pki(request, data.get("requested_by"))
        issued = await asyncio.to_thread(pki.sign_bytes, csr.encode(), kind=kind, name=data.get("name") or None,
                                         days=days, force=False, source="the uploaded request")
        self._issue_window.record()
        return web.json_response(_issued_json(issued))

    async def issue(self, request):
        data = await self._json(request)
        if not self.policy.allow_generated_keys:
            raise Refused("certificates with generated keys are not issued (--no-generated-keys)")
        kind = data.get("kind") or "ven"
        self._check_kind(kind)
        days = self._check_days(data.get("days"))
        if not data.get("name"):
            raise CertsError("name is required")
        self._issue_window.check("issuances")
        pki = self._pki(request, data.get("requested_by"))
        issued = await asyncio.to_thread(pki.issue_generated, kind, data["name"], data.get("key_type") or "rsa", days)
        self._issue_window.record()
        body = _issued_json(issued)
        body["p12_b64"] = base64.b64encode(issued.p12).decode()
        body["p12_password"] = issued.p12_password
        return web.json_response(body)

    def _serial_ca(self, data: dict) -> tuple[str, str]:
        serial, ca = data.get("serial"), data.get("ca")
        if not isinstance(serial, str) or not re.fullmatch(r"[0-9A-Fa-f:]{1,64}", serial):
            raise CertsError("serial must be hexadecimal")
        if ca not in ("lab", "operator", "lab-ca", "operator-ca"):
            raise CertsError("ca must be lab or operator")
        return serial, ca.replace("-ca", "")

    async def revoke(self, request):
        data = await self._json(request)
        serial, ca = self._serial_ca(data)
        reason = data.get("reason") or "unspecified"
        if reason not in REASONS:
            raise CertsError(f"reason must be one of {', '.join(REASONS)}")
        self._revoke_window.check("revocations")
        pki = self._pki(request, data.get("requested_by"))
        await asyncio.to_thread(pki.revoke, serial=serial, ca=ca, reason=reason)
        self._revoke_window.record()
        return web.json_response({"revoked": serial.upper().replace(":", ""), "ca": ca, "crls": pki.crl_status()})

    async def unrevoke(self, request):
        data = await self._json(request)
        serial, ca = self._serial_ca(data)
        pki = self._pki(request, data.get("requested_by"))
        wanted = serial.upper().replace(":", "").lstrip("0") or "0"
        entry = next((r for r in pki.inventory() if r["issuer"] == f"{ca}-ca" and r["serial"] == wanted), None)
        if entry is None or entry.get("status") != "revoked":
            raise CertsError(f"serial {wanted} is not revoked by the {ca} CA")
        if entry.get("revocation_reason") != "certificate_hold":
            raise Refused("only a certificate on hold can be released; other revocations are final "
                          "(use the command line to correct a mistake)")
        await asyncio.to_thread(pki.unrevoke, serial=serial, ca=ca)
        return web.json_response({"released": wanted, "ca": ca})

    async def crl(self, request):
        data = await self._json(request)
        days = data.get("days")
        try:
            days = int(days) if days not in (None, "") else 365
        except (TypeError, ValueError):
            raise CertsError("days must be a whole number") from None
        if not 1 <= days <= 3650:
            raise Refused("CRL validity must be between 1 and 3650 days")
        pki = self._pki(request, data.get("requested_by"))
        await asyncio.to_thread(pki.crl, days=days)
        return web.json_response({"crls": pki.crl_status()})

    # ------------------------------------------------------------------ serving

    def app(self) -> web.Application:
        app = web.Application(client_max_size=MAX_REQUEST_BYTES, middlewares=[self._guard])
        app.add_routes([
            web.get("/v1/status", self.status),
            web.get("/v1/certificates", self.certificates),
            web.get(r"/v1/files/{name}", self.files),
            web.post("/v1/sign", self.sign),
            web.post("/v1/issue", self.issue),
            web.post("/v1/revoke", self.revoke),
            web.post("/v1/unrevoke", self.unrevoke),
            web.post("/v1/crl", self.crl),
        ])
        return app

    async def serve(self, socket_path: str | os.PathLike):
        """Serve until stopped (SIGTERM / SIGINT) or until max_runtime has passed."""
        path = Path(socket_path)
        if path.exists() or path.is_symlink():
            if not stat.S_ISSOCK(path.lstat().st_mode):
                raise CertsError(f"{path} exists and is not a socket; refusing to replace it")
            path.unlink()
        runner = web.AppRunner(self.app(), access_log=None)
        await runner.setup()
        old_umask = os.umask(0o117)               # socket created 0660
        try:
            site = web.UnixSite(runner, str(path))
            await site.start()
        finally:
            os.umask(old_umask)
        os.chmod(path, 0o660)
        self._stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self._stop.set)
            except (NotImplementedError, RuntimeError):
                pass
        expires = self.expires_at
        logger.info(f"certificate agent for {self.dir} listening on {path} "
                    + (f"until {expires:%Y-%m-%d %H:%M:%S}Z (--max-runtime)" if expires else "(no time limit)")
                    + f"; policy {self.policy.as_dict()}")
        LabPki(self.dir, out=open(os.devnull, "w"), actor="agent").audit(
            "agent-start", socket=str(path), mode="time-limited" if expires else "continuous",
            expires_at=expires.isoformat(timespec="seconds") if expires else None)
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=self.max_runtime)
            reason = "stopped"
        except asyncio.TimeoutError:
            reason = "maximum runtime reached"
        finally:
            await runner.cleanup()
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        LabPki(self.dir, out=open(os.devnull, "w"), actor="agent").audit("agent-stop", why=reason)
        logger.info(f"certificate agent {reason}; socket removed")

    def stop(self):
        if self._stop is not None:
            self._stop.set()


def _issued_json(issued) -> dict:
    info = issued.info
    return {"kind": issued.kind, "name": issued.name, "file": issued.path.name, "serial": issued.serial,
            "subject": info.subject, "fingerprint": info.fingerprint, "sha256": info.sha256,
            "not_after": info.not_after.isoformat(), "ignored_extensions": issued.ignored_extensions,
            "cert_pem": issued.cert_pem.decode()}
