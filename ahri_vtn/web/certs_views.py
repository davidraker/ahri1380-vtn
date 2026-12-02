"""
Certificates page (UI) and /api/certs (JSON).

Read-only parts (inventory, CRL status, public downloads, the vendor bundle) are available to every
operator at all times. Changing parts exist only while the certificate agent runs: without it they
are not rendered and their routes answer 404. They also need an administrator principal (an
operator certificate in [ui] admin_fingerprints, or an admin token): 403 otherwise.
"""
from __future__ import annotations

import logging
from typing import Optional

from aiohttp import web

from ..certadmin import CaRefused, CaUnavailable
from ..certs import REASONS, CertsError
from ..util import parse_iso, utcnow
from .api import error, json_response, read_body

logger = logging.getLogger("ahri_vtn.ui.certs")

CONTENT_TYPES = {".crt": "application/x-x509-ca-cert", ".pem": "application/x-pem-file", ".crl": "application/pkix-crl"}
KINDS = ("ven", "operator")


def _download(filename: str, data: bytes, content_type: str) -> web.Response:
    return web.Response(body=data, content_type=content_type,
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _remaining(status: Optional[dict]) -> Optional[str]:
    if not status or not status.get("expires_at"):
        return None
    left = int((parse_iso(status["expires_at"]) - utcnow()).total_seconds())
    if left <= 0:
        return "ending"
    return f"{left // 3600}h {left % 3600 // 60:02d}m" if left >= 3600 else f"{left // 60}m"


class CertViews:
    def __init__(self, vtn, ui):
        self.vtn = vtn
        self.ui = ui
        self.ca = vtn.certadmin

    # ------------------------------------------------------------------ gates

    async def _admin(self, request) -> object:
        """404 while CA administration does not exist, 403 for non-administrators."""
        if not await self.ca.enabled():
            raise web.HTTPNotFound(text="Not found")
        principal = request.get("principal")
        if principal is None or not principal.admin:
            raise web.HTTPForbidden(text="Certificate administration needs an administrator certificate "
                                         "([ui] admin_fingerprints)")
        return principal

    @staticmethod
    def _int(value, default=None):
        try:
            return int(value) if value not in (None, "") else default
        except (TypeError, ValueError):
            return default

    async def _context(self, request) -> dict:
        principal = request.get("principal")
        status = await self.ca.agent_status()
        enabled = status is not None
        rows = await self.ca.inventory()
        kind = request.query.get("kind") or ""
        state = request.query.get("status") or ""
        shown = [r for r in rows if (not kind or r["kind"] == kind) and (not state or r["status"] == state)]
        return {"certs": shown, "all_count": len(rows), "kind_filter": kind, "status_filter": state,
                "counts": {s: sum(1 for r in rows if r["status"] == s) for s in ("valid", "expiring", "expired", "revoked")},
                "crls": await self.ca.crl_status(), "cas": self.ca.ca_certificates(), "files": self.ca.public_files(),
                "configured": self.ca.configured, "enabled": enabled, "agent": status, "remaining": _remaining(status),
                "is_admin": bool(principal and principal.admin),
                "can_act": enabled and bool(principal and principal.admin),
                "reasons": list(REASONS), "warn_days": self.vtn.config.tls.expiry_warning_days,
                "actions": await self.ca.recent_actions() if principal and principal.admin else []}

    # ------------------------------------------------------------------ UI: read-only

    async def page(self, request):
        ctx = await self._context(request)
        ctx["prefill_name"] = request.query.get("name") or ""
        ctx["prefill_ven"] = self._int(request.query.get("ven"))
        return self.ui.render("certs.html", request, **ctx)

    async def file(self, request):
        try:
            name, data = await self.ca.public_file(request.match_info["name"])
        except CertsError:
            raise web.HTTPNotFound(text="Not a downloadable certificate file")
        suffix = name[name.rfind("."):]
        return _download(name, data, CONTENT_TYPES.get(suffix, "application/octet-stream"))

    async def vendor_bundle(self, request):
        return _download(f"{self.vtn.config.vtn_id}-vendor-bundle.zip", self.ca.vendor_bundle(), "application/zip")

    # ------------------------------------------------------------------ UI: administration

    async def _csr_from_form(self, data) -> bytes:
        upload = data.get("csr_file")
        if upload is not None and getattr(upload, "file", None) is not None:
            raw = upload.file.read(self.vtn.config.ca.max_csr_bytes + 1)
            if raw:
                return raw
        text = (data.get("csr_text") or "").strip()
        if not text:
            raise CaRefused("Paste the CSR or choose a file")
        return text.encode()

    async def sign_preview(self, request):
        await self._admin(request)
        data = await read_body(request)
        try:
            summary = await self.ca.preview_csr(await self._csr_from_form(data))
        except CaRefused as err:
            raise self.ui.redirect("/ui/certs", str(err), "bad")
        kind = data.get("kind") if data.get("kind") in KINDS else "ven"
        return self.ui.render("certs_preview.html", request, summary=summary, kind=kind,
                              name=(data.get("name") or "").strip() or summary["common_name"] or "",
                              days=self._int(data.get("days"), 825), ven_pk=self._int(data.get("ven_pk")))

    async def sign(self, request):
        principal = await self._admin(request)
        data = await read_body(request)
        kind = data.get("kind") if data.get("kind") in KINDS else "ven"
        try:
            result = await self.ca.sign(principal, request.remote, kind=kind, name=(data.get("name") or "").strip(),
                                        days=self._int(data.get("days")), csr_pem=data.get("csr_pem") or "")
        except (CaRefused, CaUnavailable) as err:
            raise self.ui.redirect("/ui/certs", f"Not signed: {err}", "bad")
        return await self._result(request, result, generated=False, ven_pk=self._int(data.get("ven_pk")))

    async def issue(self, request):
        principal = await self._admin(request)
        data = await read_body(request)
        kind = data.get("kind") if data.get("kind") in KINDS else "ven"
        try:
            result = await self.ca.issue(principal, request.remote, kind=kind, name=(data.get("name") or "").strip(),
                                         key_type=data.get("key_type") if data.get("key_type") in ("rsa", "ecc") else "rsa",
                                         days=self._int(data.get("days")))
        except (CaRefused, CaUnavailable) as err:
            raise self.ui.redirect("/ui/certs", f"Not issued: {err}", "bad")
        return await self._result(request, result, generated=True, ven_pk=self._int(data.get("ven_pk")))

    async def _result(self, request, result: dict, generated: bool, ven_pk: Optional[int]):
        vens = await self.vtn.aio.q.list_vens() if result["kind"] == "ven" else []
        return self.ui.render("certs_result.html", request, result=result, generated=generated, vens=vens,
                              ven_pk=ven_pk, ttl_minutes=self.vtn.config.ca.download_ttl_seconds // 60)

    async def download_once(self, request):
        principal = request.get("principal")
        if principal is None or not principal.admin:
            raise web.HTTPNotFound(text="Not found")
        item = self.ca.downloads.take(request.match_info["token"], str(principal))
        if item is None:
            raise web.HTTPNotFound(text="This download has been used or has expired. Issue the certificate again "
                                        "(revoke the unused one first).")
        await self.ca._record(principal, request.remote, "download", "ok", item.filename)
        return _download(item.filename, item.data, "application/x-pkcs12")

    async def pin(self, request):
        await self._admin(request)
        data = await read_body(request)
        ven_pk = self._int(data.get("ven_pk"))
        if ven_pk is None:
            raise self.ui.redirect("/ui/certs", "Choose a VEN", "bad")
        try:
            ven = await self.vtn.aio.registry.pin_fingerprint(ven_pk, (data.get("fingerprint") or "").strip())
        except ValueError as err:
            raise self.ui.redirect("/ui/certs", str(err), "bad")
        if ven is None:
            raise web.HTTPNotFound(text="Unknown VEN")
        raise self.ui.redirect(f"/ui/vens/{ven_pk}", f"Certificate {ven['fingerprint']} pinned to '{ven['ven_name']}'",
                               "ok")

    async def revoke(self, request):
        principal = await self._admin(request)
        data = await read_body(request)
        back = data.get("back") or "/ui/certs"
        name = (data.get("name") or "").strip()
        if not name or (data.get("confirm") or "").strip() != name:
            raise self.ui.redirect(back, f"Type the certificate name ({name}) to confirm the revocation", "bad")
        reason = data.get("reason") if data.get("reason") in REASONS else "unspecified"
        try:
            await self.ca.revoke(principal, request.remote, serial=data.get("serial") or "", ca=data.get("ca") or "",
                                 reason=reason)
        except (CaRefused, CaUnavailable) as err:
            raise self.ui.redirect(back, f"Not revoked: {err}", "bad")
        raise self.ui.redirect(back, f"'{name}' revoked ({reason}); the VTN refuses it within seconds", "ok")

    async def unrevoke(self, request):
        principal = await self._admin(request)
        data = await read_body(request)
        try:
            await self.ca.unrevoke(principal, request.remote, serial=data.get("serial") or "", ca=data.get("ca") or "")
        except (CaRefused, CaUnavailable) as err:
            raise self.ui.redirect("/ui/certs", f"Not released: {err}", "bad")
        raise self.ui.redirect("/ui/certs", "Hold released", "ok")

    async def crl(self, request):
        principal = await self._admin(request)
        try:
            await self.ca.resign_crls(principal, request.remote)
        except (CaRefused, CaUnavailable) as err:
            raise self.ui.redirect("/ui/certs", f"CRLs not re-signed: {err}", "bad")
        raise self.ui.redirect("/ui/certs", "Both CRLs re-signed", "ok")

    # ------------------------------------------------------------------ JSON API

    async def api_overview(self, request):
        ctx = await self._context(request)
        return json_response({k: ctx[k] for k in ("configured", "enabled", "agent", "is_admin", "crls", "cas", "files")}
                             | {"certificates": await self.ca.inventory()})

    async def _api_admin(self, request):
        try:
            return await self._admin(request)
        except web.HTTPNotFound:
            raise web.HTTPNotFound(text='{"error": "not found"}', content_type="application/json")
        except web.HTTPForbidden:
            raise web.HTTPForbidden(text='{"error": "administrator required"}', content_type="application/json")

    async def _api_call(self, coro):
        try:
            return json_response(await coro)
        except CaRefused as err:
            return error(str(err), err.status if err.status in (400, 403, 429) else 400)
        except CaUnavailable as err:
            return error(str(err), 404)

    async def api_sign(self, request):
        principal = await self._api_admin(request)
        data = await read_body(request)
        return await self._api_call(self.ca.sign(principal, request.remote, kind=data.get("kind") or "ven",
                                                 name=data.get("name"), days=data.get("days"),
                                                 csr_pem=data.get("csr_pem") or ""))

    async def api_issue(self, request):
        principal = await self._api_admin(request)
        data = await read_body(request)
        return await self._api_call(self.ca.issue(principal, request.remote, kind=data.get("kind") or "ven",
                                                  name=data.get("name") or "", key_type=data.get("key_type") or "rsa",
                                                  days=data.get("days"), one_time_download=False))

    async def api_revoke(self, request):
        principal = await self._api_admin(request)
        data = await read_body(request)
        return await self._api_call(self.ca.revoke(principal, request.remote, serial=str(data.get("serial") or ""),
                                                   ca=str(data.get("ca") or ""), reason=data.get("reason") or "unspecified"))

    async def api_unrevoke(self, request):
        principal = await self._api_admin(request)
        data = await read_body(request)
        return await self._api_call(self.ca.unrevoke(principal, request.remote, serial=str(data.get("serial") or ""),
                                                     ca=str(data.get("ca") or "")))

    async def api_crl(self, request):
        principal = await self._api_admin(request)
        data = await read_body(request)
        return await self._api_call(self.ca.resign_crls(principal, request.remote, days=data.get("days")))


def setup_cert_routes(vtn, ui, app: web.Application):
    views = CertViews(vtn, ui)
    app.add_routes([
        web.get("/ui/certs", views.page),
        web.get(r"/ui/certs/files/{name}", views.file),
        web.get("/ui/certs/vendor-bundle.zip", views.vendor_bundle),
        web.post("/ui/certs/sign/preview", views.sign_preview),
        web.post("/ui/certs/sign", views.sign),
        web.post("/ui/certs/issue", views.issue),
        web.get(r"/ui/certs/download/{token}", views.download_once),
        web.post("/ui/certs/pin", views.pin),
        web.post("/ui/certs/revoke", views.revoke),
        web.post("/ui/certs/unrevoke", views.unrevoke),
        web.post("/ui/certs/crl", views.crl),
        web.get("/api/certs", views.api_overview),
        web.get(r"/api/certs/files/{name}", views.file),
        web.get("/api/certs/vendor-bundle.zip", views.vendor_bundle),
        web.post("/api/certs/sign", views.api_sign),
        web.post("/api/certs/issue", views.api_issue),
        web.post("/api/certs/revoke", views.api_revoke),
        web.post("/api/certs/unrevoke", views.api_unrevoke),
        web.post("/api/certs/crl", views.api_crl),
    ])
    return views
