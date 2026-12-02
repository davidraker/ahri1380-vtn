"""
Certificate administration from the UI and API through the certificate agent: normally off (read-only
page, no actions, 404), administrators only, agent policy, one-time downloads, lock-out guard.
"""
import asyncio
import io
import os
import re
import zipfile
from pathlib import Path

import aiohttp
import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from ahri_vtn.ca_agent import CaAgent, Policy, parse_duration
from ahri_vtn.certs import LabPki
from ahri_vtn.revocation import load_crl

from .conftest import csrf_token_of, make_config, start_vtn, stop_vtn, ui_session, ui_url

ADMIN_TOKEN = "admin-token-0123456789abcdef"


def _csr_pem(cn: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode()


async def _start_agent(directory, socket_path, **kwargs) -> tuple[CaAgent, asyncio.Task]:
    agent = CaAgent(directory, **kwargs)
    task = asyncio.create_task(agent.serve(socket_path))
    for _ in range(100):
        if Path(socket_path).exists():
            break
        await asyncio.sleep(0.02)
    return agent, task


async def _stop_agent(agent, task):
    agent.stop()
    await asyncio.wait_for(task, 5)


def _config(pki, tmp_path, socket_path, admins=None):
    config = make_config(pki, tmp_path)
    config.ca.agent_socket = str(socket_path)
    config.ca.certs_dir = str(pki.dir)
    config.ca.probe_seconds = 0
    config.ui.admin_fingerprints = admins if admins is not None else [pki.operator_fingerprint()]
    config.ui.admin_tokens_env = "AHRI_VTN_TEST_ADMIN_TOKENS"
    os.environ["AHRI_VTN_TEST_ADMIN_TOKENS"] = ADMIN_TOKEN
    return config


@pytest_asyncio.fixture
async def ca_vtn(pki, tmp_path):
    """A VTN with [ca] configured; the agent is started by the test when needed."""
    sock = tmp_path / "agent.sock"
    vtn = await start_vtn(_config(pki, tmp_path, sock))
    try:
        yield vtn, sock
    finally:
        await stop_vtn(vtn)


# ---------------------------------------------------------------------------------------------
# Off: read-only page, no actions
# ---------------------------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_agent_off_page_is_read_only_and_actions_do_not_exist(ca_vtn):
    vtn, _sock = ca_vtn
    async with ui_session(vtn, operator_cert=True) as http:            # an administrator
        async with http.get(ui_url(vtn, "/ui/certs")) as r:
            html = await r.text()
            assert r.status == 200
            assert "Downloads" in html and "/ui/certs/files/lab-ca.crt" in html and "operator-tester" in html
            assert "Sign a certificate signing request" not in html and "Issue with a generated key" not in html
            assert 'action="/ui/certs/revoke"' not in html and "systemctl start ahri-vtn-ca" in html
        token = await csrf_token_of(http, ui_url(vtn))       # the read-only page has no forms
        for path in ("/ui/certs/issue", "/ui/certs/sign/preview", "/ui/certs/revoke", "/ui/certs/crl"):
            async with http.post(ui_url(vtn, path), data={"csrf_token": token, "name": "x"}, allow_redirects=False) as r:
                assert r.status == 404, path
        async with http.get(ui_url(vtn, "/ui/certs/files/lab-ca.crt")) as r:
            assert r.status == 200 and b"BEGIN CERTIFICATE" in await r.read()
        for name in ("lab-ca.key", "operator-tester.p12", "..%2Flab-ca.key", "inventory.json"):
            async with http.get(ui_url(vtn, f"/ui/certs/files/{name}")) as r:
                assert r.status == 404, name
        async with http.get(ui_url(vtn, "/ui/certs/vendor-bundle.zip")) as r:
            names = zipfile.ZipFile(io.BytesIO(await r.read())).namelist()
            assert {"lab-ca.crt", "README.txt"} <= set(names) and not any(n.endswith(".key") for n in names)
    async with ui_session(vtn, token=ADMIN_TOKEN) as http:
        async with http.post(ui_url(vtn, "/api/certs/issue"), json={"kind": "ven", "name": "x"}) as r:
            assert r.status == 404
        async with http.get(ui_url(vtn, "/api/certs")) as r:
            body = await r.json()
            assert body["configured"] and not body["enabled"] and body["is_admin"]


# ---------------------------------------------------------------------------------------------
# On: administrators sign, issue, revoke
# ---------------------------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_admin_signs_issues_downloads_once_and_revokes(pki, ca_vtn):
    vtn, sock = ca_vtn
    agent, task = await _start_agent(pki.dir, sock)
    try:
        async with ui_session(vtn, operator_cert=True) as http:
            async with http.get(ui_url(vtn, "/ui/certs")) as r:
                html = await r.text()
                assert "Sign a certificate signing request" in html and "Issue with a generated key" in html
            token = await csrf_token_of(http, ui_url(vtn, "/ui/certs"))

            # Sign: preview first, then confirm
            async with http.post(ui_url(vtn, "/ui/certs/sign/preview"),
                                 data={"csrf_token": token, "csr_text": _csr_pem("ui-unit-1"), "kind": "ven"}) as r:
                html = await r.text()
                assert r.status == 200 and "Sign this request?" in html and 'value="ui-unit-1"' in html
                csr_pem = re.search(r'name="csr_pem" value="([^"]+)"', html).group(1).replace("&#10;", "\n")
            assert not (pki.dir / "ven-ui-unit-1.crt").exists()                 # nothing signed by the preview
            async with http.post(ui_url(vtn, "/ui/certs/sign"), data={"csrf_token": token, "csr_pem": csr_pem,
                                                                       "kind": "ven", "name": "ui-unit-1", "days": "30"}) as r:
                html = await r.text()
                assert r.status == 200 and "Request signed" in html, html[:500]
            row = next(c for c in LabPki(pki.dir).inventory() if c["name"] == "ui-unit-1")
            assert row["key_origin"] == "csr" and "certificate:tester" in row["issued_by"]

            # Issue with a generated key: one-time download
            async with http.post(ui_url(vtn, "/ui/certs/issue"), data={"csrf_token": token, "kind": "operator",
                                                                        "name": "ui-op-1", "key_type": "ecc"}) as r:
                html = await r.text()
                password = re.search(r'Import password: <code class="big">([^<]+)</code>', html).group(1)
                link = re.search(r'href="(/ui/certs/download/[^"]+)"', html).group(1)
            assert not (pki.dir / "operator-ui-op-1.key").exists() and not (pki.dir / "operator-ui-op-1.p12").exists()
            async with http.get(ui_url(vtn, link)) as r:
                assert r.status == 200 and r.headers["Content-Type"] == "application/x-pkcs12"
                key, cert, _ = pkcs12.load_key_and_certificates(await r.read(), password.encode())
                assert cert.subject.rfc4514_string().startswith("CN=ui-op-1")
            async with http.get(ui_url(vtn, link)) as r:
                assert r.status == 404                                            # used

            # Revoke: the typed confirmation must match
            serial = row["serial"]
            async with http.post(ui_url(vtn, "/ui/certs/revoke"), data={
                    "csrf_token": token, "serial": serial, "ca": "lab-ca", "name": "ui-unit-1", "confirm": "nope"}) as r:
                assert "Type the certificate name" in await r.text()
            async with http.post(ui_url(vtn, "/ui/certs/revoke"), data={
                    "csrf_token": token, "serial": serial, "ca": "lab-ca", "name": "ui-unit-1", "confirm": "ui-unit-1",
                    "reason": "superseded"}) as r:
                assert "revoked" in await r.text()
            assert int(serial, 16) in [e.serial_number for e in load_crl(pki.dir / "lab-ca.crl")]

            actions = await vtn.certadmin.recent_actions()
            assert [a["action"] for a in actions][:4] == ["revoke", "download", "issue", "sign"]
            assert all(a["principal"] == "certificate:tester" for a in actions[:4])
    finally:
        await _stop_agent(agent, task)
    # The agent stopped: the actions disappear again without a VTN restart
    async with ui_session(vtn, operator_cert=True) as http:
        async with http.get(ui_url(vtn, "/ui/certs")) as r:
            assert "Issue with a generated key" not in await r.text()


@pytest.mark.asyncio
async def test_non_administrators_see_no_actions(pki, ca_vtn):
    vtn, sock = ca_vtn
    agent, task = await _start_agent(pki.dir, sock)
    try:
        async with ui_session(vtn) as http:                               # password login
            async with http.get(ui_url(vtn, "/ui/certs")) as r:
                html = await r.text()
                assert r.status == 200 and "only administrators" in html and "Issue with a generated key" not in html
            async with http.post(ui_url(vtn, "/api/certs/issue"), json={"kind": "ven", "name": "pw-1"}) as r:
                assert r.status == 403
        async with ui_session(vtn, token=ADMIN_TOKEN) as http:            # admin token: API works
            async with http.post(ui_url(vtn, "/api/certs/issue"), json={"kind": "ven", "name": "api-1"}) as r:
                body = await r.json()
                assert r.status == 200 and body["p12_b64"] and body["p12_password"]
            async with http.post(ui_url(vtn, "/api/certs/sign"), json={"kind": "ven", "csr_pem": _csr_pem("api-2"),
                                                                       "days": 5000}) as r:
                assert r.status == 403 and "between 1 and" in (await r.json())["error"]
    finally:
        await _stop_agent(agent, task)


@pytest.mark.asyncio
async def test_last_administrator_certificate_cannot_be_revoked_from_the_ui(pki, ca_vtn):
    vtn, sock = ca_vtn
    agent, task = await _start_agent(pki.dir, sock)
    try:
        row = next(c for c in LabPki(pki.dir).inventory() if c["name"] == "tester" and c["kind"] == "operator")
        async with ui_session(vtn, token=ADMIN_TOKEN) as http:
            async with http.post(ui_url(vtn, "/api/certs/revoke"), json={"serial": row["serial"], "ca": "operator-ca"}) as r:
                assert r.status == 400 and "last valid administrator" in (await r.json())["error"]
        assert int(row["serial"], 16) not in [e.serial_number for e in load_crl(pki.dir / "operator-ca.crl")]
    finally:
        await _stop_agent(agent, task)


# ---------------------------------------------------------------------------------------------
# The agent's own policy
# ---------------------------------------------------------------------------------------------

async def _agent_post(sock, path, payload):
    async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(sock))) as http:
        async with http.post(f"http://agent{path}", json=payload) as r:
            return r.status, await r.json()


async def _agent_get(sock, path):
    async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(sock))) as http:
        async with http.get(f"http://agent{path}") as r:
            return r.status, await r.read()


@pytest.mark.asyncio
async def test_agent_enforces_its_policy_whatever_the_vtn_asks(tmp_path):
    lab = LabPki(tmp_path / "certs", out=open(os.devnull, "w"))
    lab.init_ca()
    sock = tmp_path / "a.sock"
    agent, task = await _start_agent(lab.dir, sock, policy=Policy(issue_per_hour=2, allow_operator_issuance=False))
    try:
        assert (os.stat(sock).st_mode & 0o777) == 0o660
        assert (await _agent_post(sock, "/v1/issue", {"kind": "vtn", "name": "evil"}))[0] == 403
        assert (await _agent_post(sock, "/v1/issue", {"kind": "operator", "name": "op"}))[0] == 403
        assert (await _agent_post(sock, "/v1/issue", {"kind": "ven", "name": "v", "days": 900}))[0] == 403
        assert (await _agent_post(sock, "/v1/issue", {"kind": "ven", "name": "../x"}))[0] == 400
        assert (await _agent_post(sock, "/v1/issue", {"kind": "ven", "name": "v1"}))[0] == 200
        assert (await _agent_post(sock, "/v1/issue", {"kind": "ven", "name": "v1"}))[0] == 400     # no overwrite
        assert (await _agent_post(sock, "/v1/issue", {"kind": "ven", "name": "v3"}))[0] == 200     # refusals do not count
        assert (await _agent_post(sock, "/v1/issue", {"kind": "ven", "name": "v4"}))[0] == 429     # 2 per hour
        assert (await _agent_get(sock, "/v1/files/lab-ca.key"))[0] == 404
        assert (await _agent_get(sock, "/v1/files/lab-ca.crt"))[0] == 200
        serial = next(r["serial"] for r in lab.inventory() if r["name"] == "v1")
        assert (await _agent_post(sock, "/v1/revoke", {"serial": serial, "ca": "lab", "reason": "superseded"}))[0] == 200
        status, body = await _agent_post(sock, "/v1/unrevoke", {"serial": serial, "ca": "lab"})
        assert status == 403 and "on hold" in body["error"]
        audit = (lab.dir / "ca-audit.jsonl").read_text()
        assert '"action": "refused"' in audit and '"agent-start"' in audit
        assert not any(p.suffix in (".key", ".p12") and p.name.startswith("ven-v1") for p in lab.dir.iterdir())
    finally:
        await _stop_agent(agent, task)
    assert not sock.exists()


@pytest.mark.asyncio
async def test_agent_refuses_unlisted_peers_and_stops_by_itself(tmp_path):
    lab = LabPki(tmp_path / "certs", out=open(os.devnull, "w"))
    lab.init_ca()
    sock = tmp_path / "a.sock"
    agent, task = await _start_agent(lab.dir, sock, allowed_uids=set(), allowed_gids=set(), max_runtime=1.0)
    assert (await _agent_get(sock, "/v1/status"))[0] == 403
    await asyncio.wait_for(task, 5)                    # max_runtime reached
    assert not sock.exists()
    assert '"why": "maximum runtime reached"' in (lab.dir / "ca-audit.jsonl").read_text()


def test_parse_duration():
    assert parse_duration("4h") == 14400 and parse_duration("90m") == 5400 and parse_duration("45") == 45
    assert parse_duration("infinity") is None and parse_duration("0") is None
    with pytest.raises(ValueError):
        parse_duration("soon")
