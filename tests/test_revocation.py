"""
Signing CSRs and revoking certificates: `ahri-vtn certs sign / revoke / unrevoke / crl`, and the
per-request revocation check on the OpenADR and UI listeners.
"""
import os
import ssl

import aiohttp
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import select

from ahri_vtn.certs import CertsError, LabPki
from ahri_vtn.db import models
from ahri_vtn.revocation import RevocationError, RevocationList, load_crl
from ahri_vtn.server import AhriVtn
from ahri_vtn.tls import TlsSetupError, inspect_pem_file

from .conftest import make_config, start_sim, start_vtn, stop_vtn, ui_url, wait_until


def _lab(tmp_path, sub="certs") -> LabPki:
    lab = LabPki(tmp_path / sub, out=open(os.devnull, "w"))
    lab.init_ca()
    return lab


def _csr(tmp_path, key, cn="unit-7", extensions=(), name="req.csr"):
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Vendor"), x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical=critical)
    csr = builder.sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256())
    path = tmp_path / name
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    return path


def _cert(lab: LabPki, stem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate((lab.dir / f"{stem}.crt").read_bytes())


# ---------------------------------------------------------------------------------------------
# CSR signing
# ---------------------------------------------------------------------------------------------

def test_sign_ven_csr_uses_own_extensions(tmp_path):
    lab = _lab(tmp_path)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = _csr(tmp_path, key, extensions=[(x509.BasicConstraints(ca=True, path_length=None), True),
                                          (x509.SubjectAlternativeName([x509.DNSName("evil.example")]), False)])
    lab.sign(str(csr))
    cert = _cert(lab, "ven-unit-7")
    assert cert.issuer == _cert(lab, "lab-ca").subject
    assert cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value == "Vendor"   # subject kept
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    with pytest.raises(x509.ExtensionNotFound):
        cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert not (lab.dir / "ven-unit-7.key").exists()          # the key never leaves the device
    with pytest.raises(CertsError, match="exists"):
        lab.sign(str(csr))
    lab.sign(str(csr), force=True)


def test_sign_operator_csr_with_explicit_name(tmp_path):
    lab = _lab(tmp_path)
    csr = _csr(tmp_path, rsa.generate_private_key(public_exponent=65537, key_size=2048), cn="Jane Doe <jane@lab>")
    with pytest.raises(CertsError, match="Invalid name"):     # a CN that is not a safe file name needs --name
        lab.sign(str(csr), kind="operator")
    lab.sign(str(csr), kind="operator", name="jane")
    assert _cert(lab, "operator-jane").issuer == _cert(lab, "operator-ca").subject


@pytest.mark.parametrize("key, message", [
    (rsa.generate_private_key(public_exponent=65537, key_size=1024), "at least 2048"),
    (ec.generate_private_key(ec.SECP256K1()), "curve"),
    (ed25519.Ed25519PrivateKey.generate(), "not supported"),
])
def test_sign_rejects_weak_or_unsupported_keys(tmp_path, key, message):
    lab = _lab(tmp_path)
    with pytest.raises(CertsError, match=message):
        lab.sign(str(_csr(tmp_path, key)))


def test_sign_rejects_tampered_csr(tmp_path):
    lab = _lab(tmp_path)
    key = ec.generate_private_key(ec.SECP256R1())
    der = x509.load_pem_x509_csr(_csr(tmp_path, key).read_bytes()).public_bytes(serialization.Encoding.DER)
    tampered = bytearray(der)
    i = der.find(b"unit-7")
    tampered[i:i + 6] = b"unit-8"           # change the subject after signing
    path = tmp_path / "tampered.der"
    path.write_bytes(bytes(tampered))
    with pytest.raises(CertsError, match="does not verify"):
        lab.sign(str(path))


# ---------------------------------------------------------------------------------------------
# Revocation lists
# ---------------------------------------------------------------------------------------------

def _crl_number(crl) -> int:
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def test_init_ca_creates_empty_signed_crls(tmp_path):
    lab = _lab(tmp_path)
    for stem in ("lab-ca", "operator-ca"):
        crl = load_crl(lab.dir / f"{stem}.crl")
        assert len(crl) == 0 and crl.is_signature_valid(_cert(lab, stem).public_key())
        assert oct(os.stat(lab.dir / f"{stem}.crl").st_mode & 0o777) == "0o644"


def test_revoke_by_name_fingerprint_serial_and_unrevoke(tmp_path):
    lab = _lab(tmp_path)
    lab.ven("u1"), lab.ven("u2"), lab.ven("u3")
    lab.operator("op", p12_password="x")
    before = _crl_number(load_crl(lab.dir / "lab-ca.crl"))

    lab.revoke(name="u1", reason="key-compromise")
    lab.revoke(fingerprint=inspect_pem_file(lab.dir / "ven-u2.crt").fingerprint)
    lab.revoke(serial=format(_cert(lab, "ven-u3").serial_number, "X"), ca="lab", reason="superseded")
    lab.revoke(name="op", kind="operator")
    lab.revoke(name="u1")                                      # idempotent

    crl = load_crl(lab.dir / "lab-ca.crl")
    assert crl.is_signature_valid(_cert(lab, "lab-ca").public_key())
    assert _crl_number(crl) == before + 3
    entries = {e.serial_number: e for e in crl}
    assert set(entries) == {_cert(lab, f"ven-u{i}").serial_number for i in (1, 2, 3)}
    reason = entries[_cert(lab, "ven-u1").serial_number].extensions.get_extension_for_class(x509.CRLReason)
    assert reason.value.reason == x509.ReasonFlags.key_compromise
    assert [e.serial_number for e in load_crl(lab.dir / "operator-ca.crl")] == [_cert(lab, "operator-op").serial_number]

    lab.unrevoke(serial=format(_cert(lab, "ven-u2").serial_number, "X"), ca="lab")
    assert len(load_crl(lab.dir / "lab-ca.crl")) == 2
    with pytest.raises(CertsError, match="not in"):
        lab.unrevoke(serial="ABCDEF", ca="lab")


def test_revoke_refuses_foreign_certificates_and_bad_input(tmp_path):
    lab = _lab(tmp_path)
    other = _lab(tmp_path, "vendor")
    other.ven("vendor-unit")
    with pytest.raises(CertsError, match="not by the lab or operator CA"):
        lab.revoke(cert_path=str(other.dir / "ven-vendor-unit.crt"))
    with pytest.raises(CertsError, match="No certificate named"):
        lab.revoke(name="nobody")
    with pytest.raises(CertsError, match="needs --ca"):
        lab.revoke(serial="01")
    with pytest.raises(CertsError, match="--reason"):
        lab.revoke(serial="01", ca="lab", reason="bored")


def test_crl_command_resigns_with_new_next_update(tmp_path):
    lab = _lab(tmp_path)
    lab.ven("u1")
    lab.revoke(name="u1")
    first = load_crl(lab.dir / "lab-ca.crl")
    lab.crl(days=7)
    second = load_crl(lab.dir / "lab-ca.crl")
    assert [e.serial_number for e in second] == [e.serial_number for e in first]
    assert _crl_number(second) == _crl_number(first) + 1
    assert second.next_update_utc < first.next_update_utc


def test_revocation_list_check_and_reload(tmp_path):
    lab = _lab(tmp_path)
    lab.ven("u1"), lab.ven("u2")
    der = {n: _cert(lab, f"ven-{n}").public_bytes(serialization.Encoding.DER) for n in ("u1", "u2")}
    rl = RevocationList([str(lab.dir / "lab-ca.crl")], str(lab.dir / "ven-trust.pem"), "[tls]", check_interval=0)
    assert rl.check(der["u1"]) is None
    lab.revoke(name="u1", reason="key-compromise")
    revoked = rl.check(der["u1"])
    assert revoked is not None and revoked.reason == "key_compromise"
    assert rl.check(der["u2"]) is None
    # A broken file keeps the previous list in force
    (lab.dir / "lab-ca.crl").write_text("garbage")
    assert rl.check(der["u1"]) is not None


def test_crl_must_come_from_a_trusted_ca_with_a_valid_signature(tmp_path):
    lab = _lab(tmp_path)
    rogue = _lab(tmp_path, "rogue")            # same default CA name, different key
    with pytest.raises(RevocationError, match="signature"):
        RevocationList([str(rogue.dir / "lab-ca.crl")], str(lab.dir / "ven-trust.pem"), "[tls]")
    renamed = LabPki(tmp_path / "renamed", out=open(os.devnull, "w"))
    renamed.init_ca(name="Some Vendor CA")
    with pytest.raises(RevocationError, match="not a CA in"):
        RevocationList([str(renamed.dir / "lab-ca.crl")], str(lab.dir / "ven-trust.pem"), "[tls]")
    with pytest.raises(RevocationError, match="does not exist"):
        RevocationList([str(tmp_path / "missing.crl")], str(lab.dir / "ven-trust.pem"), "[tls]")


# ---------------------------------------------------------------------------------------------
# Enforcement on the listeners
# ---------------------------------------------------------------------------------------------

def _ven_context(pki, name: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(pki.path("lab-ca.crt"))
    ctx.check_hostname = False
    ctx.load_cert_chain(pki.path(f"ven-{name}.crt"), pki.path(f"ven-{name}.key"))
    return ctx


async def _poll_status(vtn, ctx) -> int:
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ctx)) as http:
        async with http.post(f"{vtn.openadr_url}/OadrPoll", data=b"x") as r:
            return r.status


@pytest.mark.asyncio
async def test_revoked_ven_certificate_is_refused(pki, tmp_path):
    pki.lab.ven("revoked-ven")
    pki.lab.ven("kept-ven")
    config = make_config(pki, tmp_path)
    config.tls.crl_files = [pki.path("lab-ca.crl")]
    vtn = await start_vtn(config)
    vtn.revocation.check_interval = 0
    sim = await start_sim(vtn, "revoked-ven")
    try:
        assert await wait_until(lambda: any(v["ven_name"] == "revoked-ven" and v["registered"]
                                            for v in vtn.queries.list_vens()), 15)
        assert await _poll_status(vtn, _ven_context(pki, "revoked-ven")) == 400     # trusted: reaches OpenADR
        pki.lab.revoke(name="revoked-ven", reason="key-compromise")
        assert await _poll_status(vtn, _ven_context(pki, "revoked-ven")) == 403
        assert await _poll_status(vtn, _ven_context(pki, "kept-ven")) == 400

        def finding():
            with vtn.db.session() as s:
                return s.scalar(select(models.Finding).where(models.Finding.code == "cert-revoked"))
        assert await wait_until(lambda: finding() is not None, 5)
        f = finding()
        assert f.ven_pk is not None and f.evidence["reason"] == "key_compromise"
    finally:
        await sim.stop()
        await stop_vtn(vtn)


@pytest.mark.asyncio
async def test_revoked_operator_certificate_is_refused(pki, tmp_path):
    pki.lab.operator("revoked-op", p12_password="x")
    config = make_config(pki, tmp_path)
    config.ui.crl_files = [pki.path("operator-ca.crl")]
    vtn = await start_vtn(config)
    vtn.ui_revocation.check_interval = 0
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(pki.path("lab-ca.crt"))
    ctx.check_hostname = False
    ctx.load_cert_chain(pki.path("operator-revoked-op.crt"), pki.path("operator-revoked-op.key"))
    try:
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ctx)) as http:
            async with http.get(ui_url(vtn, "/api/status")) as r:
                assert r.status == 200 and (await r.json())["principal"] == "certificate:revoked-op"
            pki.lab.revoke(name="revoked-op", kind="operator")
            async with http.get(ui_url(vtn, "/api/status")) as r:
                assert r.status == 403 and "revoked" in await r.text()
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=pki.client_context(operator_cert=True))) as http:
            async with http.get(ui_url(vtn, "/api/tls")) as r:
                body = await r.json()
                assert r.status == 200 and body["revocation"]["operator"][0]["entries"] >= 1
    finally:
        await stop_vtn(vtn)


def test_unusable_crl_stops_the_vtn(pki, tmp_path):
    rogue = _lab(tmp_path, "rogue")
    config = make_config(pki, tmp_path)
    config.tls.crl_files = [str(rogue.dir / "lab-ca.crl")]
    with pytest.raises(TlsSetupError, match="signature"):
        AhriVtn(config)
