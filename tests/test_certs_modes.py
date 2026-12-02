"""
File modes written by the lab PKI must not depend on the umask: hardened hosts give root a umask
of 077 (certificates unreadable by the service user) or 007 (group-writable files).
"""
import os
import stat

import pytest

from ahri_vtn.certs import LabPki

PUBLIC = ["lab-ca.crt", "operator-ca.crt", "ven-trust.pem", "README.txt", "vtn-rsa.crt", "vtn-ecc.crt",
          "ven-unit.crt", "operator-op.crt"]
PRIVATE = ["lab-ca.key", "operator-ca.key", "vtn-rsa.key", "vtn-ecc.key", "ven-unit.key", "operator-op.key",
           "operator-op.p12"]


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.parametrize("umask", [0o077, 0o007, 0o022])
def test_modes_independent_of_umask(tmp_path, umask):
    old = os.umask(umask)
    try:
        lab = LabPki(tmp_path / "certs", out=open(os.devnull, "w"))
        lab.init_ca()
        lab.vtn(["vtn.lab"])
        lab.ven("unit")
        lab.operator("op", p12_password="x")
    finally:
        os.umask(old)
    d = tmp_path / "certs"
    assert _mode(d) == 0o700
    for name in PUBLIC:
        assert _mode(d / name) == 0o644, name
    for name in PRIVATE:
        assert _mode(d / name) == 0o600, name


def test_init_ca_keeps_existing_directory_mode(tmp_path):
    d = tmp_path / "certs"
    d.mkdir()
    os.chmod(d, 0o750)          # service deployment: root:<service group> 0750
    LabPki(d, out=open(os.devnull, "w")).init_ca()
    assert _mode(d) == 0o750
