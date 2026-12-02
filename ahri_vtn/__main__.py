"""
Command line entry point.

    ahri-vtn [run] [--config config.toml] [--port 443] ...     start the VTN (default command)
    ahri-vtn certs quickstart|init-ca|vtn|ven|operator|sign|revoke|unrevoke|crl|bundle|fingerprint|show ...
    ahri-vtn ca-agent --dir certs --socket /run/ahri-vtn-ca/agent.sock   certificate agent for the UI
    ahri-vtn hash-password                                      PBKDF2 hash for [ui] basic_auth_password_hash
    ahri-vtn gen-token                                          random API token for the AHRI_VTN_API_TOKENS variable
    ahri-vtn tls-selfcheck [--config config.toml]               handshake with each OpenADR 2.0b default suite
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import sys

from .config import ConfigError, load_config

SUBCOMMANDS = ("run", "certs", "ca-agent", "hash-password", "gen-token", "tls-selfcheck")


def _add_run_args(parser):
    parser.add_argument("--config", "-c", help="TOML configuration file (default: config.toml if it exists)")
    parser.add_argument("--host", help="Bind address of the OpenADR listener (overrides config)")
    parser.add_argument("--port", type=int, help="TCP port of the OpenADR listener (overrides config)")
    parser.add_argument("--db", help="SQLAlchemy database URL (overrides config)")
    parser.add_argument("--vtn-id", help="VTN ID (overrides config)")
    parser.add_argument("--schema-mode", choices=["strict", "lenient"], help="XML schema validation mode")
    parser.add_argument("--log-level", default=None, help="Logging level (default INFO)")
    parser.add_argument("--no-web", action="store_true", help="Disable the web UI / API listener")


def _config_from_args(args):
    config_path = args.config
    if config_path is None and os.path.exists("config.toml"):
        config_path = "config.toml"
    config = load_config(config_path)
    for attr, name in (("host", "host"), ("port", "port"), ("db", "db_url"), ("vtn_id", "vtn_id"),
                       ("schema_mode", "schema_mode"), ("log_level", "log_level")):
        value = getattr(args, attr, None)
        if value:
            setattr(config, name, value)
    return config


def cmd_run(args) -> int:
    from .server import AhriVtn
    from .tls import TlsSetupError
    try:
        config = _config_from_args(args)
    except ConfigError as err:
        print(err, file=sys.stderr)
        return 2
    logging.basicConfig(level=getattr(logging, config.log_level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    level = getattr(logging, config.log_level.upper(), logging.INFO)
    logging.getLogger("openleadr").setLevel(logging.INFO if level <= logging.DEBUG else logging.WARNING)
    logging.getLogger("apscheduler").setLevel(logging.WARNING)
    try:
        vtn = AhriVtn(config, enable_web=not args.no_web)
    except TlsSetupError as err:
        print(f"TLS setup failed:\n{err}", file=sys.stderr)
        return 2
    except Exception as err:   # noqa: BLE001   (schema mismatch, unreadable database, ...)
        print(f"Could not start: {err.__class__.__name__}: {err}", file=sys.stderr)
        return 2
    try:
        vtn.run()
    except PermissionError as err:
        print(bind_permission_help(config, err), file=sys.stderr)
        return 2
    except OSError as err:
        print(f"Could not open a listener: {err}\n(OpenADR {config.host}:{config.port}, UI {config.ui.host}:{config.ui.port}; "
              "is another process using the port?)", file=sys.stderr)
        return 2
    return 0


def bind_permission_help(config, err) -> str:
    port = config.port if config.port < 1024 else config.ui.port
    return (f"Permission denied binding port {port} ({err}).\n"
            "Ports below 1024 need the CAP_NET_BIND_SERVICE capability on Linux. Options:\n"
            f"  1. Development run: use an unprivileged port, e.g.  ahri-vtn --config config.toml --port 8443\n"
            "     (VENs then use https://<host>:8443/OpenADR2/Simple/2.0b).\n"
            "  2. Deployment: run under deploy/ahri-vtn.service, which grants the capability to the service,\n"
            "     or run the container image with a port mapping.\n"
            "  3. Grant the capability to this interpreter (affects everything it runs; only for a dedicated venv):\n"
            f"     sudo setcap cap_net_bind_service=+ep {os.path.realpath(sys.executable)}\n"
            "Running the VTN as root is not one of the options.")


def cmd_certs(args) -> int:
    from .certs import CertsError, LabPki
    pki = LabPki(args.dir)
    try:
        if args.certs_cmd == "init-ca":
            pki.init_ca(name=args.name, ecc=args.ecc, force=args.force)
        elif args.certs_cmd == "vtn":
            pki.vtn(args.san, days=args.days)
        elif args.certs_cmd == "ven":
            pki.ven(args.name, ecc=args.ecc, p12_password=args.p12_password, days=args.days)
        elif args.certs_cmd == "operator":
            pki.operator(args.name, p12_password=args.p12_password, days=args.days)
        elif args.certs_cmd == "sign":
            pki.sign(args.csr, kind=args.kind, name=args.name, days=args.days, force=args.force)
        elif args.certs_cmd == "revoke":
            if not any((args.name, args.cert, args.fingerprint, args.serial)):
                print("certs revoke: give --name, --cert, --fingerprint, or --serial with --ca", file=sys.stderr)
                return 2
            pki.revoke(cert_path=args.cert, name=args.name, kind=args.kind, fingerprint=args.fingerprint,
                       serial=args.serial, ca=args.ca, reason=args.reason)
        elif args.certs_cmd == "unrevoke":
            pki.unrevoke(serial=args.serial, ca=args.ca)
        elif args.certs_cmd == "crl":
            pki.crl(days=args.days)
        elif args.certs_cmd == "bundle":
            pki.bundle_add(args.pem)
        elif args.certs_cmd == "fingerprint":
            pki.fingerprint(args.pem)
        elif args.certs_cmd == "show":
            config = None
            if args.config or os.path.exists("config.toml"):
                try:
                    config = load_config(args.config or "config.toml")
                except (ConfigError, FileNotFoundError):
                    config = None
            pki.show(config)
        elif args.certs_cmd == "quickstart":
            pki.quickstart(args.san, operator=args.operator, ven=args.ven, force=args.force)
        else:
            print("certs: missing subcommand (init-ca, vtn, ven, operator, sign, revoke, unrevoke, crl, bundle, "
                  "fingerprint, show, quickstart)",
                  file=sys.stderr)
            return 2
    except CertsError as err:
        print(err, file=sys.stderr)
        return 2
    return 0


def cmd_ca_agent(args) -> int:
    from .ca_agent import CaAgent, Policy, parse_duration
    from .certs import CertsError
    logging.basicConfig(level=getattr(logging, (args.log_level or "INFO").upper(), logging.INFO),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    try:
        max_runtime = parse_duration(args.max_runtime)
        policy = Policy(max_days=args.max_days, issue_per_hour=args.issue_per_hour,
                        revoke_per_hour=args.revoke_per_hour,
                        allow_operator_issuance=not args.no_operator_issuance,
                        allow_generated_keys=not args.no_generated_keys)
        agent = CaAgent(args.dir, policy, allowed_uids=set(args.allow_uid) | {0, os.getuid()} if args.allow_uid else None,
                        allowed_gids=set(args.allow_gid) if args.allow_gid else None, max_runtime=max_runtime)
        asyncio.run(agent.serve(args.socket))
    except (CertsError, ValueError, OSError) as err:
        print(f"ca-agent: {err}", file=sys.stderr)
        return 2
    return 0


def cmd_hash_password(args) -> int:
    from .web.auth import hash_password
    password = args.password if args.password is not None else getpass.getpass("Password: ")
    if args.password is None and getpass.getpass("Repeat:   ") != password:
        print("Passwords do not match", file=sys.stderr)
        return 2
    print(hash_password(password))
    return 0


def cmd_gen_token(args) -> int:
    from .web.auth import generate_token
    print(generate_token())
    return 0


def cmd_tls_selfcheck(args) -> int:
    from .tls import TlsSetupError, describe_runtime, self_check
    try:
        config = _config_from_args(args)
        results = asyncio.run(self_check(config))
    except (ConfigError, TlsSetupError) as err:
        print(err, file=sys.stderr)
        return 2
    runtime = describe_runtime()
    print(f"OpenSSL: {runtime['openssl']}")
    ok = True
    for r in results:
        status = "OK  " if r.ok else "FAIL"
        extra = f"negotiated {r.negotiated} ({r.version})" if r.ok else (r.error or "")
        print(f"{status} {r.suite:45s} {extra}")
        ok = ok and r.ok
    from .revocation import RevocationError, RevocationList
    for label, files, trust in (("[tls]", config.tls.crl_files if config.tls.mode == "mutual" else [],
                                 config.tls.client_ca_file),
                                ("[ui]", config.ui.crl_files, config.ui.operator_ca_file)):
        try:
            for crl in RevocationList(files, trust, label).crls:
                print(f"{'WARN' if crl.stale else 'OK  '} {label} CRL {crl.path}: {crl.entries} revoked, next update "
                      f"{crl.next_update:%Y-%m-%d}" + (" (stale: re-sign with `ahri-vtn certs crl`)" if crl.stale else ""))
        except (RevocationError, OSError) as err:
            print(f"FAIL {err}")
            return 2
        if not files and (label == "[ui]" or config.tls.mode == "mutual"):
            print(f"WARN {label} crl_files is empty: revoked certificates are not refused")
    if not ok:
        print("\nAt least one OpenADR 2.0b default cipher suite cannot be negotiated on this host. See the user "
              "guide section 'Guaranteeing the mandated cipher suites'.", file=sys.stderr)
    return 0 if ok else 1


def build_parser():
    parser = argparse.ArgumentParser(prog="ahri-vtn", description="AHRI 1380 OpenADR 2.0b VTN test tool")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="start the VTN (default)")
    _add_run_args(run)

    certs = sub.add_parser("certs", help="lab PKI: CA, VTN, VEN and operator certificates")
    certs.add_argument("--dir", default="certs", help="certificate directory (default: certs)")
    csub = certs.add_subparsers(dest="certs_cmd")
    p = csub.add_parser("init-ca", help="create the lab CA and the operator CA")
    p.add_argument("--name", default="AHRI 1380 Lab CA")
    p.add_argument("--ecc", action="store_true", help="ECC P-256 CA keys instead of RSA 3072")
    p.add_argument("--force", action="store_true", help="replace existing CA files")
    p = csub.add_parser("vtn", help="VTN server certificates (RSA and ECC) with the given names/addresses")
    p.add_argument("--san", action="append", default=[], help="DNS name or IP address the VENs use (repeatable)")
    p.add_argument("--days", type=int, default=825)
    p = csub.add_parser("ven", help="a VEN client certificate")
    p.add_argument("--name", required=True)
    p.add_argument("--ecc", action="store_true")
    p.add_argument("--p12-password", help="also write a PKCS#12 file with this password")
    p.add_argument("--days", type=int, default=825)
    p = csub.add_parser("operator", help="an operator certificate (+ PKCS#12 for the browser)")
    p.add_argument("--name", required=True)
    p.add_argument("--p12-password", help="PKCS#12 import password (default: generated)")
    p.add_argument("--days", type=int, default=825)
    p = csub.add_parser("sign", help="issue a VEN or operator certificate for a CSR (the key stays on the device)")
    p.add_argument("--csr", required=True, help="certificate signing request, PEM or DER")
    p.add_argument("--kind", choices=["ven", "operator"], default="ven",
                   help="ven: signed by the lab CA (default); operator: signed by the operator CA")
    p.add_argument("--name", help="file name ven-<name>.crt / operator-<name>.crt (default: the CSR's CN)")
    p.add_argument("--days", type=int, default=825)
    p.add_argument("--force", action="store_true", help="replace an existing certificate of that name")
    from .certs import REASONS
    p = csub.add_parser("revoke", help="revoke a lab-issued certificate (adds it to lab-ca.crl / operator-ca.crl)")
    p.add_argument("--name", help="ven-<name>, operator-<name> or vtn-<name> certificate in the directory")
    p.add_argument("--kind", choices=["ven", "operator", "vtn"], help="disambiguates --name")
    p.add_argument("--cert", help="the certificate file (PEM)")
    p.add_argument("--fingerprint", help="OpenADR or SHA-256 fingerprint of a certificate in the directory")
    p.add_argument("--serial", help="hexadecimal serial number (when the certificate file is gone); needs --ca")
    p.add_argument("--ca", choices=["lab", "operator"], help="issuing CA for --serial")
    p.add_argument("--reason", choices=list(REASONS), default="unspecified")
    p = csub.add_parser("unrevoke", help="remove a serial number from a CRL again (certificate-hold or a mistake)")
    p.add_argument("--serial", required=True)
    p.add_argument("--ca", choices=["lab", "operator"], required=True)
    p = csub.add_parser("crl", help="create missing CRLs, re-sign existing ones and list their entries")
    p.add_argument("--days", type=int, default=365, help="validity (next update) of the re-signed CRLs")
    p = csub.add_parser("bundle", help="add a vendor CA or self-signed VEN certificate to ven-trust.pem")
    p.add_argument("add_literal", metavar="add", choices=["add"])
    p.add_argument("pem")
    p = csub.add_parser("fingerprint", help="OpenADR and SHA-256 fingerprints of a PEM certificate")
    p.add_argument("pem")
    p = csub.add_parser("show", help="list the certificates in the directory and the configuration")
    p.add_argument("--config", "-c")
    p = csub.add_parser("quickstart", help="init-ca + vtn + ven + operator in one go")
    p.add_argument("--san", action="append", default=[], help="DNS name or IP address of the VTN (repeatable)")
    p.add_argument("--operator", default="lab")
    p.add_argument("--ven", default="sim-hvac")
    p.add_argument("--force", action="store_true")

    ca = sub.add_parser("ca-agent", help="certificate agent: signs and revokes for the operator UI (normally off)")
    ca.add_argument("--dir", default="certs", help="lab PKI directory (default: certs)")
    ca.add_argument("--socket", required=True, help="Unix socket to listen on, e.g. /run/ahri-vtn-ca/agent.sock")
    ca.add_argument("--max-runtime", default=os.environ.get("AHRI_VTN_CA_MAX_RUNTIME", "4h"),
                    help="stop after this long: 4h (default), 90m, 3600, or infinity for continuous operation")
    ca.add_argument("--max-days", type=int, default=825, help="longest validity the agent issues (days)")
    ca.add_argument("--issue-per-hour", type=int, default=20)
    ca.add_argument("--revoke-per-hour", type=int, default=50)
    ca.add_argument("--no-operator-issuance", action="store_true", help="issue VEN certificates only")
    ca.add_argument("--no-generated-keys", action="store_true", help="sign CSRs only, never generate keys")
    ca.add_argument("--allow-uid", type=int, action="append", default=[],
                    help="additional user id allowed on the socket (root and the agent user always are)")
    ca.add_argument("--allow-gid", type=int, action="append", default=[],
                    help="group ids allowed on the socket (default: the agent's own group)")
    ca.add_argument("--log-level", default="INFO")

    hp = sub.add_parser("hash-password", help="hash an operator password for the configuration")
    hp.add_argument("--password", help="password (prompted when omitted; the flag ends up in shell history and `ps`, "
                                       "so prefer the prompt outside scripts)")

    sub.add_parser("gen-token", help="generate an API token")

    sc = sub.add_parser("tls-selfcheck", help="verify the OpenADR 2.0b default cipher suites on this host")
    sc.add_argument("--config", "-c")
    return parser


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in SUBCOMMANDS and not argv[0] in ("-h", "--help"):
        argv = ["run"] + argv          # flat invocation = run
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "certs":
        return cmd_certs(args)
    if args.command == "hash-password":
        return cmd_hash_password(args)
    if args.command == "gen-token":
        return cmd_gen_token(args)
    if args.command == "ca-agent":
        return cmd_ca_agent(args)
    if args.command == "tls-selfcheck":
        return cmd_tls_selfcheck(args)
    build_parser().print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
