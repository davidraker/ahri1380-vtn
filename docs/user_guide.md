# AHRI 1380 VTN test tool: installation and user guide

This tool is an OpenADR 2.0b Virtual Top Node (VTN) used to exercise a vendor's VEN (the
HVAC system or its cloud) against the draft AHRI Standard 1380-202x. It records every
message, requests and stores the AHRI reports, sends the Table 8 events, captures customer
overrides, and runs the Appendix C conformance sequence with pass / fail / manual results.

Contents

1. Requirements
2. Installation
3. Configuration
4. Starting the VTN
5. Connecting the equipment under test
6. Using the web interface
7. Resources, groups and targeting
8. Running conformance tests
9. Using the simulated VEN
10. JSON API reference
11. Data storage and export
12. Troubleshooting
13. Securing the test tool: TLS, client certificates and operator access
14. Running as a systemd service
15. Certificate administration in the UI

---

## 1. Requirements

- Linux, macOS or Windows (WSL recommended) with Python 3.10 to 3.14. All dependencies install
  from prebuilt wheels; no compiler or development headers are needed. A deployed VTN runs on
  Linux (the systemd unit and the container image assume it).
- Network connectivity between the VTN host and the VEN. The VEN polls the VTN over HTTPS
  (pull mode, OpenADR 2.0b mutual TLS), so the VTN host must be reachable from the equipment or
  from the vendor cloud on the OpenADR port (443 by default). No inbound connection to the VEN
  is needed. The operator UI listens on a second port (9443) that only the operator needs.
- An OpenSSL build that can negotiate the two OpenADR 2.0b default cipher suites; see section
  13.6, and run `ahri-vtn tls-selfcheck` after installation.
- The `ahri1380-vtn` repository with its `openleadr-python` submodule (the OpenLEADR fork,
  branch `ahri-1380`). All commands below are run from the repository root.
- A browser for the web interface. No internet access is required at run time; all assets are
  served locally.

## 2. Installation

```bash
git clone --recurse-submodules https://github.com/davidraker/ahri1380-vtn.git
cd ahri1380-vtn

python3 -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -e ./openleadr-python      # the OpenLEADR fork with the VTN extensions
pip install -e ".[dev]"                # the tool itself plus pytest and pip-audit for the self-tests
```

On a server, install without the test tooling: `pip install -e .` for SQLite, or
`pip install -e ".[postgres]"` when the database is PostgreSQL.

Distribution notes: Debian and Ubuntu need `python3-full` (or `python3-venv`) before `python3 -m venv`
works; Ubuntu 26.04 ships Python 3.14, on which the tool and its dependencies install and pass
the test suite. If the checkout contains a `build/` directory from an earlier non-editable
install, delete it first: setuptools would otherwise package the stale files it holds.

Then create the lab certificates and the configuration, in this order:

```bash
ahri-vtn certs quickstart --san <dns-name-or-ip-the-units-will-use> --san localhost
cp config.example.toml config.toml
ahri-vtn hash-password                  # prompts twice; prints the pbkdf2_sha256$... value
# edit config.toml: paste the hash into [ui] basic_auth_password_hash and check that the
# [tls] / [ui] certificate paths match the files quickstart created under certs/
ahri-vtn tls-selfcheck                  # both OpenADR 2.0b default cipher suites must say OK
```

`certs quickstart` writes a lab CA, RSA and ECC VTN certificates, a certificate for the
simulator and an operator certificate into `certs/` (section 13.3) and prints the fingerprint
to put in `[ui] operator_fingerprints` if you want to restrict operator certificates to that one.
The tool refuses to start, and `tls-selfcheck` refuses to run, until `config.toml` is complete,
so the self-check doubles as a configuration check.

Optional self-test of the installation:

```bash
pytest tests                            # a few minutes; both suites also run against PostgreSQL
                                        # with AHRI_VTN_TEST_DB_URL set (section 11)
```

The run starts a VTN with its own throw-away certificates and the simulated VEN on random
ports and exercises registration over mutual TLS, reports, events, overrides, the UI security
rules and every conformance scenario.

## 3. Configuration

Copy the example and edit it:

```bash
cp config.example.toml config.toml
```

If `config.toml` exists in the working directory it is loaded automatically; otherwise pass
`--config <file>`. Every top-level value can be overridden by an environment variable named
`AHRI_VTN_<FIELD>` in upper case, for example `AHRI_VTN_PORT=9000`.

| Key | Default | Meaning |
|---|---|---|
| `vtn_id` | `ahri1380-vtn` | The vtnID returned to VENs. |
| `host`, `port` | `0.0.0.0`, `443` | Bind address and TCP port of the OpenADR listener (the UI has its own, `[ui] host` / `port`, default `127.0.0.1:9443`). |
| `http_path_prefix` | `/OpenADR2/Simple/2.0b` | OpenADR endpoint prefix (the VEN's VTN URL). |
| `db_url` | `sqlite:///ahri_vtn.sqlite` | SQLAlchemy URL: `sqlite:///file` or `postgresql://user@host:5432/dbname` (section 11). |
| `db_password_env` | unset | Name of the environment variable holding the database password (PostgreSQL). Never put the password in the URL. |
| `db_pool_size` | `5` | Connection pool size of the asynchronous engine (PostgreSQL). |
| `requested_poll_freq_seconds` | `10` | `oadrRequestedOadrPollFreq` sent to the VEN at registration. |
| `auto_accept_unknown_vens` | `true` | Accept registrations from VEN names not added in the UI. Set `false` to require pre-registration. |
| `schema_mode` | `lenient` | `lenient` records XML schema violations as findings and processes the message; `strict` rejects them with HTTP 400. |
| `auto_request_reports` | `true` | Request `x-AHRI_STATUS` periodically and `x-AHRI_STATIC` once as soon as the VEN registers them. |
| `status_report_interval_seconds` | `60` | Requested sampling interval for `x-AHRI_STATUS`. |
| `offline_after_polls` | `3` | A VEN is shown offline after this many missed poll intervals. |
| `market_context` | `oadr://ahri1380` | marketContext placed in events. |
| `default_event_duration_minutes` | `30` | Default duration in the event form. |
| `log_level` | `INFO` | Logging level. `DEBUG` also enables OpenLEADR message logging. |

The `[thresholds]` table holds the Appendix C parameters used as defaults by the conformance
scenarios: `general_curtailment_fraction` (0.70), `critical_curtailment_fraction` (0.40),
`off_mode_max_watts` (200, allowance for controls and crankcase heater in Full Curtailment),
`stabilization_seconds` (120), `sample_count` (20), `sample_interval_seconds` (60),
`event_response_timeout_seconds` (60), `override_timeout_seconds` (600),
`status_interval_tolerance` (0.5) and `max_mito_degrees_f` (4).

The `[tls]`, `[signatures]`, `[ui]` and `[limits]` tables configure transport security, XML
signatures, operator access and abuse limits. They are mandatory in the sense that the tool
refuses to start without a complete, secure set of values; `config.example.toml` documents every
key and section 13 explains the choices. The defaults are mutual TLS on port 443 with pinned
VEN fingerprints, no XML signatures (Table 4), and an operator UI on `127.0.0.1:9443` that
accepts an operator certificate or the password. Plain HTTP exists only as the explicit
development setting `[tls] mode = "plain"`.

## 4. Starting the VTN

```bash
ahri-vtn --config config.toml --port 8443    # first run on a workstation (see below for 443)
```

**Port 443 and permissions.** The default OpenADR port is 443 because vendors expect a URL
without a port, but on Linux a normal user cannot bind ports below 1024 and the tool stops with
"Permission denied binding port 443" and a list of options. For development, pass
`--port 8443` (or set `port = 8443`) and give VENs `https://<host>:8443/OpenADR2/Simple/2.0b`.
For a deployment, run the tool under `deploy/ahri-vtn.service`, whose `AmbientCapabilities`
line grants `CAP_NET_BIND_SERVICE` to the service, or run the container image with a port
mapping. A third option for a dedicated virtual environment is
`sudo setcap cap_net_bind_service=+ep $(readlink -f .venv/bin/python)`, which lets that
interpreter, and anything else it runs, bind privileged ports. Do not run the VTN as root.

Useful flags: `--host`, `--port`, `--db`, `--vtn-id`, `--schema-mode strict|lenient`,
`--log-level DEBUG`, `--no-web` (OpenADR listener only). The console prints both URLs, the VTN
certificates and their fingerprints:

```
AHRI 1380 VTN 'ahri1380-vtn' listening on https://localhost/OpenADR2/Simple/2.0b (tls mutual, fingerprint policy pinned, signatures none)
VTN certificate RSA 2048: O=AHRI 1380 test tool,CN=vtn.lab, SAN vtn.lab, 192.168.10.5, fingerprint 3F:..., expires 2029-02-10
VTN certificate EC 256: ...
Operator UI on https://127.0.0.1:9443/ui/ (client certificates optional, password login on)
```

Open `https://127.0.0.1:9443/ui/` in a browser on the VTN host (or through an SSH tunnel or
VPN), accept or import the lab CA, and log in with the operator certificate or the password
(section 13.8 shows how to install both in the browser).
Stop the VTN with Ctrl-C; all data is already on disk in the SQLite file, and VENs that stay
registered continue to work after a restart because registrations and pinned certificates are
persisted.

Running as a service: `deploy/ahri-vtn.service` is a hardened systemd unit (unprivileged user,
`CAP_NET_BIND_SERVICE` for port 443, self-check before start); section 14 walks through the
installation step by step. `Dockerfile` builds a pinned container image whose build fails if the
cipher-suite self-check does not pass.

## 5. Connecting the equipment under test

Configure the VEN (per the manufacturer's instructions, Appendix C.3.1) with:

- **VTN URL**: `https://<vtn-host>/OpenADR2/Simple/2.0b` (add `:8443` if the VTN does not
  run on 443). The host name or IP address must be one of the Subject Alternative Names of the
  VTN certificate (`ahri-vtn certs vtn --san ...`).
- **Trust**: give the vendor `certs/lab-ca.crt` (or the VTN certificates themselves if the unit
  pins a certificate) so the unit accepts the VTN. Never hand out the VTN or CA keys
  (`vtn-*.key`, `*-ca.key`); the only key that leaves the VTN host is a lab-issued VEN key, to the
  unit it belongs to (section 13.8.2).
- **The unit's certificate**: OpenADR 2.0b requires the unit to present a client certificate.
  Add the issuing CA (or the device certificate itself, for self-signed prototypes) to the trust
  bundle with `ahri-vtn certs bundle add <pem>`, or issue a lab certificate with
  `ahri-vtn certs ven --name <unit>` and load it into the unit (section 13.8.2).
- **VEN name and fingerprint**: with the default `fingerprint_policy = "pinned"`, add the VEN on
  the dashboard with its certificate fingerprint (printed by the vendor, by
  `ahri-vtn certs fingerprint <pem>`, or shown in the dashboard's "Refused registrations" list
  after the unit's first attempt, where one click pins it). With `first-use` the first
  certificate a new name presents is pinned automatically. A pinned fingerprint is never
  replaced silently; re-keyed devices are re-pinned by the operator on the VEN page.
- **XML signatures**: Table 4 says N; leave `[signatures] mode = "none"` unless the committee
  decides otherwise. Section 13 has the details of every setting.

Expected sequence once the VEN starts: `oadrQueryRegistration`, `oadrCreatePartyRegistration`
(the VTN assigns venID and registrationID), `oadrRegisterReport` with the `x-AHRI_STATIC` and
`x-AHRI_STATUS` metadata reports, then `oadrPoll` at the requested interval. The VTN requests
the status report (1 minute) and the static report (once) immediately inside
`oadrRegisteredReport`; the VEN confirms with `oadrCreatedReport` and starts sending
`oadrUpdateReport`. Everything appears on the VEN page within one poll interval.

If the VEN does not appear, check the **Messages** page: a request with an HTTP 400 means a
schema problem in `strict` mode; `oadrRequestReregistration` responses mean the VEN is using a
venID the VTN does not know (for example after the database was deleted) and should re-register.

## 6. Using the web interface

All pages update live; the green dot in the header shows the event stream is connected.

**Dashboard** (`/ui/`): counts, the VEN list (online state, last poll, latest operational
state, power and override state, rated power, live events) and the Add VEN form. Recent events,
recent test runs and an activity feed.

**VEN page** (`/ui/vens/<id>`):

- *Registration*: venID, registrationID, profile and transport, pull model, signature flag,
  timestamps, poll count. Buttons: request re-registration, enable / disable, delete; a notes
  field for vendor, model and bay information.
- *Static configuration*: the eight Table 5 values with their meaning (device type, unloading
  type) and the time received.
- *Latest status*: Inst Power, Operational State (with the Table 7 name) and Override State,
  plus a form to request `x-AHRI_STATUS` or `x-AHRI_STATIC` on demand, one shot or periodic.
- *Telemetry charts*: power with the 70 % and 40 % lines, operational state and override state
  for the chosen window (30 min to 24 h).
- *Events*: the event form (see below) and the event history with the VEN's responses.
- *Customer overrides*: every `oadrCreateOpt` received.
- *Registered reports*: a checklist of each Table 5 / 6 rID against what the VEN offered
  (name used, reportType, readingType, units, min / max sampling period).
- *Report requests*, *Findings*, a quick "run a conformance test" form and the recent samples.

**Sending an event** (VEN page or Events page): choose a preset, start offset, duration and
optional payload / MITO / vtnComment, then "Send event". Presets map to Table 8:

| Preset | Signal | Payload | Section |
|---|---|---|---|
| General Curtailment | SIMPLE : level | 1 | 6.1.3 |
| Critical Curtailment | SIMPLE : level | 2 | 6.1.4 |
| Full Curtailment / Grid Emergency | SIMPLE : level | 3 | 6.1.5 |
| SIMPLE level 0 (normal) | SIMPLE : level | 0 | Table 8 |
| Maximum Indoor Temperature Offset | LOAD_CONTROL : x-loadControlLevelOffset | degrees F | 6.1.2 |
| Precondition (Load Up) | LOAD_CONTROL : x-loadControlLevelOffset | 1 to 4 F | Appendix D |
| Price Stream | ELECTRICITY_PRICE : priceMultiplier | list of multipliers | 6.1.8 |

Entering a MITO value with a SIMPLE preset produces the two-signal event described in Table 8.
The price stream takes a comma-separated list of multipliers and an interval length; 25 or more
values satisfy Section 6.1.8. The event is delivered on the VEN's next poll; the response
(`optIn` / `optOut`, response code, modification number) appears in the Responses column.
"Cancel" re-sends the event with eventStatus CANCELLED (Section 6.1.7).

**Events** (`/ui/events`): the event form with the full target selector (see section 7) and the
dispatch history: one row per operator action, listing the OpenADR event sent to each VEN with
its target, status and responses, and a "cancel all" button.

**Groups** (`/ui/groups`): create, edit and delete saved target groups (section 7).

**Messages** (`/ui/messages`): every message in both directions with time, type, venID,
remote address, HTTP status and a schema-violation marker. Filter by VEN, type, direction or
violations only. Clicking a message shows the pretty-printed XML, the parsed payload and the
paired request / response.

**Findings** (`/ui/findings`): registration checks (Table 4), report checklist deviations
(Tables 5 and 6), schema violations and all scenario assertions, filterable by VEN.

**Test runs** (`/ui/runs`): start and follow conformance runs (next section).

## 7. Resources, groups and targeting

A VEN may represent one HVAC unit or a whole fleet (for example a manufacturer cloud). The tool
discovers the *resources* behind a VEN from the `reportDataSource/resourceID` of the reports it
registers, keeps per-resource status and static values, and lists them on the VEN page. Each
resource has its own page (`/ui/vens/<id>/resources/<resourceID>`) with charts, samples, the
events that affected it (targeted at it or at the whole VEN), its overrides and its reports, plus
a label and notes field.

**Targets.** Events, report requests and test runs all take a *selection*: any mix of whole VENs,
individual resources and saved groups, across several VENs. The default is the whole VEN you
launched from. In the forms the selector lists every VEN with its resources nested beneath it;
ticking a VEN addresses all of its units, ticking resources addresses just those.

- For events, one OpenADR event is created per targeted VEN. Its `eiTarget` carries the `venID`
  for a whole VEN or the chosen `resourceID`s for specific units. The events of one action are
  grouped as a *dispatch* on the Events page and can be cancelled together.
- For report requests, a whole VEN gets every registered report of the chosen type (one per unit
  on a fleet VEN); selected resources get only the reports covering them.
- For test runs, response checks are made per VEN and state, power, override and static checks
  per unit, each tagged with the unit name; a step fails if any unit fails.

**Groups.** A group is a saved selection with a name (for example "Bay 3 units"). Optionally give
it an OpenADR `groupID`: events to whole-VEN members then also carry `eiTarget/groupID`, which a
VEN configured with that id may honour (2.0b does not require it). Members that are individual
resources are addressed by `resourceID` only, because a groupID applies to everything a VEN
controls.

Note that OpenADR 2.0b does not require VENs to filter on `resourceID`, and the AHRI draft does
not mention resources at all. If a vendor's fleet VEN ignores resource targets, the practical
alternative is a dedicated test VEN containing only the unit under test.

## 8. Running conformance tests

Open **Test runs**, choose the targets (a whole VEN, specific resources or a group), a scenario
and the mode (cooling or heating per the lab conditions), optionally change the timing
parameters, and press Start. The run page lists each step with its assertions as they complete;
with several units under test the assertions are prefixed with the unit name.

Scenarios:

| ID | What it does |
|---|---|
| `appendix_c` | The full Appendix C sequence: all checks below in order, with operator prompts. |
| `tc_reg` | Utility Setup: Table 4 registration values and poll cadence. |
| `tc_meta` | `x-AHRI_STATIC` and `x-AHRI_STATUS` registered with all rIDs, types and a 1 minute capability. |
| `tc_static` | Requests the static report once and checks the eight values. |
| `tc_status` | Collects status samples; checks cadence and valid Table 7 / override codes. |
| `tc_gc` | General Curtailment: opt-in, 2 min stabilization, 20 one-minute samples at or below 70 % of rated power, return to normal. |
| `tc_cc` | Critical Curtailment at or below 40 % (or NAK 460 for two-capacity units), with the customer override step, return to normal. |
| `tc_fc` | Full Curtailment: power within the off-mode allowance, state Idle Curtailed. |
| `tc_override` | General Curtailment with a customer override. |
| `tc_cancel_future` | Schedule a future event and cancel it. |
| `tc_mito` | Offset event alone and combined with SIMPLE. |
| `tc_price` | 25-interval price stream. |
| `tc_rereg` | `oadrRequestReregistration` followed by a new registration. |

Assertion results: **pass**, **fail**, **warning** (deviation from the table that does not
affect operation), **info**, and **manual** (something the lab must verify by hand, such as the
wattmeter average, resistance heat state in heating mode, or the 5 second ramp). A run ends as
*passed*, *failed* (any failed step) or *needs review* (manual items only).

Operator prompts appear in a yellow box on the run page and must be answered before the run
continues:

- "Initiate a customer override at the equipment user interface now" during the Critical
  Curtailment step (Appendix C.3.5 b). Press Continue after operating the thermostat; the run
  then waits for `oadrCreateOpt`, Override State 1 and the return to normal power.
- "Enter the wattmeter average input power" after each sampling window. Type the measured
  value and press Submit to have it compared with the 70 % / 40 % / off-mode limit, or Skip.

Timing parameters (all in seconds unless noted) can be changed per run: `stabilization_seconds`,
`sample_count`, `sample_interval_seconds`, `response_timeout_seconds`,
`override_timeout_seconds`, `recovery_timeout_seconds`, `report_timeout_seconds`, `mito`,
`price_intervals`, `price_interval_minutes`, `operator_prompts` (0 disables prompts; they are
auto-answered), `wattmeter_prompt`, `time_scale` (multiplies every wait; use 0.05 for a quick
dry run against the simulator). A full Appendix C run with default timings takes roughly two
hours of equipment time.

Results are kept in the database and can be downloaded as JSON from the run page
(`/api/runs/<id>/report.json`). Operator notes can be added to any run.

## 9. Using the simulated VEN

The simulator is useful to learn the tool, to rehearse a test sequence, and to check the VTN
installation before equipment arrives.

```bash
python -m sim_ven.ahri_sim_ven --vtn-url https://localhost:8443/OpenADR2/Simple/2.0b --name sim-hvac \
    --cert certs/ven-sim-hvac.crt --key certs/ven-sim-hvac.key --ca-file certs/lab-ca.crt
```

(Drop `:8443` when the VTN runs on 443.)

`certs quickstart` already created `ven-sim-hvac.crt`; `ahri-vtn certs ven --name other` makes
more. TLS options: `--cert/--key/--ca-file`, `--no-check-hostname`, `--sign-messages` (XML
signatures with the same certificate), `--tls-max-version 1.2` and `--cipher AES128-SHA256`
(behave like a VEN that offers only one OpenADR 2.0b default suite), `--vtn-fingerprint` (verify
a signing VTN). Against a development VTN in `plain` mode pass `--insecure` with an `http://` URL.

Options: `--resources hvac-1,hvac-2,hvac-3` (a fleet VEN with several units, each registering
its own reports and honouring `resourceID` and `groupID` targets), `--group-ids lab-a` (groupIDs
the VEN belongs to), `--rated-power 4800`, `--device-type 0|1`, `--unloading-type 0|1` (1 simulates a
two-capacity unit that NAKs Critical Curtailment with 460), `--mode cooling|heating`,
`--status-interval 60`, `--text-mode payload|description` (how the ASCII items are sent),
`--report-name-style x-|telemetry` (register the status report as `x-AHRI_STATUS` or as
`TELEMETRY_STATUS` with an `x-AHRI_STATUS` specifier, an alternative a VEN might choose), `--idle` (no
thermostat demand), `--control-port 9090` (bound to `127.0.0.1`; `--control-host` to change).

With a control port enabled:

```bash
curl -X POST localhost:9090/override                  # customer override (oadrCreateOpt optOut)
curl -X POST -d resource=hvac-2 localhost:9090/override   # on one unit of a fleet VEN
curl -X POST localhost:9090/clear-override
curl -X POST -d running=false localhost:9090/set
curl localhost:9090/state
```

## 10. JSON API reference

Everything the UI does is available under `/api` on the UI listener (`https://<ui-host>:9443`).
Every request is authenticated: an operator certificate, HTTP Basic credentials, or a Bearer
token from the variable named by `[ui] api_tokens_env` (create tokens with `ahri-vtn gen-token`).
State-changing requests must send JSON (form-encoded bodies are refused for browser sessions, a
CSRF defence) and must not carry a cross-site `Origin`. Responses are JSON.

```bash
curl -s --cacert certs/lab-ca.crt -H "Authorization: Bearer $TOKEN" https://127.0.0.1:9443/api/status
curl -s --cacert certs/lab-ca.crt -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"ven_name": "unit-3", "fingerprint": "5E:71:FA:E4:61:75:9C:EF:A4:D6"}' https://127.0.0.1:9443/api/vens
```

| Method and path | Purpose |
|---|---|
| `GET /api/status` | VTN identity, security summary, who you are logged in as, counts. |
| `GET /api/tls` | The VTN certificates (subject, SANs, expiry, fingerprints) to hand to vendors, and the cipher suites offered. |
| `POST /api/vens/{id}/fingerprint`, `DELETE /api/vens/{id}/fingerprint` | Pin (`fingerprint`: OpenADR or SHA-256 form) or clear the VEN's certificate. |
| `GET /api/rejected-registrations`, `POST /api/rejected-registrations/{id}/dismiss` | Registrations refused because of their certificate. |
| `GET /api/certs` | Issued certificates with status and linked VEN, CRLs, CAs, downloadable files, whether administration is enabled and whether you are an administrator (section 15). |
| `GET /api/certs/files/{name}`, `GET /api/certs/vendor-bundle.zip` | Public certificate files (`*.crt`, `*.crl`, `ven-trust.pem`); never keys. |
| `POST /api/certs/sign`, `/issue`, `/revoke`, `/unrevoke`, `/crl` | Certificate administration (administrators, agent running; 404 otherwise). `sign`: `kind`, `name`, `days`, `csr_pem`. `issue`: `kind`, `name`, `key_type` (`rsa`/`ecc`), `days`; the answer carries `p12_b64` and `p12_password` once. `revoke`: `serial`, `ca` (`lab-ca`/`operator-ca`), `reason`. |
| `GET /api/spec`, `GET /api/presets` | The AHRI tables and event presets as data. |
| `GET /api/vens`, `POST /api/vens` | List VENs; add one (`ven_name`, optional `ven_id`, `notes`, `fingerprint`). |
| `GET /api/vens/{id}` | Full VEN detail (registration, reports, checklist, latest values, events, opts, findings). |
| `PATCH /api/vens/{id}`, `DELETE /api/vens/{id}` | Update `enabled` / `notes`; delete. |
| `POST /api/vens/{id}/request-report` | `spec_name` (`x-AHRI_STATUS` or `x-AHRI_STATIC`) or `report_specifier_id`, `one_shot`, `granularity_seconds`. |
| `POST /api/report-requests/{rrid}/cancel` | Cancel a report request. |
| `POST /api/vens/{id}/request-reregistration` | Queue `oadrRequestReregistration`. |
| `GET /api/vens/{id}/samples` and `/samples.csv` | Samples; filters `rid`, `since`, `until`, `minutes`, `limit`. |
| `GET /api/vens/{id}/series?minutes=120` | Status time series for charts. |
| `GET /api/events`, `POST /api/events` | List events (filters `ven`, `resource`); dispatch one to a selection (`selection` object, or `targets` list such as `["ven:3", "res:4:hvac-1", "group:2"]`, or `ven_pk` with optional `resource_ids`; plus `preset`, `start` or `start_offset_seconds`, `duration_seconds` or `duration_minutes`, `payload`, `mito`, `price_multipliers`, `price_interval_minutes`, `test_event`, `vtn_comment`). Returns the dispatch id and the event id per VEN. |
| `GET /api/dispatches`, `GET /api/dispatches/{id}`, `POST /api/dispatches/{id}/cancel` | Dispatch history with per-VEN events and responses; cancel every live event of a dispatch. |
| `GET /api/vens/{id}/resources`, `GET`/`PATCH /api/vens/{id}/resources/{resourceID}` | Resources of a VEN with latest status; detail; set `label` / `notes`. |
| `GET /api/targets` | VENs with their resources and the saved groups, for building selections. |
| `GET`/`POST /api/groups`, `GET`/`PUT`/`DELETE /api/groups/{id}` | Saved groups (`name`, `description`, `signal_group_id`, `selection`). |
| `POST /api/report-requests` | Request a report type (`spec_name`) for a selection; `one_shot`, `granularity_seconds`. |
| `GET /api/events/{event_id}`, `POST /api/events/{event_id}/cancel` | Event detail with responses; cancel. |
| `GET /api/messages`, `GET /api/messages/{id}` | Message log (filters `ven_id`, `type`, `direction`, `violations`, `page`) and raw XML. |
| `GET /api/findings?ven=&run=` | Findings. |
| `GET /api/scenarios` | Available scenarios with default parameters. |
| `GET /api/runs`, `POST /api/runs` | List runs; start one (`scenario_id`, a selection as for events, `mode`, `params` object). |
| `GET /api/runs/{id}`, `GET /api/runs/{id}/report.json` | Run detail and downloadable report. |
| `POST /api/runs/{id}/abort`, `POST /api/runs/{id}/respond` | Abort; answer a prompt (`answer`, optional `note`). |
| `GET /api/stream` | Server-sent events for live updates. |

Example, starting a General Curtailment on VEN 1 for 45 minutes with a 3 F offset:

```bash
curl --cacert certs/lab-ca.crt -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -X POST https://127.0.0.1:9443/api/events \
  -d '{"ven_pk": 1, "preset": "general_curtailment", "duration_minutes": 45, "mito": 3}'
```

## 11. Data storage and export

All data lives in the configured database. Two backends are supported through one `db_url`:

- **SQLite** (default): `sqlite:///ahri_vtn.sqlite`, a file in the working directory. Right for a
  single bench PC; copy the file for a backup.
- **PostgreSQL**, on the same host or across the network: `pip install -e ".[postgres]"`, then
  `db_url = "postgresql://ahri_vtn@dbhost:5432/ahri_vtn"` and the password in the environment
  variable named by `db_password_env` (the URL may carry a user name but never a password; the
  start-up log and `/api/status` show the URL with the password masked). For TLS to the database
  server append `?sslmode=verify-full&sslrootcert=/path/to/db-ca.pem` to the URL. Create the
  database and a role with rights on it beforehand; the tool creates its own tables on first start.

Database access never blocks the VTN's event loop on either backend: handlers, the UI and the
conformance engine run their queries through an asynchronous driver (aiosqlite, psycopg), so a
slow network round trip delays only the request that caused it, not VEN polls, live updates or
other operators. The same test suite runs against both backends
(`AHRI_VTN_TEST_DB_URL=postgresql://... pytest tests`).

Main tables: `vens`, `registration_events`, `registered_reports`,
`report_descriptions`, `report_requests`, `report_samples` (one row per rID per interval, with
numeric or text value, confidence, accuracy, data quality and a link to the raw message),
`resources`, `groups`, `group_members`, `dispatches`, `events`, `event_responses`, `opts`,
`messages` (raw XML in and out, paired, with the TLS version, cipher suite and client
certificate of each inbound message), `rejected_registrations`, `test_runs`, `test_steps`,
`findings` and `meta` (schema version). The tool does not migrate databases: when the schema
version changes it refuses to open the old database and asks you to delete the file (SQLite) or
drop and recreate the schema (PostgreSQL).

Exports: CSV of samples from the VEN page or `/api/vens/{id}/samples.csv`, JSON run reports,
and the SQLite file itself (copy it while the VTN is stopped, or use `sqlite3 .backup`). To
start a clean test campaign, stop the VTN and move the SQLite file aside; VENs will be asked to
re-register automatically because their venIDs are no longer known.

## 12. Troubleshooting

- **VEN never appears.** Confirm the VEN can reach `https://<vtn-host>/OpenADR2/Simple/2.0b`:
  `curl -v --cacert certs/lab-ca.crt --cert certs/ven-sim-hvac.crt --key certs/ven-sim-hvac.key
  -X POST https://<vtn-host>/OpenADR2/Simple/2.0b/OadrPoll` must return HTTP 400 "Content-Type
  header must be application/xml", which proves connectivity and trust. Without `--cert` the
  handshake must fail (that is the client-certificate requirement working). Check firewall
  rules and that `host` is `0.0.0.0`, not `127.0.0.1`.
- **Handshake failures on the unit.** Either the unit does not trust the VTN certificate (give
  it `lab-ca.crt`, and make sure the URL host is in the certificate's SANs), or the VTN does not
  trust the unit's certificate (add its CA or the certificate to the trust bundle with
  `ahri-vtn certs bundle add`). The VTN log shows the OpenSSL reason.
- **Registration answered with 463.** The unit's certificate is trusted but its fingerprint is
  not pinned to the claimed VEN, or does not match the pinned one. The dashboard's "Refused
  registrations" list shows the fingerprint and offers to pin it or to add the VEN with it.
  The Findings page shows `cert-unknown-fingerprint` / `cert-fingerprint-mismatch`. With
  `auto_accept_unknown_vens = false` the VEN name must be added first (`reg-unknown-ven`).
- **VEN or operator gets HTTP 403 "certificate revoked".** The certificate is on a CRL in
  `crl_files`. Check with `ahri-vtn certs show` (marked `REVOKED`) or `ahri-vtn certs crl` (lists
  the serials). Issue a new certificate and re-pin it, or `certs unrevoke` if it was a mistake
  (section 13.9).
- **"cannot offer the OpenADR 2.0b default cipher suite(s)" at start-up.** Run
  `ahri-vtn tls-selfcheck`; see section 13.6. Usually the ECC certificate is missing
  (`ecc_cert` / `ecc_key`) or the host's OpenSSL policy removed static RSA key exchange.
- **UI answers 401 or 403.** 401: no or wrong credentials; after five failures in a minute the
  address is throttled (429). 403 on a form: the page was stale, reload it (CSRF token). 403 on
  the API: send JSON, not a form body, and no cross-site `Origin`.
- **Permission denied binding port 443.** Normal users cannot bind ports below 1024. Use
  `--port 8443` for development, the systemd unit or the container for deployment, or `setcap`
  on a dedicated interpreter (section 4).
- **HTTP 400 on messages.** Only in `strict` mode. Switch to `lenient` to see the message and
  the violation recorded as a finding.
- **No report data.** Check the Report requests table on the VEN page: `queued` means the VEN
  has not polled yet, `created` means it acknowledged but has not delivered. Vendor VENs must
  accept `oadrReportRequest` inside `oadrRegisteredReport` (Table 4).
- **Static values show numbers for vendor name / model.** The vendor sent a placeholder because
  the payload type is float-only; the text, if any, is in the report checklist's description
  column.
- **Event response never arrives.** The VEN must poll; check the last poll time. If the event
  started in the past the VEN may treat it as already active; use a start offset.
- **Scenario waits forever at a prompt.** Prompts need an operator answer on the run page; set
  `operator_prompts` to 0 for unattended dry runs.
- **`pip install` tries to compile lxml and fails** ("libxml2 and libxslt development packages
  are not installed" or "Python.h: No such file or directory"). This happens when pip resolves an
  lxml version that has no prebuilt wheel for your interpreter, typically an old `signxml` pin
  forcing `lxml<5` on Python 3.13. Make sure the `openleadr-python` submodule is on branch
  `ahri-1380` (its `setup.py` allows `signxml<6`, which uses current lxml wheels) and run
  `pip install --upgrade pip` first. If you really need to compile, install the headers:
  `sudo dnf install python3-devel libxml2-devel libxslt-devel gcc` (Fedora) or
  `sudo apt install python3-dev libxml2-dev libxslt1-dev build-essential` (Debian/Ubuntu).
- **Verbose OpenLEADR logging.** The default level hides OpenLEADR's per-message INFO lines;
  pass `--log-level DEBUG` to see every message in the console.

## 13. Securing the test tool: TLS, client certificates and operator access

### 13.1 What OpenADR 2.0b requires

OpenADR 2.0b (Profile Specification v1.1) is not optional about transport security. Section 9.2
requires TLS for all traffic; section 9.2.1.1 requires a client certificate on every connection,
validated during the handshake, and an application-layer 463 when the certificate does not
match the venID; conformance rule 67 requires TLS 1.2 with the default cipher suites
`TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` and `TLS_RSA_WITH_AES_128_CBC_SHA256`; rule 68
requires the VTN to hold both an ECC and an RSA certificate; section 10.5.1 defines the
certificate fingerprint (last 10 bytes of the SHA-256 of the DER certificate) that identifies a
VEN. AHRI 1380 Table 4 says "transport = HTTP", which most plausibly means the simpleHttp
transport rather than clear text; the tool implements the 2.0b rules and reports plain HTTP as a
development mode only.

### 13.2 The three transport modes

| `[tls] mode` | Behaviour | Use |
|---|---|---|
| `mutual` (default) | TLS 1.2+, both VTN certificates loaded, client certificate required at the handshake, fingerprint checked on every message. | Any test with real equipment. |
| `server` | TLS without a client certificate. Every message from such a VEN carries a `tls-no-client-cert` finding. | Prototypes that cannot yet present a certificate. |
| `plain` | Clear-text HTTP. The log prints an INSECURE banner, the UI shows a red badge, and every VEN gets a `transport-plain-http` finding. The UI itself stays on TLS. | Development against the simulator only. |

### 13.3 The lab PKI (`ahri-vtn certs`)

| Command | Produces |
|---|---|
| `certs quickstart --san <name-or-ip> ...` | Everything below in one go, plus a configuration snippet. |
| `certs init-ca` | `lab-ca.crt/.key` (signs VTN and VEN certificates), `operator-ca.crt/.key` (signs operator certificates), `ven-trust.pem` (the VEN trust bundle, initially the lab CA), and an empty, signed CRL for each CA (`lab-ca.crl`, `operator-ca.crl`). |
| `certs vtn --san vtn.lab --san 192.168.10.5` | `vtn-rsa.crt/.key` (RSA 2048) and `vtn-ecc.crt/.key` (P-256) with those Subject Alternative Names. |
| `certs ven --name unit-3 [--ecc] [--p12-password ...]` | A client certificate for a unit or the simulator; prints its OpenADR fingerprint. |
| `certs operator --name dmr` | An operator certificate and a `.p12` for the browser; prints the fingerprint for `operator_fingerprints`. |
| `certs sign --csr unit-3.csr [--kind ven\|operator] [--name unit-3]` | A certificate for a key generated on the unit (or in an operator's key store) from its certificate signing request; the key never leaves the device (section 13.8). |
| `certs revoke --name unit-3 [--reason key-compromise]` | Adds the certificate to `lab-ca.crl` (or `operator-ca.crl`); a running VTN refuses it within seconds (section 13.9). Also `--cert`, `--fingerprint`, or `--serial` with `--ca`. |
| `certs unrevoke --serial <hex> --ca lab` | Takes an entry off a CRL again (a hold, or a mistake). |
| `certs crl [--days 365]` | Creates missing CRLs, re-signs existing ones with a new next-update date, lists the revoked serials. |

Every command records what it issued in `certs/inventory.json` and appends to `certs/ca-audit.jsonl`;
the same work can be done in the browser through the certificate agent (section 15).
| `certs bundle add vendor-ca.pem` | Adds a vendor CA, an OpenADR Alliance CA, or a single self-signed device certificate to `ven-trust.pem`. |
| `certs fingerprint cert.pem` | OpenADR and SHA-256 fingerprints of any certificate. |
| `certs show` | Every certificate in `certs/` and in the configuration, with expiry warnings and `REVOKED` marks. |

Private keys are written with mode 0600 and must stay on the VTN host. `certs/`, `*.key`,
`*.crt`, `*.pem` and `*.p12` are ignored by git.

### 13.4 VEN identity: fingerprint policies

The trust bundle only says a certificate is acceptable; the fingerprint says which VEN it is.
`[tls] fingerprint_policy` selects how the two are bound:

- `pinned` (default): a VEN registers only if a record with its fingerprint exists. Pin through
  the Add VEN form, the API, or the one-click action on the dashboard's "Refused registrations"
  list after the unit's first attempt. Unknown or mismatching certificates get a 463.
- `first-use`: a new VEN's first certificate is pinned automatically (finding
  `cert-fingerprint-pinned-on-first-use`); later changes get a 463.
- `ca-only`: any trusted certificate is accepted for any VEN; fingerprints are recorded and
  changes are reported (`cert-fingerprint-changed`) but never refused.

In every policy a pinned fingerprint is never replaced by the VTN on its own. Re-keying a device
is an operator action on the VEN page (re-pin, or clear and let `first-use` pin again), and a
certificate pinned to one VEN identifies that VEN whatever venName it sends. Certificate
problems (expired, expiring within `expiry_warning_days`, key below the rule 68 minimum, not
X.509 v3) are findings on the VEN.

### 13.5 Operator access

The UI/API listener (`[ui]`) is always separate, always TLS, and never anonymous:

- `client_cert = "optional"` (default): a certificate from `operator_ca_file` (and, if
  `operator_fingerprints` is set, listed there) logs in by itself; a browser without one gets
  the password prompt (`basic_auth_user`, `basic_auth_password_hash` from `ahri-vtn hash-password`).
- `client_cert = "required"`: the handshake refuses connections without an operator
  certificate; with `password_auth = true` the password is a second factor.
- Scripts use `Authorization: Bearer <token>`, tokens from the environment variable named by
  `api_tokens_env`.
- Five authentication failures per minute from one address are throttled; all forms carry a
  CSRF token; cross-site requests are refused; responses carry a strict Content-Security-Policy,
  `X-Frame-Options`, `nosniff`, `Referrer-Policy` and HSTS headers; flash messages are signed.

Bind the listener to `127.0.0.1` (default) and reach it through SSH or a VPN, or set `host` to
the operator network deliberately. Import `operator-<name>.p12` into the browser for
password-less login; import `lab-ca.crt` to avoid certificate warnings for the UI (section 13.8).

### 13.6 Guaranteeing the mandated cipher suites

Whether the VTN can negotiate the two 2.0b default suites depends on the OpenSSL build, the
distribution's crypto policy, and the certificates loaded:

1. Static RSA key exchange (`TLS_RSA_WITH_AES_128_CBC_SHA256`) is deprecated and **disabled by
   the default crypto policy on Fedora and RHEL**; Debian and Ubuntu allow it. The tool sets its
   cipher list explicitly (`ciphers = "openadr-default"`), which overrides the policy on all of
   these, but a stricter security level or a future OpenSSL could still remove it.
2. The ECDSA suite needs the ECC VTN certificate (`ecc_cert` / `ecc_key`), the RSA suite the RSA
   one. Both are loaded by default.
3. Both suites are TLS 1.2 suites; `min_version = "1.3"` removes them. A VEN that negotiates
   TLS 1.3 is fine and is recorded with an informational `tls-cipher-not-default` finding.

The tool therefore checks at start-up that both suites are available and both chains are loaded
and refuses to run otherwise (`require_default_suites = false` downgrades this to a warning for
modern-only VENs), and `ahri-vtn tls-selfcheck` performs a real handshake per suite:

```
$ ahri-vtn tls-selfcheck
OpenSSL: OpenSSL 3.2.4 11 Feb 2025
OK   TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256       negotiated ECDHE-ECDSA-AES128-SHA256 (TLSv1.2)
OK   TLS_RSA_WITH_AES_128_CBC_SHA256               negotiated AES128-SHA256 (TLSv1.2)
```

Make the self-check part of every deployment (the systemd unit runs it before start, the
container image runs it at build time). The recommended runtime is the pinned container image
(`Dockerfile`, Debian 12, OpenSSL 3.0 LTS); on a bare host prefer Debian 12 or Ubuntu 24.04 LTS,
or Fedora/RHEL with the explicit cipher list as shipped.

### 13.6a Known limitations

- **Revocation is by CRL file, checked by the tool, not during the handshake.** A revoked
  certificate completes the TLS handshake and is refused on its first request (HTTP 403), which is
  what makes the refusal visible in the log and on the VEN page (section 13.9). There is no OCSP,
  and CRLs are not fetched from distribution points: a vendor CA's CRL is copied to the VTN host
  and listed in `crl_files`. Self-signed device certificates cannot be revoked by a CRL; remove
  them from the trust bundle or un-pin them.
- **`server` mode does not verify venIDs.** Without client certificates a message's venID is taken
  as sent, as on plain HTTP; the mode exists for prototypes and is flagged with
  `tls-no-client-cert` findings. In `mutual` mode a message whose certificate is not the one pinned
  to the claimed venID is answered 463 and leaves no trace on that VEN's record (the raw message is
  kept with the real certificate's fingerprint).
- **Form tokens live as long as the process.** CSRF tokens are derived from a per-process secret and
  the logged-in principal; restart the VTN to invalidate them.
- **`ahri-vtn hash-password --password`** puts the password in the shell history and process list;
  use the interactive prompt except in scripts.

### 13.7 Deployment checklist

- Build or install on the target host and run `ahri-vtn tls-selfcheck`.
- Create the PKI (`certs quickstart --san ...` with every name and address the units will use),
  the operator password hash, and `config.toml`; set ownership and modes as in section 14.4
  (the service reads the VTN keys and the config, never the CA keys).
- Firewall: only the OpenADR port (443, or 8443) reaches the equipment network; the UI port
  (9443) is local, SSH or VPN only.
- Port 443: `deploy/ahri-vtn.service` grants `CAP_NET_BIND_SERVICE` (section 14); containers map the port.
- Give the vendor `lab-ca.crt` and the VTN URL; obtain the unit's certificate or CA and its
  fingerprint, or its CSR (`certs sign`); add them (`certs bundle add`, Add VEN with fingerprint).
- `crl_files` set on both listeners (section 13.9); `tls-selfcheck` lists the CRLs. Re-sign them
  with `certs crl` before their next-update date (yearly).
- Never run `mode = "plain"` on a host that equipment can reach.
- Back up the SQLite file (raw messages and evidence) with the VTN stopped.
- Keep `lxml`, `signxml`, `cryptography` and `aiohttp` current (`pip install -U`; `pip-audit`).

### 13.8 Installing client certificates

Two kinds of client certificate are in play: the **operator certificate** a browser or script
presents to the UI listener (9443), and the **VEN certificate** a unit presents to the OpenADR
listener (443). Both come out of `ahri-vtn certs`; on a service deployment run those commands as
root from `/opt/ahri-vtn` (`sudo .venv/bin/ahri-vtn certs ...`) and apply section 14.4 afterwards.

#### 13.8.1 Operator certificate (browser and scripts)

`certs quickstart` creates `operator-lab`; make one per person with
`ahri-vtn certs operator --name <person>`. Either command writes `operator-<name>.crt`, `.key` and
`.p12` and prints two values that are not stored anywhere else:

```
created certs/operator-lab.crt and operator-lab.p12 (import password: Xk3...)
fingerprint for [ui] operator_fingerprints: 4A:91:...
```

Note the import password; if it is lost, issue the certificate again. Pass `--p12-password` to
choose it yourself. To admit only the listed people rather than any certificate from the operator
CA, put their fingerprints in `[ui] operator_fingerprints` and restart.

**Copy the `.p12` to the operator's machine** over a secure channel (for example
`scp admin@vtn-host:/opt/ahri-vtn/certs/operator-lab.p12 .` after copying it somewhere the admin
account can read), never by e-mail together with its password. Compare `sha256sum` on both ends.
Delete the `.p12` from the VTN host once it is imported; the service does not use it.

**Import it, together with the lab CA**, so the browser both presents the certificate and trusts
the UI. Copy `lab-ca.crt` the same way (it is public). Names of menu entries vary between
versions:

| Browser / OS | Operator certificate (`.p12`) | Lab CA (`lab-ca.crt`) |
|---|---|---|
| Chrome, Edge on Windows | Double-click the `.p12`: Certificate Import Wizard, *Current User*, enter the import password, *Automatically select the certificate store*. | Double-click `lab-ca.crt`, *Install Certificate*, *Current User*, *Place all certificates in*: **Trusted Root Certification Authorities**. |
| Chrome on macOS, Safari | Double-click the `.p12`, add to the *login* keychain, enter the import password. | Double-click `lab-ca.crt`, then in Keychain Access open it and set *Trust → When using this certificate* to **Always Trust**. |
| Chrome on Linux | *Settings → Privacy and security → Security → Manage certificates → Your certificates → Import*. | Same dialog, *Authorities → Import*, tick **Trust this certificate for identifying websites**. |
| Firefox (all systems, own store) | *Settings → Privacy & Security → Certificates → View Certificates → Your Certificates → Import*. | Same dialog, *Authorities → Import*, tick **Trust this CA to identify websites**. |

Restart the browser, then open `https://<vtn-host>:9443/ui/` using a name from the VTN
certificate's SANs (an IP address that is not a SAN gives a certificate warning even with the CA
installed). The browser asks which certificate to present: choose `operator-<name>` and you are
logged in without a password; cancel to get the password prompt instead. Chrome remembers the
choice until it is restarted.

If an import tool rejects the correct password (older macOS Keychain versions and some embedded
devices cannot read the AES-encrypted PKCS#12 that current OpenSSL and `cryptography` produce),
convert it to the older 3DES format:

```bash
openssl pkcs12 -in operator-lab.p12 -nodes | \
  openssl pkcs12 -export -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -out operator-lab-3des.p12
```

**Operator key generated elsewhere.** An operator whose key lives in a smart card, an OS key store
or a hardware token sends a CSR instead, and receives only the certificate:
`sudo .venv/bin/ahri-vtn certs sign --csr jane.csr --kind operator --name jane`. Import the
resulting `operator-jane.crt` next to the key it belongs to.

**Scripts** use either the PEM pair or an API token (`[ui] api_tokens_env`, `ahri-vtn gen-token`):

```bash
curl --cacert lab-ca.crt --cert operator-lab.crt --key operator-lab.key https://<vtn-host>:9443/api/vens
curl --cacert lab-ca.crt -H "Authorization: Bearer $TOKEN"         https://<vtn-host>:9443/api/vens
```

#### 13.8.2 VEN certificate (equipment and simulator)

A unit either brings its own certificate, or gets one from the lab CA: signed from a request the
unit generates (preferred, its private key never leaves it), or generated complete by the VTN.

**Vendor certificate.** Ask the vendor for the unit's certificate (or the CA that issued it) in
PEM form, then:

```bash
sudo .venv/bin/ahri-vtn certs bundle add vendor-ca.pem     # or the device certificate itself
sudo .venv/bin/ahri-vtn certs fingerprint unit-3.pem      # the OpenADR fingerprint to pin
sudo systemctl restart ahri-vtn                           # the trust bundle is read at start-up
```

and add the VEN on the dashboard with that fingerprint (or pin it from "Refused registrations"
after the unit's first attempt). Nothing has to be installed on the unit except trust in the VTN:
`lab-ca.crt` and the VTN URL.

**Lab certificate from the unit's CSR (preferred).** Most OpenADR stacks can generate a key pair
and a certificate signing request (CSR) on the device. Ask the vendor for the CSR (PEM or DER;
`.csr`, `.req` or `.pem`), then:

```bash
sudo .venv/bin/ahri-vtn certs sign --csr unit-3.csr                  # file name from the CSR's CN
sudo .venv/bin/ahri-vtn certs sign --csr unit-3.csr --name unit-3    # when the CN is not a usable file name
```

The command checks the request's signature (a request altered in transit is refused) and its key
(RSA of at least 2048 bits, or ECC P-256 / P-384), keeps the requested subject, and issues the
certificate with the tool's own extensions (client authentication only, no CA rights); extensions
the CSR asks for, such as SANs, are ignored and listed. It writes `certs/ven-unit-3.crt` and
prints the serial number and the OpenADR fingerprint; add the VEN with that fingerprint. Send the
vendor `ven-unit-3.crt` and `lab-ca.crt`, both public, and nothing else.

A CSR for a test unit or a script can be made with OpenSSL:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout unit-3.key -out unit-3.csr -subj "/O=Vendor/CN=unit-3"
```

**Lab certificate generated by the VTN.** For prototypes that can only import a certificate with its
key, and for the simulator:

```bash
sudo .venv/bin/ahri-vtn certs ven --name unit-3                       # RSA 2048, PEM
sudo .venv/bin/ahri-vtn certs ven --name unit-3 --ecc                 # ECC P-256, if the unit prefers it
sudo .venv/bin/ahri-vtn certs ven --name unit-3 --p12-password '...'  # also a PKCS#12 bundle
```

The command prints the OpenADR fingerprint; add the VEN with it. Give the unit (or the vendor,
over a secure channel; the key is a secret) three files:

- `ven-unit-3.crt` and `ven-unit-3.key`, or `ven-unit-3.p12` and its password, depending on what
  the unit's configuration accepts: its client certificate and private key;
- `lab-ca.crt`: the CA the unit must trust for the VTN.

How the files are loaded depends on the product (web page, configuration tool, provisioning
API); follow the manufacturer's instructions. Afterwards delete `ven-unit-3.key` and `.p12`
from the VTN host or keep them root-only; the VTN identifies the unit by its fingerprint and
never needs its key. The ECC P-256 variant also works with TLS libraries that cannot do RSA in
the client role, and the VTN accepts both.

**The simulator** uses the PEM files directly (section 9):
`--cert certs/ven-sim-hvac.crt --key certs/ven-sim-hvac.key --ca-file certs/lab-ca.crt`. On a
service deployment the key is root-only, so run the simulator with `sudo`, or copy the three files
to the machine where it runs.

### 13.9 Revoking certificates

This section shows the command line; with the certificate agent running, the same is done on the
Certificates page of the UI (section 15).

Revoke a certificate when its key may be compromised, a unit leaves the test programme, a person
leaves, or a certificate was issued by mistake. Each CA keeps a signed certificate revocation list
(CRL) next to it: `certs/lab-ca.crl` for VTN and VEN certificates, `certs/operator-ca.crl` for
operator certificates. `certs init-ca` creates both, empty.

**Enable the check** (new configurations from `config.example.toml` or the `quickstart` snippet
have it already):

```toml
[tls]
crl_files = ["certs/lab-ca.crl"]          # add a vendor CA's CRL here as well, if it publishes one

[ui]
crl_files = ["certs/operator-ca.crl"]
```

Every CRL must be signed by a CA in the listener's trust store (`client_ca_file` for `[tls]`,
`operator_ca_file` for `[ui]`); a missing file, a file that is not a CRL, an unknown issuer or a
bad signature stops the VTN at start-up and fails `ahri-vtn tls-selfcheck`, which also prints each
CRL's entry count and next update. An installation created before this feature has no CRL files:
run `sudo .venv/bin/ahri-vtn certs crl` once, add the two lines, and restart.

**Revoke:**

```bash
sudo .venv/bin/ahri-vtn certs revoke --name unit-3 --reason key-compromise
sudo .venv/bin/ahri-vtn certs revoke --name jane --kind operator --reason affiliation-changed
sudo .venv/bin/ahri-vtn certs revoke --fingerprint 8E:FA:2B:3D:15:5F:5C:CE:D7:DA
sudo .venv/bin/ahri-vtn certs revoke --cert received/unit-3.crt
sudo .venv/bin/ahri-vtn certs revoke --serial CFD7C8C3EAD3... --ca lab     # certificate file no longer at hand
```

`--name` finds `ven-<name>.crt`, `operator-<name>.crt` or `vtn-<name>.crt` (add `--kind` when more
than one exists). The issuing CA is determined from the certificate's signature, so a certificate
from another installation's lab CA (they all have the same default name) is refused rather than
listed. Reasons: `unspecified` (default), `key-compromise`, `superseded`, `cessation-of-operation`,
`affiliation-changed`, `certificate-hold`. Revoking twice is harmless.

**Effect.** No restart is needed: the VTN checks the CRL files for changes at most every five
seconds and refuses the certificate on its next request.

- A VEN gets HTTP 403 "Client certificate revoked" on every request. The log records the subject,
  serial, reason and address, and the VEN it is pinned to gets a `cert-revoked` finding (once per
  process). Its records and pin stay as they are, as evidence; clear the pin on the VEN page when
  the unit is re-keyed.
- An operator gets HTTP 403 "Your client certificate has been revoked", even if a valid password
  comes with it; the browser keeps offering the certificate until it is removed from its store.
  Other operators are unaffected.
- `ahri-vtn certs show` marks the certificate `REVOKED`; `GET /api/tls` lists the loaded CRLs.

If a CRL file is replaced by something unusable while the VTN runs, the previous list stays in
force and the log says so; the next start refuses the file.

**Replace the certificate** by issuing a new one under the same or a new name (`certs ven --name
unit-3 ...` or `certs sign --csr ... --force`), then re-pin the VEN with the new fingerprint.
Revoke first: `--force` overwrites the old certificate file, after which `--serial` is the only way
to reach it.

**Undo** a hold or a mistake with `certs unrevoke --serial <hex> --ca lab|operator` (the serial is
printed by `revoke` and listed by `certs crl`).

**Keep the CRLs current.** A CRL carries a next-update date, one year after signing by default.
Past that date the VTN keeps enforcing it but warns at start-up and in `tls-selfcheck`; re-sign
both with `sudo .venv/bin/ahri-vtn certs crl` (no restart needed). Vendors who check the VTN's
certificate against the lab CA's CRL can be given `lab-ca.crl`; it is a standard X.509 CRL
(`openssl verify -crl_check -CAfile lab-ca.crt -CRLfile lab-ca.crl <cert>`).

**Certificates the lab CA did not issue** are revoked by their own CA: copy that CA's CRL to the
VTN host (PEM or DER), list it in `[tls] crl_files`, and replace the file whenever the vendor
publishes a new one. A self-signed device certificate has no CA to revoke it; remove it from
`ven-trust.pem` (edit the file, then restart) and clear its pin.

## 14. Running as a systemd service

`deploy/ahri-vtn.service` runs the VTN as an unprivileged user under a hardened systemd unit: the
whole file system is read-only for the process except one data directory, home directories are
invisible, no privilege can be gained, and the only capability is `CAP_NET_BIND_SERVICE` (port
443). The unit therefore expects a specific layout; this section builds it. All commands are run
as an administrator with `sudo`.

### 14.1 Layout

| Path | Owner | Mode | Contents |
|---|---|---|---|
| `/opt/ahri-vtn/` | `root:root` | `0755` (files `0644`) | Repository checkout and `.venv`. Read-only for the service. |
| `/opt/ahri-vtn/data/` | `ahri-vtn:ahri-vtn` | `0700` | SQLite database (and its `-wal` / `-shm` files). The only writable path. |
| `/opt/ahri-vtn/certs/` | `root:ahri-vtn` | `0750` | Lab PKI. |
| `certs/*.crt`, `*.pem`, `*.crl`, `README.txt` | `root:ahri-vtn` | `0644` | Public. CRLs written later by `certs revoke` / `certs crl` are `root:root 0644`, which is fine: the directory's group lets the service in. |
| `certs/vtn-rsa.key`, `vtn-ecc.key` | `root:ahri-vtn` | `0640` | The only keys the service reads. |
| `certs/*-ca.key`, `ven-*.key`, `operator-*.key`, `*.p12` | `root:root` | `0600` | Issuing and client keys. The service never needs them; a compromised service must not be able to mint trusted certificates. |
| `/etc/ahri-vtn/` | `root:ahri-vtn` | `0750` | Configuration directory. |
| `/etc/ahri-vtn/config.toml` | `root:ahri-vtn` | `0640` | Read by the service, not writable by it. Holds the password hash, never a password. |
| `/etc/ahri-vtn/env` | `root:root` | `0600` | Optional secrets (key passphrases, API tokens, database password). systemd reads it as root before switching user. |

With the certificate agent (section 15) the PKI directory and the CA keys belong to
`ahri-vtn-ca:ahri-vtn` instead of `root`; the modes stay the same.

### 14.2 Create the service user

The `ahri-vtn` user is not created by anything else. It is a system account with no password,
no login shell and no sudo rights; do not reuse an administrator account for it.

```bash
sudo useradd --system --home-dir /opt/ahri-vtn --no-create-home \
             --shell /usr/sbin/nologin ahri-vtn
```

### 14.3 Install the code

Many hardened hosts give root a umask of 077 or 027 (`UMASK` in `/etc/login.defs`), which makes
everything below `/opt/ahri-vtn` private to root: `cd /opt/ahri-vtn` fails for other users and
the service fails with `status=200/CHDIR` or `203/EXEC`. Set the umask explicitly in a root shell
for the installation:

```bash
sudo -i
umask 022
git clone --recurse-submodules https://github.com/davidraker/ahri1380-vtn.git /opt/ahri-vtn
cd /opt/ahri-vtn
python3 -m venv .venv                 # Debian/Ubuntu: apt install python3-venv first
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ./openleadr-python -e .        # or -e ".[postgres]"
install -d -o ahri-vtn -g ahri-vtn -m 0700 /opt/ahri-vtn/data
exit
```

Build the virtualenv from a system interpreter (`/usr/bin/python3`). An interpreter installed
under a home directory (pyenv, uv's managed Pythons) is invisible to the service because of
`ProtectHome=true`.

If the umask step was missed, or after any later `git pull` / `pip install`, repair the modes
(this leaves `certs/` and `data/` alone and does not follow symlinks into `/usr`):

```bash
sudo find /opt/ahri-vtn \( -path /opt/ahri-vtn/certs -o -path /opt/ahri-vtn/data \) -prune \
     -o ! -type l -exec chmod u+rwX,go+rX,go-w {} +
```

### 14.4 Certificates

Create the PKI with every name the units and operators will use for the VTN (at least its DNS
name; IP addresses only if units connect by address), then set ownership and modes as in 14.1:

```bash
cd /opt/ahri-vtn
sudo .venv/bin/ahri-vtn certs quickstart --san vtn.example.org     # note the operator import password
sudo chown -R root:ahri-vtn certs
sudo chmod 0750 certs
sudo chmod 0640 certs/vtn-rsa.key certs/vtn-ecc.key
sudo chown root:root certs/*-ca.key certs/ven-*.key certs/operator-*.key certs/*.p12
sudo chmod 0600      certs/*-ca.key certs/ven-*.key certs/operator-*.key certs/*.p12
```

Certificates, CRLs, the trust bundle and the README are always written `0644` and keys `0600`,
whatever the umask, and an existing `certs/` directory keeps its mode. Revoking needs no
permission changes: the CRL is replaced in place and the service picks it up within seconds. New files created later by
`ahri-vtn certs` are owned by root, so repeat the `chown`/`chmod` lines after issuing or renewing
certificates (section 14.7). Section 13.8 covers installing the operator and VEN certificates.

### 14.5 Configuration

```bash
sudo install -d -o root -g ahri-vtn -m 0750 /etc/ahri-vtn
sudo install -o root -g ahri-vtn -m 0640 /opt/ahri-vtn/config.example.toml /etc/ahri-vtn/config.toml
sudo /opt/ahri-vtn/.venv/bin/ahri-vtn hash-password          # paste into [ui] basic_auth_password_hash
sudoedit /etc/ahri-vtn/config.toml
```

`sudoedit` keeps the file's owner and mode; an editor run as root may leave a backup such as
`config.toml~` behind; delete it. Relative paths in the configuration are resolved from the
unit's working directory, `/opt/ahri-vtn`. Settings that differ from a workstation run:

- `db_url = "sqlite:////opt/ahri-vtn/data/ahri_vtn.sqlite"`: **required**. The example's
  relative `sqlite:///ahri_vtn.sqlite` points into the read-only checkout (four slashes = absolute
  path).
- `port = 443`: the unit grants the capability; there is no need for 8443.
- `[ui] host`: `127.0.0.1` (default) if operators reach the UI through an SSH tunnel or similar port
  forward; the host's own address if they connect directly. Either way, firewall 9443 to the
  operator network.
- `certs/...` paths stay as in the example; they resolve to `/opt/ahri-vtn/certs`. That includes
  `[tls] crl_files` and `[ui] crl_files` (section 13.9).

The tool rejects unknown keys, so a typo such as `gclient_ca_file` stops the start with
`Extra inputs are not permitted` instead of silently dropping the setting.

Secrets that are referenced by name in the configuration (`key_passphrase_env`,
`api_tokens_env`, `db_password_env`) go into `/etc/ahri-vtn/env` as `NAME=value` lines:

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/ahri-vtn/env
sudoedit /etc/ahri-vtn/env
```

### 14.6 Check and start

Run the self-check as the service user first. It reads the configuration and every certificate
and key exactly as the service will, so permission problems show up here with a clear message:

```bash
cd /opt/ahri-vtn
sudo -u ahri-vtn .venv/bin/ahri-vtn tls-selfcheck --config /etc/ahri-vtn/config.toml
```

Both suites must say `OK`. Then install and start the unit:

```bash
sudo cp /opt/ahri-vtn/deploy/ahri-vtn.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ahri-vtn
systemctl status ahri-vtn
journalctl -u ahri-vtn -f          # the listening URLs, VTN certificates and fingerprints
```

To change unit settings (another install directory, an extra `ReadWritePaths`), use
`sudo systemctl edit ahri-vtn`, which writes an override file that survives updates of the unit,
instead of editing the copy in `/etc/systemd/system`.

### 14.7 Operation

- **After a configuration change:** `sudo systemctl restart ahri-vtn`. The trust bundle, the
  certificates and `config.toml` are read only at start-up.
- **Failed starts:** a configuration, TLS or database error exits with status 2, and the unit
  does not retry it (`RestartPreventExitStatus=2`); other failures are retried at most five times in
  five minutes. Read the reason with `journalctl -u ahri-vtn -n 50`, fix it, then
  `sudo systemctl reset-failed ahri-vtn && sudo systemctl start ahri-vtn`.
- **Upgrading:**
  ```bash
  sudo -i
  umask 022
  cd /opt/ahri-vtn && git pull && git submodule update --init
  .venv/bin/pip install -e ./openleadr-python -e .
  exit
  # the chmod safety net from 14.3, then:
  sudo systemctl restart ahri-vtn
  ```
- **Renewing the VTN certificates** (`certs show` warns 30 days ahead):
  `sudo .venv/bin/ahri-vtn certs vtn --san <name> ...`, then the `chown`/`chmod` lines from 14.4,
  then restart. The CA is unchanged, so units need nothing new.
- **Revoking a certificate:** `sudo .venv/bin/ahri-vtn certs revoke --name <name>`; effective within
  seconds, no restart (section 13.9). Re-sign the CRLs once a year with `certs crl`.
- **Backup:** stop the service and copy `/opt/ahri-vtn/data/`, `/opt/ahri-vtn/certs/` and
  `/etc/ahri-vtn/`.
- **Moving data from a manual run:** stop both, copy the old SQLite file to
  `/opt/ahri-vtn/data/ahri_vtn.sqlite`, `sudo chown ahri-vtn:ahri-vtn` it, and keep the
  certificates that VENs were pinned with (copy the old `certs/` instead of running `quickstart`
  again), otherwise every unit needs a new CA and new pins.

### 14.8 Troubleshooting the service

| Symptom (`systemctl status` / `journalctl -u ahri-vtn`) | Cause and fix |
|---|---|
| `status=200/CHDIR` | The service user cannot enter `/opt/ahri-vtn`: restrictive umask at install time. Run the chmod safety net from 14.3. |
| `status=203/EXEC` | It cannot execute `.venv/bin/ahri-vtn` or the interpreter it links to: the same chmod, and check the venv was not built from a Python under `/home` (14.3). |
| `Invalid configuration: ...: Extra inputs are not permitted` | A misspelt key in `config.toml`; the message names it. |
| `Permission denied: '/etc/ahri-vtn/config.toml'` or a certificate / key path | Ownership or mode differs from 14.1; check with `namei -l <path>`. |
| `unable to open database file` or `readonly database` | `db_url` does not point into `/opt/ahri-vtn/data`, or that directory is not owned by `ahri-vtn` (14.5). |
| `TLS setup failed: [tls] crl_files: ...` | A listed CRL is missing (`certs crl` creates it), not from a CA in the trust store, or its signature does not verify (section 13.9). |
| `Start request repeated too quickly` | Five failures in five minutes; fix the cause shown earlier in the journal, then `systemctl reset-failed ahri-vtn`. |
| Service active but unreachable | Check in order: `ss -tlnp` shows the expected address and port (`[ui] host` is not `127.0.0.1` if you connect directly); the host firewall (`ufw status`) and any cloud security group allow 443 / 9443 from your address; the URL uses a name from the certificate's SANs. |

## 15. Certificate administration in the UI

### 15.1 How it works

The **Certificates** page of the UI lists every certificate the lab PKI has issued, with its
status (valid, expiring, expired, revoked), the VEN it is pinned to, and downloads of the public
files. That part is always there, for every operator.

Signing a CSR, issuing a certificate with a generated key, revoking, and re-signing the CRLs are
done by a separate process, the **certificate agent** (`ahri-vtn ca-agent`, unit
`deploy/ahri-vtn-ca.service`). It runs as its own user, owns the lab PKI directory and the CA
keys, has no network access, and listens on a local socket that only the VTN (and root) may use.
The VTN never reads a CA key; it asks the agent, and the agent applies its own rules and keeps its
own audit log.

The agent is **normally off**. While it is not running, the page has no forms or buttons that
change anything, the corresponding UI and API routes answer 404, and nothing on the host can sign.
Start it for an administration session; by default it stops by itself after four hours.

Only **administrators** see and use the actions: operator certificates whose fingerprints are
listed in `[ui] admin_fingerprints`, and scripts presenting a token from `[ui] admin_tokens_env`.
A password login is never an administrator.

| | Agent off | Agent running |
|---|---|---|
| Any operator | Inventory, CRL status, downloads | The same, plus a note that administration is on |
| Administrator | The same | Sign CSR, issue with generated key, revoke, release hold, re-sign CRLs, recent actions |

### 15.2 Installing the agent

On a service installation (section 14), as an administrator:

```bash
# A user for the agent, in the service's group (the VTN connects to the agent through that group)
sudo useradd --system --gid ahri-vtn --home-dir /opt/ahri-vtn --no-create-home \
             --shell /usr/sbin/nologin ahri-vtn-ca

# The agent owns the PKI directory from now on; modes stay as in 14.1
sudo chown -R ahri-vtn-ca:ahri-vtn /opt/ahri-vtn/certs
sudo chmod 0750 /opt/ahri-vtn/certs

sudo cp /opt/ahri-vtn/deploy/ahri-vtn-ca.service /etc/systemd/system/
sudo systemctl daemon-reload                 # do not `enable` it (normally off)
```

Choose the administrators. The first administrator certificate has to come from the command line;
use one per person:

```bash
cd /opt/ahri-vtn
sudo -u ahri-vtn-ca .venv/bin/ahri-vtn certs operator --name jane     # prints the fingerprint and the import password
```

Install the `.p12` in that person's browser (section 13.8.1) and delete it from the host. Then, in
`/etc/ahri-vtn/config.toml`:

```toml
[ui]
admin_fingerprints = ["4A:91:..."]           # the fingerprint printed above; one entry per administrator

[ca]
agent_socket = "/run/ahri-vtn-ca/agent.sock"
# certs_dir = "certs"                        # default; resolves to /opt/ahri-vtn/certs
```

and restart the VTN once: `sudo systemctl restart ahri-vtn`. From now on run `ahri-vtn certs` as
the agent's user (`sudo -u ahri-vtn-ca .venv/bin/ahri-vtn certs ...`) so that every file in the
directory keeps one owner; the command line and the agent share the inventory and take turns
through a lock file.

### 15.3 Switching it on and off

```bash
sudo systemctl start ahri-vtn-ca        # on: the actions appear within seconds, no VTN restart
sudo systemctl stop ahri-vtn-ca         # off
systemctl status ahri-vtn-ca            # running, and since when
```

The page shows whether administration is on and, in the default configuration, until when. After
four hours the agent stops by itself (exit status 0, so systemd does not restart it). The VTN log
records each transition ("certificate agent reachable" / "no longer reachable").

**Continuous operation.** An installation that wants administration always available (for
example a production deployment with dedicated administrators) removes the time limit and starts
the agent at boot:

```bash
sudo systemctl edit ahri-vtn-ca
#   [Service]
#   Environment=AHRI_VTN_CA_MAX_RUNTIME=infinity
#   Restart=on-failure
sudo systemctl enable --now ahri-vtn-ca
```

The page then says "continuous". Other session lengths work the same way (`90m`, `8h`).

### 15.4 Using the Certificates page

- **Downloads.** `lab-ca.crt`, the VTN certificates, `ven-trust.pem`, both CRLs, and a **vendor
  bundle** (zip with `lab-ca.crt`, the VTN certificates and a README with the VTN URL and
  fingerprints) to send to a vendor before testing. Private keys are never offered.
- **Sign a CSR.** Paste the request or choose the file, pick VEN or operator, check the name and
  validity, then **Check the request**. The next page shows what will be signed (subject, key,
  requested extensions that will be ignored); **Sign** issues the certificate. The result page
  offers the `.crt` and `lab-ca.crt` for download and, for a VEN, pins the fingerprint to an
  existing VEN or adds a new VEN with it.
- **Issue with a generated key.** For units or operators that cannot make their own key. The
  result page shows an import password **once** and a download link for the `.p12` that works
  **once**, for ten minutes, for the administrator who issued it. The private key is not stored
  anywhere; if the download is lost, revoke the certificate and issue another. This is also the
  easiest way to give an operator a login certificate: issue it, download it in your own browser,
  and pass the file and the password on separately.
- **Revoke.** In the certificate's row, or on the VEN's page: choose a reason and type the
  certificate's name to confirm. The VTN refuses the certificate within seconds (section 13.9).
  A certificate on hold (`certificate-hold`) can be released again from its row; other
  revocations are final in the UI.
- **Re-sign both CRLs** sets a new next-update date a year ahead. The dashboard warns when a CRL
  or an issued certificate comes within `expiry_warning_days` of its date.
- **Recent certificate actions** (administrators) lists who did what from which address.
- On a **VEN page**, the certificate panel shows the lab PKI status of the pinned certificate, and
  administrators get *Issue a replacement certificate* and *Revoke this certificate*.

### 15.5 What the agent allows

The agent decides for itself, whatever the VTN sends:

- only VEN and operator certificates (never a CA or a server certificate), at most 825 days,
  RSA of at least 2048 bits or ECC P-256 / P-384, the tool's own extensions;
- no replacement of an existing certificate name (revoke first, then issue under a new name);
- at most 20 issuances and 50 revocations per hour (successful ones count);
- releasing a revocation only for certificates on hold;
- only processes running as root, as the agent's user, or with the agent's group as their primary
  group (the VTN service) may connect (checked with `SO_PEERCRED`).

`--max-days`, `--issue-per-hour`, `--revoke-per-hour`, `--no-operator-issuance` (VEN certificates
only) and `--no-generated-keys` (CSRs only) tighten this; add them to `ExecStart` with
`systemctl edit ahri-vtn-ca`. The UI also refuses to revoke the last valid administrator
certificate (the command line can).

Every request, accepted or refused, is appended to `certs/ca-audit.jsonl` by the agent; the VTN can
read but not change it. The VTN keeps its own list (who, from where) in the database, shown as
*Recent certificate actions*.

What remains on the command line: creating or replacing the CAs, VTN server certificates
(`certs vtn`, which needs a restart), and the VEN trust bundle (`certs bundle add`, also a restart).

Residual risk: while the agent runs, someone who has taken over the VTN process could request
certificates within these limits. They could not obtain the CA keys, every issuance is listed in
the inventory and the audit log, and stopping the agent ends the possibility.

### 15.6 Workstation use

Without systemd, run the agent next to the VTN with a socket in the working directory:

```bash
ahri-vtn ca-agent --dir certs --socket ./ca.sock --max-runtime 1h &
```

and set `[ca] agent_socket = "ca.sock"` and `[ui] admin_fingerprints` in `config.toml`.

### 15.7 Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The page says administration is off although the agent runs | `[ca] agent_socket` does not match the socket path, or the VTN was not restarted after setting it. `journalctl -u ahri-vtn` shows "certificate agent reachable" when it works. |
| "only administrators can use it" | Your certificate's fingerprint is not in `[ui] admin_fingerprints` (password logins never are). The fingerprint is shown on the Certificates page and by `ahri-vtn certs fingerprint`. |
| `ca-agent: ... holds no lab CA` in `journalctl -u ahri-vtn-ca` | The agent's `--dir` has no `lab-ca.key`, or the agent user cannot read it (15.2 ownership). |
| Agent log: "refused connection from pid ... uid ..." | A process other than the VTN service tried the socket. Expected for other users; for the VTN, check that its unit runs with `Group=ahri-vtn`. |
| "rate limit" | The hourly quota is used; wait, or raise it with `--issue-per-hour`. |
| `warning: could not append to .../ca-audit.jsonl` from the CLI | The command line ran as root after the agent took over the directory; run it as `ahri-vtn-ca` (15.2). |
