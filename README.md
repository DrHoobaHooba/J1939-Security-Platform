# J1939 Security Platform

SAE J1939 security-testing development project for Classical CAN. The
simulation and offline analysis workflows are usable; the platform is **not
complete**, safety-certified, or J1939-conformance certified.

## Safety and implementation status

Use only with authorization on an isolated bench. The project currently has:

* 29-bit identifier and address-claim NAME decoding.
* Deterministic simulated request, transport, address-claim and DM1 cases,
  including bit mutations and bounded stateful BAM/RTS scenarios.
* Complete offline case previews and plan-regeneration checks.
* Strict candump-subset import, inventory, partial TP reassembly and DM1 decoding.
* Descriptive capture comparison and JSON/HTML reporting.
* An **unqualified** PCAN/SocketCAN receive-only adapter, tested only with mocks.

**No hardware transmit or hardware fuzzing is implemented.** Stateful live
execution, independently monitored health and guarded hardware campaigns remain
future work. Do not treat this implementation as a full device assessment.
The synthetic target is a partial model, not an ECU emulator or conformance
oracle. Its responses, timeout and baseline checks do not prove real device
health. No proprietary PGN/SPN database is bundled; CAN FD/J1939-22 is excluded.

## Windows setup

From this directory:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[can]"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\j1939-sec.exe --help
```

The `can` extra is optional for simulation and offline analysis. PCAN also
requires the matching PEAK driver and PCAN-Basic runtime, installed separately.
SocketCAN requires Linux and an externally configured interface.

## Simulation and plans

```powershell
.\.venv\Scripts\j1939-sec.exe campaign-sim --output .\reports\simulation-1
.\.venv\Scripts\j1939-sec.exe campaign-sim --category transport --max-cases 10
.\.venv\Scripts\j1939-sec.exe campaign-plan --category transport |
    Out-File -Encoding utf8 -NoClobber .\plan.json
.\.venv\Scripts\j1939-sec.exe validate-plan --input .\plan.json
```

The parent `reports` directory must exist before writing a bundle; each output
directory must be new. A plan includes the exact frames and synthetic delays,
case budget, omitted count and content hash. Validation regenerates the plan;
the hash is not authentication. A plan is not a permission to transmit.

Campaigns reset the synthetic target for every case and record synthetic
baseline/post-case observations. They support at most 256 deterministic cases;
`--max-cases` selects a prefix and reports omissions. Address claims and DM1 are
observed by the model rather than changing its state. Observations are not
vulnerability verdicts.

## Offline captures

```powershell
.\.venv\Scripts\j1939-sec.exe analyze --input .\capture.log `
    --channel can0 --source-mode hardware --output .\reports\capture-1
.\.venv\Scripts\j1939-sec.exe compare `
    --baseline .\reports\capture-1\report.json `
    --candidate .\reports\capture-2\report.json
```

The importer accepts only ASCII candump text records of the form
`(1700000000.123456) can0 18FECA80#000000000000FFFF`. Limits are 16 MiB,
100,000 lines and 1,024 characters per line. All lines are validated, including
excluded channels. A multi-channel capture requires `--channel`. Standard-ID
frames are counted and excluded; unsupported formats, RTR, CAN FD and malformed
records fail rather than disappearing silently. Other capture formats are not
yet supported. Source mode is an operator assertion, not verified provenance.

All selected extended identifiers are interpreted as J1939. TP reassembly does
not validate CTS windows, acknowledgements or timing and incomplete sequences
are reported. DM1 conversion-method 1 values are retained raw, not decoded.
Comparisons require matching capture modes, source assertions and channel names;
counts can differ due to capture duration or loss. Reports do not establish
authenticity, completeness, device health or vulnerabilities.

## Receive-only hardware interface

Hardware testing is deferred. The `observe` command requires an explicit
interface and channel, a PCAN bitrate when applicable, a new output directory,
`--acknowledge-hardware-risk`, and `--confirm-listen-only`. It requests PCAN
listen-only mode; SocketCAN listen-only and bitrate must be configured
externally. Independently verify controller silence before connecting: software
cannot prove that ACK/error bits are not emitted, and opening an adapter may
affect the bus. No hardware backend has been bench-qualified.

Capture is bounded by duration and received-frame count, including excluded
frames. Backend drop counts are unavailable. A `run.json` startup manifest is
written before opening the adapter; an absent final report means the run did not
complete. Interrupted or failed hardware captures do not retain partial frame
evidence. The manifest's startup status is not a completion indicator.

JSON and escaped HTML reports are created without overwriting existing output
directories. Storage failures may leave incomplete bundles.
