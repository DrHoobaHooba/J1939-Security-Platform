# J1939 Security Platform

SAE J1939 security-testing development project for Classical CAN. The
simulation and offline analysis workflows are usable; the platform is **not
complete**, safety-certified, or J1939-conformance certified.

## Safety and implementation status

Use only with authorization on an isolated bench. The project currently has:

* 29-bit identifier and address-claim NAME decoding.
* Deterministic simulated request, transport, address-claim and DM1 cases,
  including bit mutations and bounded stateful BAM/RTS scenarios.
* Seeded payload mutations for operator-provided PGNs and payload templates.
* Simplified address arbitration, CTS-controlled synthetic responses and a
  configurable stream-health observer.
* A CTS-window-aware directed sender state machine, exercised with an in-memory
  target only; it is not connected to the hardware executor.
* Complete offline case previews and plan-regeneration checks.
* Strict candump, PCAN TRC and Vector ASC subset import, inventory, TP
  reassembly and DM1 decoding.
* Descriptive capture comparison and JSON/HTML reporting.
* An **unqualified** PCAN/SocketCAN receive-only adapter, tested only with mocks.
* An **unqualified**, tightly constrained active executor for reviewed directed
  three-byte requests only, tested only with mocks.

Active transport, broadcast, malformed-length, address-claim and payload fuzzing
are **not implemented for hardware**. The executor does not have an independent
continuous watchdog; the separately tested watchdog is not integrated.
Do not treat this implementation as a full device assessment.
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
.\.venv\Scripts\j1939-sec.exe payload-sim --payload-pgn 0xef00 `
    --payload-hex 010203 --seed 42 --count 32
.\.venv\Scripts\j1939-sec.exe transport-sim --payload-hex 414243444546474849 --window 1
.\.venv\Scripts\j1939-sec.exe sender-sim --case-id tp.rts_complete
.\.venv\Scripts\j1939-sec.exe payload-plan --payload-pgn 0xef00 `
    --payload-hex 010203 --seed 42 --count 32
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
`--max-cases` selects a prefix and reports omissions. Address competition is
simplified and recovery is not modeled; DM1 does not change model state. The
seeded payload simulator is separately bounded to 256 cases and does not model
proprietary application behavior. Observations are not vulnerability verdicts.

## Offline captures

```powershell
.\.venv\Scripts\j1939-sec.exe analyze --input .\capture.log `
    --channel can0 --source-mode hardware --output .\reports\capture-1
.\.venv\Scripts\j1939-sec.exe analyze --input .\capture.trc `
    --format trc --channel 1 --output .\reports\capture-trc
.\.venv\Scripts\j1939-sec.exe analyze --input .\capture.asc `
    --format asc --channel 1 --output .\reports\capture-asc
.\.venv\Scripts\j1939-sec.exe compare `
    --baseline .\reports\capture-1\report.json `
    --candidate .\reports\capture-2\report.json
```

The candump importer accepts only ASCII text records of the form
`(1700000000.123456) can0 18FECA80#000000000000FFFF`. Limits are 16 MiB,
100,000 lines and 1,024 characters per line. All lines are validated, including
excluded channels. A multi-channel capture requires `--channel`. Standard-ID
frames are counted and excluded; unsupported formats, RTR, CAN FD and malformed
records fail rather than disappearing silently. PCAN import accepts only TRC
2.0/2.1 text with explicit `FILEVERSION`, `STARTTIME` and either
`N,O,T,I,d,l,D` or `N,O,T,B,I,d,l,D` columns, and Classical CAN `DT` rows.
The start-time header is preserved but not converted to wall time. ASC accepts
only hexadecimal Classical CAN data rows with explicit absolute or relative
timestamps; trigger blocks, RTR, CAN FD and other variants fail explicitly.
Relative deltas accumulate across channels. Source mode is an operator assertion,
not verified provenance.

All selected extended identifiers are interpreted as J1939. TP reassembly
correlates sequential CTS windows and end acknowledgements but does not support
retransmission or validate timing; incomplete sequences are reported. DM1
conversion-method 1 values are retained raw, not decoded.
Rx and Tx frames are not separated in inventory or reassembly.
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
complete. Received messages are flushed to `evidence.jsonl`, including
excluded frame types; a failed or interrupted run may retain partial evidence.
Storage or abrupt termination can still prevent or truncate evidence. The
manifest's startup status is not a completion indicator.

## Guarded active requests: not hardware-validated

`execute-requests --help` describes the unqualified active interface. It
regenerates a saved plan, requires the independently reviewed plan hash, an
explicit source, target, case IDs and PGN allowlist, and separate
authorization/isolation/unqualified-hardware/unused-tester-address attestations. SocketCAN also
requires external active-mode confirmation. The attestations do not verify
physical isolation or authorization.

Only 1-8 selected, directed, three-byte Request PGN cases are eligible. The
requested PGN in every selected case and in the baseline must be allowlisted.
There is a minimum 500 ms interval between send calls, a maximum 60-second
scheduling deadline and a 10,000-frame receive budget. The executor observes before sending,
requires a target baseline-PGN frame after the initial and each post-case probe,
and aborts on timeout, a CAN error frame or a backend state other than active.
The backend state may not reflect physical bus-off or all controller faults.
The response is a liveness
observation, not proof it was caused by the probe or that the device is healthy.
There are no automatic retries or recovery actions. These safeguards cannot
guarantee physical safety, and backend calls may exceed their timeouts.
No address claim is sent. The run aborts if the selected tester source address
is observed on the bus, but a silent device may already use that address.

The validated plan is copied into the run directory before opening the adapter.
Every transmit intent is flushed before the send call. A send failure may still
have transmitted; a returned send does not prove wire delivery. Startup
manifests, partial JSONL evidence and final reports are distinct. An absent
final report is not success. Do not use the active interface until independent
review and a separately planned isolated-bench qualification.

`validate-evidence --artifact-dir <run-directory>` checks a completed passive or
active report's evidence hash and record consistency. For active runs it also
checks the copied plan and transmitted-intent prefix. Validation does not prove
authenticity, physical transmission, isolation or device behavior. Runs without
a final report are incomplete and cannot be validated by this command.

JSON and escaped HTML reports are created without overwriting existing output
directories. Storage failures may leave incomplete bundles.
