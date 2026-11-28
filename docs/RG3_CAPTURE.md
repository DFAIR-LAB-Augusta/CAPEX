# RG3 passive capture deployment

Use an authorized lab mirror port and a dedicated capture NIC. Keep the existing
management NIC and its routes unchanged. Do not assume the USB adapter's name.

## Software preparation

From the CAPEX checkout:

```bash
uv sync --locked --group scripting
uv run --locked --group scripting pytest
bash scripts/rg3-capture.sh status
CAPTURE_IFACE=mirror-test bash scripts/rg3-capture.sh smoke --dry-run
```

Dry-run does not require real hardware and does not start tcpdump. The interface
placeholder above must never be used for actual collection.

## Hardware acceptance

After connecting the dedicated capture NIC, inspect `ip -br link`,
`ip -br addr`, `ip route`, and `tcpdump -D`. Configure the managed switch
mirror destination and verify traffic from authorized lab devices is visible.
Confirm the capture NIC has no management/default route and that remote SSH
still works. Do not start a formal dataset until these checks pass.

Set CAPTURE_IFACE to the actual dedicated NIC in the local shell environment.
Keep the research directory outside Git; the default is ~/research/RG3.
RG3_MIN_FREE_MIB defaults to 10240 and should be increased for long collections
based on measured pilot traffic rates and available storage.

The preflight must pass under the same account and privilege arrangement used
for capture. Do not grant broad permanent privileges to the Python interpreter.
Preflight is not proof of correct mirroring.

```bash
bash scripts/rg3-capture.sh preflight
bash scripts/rg3-capture.sh smoke
bash scripts/rg3-capture.sh pilot
```

Run only one capture at a time. Stop an interactive capture using Ctrl-C;
interrupted captures are not accepted as complete research sessions.
The wrapper prints the unique session directory. Set SESSION_DIR to that
directory before running these commands:

```bash
bash scripts/rg3-capture.sh verify "$SESSION_DIR"
bash scripts/rg3-capture.sh extract "$SESSION_DIR"
bash scripts/rg3-capture.sh verify "$SESSION_DIR"
```

After the independent accounting command is available, run `bash scripts/rg3-capture.sh account "$SESSION_DIR"`. It requires tshark and a completed extraction. Treat a mismatch as an acceptance failure; inspect protocol exclusions and encapsulations before proceeding.

Use the short (1h), baseline (8h), or extended (24h) profile only after pilot
acceptance. These are operational defaults, not scientific sample-size decisions.

## Acceptance checklist

- Capture interface and traffic visibility verified.
- Management SSH and routing remain intact.
- PCAP exists, capture completed, and kernel drop count is known and zero.
- PCAP checksum matches the metadata.
- CAPEX Git revision, dependency lockfile and effective configuration retained.
- Extraction completes using the recorded dependency pin.
- CSV checksum verified.
- Independently compare decoded eligible IPv4 TCP/UDP packet counts to the
  sum of forward and backward packet counts in the extracted flows. Account
  for ICMP-quoted transport headers and unsupported protocols separately.
- Record packet exclusions, timestamps, observed traffic rates and disk use.

Zero kernel drops do not prove that the switch mirror delivered all traffic.
The wrapper's verify command checks integrity, not independent packet
conservation or the scientific completeness of a capture. Failed extraction
directories are retained for inspection rather than overwritten.

Keep all PCAPs, logs and flow data private. Do not commit them to Git.
