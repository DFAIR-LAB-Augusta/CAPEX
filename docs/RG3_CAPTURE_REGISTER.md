# RG3 capture register

Snapshot: 2026-12-03. This is a historical research record, not an execution runbook. Local paths are relative to the private research root `~/research/RG3` on the capture host. No raw evidence, credentials, device addresses, or private logs belong in Git. The register records reported live acceptance results; it is not a substitute for the original evidence.

## Production recordings

| Intended condition | Session ID (under `sessions/`) | Nominal hours | Packets | Extracted flow rows | Technical status |
| --- | --- | ---: | ---: | ---: | --- |
| Benign baseline 01 | `20261130T151610Z-baseline-dVrIPbXJ` | 8 | 2387756 | 25206 | Passed |
| Benign baseline 02 | `20261201T113055Z-extended-bn1mHcnD` | 24 | 1216254 | 76460 | Passed |
| Stable control 01, segment 1 | `20261202T125835Z-baseline-fA67YjST` | 8 | 3350013 | 26047 | Passed |
| Stable control 01, segment 2 | `20261202T213835Z-short-lZiXJHG0` | 1 | 32201 | 3133 | Passed |
| Stable control 01, segment 3 | `20261202T223858Z-short-2tDN0783` | 1 | 28781 | 3061 | Passed |
| Stable control 01, segment 4 | `20261202T233918Z-short-PhAQtpKH` | 1 | 29217 | 3111 | Passed |
| Stable control 01, segment 5 | `20261203T003939Z-short-MUXy4VW8` | 1 | 28639 | 3057 | Passed |
| Known-train-01 (intended) | `20261203T024438Z-baseline-jPVfscch` | 8 | 271366 | 26533 | Passive quality passed; scientific acceptance pending |

Total for these eight recordings: 52 nominal capture hours, 7,344,227 packets, 166,608 flow rows (excluding CSV headers). All eight reported zero kernel drops and matching eligible TCP/UDP accounting; this does not prove lossless switch mirroring. The first seven recordings represent 44 hours provisionally assigned to benign and stable-control conditions. The last eight hours are quarantined for scientific review, not counted as accepted known-class training.

## Pilot and other recordings (excluded from production totals)

| Session | Description | Status |
| --- | --- | --- |
| `20261130T133050Z-smoke-PinvdThw` | 60-second infrastructure smoke | Passed |
| `20261130T143753Z-pilot-PWTL2PiN` | 15-minute pilot, 131323 packets | Passed |
| `20261203T015556Z-short-zxbfXTc8` | One-hour intended experimental recording | Completion and ground truth not established in available evidence |

## Evidence locations

Each session resides under `sessions/<session-id>/`, with original PCAPs in `raw/`, extracted CSVs in `flows/`, and capture statistics in `logs/`. Queue event records and per-step quality JSONs are in the corresponding `queue-*` directory. Recorded queue associations:

| Recording | Queue |
| --- | --- |
| Pilot | `queue-XomTe7bC` |
| Baseline 01 | `queue-oqqUeZ3o` |
| Baseline 02 | `queue-im45CMRD` |
| Stable control 01 | `queue-9MrgKiuh` |
| Unclassified one-hour recording | `queue-EQ4CV8LF` |
| Known-train-01 passive evidence | `queue-zkm9zu1V` |

Known-train-01 also has independent historical evidence at `active/20261203T024438Z-known-train-01/`. Preserve the original event log, recorded revision and configuration checksums, passive-session linkage, PCAPs, CSVs, JSONs, TXT records and recovered journal. All twelve external invocations returned nonzero; twelve individual PCAPs were retained. One evidence file was empty. The underlying subprocess failure cause is not established. Do not infer successful execution or a class label solely from file existence, endpoint membership, or service completion. See [failure evidence review](RG3_FAILURE_EVIDENCE.md).

## Provenance and limitations

The initial production recordings used revision `c4d801264a7bf3c8f78b9c4f097e7114190c8ed9`; known-train-01 recorded revision `c449e35e8bb8a345ed83ed47fc75a080a3a58693` and inventory revision `rg3-vlan30-r1`. The latter configuration hashes were checked against the local checkout. Preserve individual recorded hashes rather than relying on branch names. Timestamp reversals were observed and retained in quality reports. Stable control used an 8+1+1+1+1-hour structure instead of three four-hour sessions; extraction and verification introduce recording gaps. Scientific labels remain subject to independent evidence review.

## Remaining research objectives

The original 145-hour allocation is a planning target including a one-hour pilot, not a hard cap. The design calls for 13 known classes including benign and 8 held-out classes. Maintain independent session-level partitions and exclude held-out classes from initial training and calibration. Remaining objectives are known-class training and independent evaluation coverage, held-out evaluation coverage, controlled benign-change evaluation, and any additional baseline observations justified by scientific need. Do not count nominal recording hours as evidence of class coverage.

## Future register updates

For each new recording, record immutable session ID, queue ID, intended condition and partition, actual UTC boundaries, nominal duration, relative private evidence paths, software and inventory revisions, configuration and artifact hashes, packet and flow counts, kernel and interface counters where available, timestamp quality, technical acceptance, independent label evidence, scientific disposition and deviations. Missing evidence must be explicitly marked unknown. Keep the raw data private and immutable; review derived labels separately. Update this register only from actual completed evidence, not planned execution.
