# RG3 failure evidence review

A completed packet capture and a successful external experimental invocation are separate outcomes. A nonzero exit status does not establish whether relevant traffic was observed. Never promote a failed or ambiguous observation automatically into a labeled dataset.

## Preserve existing evidence

Retain the original PCAPs, extracted CSVs, capture statistics, event records, command evidence, and any existing stdout/stderr or service journal records in private storage outside Git. Record the software revision and configuration hashes. Do not overwrite original artifacts during review. A missing or empty diagnostic file is a limitation, not proof that the external command succeeded or failed for a particular reason.

## Retrospective acceptance

For each completed recording, independently record:

- Capture completion, integrity and packet accounting results.
- External invocation outcome and recorded exit status, or unknown if missing.
- Whether diagnostic evidence exists, is empty, or was not retained.
- Whether independently supported labels can be assigned to observed traffic.
- Reviewer disposition: accepted, partial, or quarantined.

A session with nonzero external invocation outcomes remains pending scientific review even if passive capture quality passes. Preserve usable observations only when independent evidence supports their labels. Do not infer attack labels from endpoint membership alone, or assign uncertain observations to benign. Keep all derived records linked to immutable original evidence and preserve session-level partition boundaries.

## Scope

This review does not change experimental execution, retry policy, privileges, commands, targets, or fail-closed behavior. Do not rerun an experiment merely to reconstruct missing historical diagnostics. Use synthetic records for validation of the review process.
