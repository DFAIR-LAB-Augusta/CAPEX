# Detached passive acceptance

Source the operator's private capture environment and run `bash scripts/rg3_acceptance.sh` on the collection host. This checks dependencies, carrier, address and route isolation, storage visibility and CAPEX preflight. It does not change networking or permissions.

After prerequisites pass, run a finite smoke and pilot chain under the authorized operator's user service. Check the service environment has the updated capture group and the configured interface. Review queue events, kernel drops, before/after interface statistics, checksums, packet accounting and observed device coverage. Do not promote incomplete sessions. Measure actual storage and extraction overhead before approving longer collection. An SSH disconnect test is required for detached acceptance; do not assume a user manager survives logout without lingering. Do not automatically restart failed queues. No active experiment execution is included.
