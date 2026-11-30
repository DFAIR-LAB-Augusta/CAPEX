# RG3 passive session chains

Run `bash scripts/rg3-chain.sh smoke pilot` from a clean checkout after configuring and exporting `CAPTURE_IFACE`, `RG3_ROOT` and `RG3_MIN_FREE_MIB`. Only the five passive profiles are accepted. Each session is verified, extracted, verified again and independently accounted before the next begins. A failure stops the chain; inspect the private chain log and session before manually resuming. Do not run standalone capture commands concurrently. There are gaps between sessions while verification and extraction run.

For unattended operation use a user systemd service (with lingering enabled by the administrator if needed), or a persistent terminal multiplexer. Run as the authorized unprivileged capture operator, never as root. Keep the checkout fixed and clean throughout collection. The existing preflight checks free space at session start; this is not a runtime disk limit. Do not run extended queues without independently establishing adequate storage headroom and a stopping procedure.

This command only collects passive traffic; it does not invoke active experiment execution or assign attack labels. Keep all capture logs and artifacts private.
