# Detached passive RG3 collection

On a host with an accepted capture setup, run passive profiles as the authorized operator through a systemd user service. Enable lingering only with administrator approval (`sudo loginctl enable-linger "$USER"`). Log in again after changing capture group membership; an already-running user manager may retain old groups. Verify the service environment can run preflight before starting collection.

Example for the installed RG3 launcher:

```sh
systemd-run --user --unit=rg3-baseline --property=Type=exec --property=UMask=0077 --property=TimeoutStopSec=60s "$HOME/.local/bin/rg3-capture" baseline
```

Inspect with `systemctl --user status rg3-baseline` and `journalctl --user -u rg3-baseline`. Stop with `systemctl --user stop rg3-baseline`; an interrupted capture is not a completed session. Do not enable automatic restart: a failed capture requires investigation. The transient unit survives SSH disconnect with lingering enabled but does not resume after reboot. Use a clean pinned checkout and do not update it during capture. Keep journals and session data private. Establish storage headroom before collection; preflight is not a runtime quota.

Only passive collection is covered by this runbook.
