# Unified passive launcher

Source the private capture environment before running `python scripts/rg3_launch.py PLAN ROOT`. The launcher validates the finite passive plan and available storage, runs host acceptance, then invokes the fail-stop queue. A failed prerequisite prevents capture. A failed queue propagates its exit status.

For detached operation, use an authorized operator's systemd user service with the capture environment loaded by a private wrapper. Use the same clean pinned checkout and a private absolute plan path. Enable lingering only with administrator approval. Review the queue journal after completion; never automatically restart a failed queue. A passing estimate does not guarantee sufficient storage. Live acceptance and explicit review of the passive plan are required before extended collection.
