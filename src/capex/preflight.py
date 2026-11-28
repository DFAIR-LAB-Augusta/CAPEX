from __future__ import annotations

import shutil
import socket
import subprocess

from typing import TYPE_CHECKING

from capex.exceptions import ValidationError

if TYPE_CHECKING:
    from capex.models import CaptureConfig


def validate_passive_preflight(config: CaptureConfig, min_free_bytes: int) -> None:
    """Check the requested interface, output space and capture access without recording traffic."""
    if config.interface is None:
        raise ValidationError('An explicit capture interface is required.')
    try:
        socket.if_nametoindex(config.interface)
    except OSError as exc:
        raise ValidationError(f'Capture interface not found: {config.interface}') from exc
    if shutil.which(config.tcpdump_binary) is None:
        raise ValidationError('tcpdump is not installed or not on PATH.')
    for path in (config.output_dir, config.log_dir):
        path.mkdir(parents=True, exist_ok=True)
        if shutil.disk_usage(path).free < min_free_bytes:
            raise ValidationError(f'Insufficient free space in {path}')
        try:
            import tempfile

            with tempfile.TemporaryFile(dir=path):
                pass
        except OSError as exc:
            raise ValidationError(f'Output directory is not writable: {path}') from exc
    result = subprocess.run(
        [config.tcpdump_binary, '-i', config.interface, '-L'],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if result.returncode:
        raise ValidationError(f'Cannot open capture interface: {result.stderr.strip()}')
