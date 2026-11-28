from __future__ import annotations

import re
import subprocess
import time

from dataclasses import dataclass
from typing import TYPE_CHECKING

from capex.exceptions import CaptureError

if TYPE_CHECKING:
    from pathlib import Path

    from capex.runner import CommandRunner

START_CHECK_DELAY_SECONDS = 0.3
STOP_TIMEOUT_SECONDS = 15
KILL_TIMEOUT_SECONDS = 5


@dataclass(slots=True)
class TcpdumpCapture:
    runner: CommandRunner
    binary: str = 'tcpdump'
    process: subprocess.Popen[str] | None = None
    start_check_delay_seconds: float = START_CHECK_DELAY_SECONDS
    interface: str | None = None
    statistics: dict[str, int | None] | None = None

    def start(self, output_path: Path) -> None:
        if self.process is not None:
            raise CaptureError('tcpdump capture already running')

        args = [self.binary]
        if self.interface is not None:
            args.extend(['-i', self.interface])
        args.extend(['-w', str(output_path)])
        process = self.runner.popen(args)

        if self.start_check_delay_seconds > 0:
            time.sleep(self.start_check_delay_seconds)

        if process.poll() is not None:
            _, stderr = process.communicate()
            msg = (
                f'{self.binary} exited immediately with code {process.returncode} '
                f'while starting capture to {output_path}: {stderr.strip()}'
            )
            raise CaptureError(msg)

        self.statistics = None
        self.process = process

    def stop(self) -> None:
        if self.process is None:
            return

        process = self.process
        self.process = None

        already_exited = process.poll() is not None
        if not already_exited:
            process.terminate()
        forced = False
        try:
            _, stderr = process.communicate(timeout=STOP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            forced = True
            process.kill()
            _, stderr = process.communicate(timeout=KILL_TIMEOUT_SECONDS)

        self.statistics = parse_capture_statistics(stderr)
        self.statistics['returncode'] = process.returncode
        if forced or already_exited or process.returncode not in (0, -15):
            raise CaptureError(f'tcpdump did not complete normally: {stderr.strip()}')


def parse_capture_statistics(stderr: str) -> dict[str, int | None]:
    """Parse tcpdump's final counters; absent counters are unknown, not zero."""
    patterns = {
        'captured': r'(\d+) packets? captured',
        'received_by_filter': r'(\d+) packets? received by filter',
        'dropped_by_kernel': r'(\d+) packets? dropped by kernel',
    }
    counts: dict[str, int | None] = {}
    for key, pattern in patterns.items():
        match = re.search(pattern, stderr)
        counts[key] = int(match.group(1)) if match else None
    return counts
