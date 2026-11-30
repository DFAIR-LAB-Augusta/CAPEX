from __future__ import annotations

import csv
import hashlib
import json
import logging
import platform
import shutil
import time

from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, distribution
from typing import TYPE_CHECKING

from capex.attacks.registry import AttackRegistry
from capex.capture import TcpdumpCapture
from capex.paths import build_ground_truth_path, build_log_path, build_pcap_path, new_session_id
from capex.scheduler import build_schedule

if TYPE_CHECKING:
    from pathlib import Path

    from capex.models import AttackConfig, CaptureConfig, DeviceConfig
    from capex.runner import CommandRunner

LOGGER = logging.getLogger(__name__)

GROUND_TRUTH_HEADER = ('session_id', 'device', 'target_ip', 'label', 'attempt', 'start_unix', 'end_unix')


class CaptureSession:
    def __init__(
        self,
        *,
        runner: CommandRunner,
        config: CaptureConfig,
    ) -> None:
        self._runner = runner
        self._config = config
        self._registry = AttackRegistry(runner=runner)

    def run(
        self,
        *,
        device: DeviceConfig,
        attacks: list[AttackConfig],
    ) -> None:
        session_id = new_session_id()
        LOGGER.info('Starting capture session %s for device %s', session_id, device.name)
        pcap_path = build_pcap_path(config=self._config, device=device, session_id=session_id)
        log_path = build_log_path(config=self._config, device=device, session_id=session_id)

        ground_truth_path = build_ground_truth_path(config=self._config, device=device, session_id=session_id)

        capture = TcpdumpCapture(
            runner=self._runner,
            binary=self._config.tcpdump_binary,
            interface=self._config.interface,
        )

        capture.start(pcap_path)
        started_at = time.time()

        try:
            self._run_attacks(
                device=device,
                attacks=attacks,
                log_path=log_path,
                ground_truth_path=ground_truth_path,
                session_id=session_id,
            )
            remaining = (started_at + self._config.duration_seconds) - time.time()
            if remaining > 0:
                time.sleep(remaining)
        finally:
            try:
                capture.stop()
            finally:
                if capture.statistics is not None:
                    stats_path = self._config.log_dir / f'{session_id}_capture_stats.json'
                    with stats_path.open('x', encoding='utf-8') as handle:
                        json.dump(capture.statistics, handle, indent=2)
                        handle.write('\n')

    def run_passive(self, *, min_free_bytes: int = 0) -> None:
        """Collect one interface-wide capture without loading or executing attacks."""
        if not self._config.capture_only or self._config.interface is None:
            raise ValueError('Passive capture requires capture-only mode and an explicit interface.')
        session_id = new_session_id()
        pcap_path = self._config.output_dir / f'baseline_{session_id}_flow.pcap'
        capture = TcpdumpCapture(
            runner=self._runner,
            binary=self._config.tcpdump_binary,
            interface=self._config.interface,
        )
        started_at = datetime.now(UTC)
        status = 'failed'
        try:
            capture.start(pcap_path)
            try:
                remaining = self._config.duration_seconds
                while remaining > 0:
                    if capture.process is None or capture.process.poll() is not None:
                        raise RuntimeError('Passive capture process exited unexpectedly.')
                    for path in (self._config.output_dir, self._config.log_dir):
                        if shutil.disk_usage(path).free < min_free_bytes:
                            raise RuntimeError(f'Capture storage reserve breached: {path}')
                    interval = min(remaining, 5)
                    before = time.monotonic()
                    time.sleep(interval)
                    remaining -= max(interval, time.monotonic() - before)
                for path in (self._config.output_dir, self._config.log_dir):
                    if shutil.disk_usage(path).free < min_free_bytes:
                        raise RuntimeError(f'Capture storage reserve breached: {path}')
            finally:
                capture.stop()
            status = 'complete'
        finally:
            ended_at = datetime.now(UTC)
            if capture.statistics is not None:
                stats_path = self._config.log_dir / f'{session_id}_capture_stats.json'
                with stats_path.open('x', encoding='utf-8') as handle:
                    json.dump(capture.statistics, handle, indent=2)
                    handle.write('\n')
            metadata = {
                'session_id': session_id,
                'mode': 'passive',
                'status': status,
                'started_at_utc': started_at.isoformat(),
                'ended_at_utc': ended_at.isoformat(),
                'host': platform.node(),
                'config': self._config.model_dump(mode='json'),
                'software': {name: _package_provenance(name) for name in ('capex', 'cicflowmeter')},
                'pcap': str(pcap_path),
                'pcap_sha256': _file_sha256(pcap_path),
                'capture_statistics': capture.statistics,
            }
            metadata_path = self._config.log_dir / f'{session_id}_metadata.json'
            with metadata_path.open('x', encoding='utf-8') as handle:
                json.dump(metadata, handle, indent=2)
                handle.write('\n')

    def _run_attacks(
        self,
        *,
        device: DeviceConfig,
        attacks: list[AttackConfig],
        log_path: Path,
        ground_truth_path: Path,
        session_id: str,
    ) -> None:
        safe_period = self._config.safe_period_seconds
        allowed = self._config.duration_seconds - 2 * safe_period

        enabled_attacks = [attack for attack in attacks if attack.enabled]
        if not enabled_attacks:
            LOGGER.warning('No enabled attacks for device %s', device.name)
            return

        schedule = build_schedule(
            repeats_per_attack=[attack.repeats for attack in enabled_attacks],
            allowed_duration_seconds=allowed,
            start_offset_seconds=safe_period,
        )

        started_at = time.time()

        with (
            log_path.open('x', encoding='utf-8') as handle,
            ground_truth_path.open('x', encoding='utf-8', newline='') as csv_handle,
        ):
            writer = csv.writer(csv_handle)
            writer.writerow(GROUND_TRUTH_HEADER)
            csv_handle.flush()

            for item in schedule:
                attack = enabled_attacks[item.attack_index]

                target_time = started_at + item.offset_seconds
                sleep_for = target_time - time.time()
                if sleep_for > 0:
                    time.sleep(sleep_for)

                executor = self._registry.resolve(attack)
                start = time.time()
                try:
                    detail = executor.execute(device=device)
                finally:
                    end = time.time()
                    writer.writerow(
                        [session_id, device.name, device.ip, attack.label, item.repeat_index + 1, start, end],
                    )
                    csv_handle.flush()

                line = (
                    'Attack: '
                    f'{attack.label}, '
                    f'Attempt: {item.repeat_index + 1}, '
                    f'Unix Time: {start}, '
                    f'Time Since Start: {start - started_at}, '
                    f'End Unix Time: {end}, '
                    f'Target IP: {device.ip}, '
                    f'Session: {session_id}'
                )
                if detail:
                    line += f', {detail}'
                handle.write(line + '\n')
                handle.flush()


def _package_provenance(name: str) -> dict:
    try:
        package = distribution(name)
    except PackageNotFoundError:
        return {'version': None, 'direct_url': None}
    direct_url = package.read_text('direct_url.json')
    return {'version': package.version, 'direct_url': json.loads(direct_url) if direct_url else None}


def _file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()
