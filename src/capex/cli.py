from __future__ import annotations

import argparse

from pathlib import Path

from capex.config import load_attacks, load_devices
from capex.logging_utils import configure_logging
from capex.models import CaptureConfig
from capex.paths import ensure_capture_directories
from capex.preflight import validate_passive_preflight
from capex.runner import CommandRunner
from capex.services.capture_session import CaptureSession
from capex.validation import (
    validate_attacks,
    validate_capture_config,
    validate_config_paths,
    validate_devices,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='capex',
        description='Config-driven network capture orchestrator',
    )
    parser.add_argument(
        '--devices',
        type=Path,
        default=Path('configs/devices.yaml'),
        help='Path to devices YAML file',
    )
    parser.add_argument(
        '--attacks',
        type=Path,
        default=Path('configs/attacks.yaml'),
        help='Path to attacks YAML file',
    )
    parser.add_argument('--preflight', action='store_true', help='Check passive capture prerequisites and exit')
    parser.add_argument('--min-free-mib', type=int, default=1024, help='Minimum available disk space in MiB')
    parser.add_argument('--interface', help='Explicit tcpdump capture interface')
    parser.add_argument('--capture-only', action='store_true', help='Collect passive traffic without executing attacks')
    parser.add_argument(
        '--continue-on-attack-failure',
        action='store_true',
        help='Record a failed attack invocation and continue with the remaining schedule instead of stopping',
    )
    parser.add_argument(
        '--min-attack-gap-seconds',
        type=float,
        default=0.0,
        help='Minimum quiet time between the end of one attack invocation and the start of the next',
    )
    parser.add_argument(
        '--duration-seconds',
        type=int,
        default=8 * 60 * 60,
    )
    parser.add_argument(
        '--safe-period-seconds',
        type=int,
        default=15 * 60,
    )
    parser.add_argument(
        '--output-dir',
        type=Path,
        default=Path('data/raw'),
    )
    parser.add_argument(
        '--log-dir',
        type=Path,
        default=Path('data/logs'),
    )
    parser.add_argument(
        '--device',
        action='append',
        default=[],
        help='Only run named device(s)',
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Validate config and print plan without running commands',
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    configure_logging(verbose=args.verbose)
    if args.min_free_mib < 1:
        parser.error('--min-free-mib must be positive')
    if args.preflight and (not args.capture_only or args.dry_run):
        parser.error('--preflight requires --capture-only and cannot be combined with --dry-run')

    if not args.capture_only:
        validate_config_paths(devices_path=args.devices, attacks_path=args.attacks)
    elif args.device:
        parser.error('--device cannot be used with --capture-only')

    config = CaptureConfig(
        interface=args.interface,
        capture_only=args.capture_only,
        continue_on_attack_failure=args.continue_on_attack_failure,
        min_attack_gap_seconds=args.min_attack_gap_seconds,
        duration_seconds=args.duration_seconds,
        safe_period_seconds=args.safe_period_seconds,
        output_dir=args.output_dir,
        log_dir=args.log_dir,
    )

    validate_capture_config(config)

    if config.capture_only:
        if args.dry_run:
            print(f'capture_only=true interface={config.interface} duration_seconds={config.duration_seconds}')
            return 0
        validate_passive_preflight(config, args.min_free_mib * 1024 * 1024)
        if args.preflight:
            print('PASS: passive capture preflight')
            return 0
        ensure_capture_directories(config)
        CaptureSession(runner=CommandRunner(), config=config).run_passive(
            min_free_bytes=args.min_free_mib * 1024 * 1024,
        )
        return 0

    devices = load_devices(args.devices).devices
    attacks = load_attacks(args.attacks).attacks

    validate_devices(devices)
    validate_attacks(attacks)

    ensure_capture_directories(config)

    if args.device:
        allowed = set(args.device)
        devices = [device for device in devices if device.name in allowed]

    if args.dry_run:
        print(f'capture_interface={config.interface or "tcpdump-default"}')
        for device in devices:
            print(f'device={device.name} ip={device.ip}')
        for attack in attacks:
            print(f'attack={attack.name} repeats={attack.repeats}')
        return 0

    runner = CommandRunner()
    session = CaptureSession(runner=runner, config=config)

    for device in devices:
        if not device.enabled:
            continue
        session.run(device=device, attacks=attacks)

    return 0
