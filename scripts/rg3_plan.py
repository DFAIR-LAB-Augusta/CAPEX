from __future__ import annotations

import argparse
import json
import math
import shutil

from pathlib import Path

PROFILES = {'smoke': 60, 'pilot': 900, 'short': 3600, 'baseline': 28800, 'extended': 86400}


def validate(plan: dict, free_bytes: int) -> dict:
    if set(plan) != {'profiles', 'capture_bytes_per_second', 'storage_multiplier', 'reserve_mib'}:
        raise ValueError('Unexpected or missing plan fields.')
    profiles = plan['profiles']
    if not isinstance(profiles, list) or not profiles or any(p not in PROFILES for p in profiles):
        raise ValueError('Expected finite passive profile list.')
    rate = plan['capture_bytes_per_second']
    multiplier = plan['storage_multiplier']
    reserve = plan['reserve_mib']
    if type(rate) not in (int, float) or not math.isfinite(rate) or rate <= 0:
        raise ValueError('Expected positive measured capture rate.')
    if type(multiplier) not in (int, float) or not math.isfinite(multiplier) or multiplier < 1:
        raise ValueError('Storage multiplier must be at least one.')
    if type(reserve) is not int or reserve < 1:
        raise ValueError('Storage reserve must be a positive integer.')
    duration = sum(PROFILES[p] for p in profiles)
    required = math.ceil(duration * rate * multiplier) + reserve * 1024**2
    if free_bytes < required:
        raise ValueError(f'Estimated storage insufficient: need {required}, available {free_bytes}.')
    return {'sessions': len(profiles), 'capture_seconds': duration, 'estimated_required_bytes': required}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('plan', type=Path)
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    plan = json.loads(args.plan.read_text(encoding='utf-8'))
    print(json.dumps(validate(plan, shutil.disk_usage(args.root).free), sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
