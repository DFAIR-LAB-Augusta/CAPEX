from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess

from pathlib import Path

from rg3_plan import validate


def launch(plan_path: Path, root: Path) -> int:
    plan = json.loads(plan_path.read_text(encoding='utf-8'))
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    report = validate(plan, shutil.disk_usage(root).free)
    print(json.dumps(report, sort_keys=True), flush=True)
    env = {
        **os.environ,
        'RG3_ROOT': str(root),
        'RG3_MIN_FREE_MIB': str(plan['reserve_mib']),
    }
    scripts = Path(__file__).resolve().parent
    subprocess.run(['bash', str(scripts / 'rg3_acceptance.sh')], env=env, check=True)
    return subprocess.run(
        ['bash', str(scripts / 'rg3-chain.sh'), *plan['profiles']],
        env=env,
        check=False,
    ).returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('plan', type=Path)
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    return launch(args.plan, args.root)


if __name__ == '__main__':
    raise SystemExit(main())
