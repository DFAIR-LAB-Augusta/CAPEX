from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
import tempfile

from pathlib import Path


def digest(path: Path) -> str:
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def verify_capture(session: Path) -> Path:
    (metadata_path,) = (session / 'logs').glob('*_metadata.json')
    metadata = json.loads(metadata_path.read_text(encoding='utf-8'))
    (pcap,) = (session / 'raw').glob('*.pcap')
    if metadata['mode'] != 'passive' or metadata['status'] != 'complete':
        raise ValueError('Capture did not complete successfully.')
    if digest(pcap) != metadata['pcap_sha256']:
        raise ValueError('PCAP checksum mismatch.')
    stats = metadata['capture_statistics'] or {}
    if stats.get('dropped_by_kernel') != 0 or not stats.get('captured'):
        raise ValueError('Capture has drops, unknown counters, or no captured packets.')
    result = subprocess.run(
        ['capinfos', '-T', '-c', '-M', str(pcap)],
        capture_output=True,
        text=True,
        check=True,
    )
    rows = list(csv.reader(result.stdout.splitlines(), delimiter='\t'))
    if len(rows) != 2 or int(rows[1][-1]) != stats['captured']:
        raise ValueError('PCAP packet count does not match capture statistics.')
    return pcap


def packet_accounting(pcap: Path, csv_path: Path) -> dict[str, dict[str, int]]:
    """Compare decoded IPv4 TCP/UDP packets to the extracted flow totals."""
    expected = {}
    observed = {'6': 0, '17': 0}
    for protocol, transport in (('6', 'tcp'), ('17', 'udp')):
        with tempfile.TemporaryFile(mode='w+t', encoding='utf-8') as output:
            subprocess.run(
                [
                    'tshark',
                    '-n',
                    '-r',
                    str(pcap),
                    '-Y',
                    f'ip.proto == {protocol} && {transport} && !icmp && !icmpv6',
                    '-T',
                    'fields',
                    '-e',
                    'frame.number',
                ],
                stdout=output,
                check=True,
            )
            output.seek(0)
            expected[protocol] = sum(1 for _ in output)
    with csv_path.open(newline='', encoding='utf-8') as handle:
        for row in csv.DictReader(handle):
            protocol = str(int(row['protocol']))
            forward = int(row['tot_fwd_pkts'])
            backward = int(row['tot_bwd_pkts'])
            if forward < 0 or backward < 0:
                raise ValueError('Negative flow packet count.')
            observed[protocol] += forward + backward
    if expected != observed:
        raise ValueError(f'Packet conservation mismatch: tshark={expected}, flows={observed}')
    return {'tshark': expected, 'flows': observed}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['extract', 'verify', 'account'])
    parser.add_argument('session', type=Path)
    args = parser.parse_args()
    pcap = verify_capture(args.session)
    flows = args.session / 'flows'
    csv_path = flows / f'{pcap.stem}.csv'
    manifest = flows / 'sha256.json'
    if args.command == 'extract':
        flows.mkdir(exist_ok=False)
        subprocess.run(
            [sys.executable, '-m', 'cicflowmeter.sniffer', '-f', str(pcap), '-c', str(csv_path)],
            check=True,
        )
        with manifest.open('x', encoding='utf-8') as handle:
            json.dump({'pcap': digest(pcap), 'csv': digest(csv_path)}, handle, indent=2)
            handle.write('\n')
    elif manifest.exists():
        expected = json.loads(manifest.read_text(encoding='utf-8'))
        if expected != {'pcap': digest(pcap), 'csv': digest(csv_path)}:
            raise ValueError('Extraction checksum mismatch.')
    if args.command == 'account':
        if not manifest.is_file():
            raise ValueError('Complete extraction before packet accounting.')
        print(json.dumps(packet_accounting(pcap, csv_path), sort_keys=True))
    print(f'PASS: {args.command} {pcap}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
