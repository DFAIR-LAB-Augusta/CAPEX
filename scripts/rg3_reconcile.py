"""Offline reconciliation of RG3 active-experiment evidence against a passive mirror capture.

Reads, never modifies: the active evidence directory (GT, OUTCOME, stdout/stderr records),
the passive session PCAP and its extracted flow CSV. Writes a new review directory containing:

  attempts.csv           one row per attack attempt with mirror-PCAP evidence and a disposition
  device_services.csv    per device: whether it answered TCP handshakes on the HTTP port
  flow_labels.csv        proposed label for every extracted flow row (row index into the flow CSV)
  summary.json           counts, input hashes, timestamp alignment and warnings

Dispositions are proposals for scientific review, not accepted labels.
"""

from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import json
import subprocess
import sys

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

# Attacks whose traffic is only meaningful if the target serves HTTP on the attacked port.
HTTP_DEPENDENT = {
    'HTTP_Flood',
    'Slowloris',
    'Hydra_HTTP_Default_Creds',
    'C2_Beacon',
    'Exfil_Sim',
    'Banner_Grab_HTTP',
    'HTTP_Fuzz',
    'HULK_HTTP_Flood',
}
TELNET_DEPENDENT = {'Hydra_Telnet_Mirai_Creds'}
TELNET_PORT = '23'
SPOOFED_SOURCE = {'SSDP_Reflection', 'MDNS_Reflection'}
ARP_LABELS = {'ARP_Spoof_Gateway_MITM', 'ARP_Spoof_Bidirectional_MITM'}

PRE_PAD = 1.0
DURATION_SCALE = {'seconds': 1.0, 'microseconds': 1e-6}
POST_PAD = 5.0

TSHARK_FIELDS = (
    'frame.time_epoch',
    'ip.src',
    'ip.dst',
    'tcp.srcport',
    'tcp.flags.syn',
    'tcp.flags.ack',
    'arp.opcode',
    'arp.src.hw_mac',
    'arp.src.proto_ipv4',
    'arp.dst.proto_ipv4',
)


@dataclass
class Attempt:
    session_id: str
    device: str
    target_ip: str
    label: str
    attempt: int
    start: float
    end: float
    status: str = 'unknown'
    returncode: str = ''
    error: str = ''
    to_target: int = 0
    from_target: int = 0
    decoy_to_target: int = 0
    http_synack: int = 0
    telnet_synack: int = 0
    arp_spoofed: int = 0
    disposition: str = ''
    flows: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f'{self.session_id}:{self.label}:{self.attempt}'


def sha256(path: Path) -> str:
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def load_attempts(logs: Path) -> list[Attempt]:
    attempts: dict[tuple[str, str, int], Attempt] = {}
    for gt in sorted(logs.glob('*_GT.csv')):
        with gt.open(newline='', encoding='utf-8') as handle:
            for row in csv.DictReader(handle):
                item = Attempt(
                    session_id=row['session_id'],
                    device=row['device'],
                    target_ip=row['target_ip'],
                    label=row['label'],
                    attempt=int(row['attempt']),
                    start=float(row['start_unix']),
                    end=float(row['end_unix']),
                )
                attempts[(item.session_id, item.label, item.attempt)] = item
    for outcome in sorted(logs.glob('*_OUTCOME.csv')):
        with outcome.open(newline='', encoding='utf-8') as handle:
            for row in csv.DictReader(handle):
                item = attempts.get((row['session_id'], row['label'], int(row['attempt'])))
                if item is None:
                    continue
                item.status = row['status']
                item.returncode = row['returncode']
                item.error = row['error']
    return sorted(attempts.values(), key=lambda a: a.start)


class WindowIndex:
    """Attempt windows per target IP, searchable by time."""

    def __init__(self, attempts: list[Attempt]) -> None:
        self._by_ip: dict[str, list[Attempt]] = defaultdict(list)
        for item in attempts:
            self._by_ip[item.target_ip].append(item)
        self._starts: dict[str, list[float]] = {}
        for ip, items in self._by_ip.items():
            items.sort(key=lambda a: a.start)
            self._starts[ip] = [a.start - PRE_PAD for a in items]

    def targets(self) -> set[str]:
        return set(self._by_ip)

    def at(self, ip: str, when: float) -> Attempt | None:
        """Attempt responsible for a packet or flow starting at `when`.

        An attempt whose own [start, end] contains the time wins. Otherwise the padding
        decides: a time shortly before an attempt starts or shortly after one ends is
        attributed to it, unless both neighbours claim it (then None, see `is_between`).
        """
        hits = self.candidates(ip, when)
        return hits[0] if len(hits) == 1 else None

    def candidates(self, ip: str, when: float) -> list[Attempt]:
        items = self._by_ip.get(ip)
        if not items:
            return []
        index = bisect.bisect_right(self._starts[ip], when) - 1
        nearby = items[max(index - 1, 0) : index + 2]
        strict = [a for a in nearby if a.start <= when <= a.end]
        if strict:
            return [max(strict, key=lambda a: a.start)]
        return [a for a in nearby if a.start - PRE_PAD <= when <= a.end + POST_PAD]

    def overlapping(self, ip: str, start: float, end: float) -> list[Attempt]:
        items = self._by_ip.get(ip, [])
        return [a for a in items if a.start - PRE_PAD <= end and start <= a.end + POST_PAD]


def attribute_packet(
    fields: list[str],
    *,
    index: WindowIndex,
    attacker: str,
    decoy: str,
    gateway_ip: str,
    gateway_mac: str,
    http_port: str,
    stats: Counter,
) -> None:
    when = float(fields[0])
    src, dst, sport, syn, ack, opcode, arp_mac, arp_src, arp_dst = fields[1:10]
    targets = index.targets()
    if opcode:
        if opcode == '2' and arp_src == gateway_ip and arp_dst in targets and arp_mac.lower() != gateway_mac:
            hit = index.at(arp_dst, when)
            if hit is not None:
                hit.arp_spoofed += 1
            else:
                stats['arp_spoof_outside_windows'] += 1
        return
    if src == attacker and dst in targets:
        hit = index.at(dst, when)
        if hit is None:
            stats['attacker_to_target_outside_windows'] += 1
        else:
            hit.to_target += 1
    elif dst == attacker and src in targets:
        hit = index.at(src, when)
        if hit is None:
            stats['target_to_attacker_outside_windows'] += 1
        else:
            hit.from_target += 1
            if syn in ('1', 'True') and ack in ('1', 'True'):
                if sport == http_port:
                    hit.http_synack += 1
                elif sport == TELNET_PORT:
                    hit.telnet_synack += 1
    elif src == decoy and dst in targets:
        hit = index.at(dst, when)
        if hit is None:
            stats['decoy_to_target_outside_windows'] += 1
        else:
            hit.decoy_to_target += 1


def scan_pcap(pcap: Path, **kwargs) -> Counter:
    attacker, decoy = kwargs['attacker'], kwargs['decoy']
    display = f'ip.addr=={attacker} || ip.addr=={decoy} || arp'
    args = ['tshark', '-n', '-r', str(pcap), '-Y', display, '-T', 'fields', '-E', 'separator=\t']
    for name in TSHARK_FIELDS:
        args += ['-e', name]
    stats: Counter = Counter()
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as process:
        assert process.stdout is not None
        for line in process.stdout:
            fields = line.rstrip('\n').split('\t')
            if len(fields) < len(TSHARK_FIELDS) or not fields[0]:
                continue
            stats['frames_considered'] += 1
            attribute_packet(fields, stats=stats, **kwargs)
    if process.returncode:
        raise RuntimeError(f'tshark failed with exit code {process.returncode}')
    return stats


def device_services(attempts: list[Attempt]) -> dict[str, dict]:
    services: dict[str, dict] = {}
    for item in attempts:
        entry = services.setdefault(
            item.device,
            {
                'device': item.device,
                'target_ip': item.target_ip,
                'http_synack': 0,
                'http_attempts': 0,
                'telnet_synack': 0,
            },
        )
        entry['telnet_synack'] += item.telnet_synack
        if item.label in HTTP_DEPENDENT:
            entry['http_attempts'] += 1
            entry['http_synack'] += item.http_synack
    for entry in services.values():
        entry['serves_http'] = entry['http_synack'] > 0
        entry['serves_telnet'] = entry['telnet_synack'] > 0
    return services


def dispose(attempts: list[Attempt], services: dict[str, dict]) -> None:
    for item in attempts:
        if item.label in ARP_LABELS:
            item.disposition = 'supported' if item.arp_spoofed else 'no_capture_evidence'
            item.notes.append('ARP frames are not IP traffic and produce no CICFlowMeter flows')
        elif item.label in SPOOFED_SOURCE:
            item.disposition = 'supported' if item.decoy_to_target else 'no_capture_evidence'
        elif item.to_target == 0:
            item.disposition = 'no_capture_evidence'
        elif (item.label in HTTP_DEPENDENT and not services[item.device]['serves_http']) or (
            item.label in TELNET_DEPENDENT and not services[item.device]['serves_telnet']
        ):
            item.disposition = 'no_service'
        else:
            item.disposition = 'supported'
        if item.status == 'failed' and item.disposition == 'supported':
            item.notes.append('tool reported failure; capture evidence present')


def parse_flow_time(value: str, offset: float) -> float | None:
    value = value.strip()
    if not value:
        return None
    try:
        return float(value) + offset
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        parsed = None
    if parsed is not None:
        if parsed.tzinfo is None:
            parsed = parsed.astimezone()
        return parsed.timestamp() + offset
    for fmt in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S.%f', '%Y-%m-%dT%H:%M:%S'):
        try:
            parsed = datetime.strptime(value, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.astimezone()  # naive extractor timestamps are local time of the host
        return parsed.timestamp() + offset
    return None


REQUIRED_FLOW_COLUMNS = {'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'timestamp', 'flow_duration'}


def label_flow(
    row: dict, start: float, *, index: WindowIndex, attacker: str, decoy: str, duration_scale: float = 1.0
) -> tuple:
    duration = float(row['flow_duration'] or 0) * duration_scale
    end = start + max(duration, 0.0)
    src, dst = row['src_ip'], row['dst_ip']
    pair = {src, dst}
    if attacker in pair or decoy in pair:
        others = pair - {attacker, decoy}
        if len(others) != 1:
            return 'unattributed_attacker', '', 'attacker flow without a target endpoint'
        (other,) = others
        if other not in index.targets():
            return 'unattributed_attacker', '', 'attacker flow with a non-target endpoint'
        hits = index.candidates(other, start)
        if not hits:
            return 'unattributed_attacker', '', 'flow starts outside every attempt window'
        if len({h.label for h in hits}) > 1:
            return 'ambiguous', ';'.join(h.key for h in hits), 'flow starts in the padding of two attempts'
        hit = hits[0]
        hit.flows += 1
        if hit.disposition == 'supported':
            return hit.label, hit.key, 'attacker-target pair inside supported attempt window'
        return f'quarantine:{hit.disposition}', hit.key, 'attempt not supported by capture evidence'
    for ip in (src, dst):
        for hit in index.overlapping(ip, start, end):
            if hit.label in ARP_LABELS:
                return 'review:arp_window_victim', hit.key, 'target traffic during ARP spoofing window'
    return 'background', '', 'no attacker or decoy endpoint'


def choose_offset(
    rows: list[dict], *, index: WindowIndex, attacker: str, duration_scale: float = 1.0
) -> tuple[float, dict]:
    """Pick the whole-hour shift that best aligns attacker flows with attempt windows."""
    probe = [r for r in rows if attacker in (r['src_ip'], r['dst_ip'])][:5000]
    scores = {}
    for hours in range(-14, 15):
        offset = hours * 3600.0
        matched = 0
        for row in probe:
            start = parse_flow_time(row['timestamp'], offset)
            if start is None:
                continue
            other = row['dst_ip'] if row['src_ip'] == attacker else row['src_ip']
            if index.candidates(other, start):
                matched += 1
        scores[hours] = matched
    best = max(scores, key=lambda h: (scores[h], -abs(h)))
    return best * 3600.0, {
        'probe_flows': len(probe),
        'best_hour_shift': best,
        'matched_at_best': scores[best],
        'matched_at_zero': scores[0],
    }


def write_csv(path: Path, header: list[str], rows) -> None:
    with path.open('x', newline='', encoding='utf-8') as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('active', type=Path, help='active evidence directory (contains logs/)')
    parser.add_argument('session', type=Path, help='passive RG3 session directory (contains raw/ and flows/)')
    parser.add_argument('out', type=Path, help='new review directory to create')
    parser.add_argument('--attacker-ip', required=True)
    parser.add_argument('--decoy-ip', required=True)
    parser.add_argument('--gateway-ip', required=True)
    parser.add_argument('--gateway-mac', required=True)
    parser.add_argument('--http-port', default='80')
    parser.add_argument(
        '--flow-duration-unit',
        choices=sorted(DURATION_SCALE),
        default='seconds',
        help='unit of the flow_duration column (the pinned CICFlowMeter fork writes seconds)',
    )
    args = parser.parse_args()

    (pcap,) = sorted((args.session / 'raw').glob('*.pcap'))
    flow_csvs = sorted((args.session / 'flows').glob('*.csv'))
    if len(flow_csvs) != 1:
        raise SystemExit(f'Expected exactly one flow CSV in {args.session / "flows"}, found {len(flow_csvs)}')
    (flow_csv,) = flow_csvs
    attempts = load_attempts(args.active / 'logs')
    if not attempts:
        raise SystemExit('No ground-truth attempts found.')
    args.out.mkdir(mode=0o700)

    index = WindowIndex(attempts)
    stats = scan_pcap(
        pcap,
        index=index,
        attacker=args.attacker_ip,
        decoy=args.decoy_ip,
        gateway_ip=args.gateway_ip,
        gateway_mac=args.gateway_mac.lower(),
        http_port=args.http_port,
    )
    services = device_services(attempts)
    dispose(attempts, services)

    with flow_csv.open(newline='', encoding='utf-8') as handle:
        reader = csv.DictReader(handle)
        missing = REQUIRED_FLOW_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise SystemExit(f'Flow CSV lacks columns: {sorted(missing)}')
        rows = list(reader)
    scale = DURATION_SCALE[args.flow_duration_unit]
    offset, alignment = choose_offset(rows, index=index, attacker=args.attacker_ip, duration_scale=scale)

    flow_counts: Counter = Counter()
    flow_rows = []
    unparsed = 0
    for number, row in enumerate(rows):
        start = parse_flow_time(row['timestamp'], offset)
        if start is None:
            unparsed += 1
            label, key, basis = 'review:unparsed_timestamp', '', 'timestamp could not be parsed'
        else:
            label, key, basis = label_flow(row, start, index=index, attacker=args.attacker_ip, decoy=args.decoy_ip)
        flow_counts[label] += 1
        flow_rows.append([
            number,
            row['src_ip'],
            row['src_port'],
            row['dst_ip'],
            row['dst_port'],
            row['protocol'],
            row['timestamp'],
            label,
            key,
            basis,
        ])

    write_csv(
        args.out / 'attempts.csv',
        [
            'session_id',
            'device',
            'target_ip',
            'label',
            'attempt',
            'start_unix',
            'end_unix',
            'tool_status',
            'returncode',
            'pcap_to_target',
            'pcap_from_target',
            'pcap_decoy_to_target',
            'pcap_http_synack',
            'pcap_arp_spoofed',
            'flows',
            'disposition',
            'notes',
            'tool_error',
        ],
        [
            [
                a.session_id,
                a.device,
                a.target_ip,
                a.label,
                a.attempt,
                a.start,
                a.end,
                a.status,
                a.returncode,
                a.to_target,
                a.from_target,
                a.decoy_to_target,
                a.http_synack,
                a.arp_spoofed,
                a.flows,
                a.disposition,
                '; '.join(a.notes),
                a.error,
            ]
            for a in attempts
        ],
    )
    write_csv(
        args.out / 'device_services.csv',
        [
            'device',
            'target_ip',
            'serves_http',
            'http_synack',
            'http_dependent_attempts',
            'serves_telnet',
            'telnet_synack',
        ],
        [
            [
                s['device'],
                s['target_ip'],
                s['serves_http'],
                s['http_synack'],
                s['http_attempts'],
                s['serves_telnet'],
                s['telnet_synack'],
            ]
            for s in sorted(services.values(), key=lambda s: s['device'])
        ],
    )
    write_csv(
        args.out / 'flow_labels.csv',
        [
            'flow_row',
            'src_ip',
            'src_port',
            'dst_ip',
            'dst_port',
            'protocol',
            'timestamp',
            'proposed_label',
            'attempt_key',
            'basis',
        ],
        flow_rows,
    )

    disposition_by_label: dict[str, Counter] = defaultdict(Counter)
    for item in attempts:
        disposition_by_label[item.label][item.disposition] += 1
    supported_flows = Counter(
        label
        for label in flow_counts.elements()
        if not label.startswith(('quarantine', 'review', 'background'))
        and label not in ('unattributed_attacker', 'ambiguous')
    )
    warnings = []
    if alignment['best_hour_shift'] != 0:
        warnings.append(
            f'flow timestamps aligned with a {alignment["best_hour_shift"]} h shift; verify extractor time zone'
        )
    for key in (
        'attacker_to_target_outside_windows',
        'target_to_attacker_outside_windows',
        'decoy_to_target_outside_windows',
        'arp_spoof_outside_windows',
    ):
        if stats.get(key):
            warnings.append(f'{key}={stats[key]}')
    attributed = sum(a.to_target + a.decoy_to_target + a.arp_spoofed for a in attempts)
    outside = stats.get('attacker_to_target_outside_windows', 0)
    if attributed == 0 and outside == 0:
        warnings.insert(
            0,
            'NO attacker-to-target or spoofed frames anywhere in the passive PCAP: attack traffic did not '
            'cross the mirrored link, or the attacker/decoy addresses are wrong',
        )
    if flow_counts.get('ambiguous'):
        warnings.append(f'ambiguous flows={flow_counts["ambiguous"]}')
    if unparsed:
        warnings.append(f'unparsed flow timestamps={unparsed}')

    summary = {
        'inputs': {
            'pcap': {'path': str(pcap), 'sha256': sha256(pcap)},
            'flow_csv': {'path': str(flow_csv), 'sha256': sha256(flow_csv)},
            'ground_truth': {p.name: sha256(p) for p in sorted((args.active / 'logs').glob('*_GT.csv'))},
            'outcomes': {p.name: sha256(p) for p in sorted((args.active / 'logs').glob('*_OUTCOME.csv'))},
        },
        'parameters': {
            'attacker_ip': args.attacker_ip,
            'decoy_ip': args.decoy_ip,
            'gateway_ip': args.gateway_ip,
            'http_port': args.http_port,
            'flow_duration_unit': args.flow_duration_unit,
            'pre_pad_s': PRE_PAD,
            'post_pad_s': POST_PAD,
        },
        'attempts': len(attempts),
        'devices': sorted(services),
        'devices_serving_http': sorted(d for d, s in services.items() if s['serves_http']),
        'devices_serving_telnet': sorted(d for d, s in services.items() if s['serves_telnet']),
        'attempt_dispositions_by_label': {k: dict(v) for k, v in sorted(disposition_by_label.items())},
        'flow_label_counts': dict(sorted(flow_counts.items())),
        'supported_attack_flows_by_label': dict(sorted(supported_flows.items())),
        'pcap_stats': dict(stats),
        'flow_time_alignment': alignment,
        'warnings': warnings,
        'status': 'proposed labels; pending scientific review',
    }
    with (args.out / 'summary.json').open('x', encoding='utf-8') as handle:
        json.dump(summary, handle, indent=2)
        handle.write('\n')
    json.dump(
        {
            k: summary[k]
            for k in (
                'attempts',
                'devices_serving_http',
                'attempt_dispositions_by_label',
                'supported_attack_flows_by_label',
                'warnings',
            )
        },
        sys.stdout,
        indent=2,
    )
    print()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
