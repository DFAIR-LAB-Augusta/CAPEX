from __future__ import annotations

import importlib.util
import sys

from collections import Counter
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3_reconcile.py'
spec = importlib.util.spec_from_file_location('rg3_reconcile', SCRIPT)
rec = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules['rg3_reconcile'] = rec
spec.loader.exec_module(rec)

ATTACKER = '10.0.0.1'
DECOY = '10.0.0.250'
GW = '10.0.0.254'
GW_MAC = 'aa:aa:aa:aa:aa:aa'
DEV = '10.0.0.20'


def _attempt(label: str, start: float, end: float, attempt: int = 1):
    return rec.Attempt('S', 'dev', DEV, label, attempt, start, end)


def _packet(stats, index, when, src='', dst='', sport='', syn='', ack='', opcode='', mac='', asrc='', adst=''):
    fields = [str(when), src, dst, sport, syn, ack, opcode, mac, asrc, adst]
    rec.attribute_packet(
        fields,
        index=index,
        attacker=ATTACKER,
        decoy=DECOY,
        gateway_ip=GW,
        gateway_mac=GW_MAC,
        http_port='80',
        stats=stats,
    )


def test_packets_attributed_and_dispositions() -> None:
    syn = _attempt('TCP_SYN_Flood', 100, 200)
    http = _attempt('HTTP_Flood', 300, 330)
    refl = _attempt('SSDP_Reflection', 400, 405)
    arp = _attempt('ARP_Spoof_Gateway_MITM', 500, 530)
    nothing = _attempt('UDP_Flood', 600, 700)
    attempts = [syn, http, refl, arp, nothing]
    index = rec.WindowIndex(attempts)
    stats = Counter()
    _packet(stats, index, 150, src=ATTACKER, dst=DEV)
    _packet(stats, index, 310, src=ATTACKER, dst=DEV)
    _packet(stats, index, 402, src=DECOY, dst=DEV)
    _packet(stats, index, 510, opcode='2', mac='bb:bb:bb:bb:bb:bb', asrc=GW, adst=DEV)
    _packet(stats, index, 510, opcode='2', mac=GW_MAC, asrc=GW, adst=DEV)  # genuine gateway reply
    _packet(stats, index, 900, src=ATTACKER, dst=DEV)

    services = rec.device_services(attempts)
    rec.dispose(attempts, services)

    assert stats['attacker_to_target_outside_windows'] == 1
    assert arp.arp_spoofed == 1
    assert [a.disposition for a in attempts] == [
        'supported',
        'no_service',
        'supported',
        'supported',
        'no_capture_evidence',
    ]


def test_http_attack_supported_when_target_answers_handshake() -> None:
    http = _attempt('HTTP_Flood', 300, 330)
    index = rec.WindowIndex([http])
    stats = Counter()
    _packet(stats, index, 301, src=ATTACKER, dst=DEV)
    _packet(stats, index, 301.1, src=DEV, dst=ATTACKER, sport='80', syn='1', ack='1')
    rec.dispose([http], rec.device_services([http]))
    assert http.disposition == 'supported'


def test_flow_labels() -> None:
    syn = _attempt('TCP_SYN_Flood', 100, 200)
    syn.disposition = 'supported'
    udp = _attempt('UDP_Flood', 300, 400)
    udp.disposition = 'no_capture_evidence'
    arp = _attempt('ARP_Spoof_Gateway_MITM', 500, 530)
    arp.disposition = 'supported'
    index = rec.WindowIndex([syn, udp, arp])

    def flow(src, dst, start, duration_s=1.0):
        row = {'src_ip': src, 'dst_ip': dst, 'flow_duration': str(duration_s)}
        return rec.label_flow(row, start, index=index, attacker=ATTACKER, decoy=DECOY)[0]

    assert flow(ATTACKER, DEV, 150) == 'TCP_SYN_Flood'
    assert flow(DEV, ATTACKER, 350) == 'quarantine:no_capture_evidence'
    assert flow(ATTACKER, DEV, 1000) == 'unattributed_attacker'
    assert flow(ATTACKER, DEV, 199, duration_s=150.0) == 'TCP_SYN_Flood'  # attributed by start time
    assert flow(DEV, '8.8.8.8', 510) == 'review:arp_window_victim'
    assert flow(DEV, '8.8.8.8', 1000) == 'background'


def test_parse_flow_time() -> None:
    assert rec.parse_flow_time('1700000000.5', 0) == 1700000000.5
    assert rec.parse_flow_time('', 0) is None
    assert rec.parse_flow_time('not a time', 0) is None
    assert rec.parse_flow_time('2026-12-03 08:00:00', 3600) is not None
    assert rec.parse_flow_time('2026-12-03T13:47:20.949472+00:00', 0) == 1796305640.949472


def test_running_attempt_wins_over_previous_padding() -> None:
    first = _attempt('TCP_SYN_Flood', 100, 200, attempt=1)
    second = _attempt('SSDP_Discovery', 202, 203, attempt=1)
    index = rec.WindowIndex([first, second])
    stats = Counter()
    _packet(stats, index, 202.1, src=ATTACKER, dst=DEV)  # inside second, inside first's padding
    assert (first.to_target, second.to_target) == (0, 1)


def test_flow_starting_between_adjacent_attempts_is_ambiguous() -> None:
    first = _attempt('TCP_SYN_Flood', 100, 200)
    second = _attempt('UDP_Flood', 203, 300)
    for item in (first, second):
        item.disposition = 'supported'
    index = rec.WindowIndex([first, second])
    row = {'src_ip': ATTACKER, 'dst_ip': DEV, 'flow_duration': '0.5'}
    assert rec.label_flow(row, 202.5, index=index, attacker=ATTACKER, decoy=DECOY)[0] == 'ambiguous'
    assert rec.label_flow(row, 200.5, index=index, attacker=ATTACKER, decoy=DECOY)[0] == 'TCP_SYN_Flood'


def test_telnet_brute_force_needs_a_telnet_service() -> None:
    probe = _attempt('Hydra_Telnet_Mirai_Creds', 100, 130)
    index = rec.WindowIndex([probe])
    stats = Counter()
    _packet(stats, index, 101, src=ATTACKER, dst=DEV)
    rec.dispose([probe], rec.device_services([probe]))
    assert probe.disposition == 'no_service'

    answered = _attempt('Hydra_Telnet_Mirai_Creds', 200, 230)
    index = rec.WindowIndex([answered])
    _packet(stats, index, 201, src=ATTACKER, dst=DEV)
    _packet(stats, index, 201.1, src=DEV, dst=ATTACKER, sport='23', syn='1', ack='1')
    rec.dispose([answered], rec.device_services([answered]))
    assert answered.disposition == 'supported'
