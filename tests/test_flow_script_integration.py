import csv
import os
import subprocess

from pathlib import Path


def test_locked_flow_script(tmp_path):
    root = Path(__file__).resolve().parents[1]
    captures = tmp_path / 'captures'
    captures.mkdir()
    output = tmp_path / 'flows'
    fixture = """
from scapy.all import Ether, IP, TCP, UDP, wrpcap
import sys
packets = [
    Ether()/IP(src='192.0.2.1', dst='192.0.2.2')/TCP(sport=1234, dport=80, flags='S'),
    Ether()/IP(src='192.0.2.2', dst='192.0.2.1')/TCP(sport=80, dport=1234, flags='A'),
    Ether()/IP(src='192.0.2.1', dst='192.0.2.2')/UDP(sport=1234, dport=80),
]
for index, packet in enumerate(packets):
    packet.time = 1700000000 + index * 0.25
wrpcap(sys.argv[1], packets)
"""
    subprocess.run(
        ['uv', 'run', '--locked', '--group', 'scripting', 'python', '-c', fixture, str(captures / 'fixture.pcap')],
        cwd=root,
        check=True,
    )
    env = {**os.environ, 'PCAP_DIR': str(captures), 'FLOW_DIR': str(output)}
    subprocess.run(['bash', str(root / 'scripts/run_flows.sh')], env=env, cwd=root, check=True)
    result = output / 'fixture.csv'
    first = result.read_bytes()
    with result.open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 2
    counts = {
        int(row['protocol']): int(row['tot_fwd_pkts']) + int(row['tot_bwd_pkts'])
        for row in rows
    }
    assert counts == {6: 2, 17: 1}
    subprocess.run(['bash', str(root / 'scripts/run_flows.sh')], env=env, cwd=root, check=True)
    assert result.read_bytes() == first
