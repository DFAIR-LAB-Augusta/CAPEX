from __future__ import annotations

import importlib.util
import subprocess

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'verify_rg3.py'


@pytest.mark.parametrize('udp_count', [1, 2])
def test_packet_accounting(tmp_path, monkeypatch, udp_count) -> None:
    spec = importlib.util.spec_from_file_location('verify_rg3', SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    csv_path = tmp_path / 'flows.csv'
    csv_path.write_text('protocol,tot_fwd_pkts,tot_bwd_pkts\n6,1,1\n17,1,0\n')

    def fake_run(args, **kwargs):
        display_filter = args[args.index('-Y') + 1]
        assert '!icmp && !icmpv6' in display_filter
        count = 2 if 'ip.proto == 6' in display_filter else udp_count
        kwargs['stdout'].write('1\n' * count)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(module.subprocess, 'run', fake_run)
    if udp_count == 1:
        assert module.packet_accounting(tmp_path / 'test.pcap', csv_path) == {
            'tshark': {'6': 2, '17': 1},
            'flows': {'6': 2, '17': 1},
        }
    else:
        with pytest.raises(ValueError, match='Packet conservation mismatch'):
            module.packet_accounting(tmp_path / 'test.pcap', csv_path)
