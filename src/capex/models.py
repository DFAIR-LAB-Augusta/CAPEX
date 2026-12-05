from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, NonNegativeInt, PositiveInt


class DeviceConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    name: str = Field(min_length=1)
    ip: IPvAnyAddress
    enabled: bool = True


class CommandAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['command'] = 'command'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    command: list[str] = Field(min_length=1)


class PlaceholderAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['placeholder'] = 'placeholder'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = False
    repeats: PositiveInt = 1
    reason: str = Field(min_length=1)


class HulkAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['hulk'] = 'hulk'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    duration_seconds: PositiveInt = 60
    thread_count: PositiveInt = 100


class SsdpDiscoveryAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['ssdp_discovery'] = 'ssdp_discovery'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    timeout_seconds: PositiveInt = 3


class BannerGrabAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['banner_grab'] = 'banner_grab'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    port: PositiveInt = 80
    timeout_seconds: PositiveInt = 5
    probe: str = ''


class HydraBruteForceAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['hydra_brute_force'] = 'hydra_brute_force'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    service: str = Field(min_length=1)
    port: PositiveInt
    username_list: list[str] = Field(min_length=1)
    password_list: list[str] = Field(min_length=1)
    max_attempts: PositiveInt = 10
    tasks: PositiveInt = 1
    hydra_binary: str = 'hydra'


class HttpFuzzAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['http_fuzz'] = 'http_fuzz'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    port: PositiveInt = 80
    paths: list[str] = Field(min_length=1)
    timeout_seconds: PositiveInt = 5


class C2BeaconAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['c2_beacon'] = 'c2_beacon'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    port: PositiveInt = 80
    path: str = '/'
    jitter_seconds: NonNegativeInt = 5
    timeout_seconds: PositiveInt = 5


class C2DnsBeaconAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['c2_dns_beacon'] = 'c2_dns_beacon'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 5
    port: PositiveInt = 53
    domain: str = 'update-check.example'
    jitter_seconds: NonNegativeInt = 5
    timeout_seconds: PositiveInt = 5


class ExfilSimAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['exfil_sim'] = 'exfil_sim'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    port: PositiveInt = 80
    path: str = '/upload'
    payload_size_bytes: PositiveInt = 1_000_000
    chunk_size_bytes: PositiveInt = 65_536
    timeout_seconds: PositiveInt = 10


class ConfigTamperAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['config_tamper'] = 'config_tamper'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = False
    repeats: PositiveInt = 3
    port: PositiveInt = 80
    path: str = Field(min_length=1)
    method: str = 'POST'
    content_type: str = 'application/x-www-form-urlencoded'
    soap_action: str | None = None
    body: str = Field(min_length=1)
    timeout_seconds: PositiveInt = 5


class ArpSpoofAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['arp_spoof'] = 'arp_spoof'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    interface: str = Field(min_length=1)
    gateway_ip: str = Field(min_length=1)
    duration_seconds: PositiveInt = 30
    arpspoof_binary: str = 'arpspoof'
    bidirectional: bool = False


class DnsTunnelExfilAttackConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    kind: Literal['dns_tunnel_exfil'] = 'dns_tunnel_exfil'
    name: str = Field(min_length=1)
    label: str = Field(min_length=1)
    enabled: bool = True
    repeats: PositiveInt = 3
    port: PositiveInt = 53
    base_domain: str = 'exfil.example'
    payload_size_bytes: PositiveInt = 512
    chunk_size_bytes: PositiveInt = 32
    timeout_seconds: PositiveInt = 3


AttackConfig = (
    CommandAttackConfig
    | PlaceholderAttackConfig
    | HulkAttackConfig
    | SsdpDiscoveryAttackConfig
    | BannerGrabAttackConfig
    | HydraBruteForceAttackConfig
    | HttpFuzzAttackConfig
    | C2BeaconAttackConfig
    | C2DnsBeaconAttackConfig
    | ExfilSimAttackConfig
    | ConfigTamperAttackConfig
    | ArpSpoofAttackConfig
    | DnsTunnelExfilAttackConfig
)


class AttackFile(BaseModel):
    model_config = ConfigDict(extra='forbid')
    attacks: list[AttackConfig]


class CaptureConfig(BaseModel):
    model_config = ConfigDict(extra='forbid')

    duration_seconds: PositiveInt = 8 * 60 * 60
    safe_period_seconds: PositiveInt = 15 * 60
    output_dir: Path = Path('data/raw')
    log_dir: Path = Path('data/logs')
    tcpdump_binary: str = 'tcpdump'
    interface: str | None = Field(default=None, min_length=1)
    capture_only: bool = False
    continue_on_attack_failure: bool = False
    min_attack_gap_seconds: float = Field(default=0.0, ge=0)


class DeviceFile(BaseModel):
    devices: list[DeviceConfig]
