from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence


@dataclass(slots=True, frozen=True)
class ScheduledAttack:
    offset_seconds: float
    attack_index: int
    repeat_index: int


def build_schedule(
    *,
    repeats_per_attack: Sequence[int],
    allowed_duration_seconds: int,
    start_offset_seconds: float = 0.0,
) -> list[ScheduledAttack]:
    """Build a schedule spreading each attack's repeats evenly across the full duration.

    Each attack's repeats are spaced independently over the whole
    ``allowed_duration_seconds`` window, so attacks with fewer repeats than
    others are not clustered into the earliest part of the run. Every offset is
    shifted by ``start_offset_seconds`` so a leading safe period can be honored.
    """
    nominal: list[tuple[float, int, int]] = []

    for attack_index, repeats in enumerate(repeats_per_attack):
        if repeats <= 0:
            continue

        interval = allowed_duration_seconds / repeats
        for repeat_index in range(repeats):
            nominal.append((repeat_index * interval, attack_index, repeat_index))

    if not nominal:
        return []

    # Keep each attack's repeats spread across the window (nominal order), but
    # assign the runs to evenly spaced slots so no two attacks start at the
    # same moment. Back-to-back ground-truth windows make flow-level label
    # attribution ambiguous.
    nominal.sort()
    slot = allowed_duration_seconds / len(nominal)
    return [
        ScheduledAttack(
            offset_seconds=start_offset_seconds + position * slot,
            attack_index=attack_index,
            repeat_index=repeat_index,
        )
        for position, (_, attack_index, repeat_index) in enumerate(nominal)
    ]
