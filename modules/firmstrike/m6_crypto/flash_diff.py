"""3-way flash dump diffing (M6, Phase 3).

Compares up to three dumps of the same flash region: pairwise byte
diffs plus a **stability** pass — bytes that disagree *between* the
three reads indicate an unstable read (bit rot / bad contact) and are
reported separately from real content changes. Identical dumps report
zero differences honestly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class DiffRegion:
    """One contiguous differing region."""

    offset: int
    length: int
    values: list[str]  # hex value per dump at this region's start
    stable: bool = True  # False = dumps disagree inconsistently (unstable read)

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "offset": self.offset,
            "length": self.length,
            "values": list(self.values),
            "stable": self.stable,
        }


@dataclass
class DiffReport:
    """Result of diffing 2 or 3 dumps."""

    paths: list[str]
    regions: list[DiffRegion] = field(default_factory=list)
    unstable_offsets: list[int] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def identical(self) -> bool:
        """True when every compared dump is byte-identical."""
        return not self.regions and not self.unstable_offsets

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "paths": list(self.paths),
            "regions": [region.as_dict() for region in self.regions],
            "unstable_offsets": list(self.unstable_offsets),
            "identical": self.identical,
            "notes": list(self.notes),
        }


def _regions_from_masks(
    masks: list[list[bool]], values_at: list[list[int]], base_len: int
) -> tuple[list[DiffRegion], list[int]]:
    """Build contiguous regions + unstable offsets from per-offset masks."""
    regions: list[DiffRegion] = []
    unstable: list[int] = []
    index = 0
    while index < base_len:
        any_diff = any(mask[index] for mask in masks)
        if not any_diff:
            index += 1
            continue
        start = index
        while index < base_len and any(mask[index] for mask in masks):
            index += 1
        length = index - start
        vals = [f"{dump_bytes[start]:02x}" for dump_bytes in values_at]
        # stability: at the region start, do ALL pairs differ? If dumps pair
        # up (two equal, one different) it is a real change; if all three
        # differ pairwise it is an unstable read.
        unique = {dump_bytes[start] for dump_bytes in values_at}
        stable = len(unique) > 1 and not (len(values_at) == 3 and len(unique) == 3)
        # 3 dumps all different at same offset → unstable read candidate
        if len(values_at) == 3 and len(unique) == 3:
            stable = False
            unstable.append(start)
        regions.append(DiffRegion(offset=start, length=length, values=vals, stable=stable))
    return regions, unstable


def diff_dumps(paths: list[Path]) -> DiffReport:
    """Diff 2 or 3 dumps of equal length (truncated to the shortest)."""
    if not 2 <= len(paths) <= 3:
        raise ValueError("flash diff needs 2 or 3 dumps")
    blobs: list[bytes] = []
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(path)
        blobs.append(path.read_bytes())
    length = min(len(blob) for blob in blobs)
    if any(len(blob) != len(blobs[0]) for blob in blobs):
        note = f"dump sizes differ — comparing first {length} bytes"
    else:
        note = f"comparing {length} bytes"
    if length == 0:
        return DiffReport(paths=[str(p) for p in paths], notes=["empty dump(s)"])

    # per-offset pairwise masks (dump0 vs dumpN)
    masks: list[list[bool]] = []
    for other in blobs[1:]:
        masks.append([blobs[0][i] != other[i] for i in range(length)])
    values_at = [[blob[i] for i in range(length)] for blob in blobs]
    regions, unstable = _regions_from_masks(masks, values_at, length)

    report = DiffReport(paths=[str(p) for p in paths], regions=regions, unstable_offsets=unstable)
    report.notes.append(note)
    if unstable:
        report.notes.append(
            f"{len(unstable)} offset(s) differ across all three reads — "
            "unstable read (bit rot / contact) suspected"
        )
    return report


def diff_pair(first: Path, second: Path) -> DiffReport:
    """Convenience wrapper for the 2-dump case."""
    return diff_dumps([first, second])
