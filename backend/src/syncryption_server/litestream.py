"""Litestream's schedule in `litestream.yml`, and the S3 requests it makes but doesn't count.

Litestream's defaults poll S3 often (L0 retention checks every 15 s, compaction levels every
30 s, 5 min and 1 h, new WAL pages uploaded every second). The server slows that down. A
crash that loses the disk loses at most SYNC_INTERVAL of meta.db; a clean stop still syncs
everything first.

Its `litestream_replica_operation_total` counts only uploads (`PUT`) and deleted objects
(`DELETE`), not its LISTs and GETs, so `Estimator` adds those from this schedule, as
Litestream 0.5.21 makes them (the newest file of each level is cached, so finding it costs
no request):
- an L0 retention check LISTs L0, at most every 5 minutes (one after each compaction into
  L1 counts, and holds off the next by 5 minutes), so one per check interval;
- a compaction into a level runs at its interval when its source level has new files: it
  LISTs the source level, then reads each new file. L0 files are read from the local disk;
  files of higher levels are GETs;
- the snapshot, once a day (its default), enforces retention: a LIST of the snapshots and
  one of each level.
"""

from __future__ import annotations

SYNC_INTERVAL = 30
L0_RETENTION_CHECK_INTERVAL = 300
LEVEL_INTERVALS = (300, 3600, 86400)
# Litestream's default; litestream.yml doesn't set it.
SNAPSHOT_INTERVAL = 86400


def duration(seconds: int) -> str:
    """Seconds as a Go duration: 30s, 5m, 1h."""
    for unit, size in (("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def _crossed(start: float, end: float, interval: int) -> int:
    """How many multiples of `interval` lie in (start, end]."""
    return int(end // interval) - int(start // interval)


class Estimator:
    """Litestream's uncounted requests between two samples of its metrics: tier 1 (LIST)
    and tier 2 (GET). Its timers don't start on a multiple of their interval, but they run
    as often, which is what the counts need."""

    def __init__(self) -> None:
        # New files in each compaction's source level (L0, L1, L2) since it last ran.
        self.sources = [0] * len(LEVEL_INTERVALS)

    def requests(self, start: float, end: float, uploads: int) -> tuple[int, int]:
        """The LISTs and GETs over (start, end], given the uploads Litestream counted."""
        lists = _crossed(start, end, L0_RETENTION_CHECK_INTERVAL)
        gets = 0
        # The uploads are mostly new L0 files; only whether L1 has work matters for them.
        self.sources[0] += uploads
        for i, interval in enumerate(LEVEL_INTERVALS):
            if not _crossed(start, end, interval) or not self.sources[i]:
                continue
            lists += 1
            if i > 0:
                gets += self.sources[i]
            self.sources[i] = 0
            if i + 1 < len(self.sources):
                self.sources[i + 1] += 1  # the compacted file, a source of the next level
        lists += (1 + len(LEVEL_INTERVALS)) * _crossed(start, end, SNAPSHOT_INTERVAL)
        return lists, gets
