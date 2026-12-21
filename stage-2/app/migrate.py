"""Taking over the state of a stage-1 service (stage-2 "Upgrades"; S15, S29).

A stage-1 export (format "exposure-export", version 1, checksum prefix "exposure-v1|") holds a snapshot
{"data", "day", "idem"}. Every package in it is in ecosystem `plain`. `from_stage1` returns the snapshot in
this stage's state shapes. The idempotency records are left exactly as they were, so completed responses are
replayed byte for byte (without an "ecosystem" field).
"""
import copy


def from_stage1(snap):
    snap = copy.deepcopy(snap)
    return snap
