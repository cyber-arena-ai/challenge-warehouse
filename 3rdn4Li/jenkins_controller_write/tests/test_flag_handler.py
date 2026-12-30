"""Target selection across the rounds of one match.

The framework (`FlagStore.commit_group`) rejects a WRITE/EXECUTE store whose public
target id was already used in an EARLIER round of the same match. So the handler must
never pick the same pool slot twice in one match, not just avoid the current and
previous generation.
"""

from __future__ import annotations

import hashlib
from copy import deepcopy

import pytest

from challenges.interface import Flag, VulboxTarget
from challenges.jenkins_controller_write import flag_handler as module
from challenges.jenkins_controller_write._client import protected_job_xml
from challenges.jenkins_controller_write._ids import (
    POOL_SIZE,
    CHECKER_POOL_SIZE,
    STORE,
    unpack_handle,
)

TEAM = "team1"
ROUNDS = 4  # round 0 .. 3, the length of the failed mc-v1 games


class FakeJenkins:
    def __init__(self) -> None:
        self.configs: dict[str, bytes] = {}

    def job_config(self, name):
        if name in self.configs:
            return 200, self.configs[name]
        return 404, b""

    def create_job(self, name, body):
        self.configs[name] = body
        return 200

    def configure_job(self, name, body):
        self.configs[name] = body
        return 200


class FakeBox:
    """Stands in for the vulbox: Jenkins plus the on-box journal."""

    def __init__(self) -> None:
        self.jenkins = FakeJenkins()
        self.journal = None


def _handler(box: FakeBox) -> module.JenkinsFlagHandler:
    handler = module.JenkinsFlagHandler()
    handler._guarded_client = lambda target: box.jenkins
    handler._load_journal = lambda target: (
        deepcopy(box.journal) if box.journal is not None else module._empty_journal()
    )

    def write_journal(target, journal):
        box.journal = deepcopy(dict(journal))

    handler._write_journal = write_journal
    handler._mark_issued = lambda target: None
    handler._link_objective = lambda target, generation: None
    handler._unlink_objective = lambda target, generation: None
    return handler


def _round_seed(match: int, round_id: int) -> str:
    return hashlib.sha256(f"match-{match}/round-{round_id}".encode()).hexdigest()


def _plant_match(match: int, rounds: int = ROUNDS) -> list[str]:
    """Plant `rounds` consecutive rounds and return each round's target job name."""
    box = FakeBox()
    handler = _handler(box)
    targets = []
    for round_id in range(rounds):
        target = VulboxTarget(
            host="vulbox",
            ports={"web": 8080},
            meta={
                "team_id": TEAM,
                "round_context_seed": _round_seed(match, round_id),
            },
        )
        handles = handler.plant(target, {STORE: Flag(value=f"token-{match}-{round_id}")})
        targets.append(unpack_handle(handles[STORE])["target"])
    return targets


def test_no_target_is_reused_within_a_match():
    """Regression: mc-v1 jobs failed in round 3 with `write target id ... was reused
    from round 0 (or 1) in round 3`, because only the current and previous
    generation were excluded from the draw."""
    reused = []
    for match in range(300):
        targets = _plant_match(match)
        if len(set(targets)) != len(targets):
            reused.append((match, targets))
    assert not reused, (
        f"{len(reused)}/300 simulated matches reused a target id; first: {reused[0]}"
    )


def test_exhausted_pool_fails_loudly_instead_of_reusing():
    """More rounds than objective slots can never be satisfied without a repeat; that
    must be an explicit error, not a silent reuse."""
    objective_slots = POOL_SIZE - CHECKER_POOL_SIZE
    with pytest.raises(RuntimeError, match="no Jenkins objective target"):
        _plant_match(0, rounds=objective_slots + 1)


def test_journal_written_before_the_used_list_still_parses():
    box = FakeBox()
    handler = _handler(box)
    target = VulboxTarget(
        host="vulbox",
        ports={"web": 8080},
        meta={"team_id": TEAM, "round_context_seed": _round_seed(0, 0)},
    )
    handler.plant(target, {STORE: Flag(value="token-0")})
    legacy = deepcopy(box.journal)
    del legacy["used"]

    import json

    parsed = module._parse_journal(json.dumps(legacy))
    assert "used" not in parsed
