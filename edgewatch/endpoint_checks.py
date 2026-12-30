"""Confirm endpoint failures across samples without sleeping in the collector."""
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .config import URLCheck


@dataclass
class CheckState:
    confirmed: dict | None = None
    observed: dict | None = None
    failures: int = 0
    next_due: float = 0
    checked_at: float = 0


class EndpointChecks:
    def __init__(self, clock=time.monotonic, wall_clock=time.time):
        self.clock = clock
        self.wall_clock = wall_clock
        self.states: dict[URLCheck, CheckState] = {}

    def collect(self, checks, interval, probe):
        now = self.clock()
        self.states = {check: self.states.get(check, CheckState()) for check in checks}
        due = [check for check, state in self.states.items() if state.observed is None or now >= state.next_due]
        if due:
            with ThreadPoolExecutor(max_workers=min(8, len(due))) as executor:
                observations = list(executor.map(probe, due))
            for check, observed in zip(due, observations, strict=True):
                state = self.states[check]
                state.observed = observed
                state.checked_at = self.wall_clock()
                required = check.failure_retries + 1
                if observed.get("ok") is True:
                    state.failures = 0
                    state.confirmed = dict(observed)
                else:
                    state.failures = min(required, state.failures + 1)
                    if state.failures >= required:
                        state.confirmed = dict(observed)
                pending = 0 < state.failures < required
                state.next_due = self.clock() + (check.retry_delay_seconds if pending else min(300, interval))

        results = []
        for check in checks:
            state = self.states[check]
            observed = state.observed or {}
            row = dict(state.confirmed or observed)
            if state.confirmed is None:
                row["ok"] = None
            row.update(
                standby=check.standby,
                pending=0 < state.failures < check.failure_retries + 1,
                failure_attempts=state.failures,
                required_attempts=check.failure_retries + 1,
                last_attempt_status=observed.get("status"),
                last_checked_epoch=state.checked_at,
                next_check_in_seconds=round(max(0, state.next_due - self.clock()), 1),
            )
            if row["pending"]:
                row["detail"] = (
                    f"Confirming failure: {state.failures}/{check.failure_retries + 1} attempts; "
                    f"latest result {observed.get('status')}: {observed.get('detail', 'request failed')}. "
                    + ("Last confirmed result remains in effect." if state.confirmed else "No confirmed result yet.")
                )
            results.append(row)
        return results
