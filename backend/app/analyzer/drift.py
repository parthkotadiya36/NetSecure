"""Local, unsupervised drift assessment using only saved report totals."""
from math import fsum
from statistics import median
from typing import NamedTuple, Sequence

from backend.app.schemas.api import DriftMetric, DriftResponse


class Totals(NamedTuple):
    hosts: int
    open_ports: int
    findings: int


LABELS = ("Hosts", "Open ports", "Findings")
MINIMUM = 9
MAXIMUM = 50
NEIGHBORS = 3


def _tail_fraction(points: Sequence[Totals]) -> float:
    """Rank the last point by mean distance to its three nearest *other* reports.

    Scale and rank the entire set symmetrically, including the candidate.
    Equal scores always count towards the tail, keeping ties conservative.
    """
    scales = []
    for values in zip(*points):
        center = median(values)
        scales.append(max(1, median(abs(v - center) for v in values)))

    scores = []
    for i, point in enumerate(points):
        distances = [
            fsum(abs(a - b) / scale for a, b, scale in zip(point, other, scales))
            for j, other in enumerate(points) if i != j
        ]
        scores.append(fsum(sorted(distances)[:NEIGHBORS]) / NEIGHBORS)

    return sum(score >= scores[-1] for score in scores) / len(scores)


def assess(current: Totals, history: Sequence[Totals]) -> DriftResponse:
    """History must be ordered newest first. No future observations are used."""
    history = history[:MAXIMUM]
    metrics = []
    for i, label in enumerate(LABELS):
        center = median(row[i] for row in history) if history else None
        metrics.append(DriftMetric(
            name=label,
            current=current[i],
            median=center,
            delta=current[i] - center if history else None,
        ))

    tail = None
    status = "insufficient_history"
    if len(history) >= MINIMUM:
        tail = _tail_fraction([*history, current])
        status = "unusual" if tail <= 0.10 else "typical"

    return DriftResponse(
        status=status,
        baseline_size=len(history),
        minimum_history=MINIMUM,
        tail_fraction=tail,
        metrics=metrics,
    )
