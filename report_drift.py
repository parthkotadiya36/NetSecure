"""Synthetic sensitivity check for report drift. No network, database or real events."""
from random import Random

from backend.app.analyzer.drift import Totals, assess


def evaluate(seed=31415, trials=250):
    rng = Random(seed)
    outcomes = {
        "No shift": [],
        "Small increase": [],
        "Large increase": [],
        "Coverage loss": [],
    }

    for _ in range(trials):
        # Two routine operating modes with jitter and correlated observations.
        center = rng.randint(6, 20)

        def routine():
            ports = center + rng.choice([0, 0, 0, 6]) + rng.randint(-2, 2)
            return Totals(1, ports, ports + rng.randint(0, 3))

        previous = [routine() for _ in range(20)]
        _, ports, findings = routine()
        for label, observation in [
            ("No shift", Totals(1, ports, findings)),
            ("Small increase", Totals(1, ports + 2, findings + 2)),
            ("Large increase", Totals(1, ports + 10, findings + 10)),
            ("Coverage loss", Totals(0, 0, 0)),
        ]:
            result = assess(observation, previous)
            outcomes[label].append((observation != previous[0], result.status == "unusual"))

    return {
        label: {"changed_since_last": sum(a for a, _ in flags),
                "unusual": sum(b for _, b in flags), "trials": len(flags)}
        for label, flags in outcomes.items()
    }


if __name__ == "__main__":
    for name, row in evaluate().items():
        print(f"{name:<18} changed={row['changed_since_last']:>3}/{row['trials']}  "
              f"unusual={row['unusual']:>3}/{row['trials']}")
