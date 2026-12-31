"""All data is synthetic. These checks exercise only reads of saved assessments."""
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from backend.app.analyzer.drift import MAXIMUM, MINIMUM, Totals, assess
from backend.app.database.database import Base, get_db
from backend.app.database.models import Finding, FindingSeverity, Host, Port, Scan, ScanStatus
from backend.app.main import app

STANDARD = Totals(1, 3, 4)


def test_no_baseline_has_no_estimate():
    result = assess(STANDARD, [])
    assert result.status == "insufficient_history"
    assert result.tail_fraction is None
    assert all(m.median is None and m.delta is None for m in result.metrics)


def test_sparse_history_shows_counts_but_abstains():
    result = assess(STANDARD, [STANDARD, Totals(1, 2, 2)])
    assert result.baseline_size == 2
    assert result.metrics[1].median == 2.5
    assert result.metrics[1].delta == 0.5
    assert result.status == "insufficient_history"
    assert result.tail_fraction is None


def test_tied_neighbors_are_not_anomalies():
    result = assess(STANDARD, [STANDARD] * MINIMUM)
    assert result.tail_fraction == 1
    assert result.status == "typical"


def test_recent_history_only():
    result = assess(STANDARD, [STANDARD] * MAXIMUM + [Totals(0, 0, 0)] * 70)
    assert result.baseline_size == MAXIMUM
    assert result.metrics[0].median == 1


@pytest.mark.parametrize("current", [Totals(1, 4, 5), Totals(0, 0, 0)])
def test_both_directions_can_be_unusual(current):
    result = assess(current, [STANDARD] * 9)
    assert result.tail_fraction == 0.1
    assert result.status == "unusual"


def test_order_does_not_change_rank_or_deltas_within_window():
    history = [Totals(1, i % 5, i % 3) for i in range(24)]
    assert assess(STANDARD, history) == assess(STANDARD, history[::-1])


def test_multiple_established_modes_are_recognized():
    alternate = Totals(4, 35, 31)
    history = [STANDARD] * 12 + [alternate] * 4
    assert assess(alternate, history).status == "typical"
    assert assess(Totals(2, 18, 17), history).status == "unusual"


@pytest.fixture
def saved():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)
    overrides = app.dependency_overrides.copy()
    try:
        with Session(engine) as db, TestClient(app) as client:
            app.dependency_overrides[get_db] = lambda: db
            with patch("backend.app.api.routes.scans.run_scan_background") as background:
                yield client, db
                background.assert_not_called()
    finally:
        app.dependency_overrides = overrides
        engine.dispose()


def report(key, day=0, target="local.invalid", profile="quick", status=ScanStatus.COMPLETED):
    start = datetime(2025, 3, 1) + timedelta(days=day)
    return Scan(
        id=key,
        target=target,
        scan_profile=profile,
        status=status,
        started_at=start,
        completed_at=start + timedelta(minutes=10),
    )


def test_history_scope_and_privacy(saved):
    client, db = saved
    earlier = report("earlier", -1)
    earlier.hosts = [Host(address="redacted", ports=[
        Port(port=101, protocol="tcp", state="closed"),
        Port(port=102, protocol="tcp", state="open"),
    ])]
    current = report("current")
    current.hosts = [
        Host(address="private-address", ports=[
            Port(port=103, protocol="tcp", state="open"),
            Port(port=104, protocol="tcp", state="open"),
        ]),
        Host(address="another-address"),
    ]
    current.findings = [
        Finding(
            title="internal", description="sensitive", evidence="confidential",
            recommendation="private-note", severity=FindingSeverity.LOW
        ) for _ in range(3)
    ]
    overlapping = report("overlap", -1)
    overlapping.completed_at = current.started_at
    undated = report("undated", -2)
    undated.completed_at = None
    db.add_all([
        earlier, current, overlapping, undated, report("later", 1),
        report("other", -1, target="other.invalid"),
        report("different", -1, profile="other"),
        report("failed", -1, status=ScanStatus.FAILED),
    ])
    db.commit()
    resp = client.get("/api/scans/current/drift")
    assert resp.status_code == 200
    assert "no-store" in resp.headers["cache-control"]
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert resp.json() == {
        "status": "insufficient_history", "minimum_history": 9,
        "baseline_size": 1, "tail_fraction": None,
        "metrics": [
            {"name": "Hosts", "current": 2, "median": 1, "delta": 1},
            {"name": "Open ports", "current": 2, "median": 1, "delta": 1},
            {"name": "Findings", "current": 3, "median": 0, "delta": 3},
        ],
    }


def test_empty_observations_count_and_window_is_bounded(saved):
    client, db = saved
    db.add_all([report(str(i), -i) for i in range(MAXIMUM + 6)])
    db.commit()
    result = client.get("/api/scans/0/drift").json()
    assert result["baseline_size"] == MAXIMUM
    assert result["status"] == "typical"
    assert result["tail_fraction"] == 1


def test_incomplete_or_missing_reports(saved):
    client, db = saved
    db.add(report("pending", status=ScanStatus.PENDING))
    db.commit()
    assert client.get("/api/scans/pending/drift").status_code == 409
    assert client.get("/api/scans/missing/drift").status_code == 404


def test_report_keeps_literal_tokens_and_blocks_active_content(saved):
    client, db = saved
    db.add(report("placeholder", target="{generation_time}"))
    db.commit()
    response = client.get("/api/scans/placeholder/report")
    assert response.status_code == 200
    assert "{generation_time}" in response.text
    assert "no-store" in response.headers["cache-control"]
    assert "default-src 'none'" in response.headers["content-security-policy"]
