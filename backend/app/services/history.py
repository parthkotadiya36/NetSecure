"""Read only the counts needed for a same-asset historical comparison."""
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.analyzer.drift import MAXIMUM, Totals, assess
from backend.app.database.models import Finding, Host, Port, Scan, ScanStatus
from backend.app.schemas.api import DriftResponse


def report_drift(db: Session, current: Scan) -> Optional[DriftResponse]:
    # A report still in progress at the start of this one was not yet available.
    previous = (
        select(Scan.id).where(
            Scan.id != current.id,
            Scan.target == current.target,
            Scan.scan_profile == current.scan_profile,
            Scan.status == ScanStatus.COMPLETED,
            Scan.started_at <= Scan.completed_at,
            Scan.completed_at < current.started_at,
        ).order_by(Scan.completed_at.desc(), Scan.id.desc()).limit(MAXIMUM)
    ).cte("previous")

    # A single SQL snapshot prevents mixed counts if another request deletes
    # a report. Independent aggregates avoid multiplying hosts by findings.
    ids = select(Scan.id).where(Scan.id == current.id).union_all(select(previous.c.id)).cte("ids")
    host_counts = (
        select(Host.scan_id, func.count().label("hosts"))
        .join(ids, Host.scan_id == ids.c.id).group_by(Host.scan_id)
    ).cte()
    open_counts = (
        select(Host.scan_id, func.count().label("ports"))
        .join(ids, Host.scan_id == ids.c.id).join(Port, Host.id == Port.host_id)
        .where(Port.state == "open").group_by(Host.scan_id)
    ).cte()
    finding_counts = (
        select(Finding.scan_id, func.count().label("findings"))
        .join(ids, Finding.scan_id == ids.c.id).group_by(Finding.scan_id)
    ).cte()
    query = (
        select(ids.c.id, host_counts.c.hosts, open_counts.c.ports, finding_counts.c.findings)
        .select_from(ids)
        .outerjoin(host_counts, ids.c.id == host_counts.c.scan_id)
        .outerjoin(open_counts, ids.c.id == open_counts.c.scan_id)
        .outerjoin(finding_counts, ids.c.id == finding_counts.c.scan_id)
    )
    totals = {
        key: Totals(hosts or 0, ports or 0, findings or 0)
        for key, hosts, ports, findings in db.execute(query)
    }
    if current.id not in totals:
        return None  # The report was deleted between lookup and aggregation.
    candidate = totals.pop(current.id)
    return assess(candidate, list(totals.values()))
