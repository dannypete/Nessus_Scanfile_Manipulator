from sqlalchemy import Engine, Select, select, text

from common.models.report_finding.finding import ReportFinding
from common.models.report_host.host import ReportHost
from common.models.report_host.host_scan_metadata import ReportHostScanMetadata
from common.models.scanner.scan_job import ScanJob


def finding_with_host() -> Select:
    return (
        select(*ReportHost.__table__.columns, *ReportFinding.__table__.columns)
        .select_from(ReportFinding)
        .join(ReportFinding.scan)
        .join(ReportHostScanMetadata.report_host)
        .join(ReportHostScanMetadata.scan_job)
    )


def incomplete_hosts_by_scan() -> Select:
    return select(*ScanJob.__table__.columns, *ReportHost.__table__.columns)


VIEWS = {"finding_with_host": finding_with_host}


def create_views(engine: Engine) -> None:
    with engine.begin() as conn:
        for name, build_select in VIEWS.items():
            sql = build_select().compile(dialect=engine.dialect, compile_kwargs={"literal_binds": True})
            conn.execute(text(f"DROP VIEW IF EXISTS {name}"))
            conn.execute(text(f"CREATE VIEW {name} as {sql}"))
