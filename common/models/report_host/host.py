from typing import TYPE_CHECKING

from sqlalchemy import JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from common.models.base import Base
from common.models.report_host.host_scan_metadata import ReportHostScanMetadata

if TYPE_CHECKING:
    pass


def _findings_secondaryjoin():
    from common.models.report_finding.finding import ReportFinding

    return ReportHostScanMetadata.id == ReportFinding.scan_id


class ReportHost(Base):
    """A host ("ReportHost" in Nessus nomenclature) from a scan."""

    __tablename__ = "report_host"

    name: Mapped[str] = mapped_column(primary_key=True)
    ip_address: Mapped[str] = mapped_column(primary_key=True)
    fqdn: Mapped[str | None]
    json: Mapped[JSON | None] = mapped_column(JSON)

    scans: Mapped[list[ReportHostScanMetadata]] = relationship(
        back_populates="report_host", cascade="all, delete-orphan"
    )

    findings = relationship(
        "ReportFinding",
        secondary="report_host_scan_metadata",
        primaryjoin="and_(ReportHost.name == ReportHostScanMetadata.report_host_name, "
        "ReportHost.ip_address == ReportHostScanMetadata.report_host_ip_address)",
        secondaryjoin=_findings_secondaryjoin,
        viewonly=True,
    )
