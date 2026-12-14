import datetime
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, ForeignKeyConstraint, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from common.models.base import Base
from common.models.types import UTCDateTime

if TYPE_CHECKING:
    from common.models.report_finding.finding import ReportFinding
    from common.models.report_host.host import ReportHost
    from common.models.scanner.scan_job import ScanJob


class ReportHostScanMetadata(Base):
    """Scan metadata for a single host ("ReportHost" in Nessus nomenclature) from a scan."""

    __tablename__ = "report_host_scan_metadata"
    __table_args__ = (
        ForeignKeyConstraint(
            ["report_host_name", "report_host_ip_address"], ["report_host.name", "report_host.ip_address"]
        ),
        UniqueConstraint(
            "scan_job_id",
            "report_host_name",
            "report_host_ip_address",
            "scanner_type_name",
            "scan_start",
            "scan_end",
        ),
    )

    # id = Column(Integer, primary_key=True)
    id: Mapped[int] = mapped_column(primary_key=True)
    # report_host_name = Column(String, nullable=False)
    report_host_name: Mapped[str]
    # report_host_ip_address = Column(String, nullable=False)
    report_host_ip_address: Mapped[str]
    # scanner_type_name = Column(String, ForeignKey("scanner_type.name"), nullable=False)
    scanner_type_name: Mapped[str] = mapped_column(ForeignKey("scanner_type.name"), nullable=False)

    # credentialed_scan = Column(Boolean, nullable=True)
    credentialed_scan: Mapped[bool | None] = mapped_column(nullable=True)
    # scan_start = Column(UTCDateTime, nullable=False)
    scan_start: Mapped[datetime.datetime] = mapped_column(UTCDateTime, nullable=False)
    # scan_end = Column(UTCDateTime, nullable=False)
    scan_end: Mapped[datetime.datetime] = mapped_column(UTCDateTime, nullable=False)
    # scan_job_id = Column(Integer, ForeignKey("scan_job.id"), nullable=False)
    scan_job_id: Mapped[int] = mapped_column(ForeignKey("scan_job.id"), nullable=False)
    # scan_job = relationship("ScanJob", back_populates="host_scans")
    scan_job: Mapped["ScanJob"] = relationship(back_populates="host_scans")

    # report_host = relationship("ReportHost", back_populates="scans")
    report_host: Mapped["ReportHost"] = relationship(back_populates="scans")
    findings: Mapped[list["ReportFinding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    # findings = relationship("ReportFinding", back_populates="scan", cascade="all, delete-orphan")
