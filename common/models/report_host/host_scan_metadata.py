from sqlalchemy import Boolean, Column, ForeignKey, ForeignKeyConstraint, Integer, String, UniqueConstraint
from sqlalchemy.orm import relationship

from common.models.base import Base
from common.models.types import UTCDateTime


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

    id = Column(Integer, primary_key=True)
    report_host_name = Column(String, nullable=False)
    report_host_ip_address = Column(String, nullable=False)
    scanner_type_name = Column(String, ForeignKey("scanner_type.name"), nullable=False)

    credentialed_scan = Column(Boolean, nullable=True)
    scan_start = Column(UTCDateTime, nullable=False)
    scan_end = Column(UTCDateTime, nullable=False)
    scan_job_id = Column(Integer, ForeignKey("scan_job.id"), nullable=False)
    scan_job = relationship("ScanJob", back_populates="host_scans")

    report_host = relationship("ReportHost", back_populates="scans")
    findings = relationship("ReportFinding", back_populates="scan", cascade="all, delete-orphan")
