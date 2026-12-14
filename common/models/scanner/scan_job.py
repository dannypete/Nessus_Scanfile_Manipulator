import datetime
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from common.models.base import Base
from common.models.scanner.scanner_type import ScannerType
from common.models.types import UTCDateTime

if TYPE_CHECKING:
    from common.models.report_host.host_scan_metadata import ReportHostScanMetadata


def _utc_now():
    """Return the current UTC time."""
    return datetime.datetime.now(datetime.UTC)


class ScanJob(Base):
    """A single ingested Nessus scan file."""

    __tablename__ = "scan_job"
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(primary_key=True)
    file_name: Mapped[str]
    file_sha256: Mapped[str] = mapped_column(unique=True)

    scanner_type_name: Mapped[str] = mapped_column(ForeignKey("scanner_type.name"), nullable=False)
    scan_name: Mapped[str]
    policy_name: Mapped[str]
    host_timeout_minutes: Mapped[int | None]
    report_task_id: Mapped[str] = mapped_column(index=True)
    plugin_feed_version: Mapped[str]
    scan_start_time: Mapped[datetime.datetime] = mapped_column(UTCDateTime)
    scan_end_time: Mapped[datetime.datetime] = mapped_column(UTCDateTime)

    ingesting_started_at: Mapped[datetime.datetime] = mapped_column(UTCDateTime, default=_utc_now)
    ingesting_completed_at: Mapped[datetime.datetime | None] = mapped_column(UTCDateTime)

    host_scans: Mapped[list["ReportHostScanMetadata"]] = relationship(
        back_populates="scan_job", cascade="all, delete-orphan"
    )
    scanner_type: Mapped[ScannerType] = relationship(back_populates="scan_jobs")
