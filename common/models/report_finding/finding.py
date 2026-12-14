import hashlib
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, ForeignKey, ForeignKeyConstraint, Index, UniqueConstraint
from sqlalchemy.ext.associationproxy import AssociationProxy, association_proxy
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from common.models.base import Base
from common.models.scanner.scanner_plugin import ScannerPlugin

if TYPE_CHECKING:
    from common.models.report_host.host import ReportHost
    from common.models.report_host.host_scan_metadata import ReportHostScanMetadata


class ReportFinding(Base):
    """A finding ("ReportFinding" in Nessus nomenclature) from a scan."""

    __tablename__ = "report_finding"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scanner_plugin_plugin_id", "scanner_plugin_scanner_name"],
            ["scanner_plugin.plugin_id", "scanner_plugin.scanner_type_name"],
        ),
        UniqueConstraint("scan_id", "item_index"),
        Index(
            "ix_report_finding_identity",
            "scanner_plugin_plugin_id",
            "scanner_plugin_scanner_name",
            "protocol",
            "port",
            "plugin_output_sha256",
        ),
        Index("ix_report_finding_port", "port", "protocol"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("report_host_scan_metadata.id"))
    item_index: Mapped[int]  # position of this <ReportItem> within its <ReportHost>
    scanner_plugin_plugin_id: Mapped[str]
    scanner_plugin_scanner_name: Mapped[str]
    protocol: Mapped[str]
    port: Mapped[int] = mapped_column(CheckConstraint("port >= 0 AND 65535 >= port"))

    title: Mapped[str]
    description: Mapped[str]
    severity: Mapped[int] = mapped_column(CheckConstraint("severity >= 0 AND 4 >= severity"))
    solution: Mapped[str]
    plugin_output: Mapped[str]
    plugin_output_sha256: Mapped[str]
    service: Mapped[str]
    risk: Mapped[str]

    scan: Mapped["ReportHostScanMetadata"] = relationship(back_populates="findings")
    scanner_plugin: Mapped[ScannerPlugin] = relationship(back_populates="findings")

    report_host: AssociationProxy["ReportHost"] = association_proxy("scan", "report_host")

    @validates("port")
    def validate_port(self, key: str, value: int) -> int:
        port = int(value)
        if not 65535 >= port >= 0:
            raise ValueError(f"Invalid report_finding.port: {key}={value}")
        return port

    @validates("severity")
    def validate_severity(self, key: str, value: int) -> int:
        severity = int(value)
        if not 0 <= severity <= 4:
            raise ValueError(f"Invalid report_finding.severity: {key}={value}")
        return severity

    @validates("plugin_output")
    def _hash_output(self, key: str, value: str) -> str:
        self.plugin_output_sha256 = hashlib.sha256(value.encode("utf-8")).hexdigest()
        return value
