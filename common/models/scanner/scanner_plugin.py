from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from common.models.base import Base

if TYPE_CHECKING:
    from common.models.report_finding.finding import ReportFinding
    from common.models.scanner.scanner_type import ScannerType


class ScannerPlugin(Base):
    """A scanner plugin from a scanner."""

    __tablename__ = "scanner_plugin"

    # plugin_id = Column(String, primary_key=True)
    plugin_id: Mapped[str] = mapped_column(primary_key=True)
    # scanner_type_name = Column(String, ForeignKey("scanner_type.name"), primary_key=True)
    scanner_type_name: Mapped[str] = mapped_column(ForeignKey("scanner_type.name"), primary_key=True)
    # plugin_type = Column(String, nullable=False)
    plugin_type: Mapped[str]

    # scanner_type = relationship("ScannerType", back_populates="plugins")
    scanner_type: Mapped["ScannerType"] = relationship(back_populates="plugins")
    # findings = relationship("ReportFinding", back_populates="scanner_plugin")
    findings: Mapped[list["ReportFinding"]] = relationship(back_populates="scanner_plugin")
