from sqlalchemy import Column, ForeignKey, String
from sqlalchemy.orm import relationship

from common.models.base import Base


class ScannerPlugin(Base):
    """A scanner plugin from a scanner."""

    __tablename__ = "scanner_plugin"

    plugin_id = Column(String, primary_key=True)
    scanner_type_name = Column(String, ForeignKey("scanner_type.name"), primary_key=True)
    plugin_type = Column(String, nullable=False)

    scanner_type = relationship("ScannerType", back_populates="plugins")
    findings = relationship("ReportFinding", back_populates="scanner_plugin")
