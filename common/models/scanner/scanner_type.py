from sqlalchemy import Column, String
from sqlalchemy.orm import relationship

from common.models.base import Base


class ScannerType(Base):
    """A unique scanner, such as 'Tenable Nessus Pro' or 'Acunetix'."""

    __tablename__ = "scanner_type"

    name = Column(String, primary_key=True, unique=True)

    plugins = relationship("ScannerPlugin", back_populates="scanner_type")

    # scans = relationship("ScanJob", back_populates="scanner_type")
