from typing import TYPE_CHECKING

from sqlalchemy.orm import Mapped, mapped_column, relationship

from common.models.base import Base

if TYPE_CHECKING:
    from common.models.scanner.scan_job import ScanJob
    from common.models.scanner.scanner_plugin import ScannerPlugin


class ScannerType(Base):
    """A unique scanner, such as 'Tenable Nessus Pro' or 'Acunetix'."""

    __tablename__ = "scanner_type"

    # name = Column(String, primary_key=True, unique=True)
    name: Mapped[str] = mapped_column(primary_key=True)

    # plugins = relationship("ScannerPlugin", back_populates="scanner_type")
    plugins: Mapped[list["ScannerPlugin"]] = relationship(back_populates="scanner_type")

    scan_jobs: Mapped[list["ScanJob"]] = relationship(back_populates="scanner_type")
