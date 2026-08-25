from typing import List, Optional
from datetime import datetime
from sqlalchemy import create_engine, Column, String, Integer, Float, ForeignKey, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from ...core.ports.repository import RepositoryPort
from ...core.models.scan import ScanResult
from ...core.models.host import Host as DomainHost
from ...core.models.port import Port as DomainPort

Base = declarative_base()

class DBScan(Base):
    __tablename__ = "scans"
    id = Column(String, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    target_range = Column(String, nullable=False)
    hosts = relationship("DBHost", back_populates="scan", cascade="all, delete-orphan")

class DBHost(Base):
    __tablename__ = "hosts"
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    ip = Column(String, nullable=False)
    mac = Column(String)
    os_family = Column(String)
    response_time = Column(Float)
    scan = relationship("DBScan", back_populates="hosts")
    ports = relationship("DBPort", back_populates="host", cascade="all, delete-orphan")

class DBPort(Base):
    __tablename__ = "ports"
    id = Column(Integer, primary_key=True, autoincrement=True)
    host_id = Column(Integer, ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False)
    number = Column(Integer, nullable=False)
    protocol = Column(String, nullable=False)
    state = Column(String, nullable=False)
    service = Column(String)
    version = Column(String)
    host = relationship("DBHost", back_populates="ports")


class SQLiteRepository(RepositoryPort):
    def __init__(self, db_path: str = "sqlite:///tfm_scans.db"):
        self.engine = create_engine(db_path)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)

    def save_scan(self, scan_result: ScanResult) -> None:
        session = self.Session()
        try:
            db_scan = DBScan(
                id=scan_result.id,
                timestamp=scan_result.timestamp,
                target_range=scan_result.target_range
            )
            for domain_host in scan_result.hosts:
                db_host = DBHost(
                    ip=domain_host.ip,
                    mac=domain_host.mac,
                    os_family=domain_host.os_family,
                    response_time=domain_host.response_time
                )
                for domain_port in domain_host.open_ports:
                    db_port = DBPort(
                        number=domain_port.number,
                        protocol=domain_port.protocol,
                        state=domain_port.state,
                        service=domain_port.service,
                        version=domain_port.version
                    )
                    db_host.ports.append(db_port)
                db_scan.hosts.append(db_host)
            
            session.add(db_scan)
            session.commit()
        except Exception as e:
            session.rollback()
            raise e
        finally:
            session.close()

    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        session = self.Session()
        try:
            db_scan = session.query(DBScan).filter(DBScan.id == scan_id).first()
            if not db_scan:
                return None
            
            scan_result = ScanResult(
                target_range=db_scan.target_range,
                id=db_scan.id,
                timestamp=db_scan.timestamp
            )
            for db_host in db_scan.hosts:
                domain_host = DomainHost(
                    ip=db_host.ip,
                    mac=db_host.mac,
                    os_family=db_host.os_family,
                    response_time=db_host.response_time
                )
                for db_port in db_host.ports:
                    domain_port = DomainPort(
                        number=db_port.number,
                        protocol=db_port.protocol,
                        state=db_port.state,
                        service=db_port.service,
                        version=db_port.version
                    )
                    domain_host.add_port(domain_port)
                scan_result.add_host(domain_host)
            return scan_result
        finally:
            session.close()

    def list_scans(self) -> List[ScanResult]:
        session = self.Session()
        try:
            db_scans = session.query(DBScan).all()
            results = []
            for db_scan in db_scans:
                scan_result = ScanResult(
                    target_range=db_scan.target_range,
                    id=db_scan.id,
                    timestamp=db_scan.timestamp
                )
                for db_host in db_scan.hosts:
                    domain_host = DomainHost(
                        ip=db_host.ip,
                        mac=db_host.mac,
                        os_family=db_host.os_family,
                        response_time=db_host.response_time
                    )
                    for db_port in db_host.ports:
                        domain_port = DomainPort(
                            number=db_port.number,
                            protocol=db_port.protocol,
                            state=db_port.state,
                            service=db_port.service,
                            version=db_port.version
                        )
                        domain_host.add_port(domain_port)
                    scan_result.add_host(domain_host)
                results.append(scan_result)
            return results
        finally:
            session.close()

    def delete_scan(self, scan_id: str) -> bool:
        session = self.Session()
        try:
            db_scan = session.query(DBScan).filter(DBScan.id == scan_id).first()
            if db_scan:
                session.delete(db_scan)
                session.commit()
                return True
            return False
        except Exception as e:
            session.rollback()
            raise e
        finally:
            session.close()
