import datetime
import hashlib
import logging
import os
from sys import stdout

import lxml.etree as ET
import progressbar
from sqlalchemy import create_engine, event, select
from sqlalchemy.dialects import sqlite
from sqlalchemy.orm import Session

from common.models.base import Base
from common.models.report_finding.finding import ReportFinding
from common.models.report_host.host import ReportHost
from common.models.report_host.host_scan_metadata import ReportHostScanMetadata
from common.models.scanner.scan_job import ScanJob
from common.models.scanner.scanner_plugin import ScannerPlugin
from common.models.scanner.scanner_type import ScannerType
from common.utils import (
    DuplicateScanFileError,
    MalformedNessusError,
    get_file_sha256,
    get_host_properties_dict,
    get_nessus_scan_preferences,
    get_required_attribute,
    get_required_child_text,
    get_required_tag_value,
    iterparse_nessus,
    str_to_bool,
)

logger = logging.getLogger(__name__)
# url = "sqlite:///testing.db"
# url = "sqlite://"
ENGINE = None

# for now, only Nessus scans
SCANNER = "TenableNessusPro"

_INSERT_BY_DIALECT = {"sqlite": sqlite.insert, "postgresql": sqlite.insert}


def init_db(url="", echo=False) -> None:
    global ENGINE
    url = f"sqlite:///{url}"
    logging.debug(f"Initializing DB with url {url} and echo={echo}")
    ENGINE = create_engine(url=url, echo=echo)

    @event.listens_for(ENGINE, "connect")
    def set_sqlite_pragma(dbapi_connection, dbapi_connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    logging.debug("Creating tables if they do not exist")
    Base.metadata.create_all(ENGINE)


def insert_ignore_existing(session: Session, model, rows: list[dict], key_columns: list[str]) -> None:
    """Insert rows, skipping any which already exist."""
    if not rows:
        return
    insert = _INSERT_BY_DIALECT[session.get_bind().dialect.name]
    session.execute(insert(model).on_conflict_do_nothing(index_elements=key_columns), rows)


def insert_scan_details(args, input_file: str):

    file_sha256 = get_file_sha256(input_file)
    policy_name, preferences = get_nessus_scan_preferences(input_file)
    ctx = f'"{input_file}": <Policy>'

    bar_widgets = lambda _: [
        " ",
        progressbar.Counter(),
        " ",
        progressbar.BouncingBar(marker="=", left="[", right="]"),
        " ",
        progressbar.Timer(),
    ]

    with Session(ENGINE) as session, progressbar.MultiBar(fd=stdout) as both_bar:
        # host_bar, host_metadata_bar, finding_bar, scanner_plugin_bar = None, None, None, None
        host_bar, finding_bar = None, None

        if not args.debug:
            both_bar["Hosts"] = progressbar.ProgressBar(
                widgets=bar_widgets("Hosts"), max_value=progressbar.UnknownLength
            )
            # both_bar["HostMetadata"] = progressbar.ProgressBar(widgets=bar_widgets("HostMetadata"), max_value=progressbar.UnknownLength)
            both_bar["Findings"] = progressbar.ProgressBar(
                widgets=bar_widgets("Findings"), max_value=progressbar.UnknownLength
            )
            # both_bar["ScannerPlugins"] = progressbar.ProgressBar(widgets=bar_widgets("ScannerPlugins"), max_value=progressbar.UnknownLength)

            host_bar = both_bar["Hosts"]
            # host_metadata_bar = both_bar["HostMetadata"]
            finding_bar = both_bar["Findings"]
            # scanner_plugin_bar = both_bar["ScannerPlugins"]

        logger.debug(f"Getting or creating scanner type {SCANNER}")
        ScannerType.get_or_create(session, name=SCANNER)

        duplicate_scan_job = session.scalars(select(ScanJob).filter_by(file_sha256=file_sha256)).one_or_none()

        if duplicate_scan_job is not None:
            if duplicate_scan_job.ingesting_completed_at is not None and args.raise_on_duplicate:
                raise DuplicateScanFileError(
                    f'Scan file "{input_file}" was already ingested as scan job {duplicate_scan_job.id} '
                    f"at {duplicate_scan_job.ingesting_completed_at:%Y-%m-%d %H:%M} UTC"
                )
            logger.warning(
                f'Scan file "{input_file}" was already ingested as scan job {duplicate_scan_job.id}; '
                f"restoring any missing data"
            )
        else:
            logger.debug(f'Creating scan job for file "{input_file}" with SHA256 {file_sha256}')
            scan_name = get_required_tag_value(preferences, "scan_name", ctx)
            report_task_id = get_required_tag_value(preferences, "report_task_id", ctx)
            plugin_feed_version = get_required_tag_value(preferences, "loaded_plugin_set", ctx)
            scan_start_time = datetime.datetime.fromtimestamp(
                int(get_required_tag_value(preferences, "scan_start_timestamp", ctx)), tz=datetime.UTC
            )
            scan_end_time = datetime.datetime.fromtimestamp(
                int(get_required_tag_value(preferences, "scan_end_timestamp", ctx)), tz=datetime.UTC
            )

            raw_host_timeout_minutes_value = preferences.get("scan.host_timeout_minutes", None)
            host_timeout_minutes = (
                int(raw_host_timeout_minutes_value) if raw_host_timeout_minutes_value is not None else None
            )

            duplicate_scan_job = ScanJob(
                file_name=os.path.basename(input_file),
                file_sha256=file_sha256,
                scanner_type_name=SCANNER,
                scan_name=scan_name,
                policy_name=policy_name,
                report_task_id=report_task_id,
                plugin_feed_version=plugin_feed_version,
                scan_start_time=scan_start_time,
                scan_end_time=scan_end_time,
                host_timeout_minutes=host_timeout_minutes,
            )
            session.add(duplicate_scan_job)
            session.commit()

        for _, host in iterparse_nessus(input_file, tag="ReportHost"):
            host_props = get_host_properties_dict(host.find("HostProperties"))

            ip = host_props.get("host-ip")
            fqdn = host_props.get("host-fqdn")
            reported_name = host.get("name", None)
            report_host_name = reported_name or fqdn or ip
            host_ctx = f'"{input_file}": host {report_host_name!r}'

            scan_start = datetime.datetime.fromtimestamp(
                int(get_required_tag_value(host_props, "HOST_START_TIMESTAMP", host_ctx)), tz=datetime.UTC
            )
            scan_end = datetime.datetime.fromtimestamp(
                int(get_required_tag_value(host_props, "HOST_END_TIMESTAMP", host_ctx)), tz=datetime.UTC
            )

            raw_is_credentialed_scan_value = host_props.get("Credentialed_Scan")
            try:
                host_was_credentialed_scan = (
                    str_to_bool(raw_is_credentialed_scan_value) if raw_is_credentialed_scan_value is not None else None
                )
            except ValueError as e:
                raise MalformedNessusError(f"{e} for 'credentialed_scan' in {host_ctx}") from e

            logger.debug(f"Getting or creating report host {report_host_name} with IP {ip} and FQDN {fqdn}")
            ReportHost.get_or_create(
                session, name=report_host_name, ip_address=ip, defaults=dict(fqdn=fqdn, json=host_props)
            )

            if not args.debug:
                assert host_bar is not None, "host_bar should not be None at this point"
                host_bar.increment()

            logger.debug(f"Getting or creating scan metadata for host {report_host_name} with IP {ip} and FQDN {fqdn}")
            scan = ReportHostScanMetadata.get_or_create(
                session,
                scan_job_id=duplicate_scan_job.id,
                report_host_name=report_host_name,
                report_host_ip_address=ip,
                scanner_type_name=SCANNER,
                scan_start=scan_start,
                scan_end=scan_end,
                defaults=dict(credentialed_scan=host_was_credentialed_scan),
            )

            # if not args.debug:
            #     assert host_metadata_bar is not None, "host_bar should not be None at this point"
            #     host_metadata_bar.increment()

            session.flush()

            host_findings = []
            for item_index, (_, finding) in enumerate(ET.iterwalk(host, tag="ReportItem")):
                item_ctx = f"{host_ctx}, a <ReportItem>"
                plugin_id = get_required_attribute(finding, "pluginID", item_ctx)
                port = int(get_required_attribute(finding, "port", item_ctx))
                protocol = get_required_attribute(finding, "protocol", item_ctx)
                finding_ctx = f"{host_ctx}, plugin {plugin_id} {protocol}/{port}"

                service = get_required_attribute(finding, "svc_name", finding_ctx)
                plugin_name = get_required_attribute(finding, "pluginName", finding_ctx)
                severity = int(get_required_attribute(finding, "severity", finding_ctx))
                description = get_required_child_text(finding, "description", finding_ctx)
                solution = get_required_child_text(finding, "solution", finding_ctx)
                risk = get_required_child_text(finding, "risk_factor", finding_ctx)
                plugin_type = get_required_child_text(finding, "plugin_type", finding_ctx)
                # not all plugins report plugin_output; default to empty string
                plugin_output = finding.findtext("plugin_output", "")

                assert scan is not None, "scan should not be None at this point"

                logger.debug(f"Getting or creating scanner plugin {plugin_id} ({plugin_name}) with type {plugin_type}")
                ScannerPlugin.get_or_create(
                    session, plugin_id=plugin_id, scanner_type_name=SCANNER, defaults=dict(plugin_type=plugin_type)
                )

                # if not args.debug:
                #     assert scanner_plugin_bar is not None, "scanner_plugin_bar should not be None at this point"
                #     scanner_plugin_bar.increment()

                host_findings.append(
                    dict(
                        scan_id=scan.id,
                        item_index=item_index,
                        scanner_plugin_plugin_id=plugin_id,
                        scanner_plugin_scanner_name=SCANNER,
                        protocol=protocol,
                        port=port,
                        plugin_output_sha256=hashlib.sha256(plugin_output.encode("utf-8")).hexdigest(),
                        title=plugin_name,
                        description=description,
                        severity=severity,
                        solution=solution,
                        plugin_output=plugin_output,
                        service=service,
                        risk=risk,
                    )
                )

                if not args.debug:
                    assert finding_bar is not None, "finding_bar should not be None at this point"
                    finding_bar.increment()
                finding.clear()

            session.flush()
            insert_ignore_existing(session, ReportFinding, host_findings, ["scan_id", "item_index"])
            session.commit()
            host.clear()

        duplicate_scan_job.ingesting_completed_at = datetime.datetime.now(datetime.UTC)
        session.commit()

        if not args.debug:
            assert finding_bar is not None, "finding_bar should not be None at this point"
            assert host_bar is not None, "host_bar should not be None at this point"
            # assert host_metadata_bar is not None, "host_metadata_bar should not be None at this point"
            # assert scanner_plugin_bar is not None, "scanner_plugin_bar should not be None at this point"
            finding_bar.finish()
            host_bar.finish()
            # host_metadata_bar.finish()
            # scanner_plugin_bar.finish()
