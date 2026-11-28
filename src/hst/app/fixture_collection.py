"""The collection of a fixture run: the side-store tables and the manifest device entries that a
collection run writes for the devices of the fixture.

The file `<fixture stem>.collection.yaml` next to the fixture holds, for each device, the
source, the host, the Device uids, the section outcomes and the rows and statements of each
side-store table, as the collector of the device returns them (`Collector.side_tables`,
`Collector.table_outcomes`). A fixture without the file has no collection.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from hst.core import Settings
from hst.core import manifest as snapshot_manifest
from hst.core.model import SectionOutcome, TableOutcome

# The section statuses that make a collected device `partial` (`runs_exec._device_outcome`).
_DEGRADED_SECTIONS = frozenset({"failed", "unauthorized", "malformed", "partial"})


class CollectedTable(BaseModel):
    """One side-store table of a device. `rows` are the rows that the collector returns.
    `stated` is the statement of the collector for the table. `unread` names the feeding
    sections that did not answer (`collectors.base.unread_table_feeds`)."""

    model_config = ConfigDict(extra="forbid")

    rows: list[dict] = Field(default_factory=list)
    stated: TableOutcome | None = None
    unread: str | None = None


class CollectedDevice(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1)
    host: str = Field(min_length=1)
    device_uids: list[str] = Field(min_length=1)
    parser_version: str | None = None
    sections: dict[str, SectionOutcome] = Field(default_factory=dict)
    expected_sections: list[str] = Field(default_factory=list)
    tables: dict[str, CollectedTable] = Field(default_factory=dict)


class Collection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    devices: list[CollectedDevice]


def path_of(fixture: Path) -> Path:
    return fixture.with_name(f"{fixture.stem}.collection.yaml")


def read(fixture: Path) -> Collection | None:
    """The collection of the fixture at `fixture`, or None when it has no collection file."""
    path = path_of(fixture)
    if not path.is_file():
        return None
    with path.open(encoding="utf-8") as fh:
        return Collection.model_validate(yaml.safe_load(fh))


def write(
    settings: Settings, collection: Collection, cts: int
) -> tuple[list[snapshot_manifest.FileEntry], list[snapshot_manifest.DeviceEntry]]:
    """Write the side-store tables of each device of `collection` as run `cts` writes them, and
    return the file entries and the device entries of the manifest.

    Each device is one fetch at `cts` with its own run id (`collectors.base.new_run_id`). The
    fetch window, the ingest time and the observation time of each table are `cts`. The clock
    declaration is the one of the collector host (`Settings.collector_clock_quality`)."""
    from hst.collectors.base import empty_table_outcome, new_run_id, written_table_outcome
    from hst.core import sidestore

    quality = settings.collector_clock_quality
    files: list[snapshot_manifest.FileEntry] = []
    devices: list[snapshot_manifest.DeviceEntry] = []
    for device in collection.devices:
        run_id = new_run_id(cts)
        tables: dict[str, TableOutcome] = {}
        for name, table in sorted(device.tables.items()):
            written = (
                sidestore.write_table(
                    settings.sidestore_dir,
                    name,
                    device.source,
                    device.host,
                    run_id,
                    table.rows,
                    snapshot_ts=cts,
                    row_group_rows=settings.sidestore_row_group_rows,
                )
                if table.rows
                else None
            )
            if written is None:
                outcome = table.stated or empty_table_outcome(table.unread)
            else:
                files.append(snapshot_manifest.file_entry(settings, written))
                outcome = written_table_outcome(
                    len(table.rows),
                    written.resolve().relative_to(settings.hst_data_dir.resolve()).as_posix(),
                    table.unread,
                    table.stated,
                )
            tables[name] = outcome.model_copy(
                update={"observed_ms": cts, "parser_version": device.parser_version}
            )
        partial = any(section.status in _DEGRADED_SECTIONS for section in device.sections.values())
        devices.append(
            snapshot_manifest.DeviceEntry(
                source=device.source,
                host=device.host,
                outcome="partial" if partial else "collected",
                fetch_ts_ms=cts,
                fetch_started_ms=cts,
                fetch_finished_ms=cts,
                ingested_ms=cts,
                clock_quality=quality,
                clock_source="collector-fetch-window" if quality == "trusted" else "",
                clock_assumption=settings.collector_clock_assumption,
                effective_run=run_id,
                sections=dict(device.sections),
                expected_sections=list(device.expected_sections),
                tables=tables,
                device_uids=sorted(set(device.device_uids)),
            )
        )
    return files, devices
