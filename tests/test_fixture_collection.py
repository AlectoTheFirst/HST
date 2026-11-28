"""The collection file of a fixture run writes the side-store tables and the device entries of a
collection run (`hst.app.fixture_collection`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from hst.app import fixture_collection
from hst.core.config import Settings

pytest.importorskip("pyarrow", reason="the side store needs the sidestore extra")

DEMO = Path(__file__).parents[1] / "fixtures" / "demo-enterprise" / "estate-v3.yaml"
CTS = 1_795_845_600_000


def test_a_fixture_without_a_collection_file_has_no_collection(tmp_path):
    assert fixture_collection.read(tmp_path / "estate.yaml") is None


def test_each_device_is_one_fetch_whose_run_names_its_side_store_files(tmp_path):
    settings = Settings(_env_file=None, hst_data_dir=tmp_path)
    collection = fixture_collection.read(DEMO)
    assert collection is not None

    files, devices = fixture_collection.write(settings, collection, CTS)

    by_run = {entry.run_id: entry for entry in files}
    gateway = next(device for device in devices if device.device_uids == ["dev:dc1-cpfw-01"])
    assert gateway.outcome == "collected" and gateway.fetch_started_ms == CTS
    assert gateway.effective_run is not None and gateway.effective_run.startswith(f"{CTS}-")
    rib = by_run[gateway.effective_run]
    assert (rib.kind, rib.table, rib.row_count, rib.device_uids) == (
        "sidestore",
        "rib",
        2,
        ["dev:dc1-cpfw-01"],
    )
    assert (tmp_path / rib.path).is_file()
    assert gateway.tables["rib"].status == "complete" and gateway.tables["rib"].path == rib.path
    assert gateway.tables["arp"].status == "complete-empty"
    assert {table.observed_ms for table in gateway.tables.values()} == {CTS}
    assert len({device.effective_run for device in devices}) == len(devices)
