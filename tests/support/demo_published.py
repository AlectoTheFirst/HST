"""The demo estate published as the demo load publishes it, and the network of a request
read as an evaluation context reads it (`assessment.service.EvaluationContext`)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from hst.core.config import Settings

DEMO = Path(__file__).parents[2] / "fixtures" / "demo-enterprise"


def _cleanup(s: Any) -> None:
    s.run("MATCH ()-[r]->() WHERE r._scope = 'reasoner' DELETE r").consume()
    s.run(
        "MATCH (n:Obj) WHERE n._scope IN ['fixture:estate', 'meta:runs', 'meta:cycle', 'meta:cycles'] "
        "DETACH DELETE n"
    ).consume()


@contextmanager
def published_demo(uri: str, data_dir: Path, *, timeout_s: float = 60) -> Iterator[tuple[Settings, dict]]:
    """Publish `estate-v3.yaml` as a new run with `fixture_runs.publish` and yield the
    settings of the symbolic engine and the snapshot reference of the run. The settings
    hold the trusted clock declaration that the chart requires of a demo instance."""
    from neo4j import GraphDatabase

    from hst.app import fixture_runs
    from hst.app.crypto import generate_key
    from hst.assessment.service import snapshot_reference
    from hst.core import db as dbmod
    from hst.core.fixtures import load_fixture

    if dbmod.same_endpoint(uri, Settings(_env_file=None).neo4j_uri):
        pytest.exit("NEO4J_TEST_URI is the configured database", returncode=2)
    settings = Settings(
        _env_file=None,
        neo4j_uri=uri,
        neo4j_user=os.environ.get("NEO4J_TEST_USER", "neo4j"),
        neo4j_password=os.environ["NEO4J_TEST_PASSWORD"],
        neo4j_database=os.environ.get("NEO4J_TEST_DATABASE", "neo4j"),
        hst_secret_key=generate_key(),
        hst_data_dir=data_dir,
        analysis_engine="symbolic-v2",
        analysis_timeout_s=timeout_s,
        collector_clock_quality="trusted",
        collector_clock_assumption="the demo load stamps each fetch window with the clock of the test host",
    )
    driver = GraphDatabase.driver(uri, auth=(settings.neo4j_user, settings.neo4j_password))
    try:
        with driver.session(database=settings.neo4j_database) as s:
            dbmod.init_db(s)
            _cleanup(s)
            estate = DEMO / "estate-v3.yaml"
            fixture_runs.publish(s, settings, load_fixture(estate), estate, new_run=True)
        yield settings, snapshot_reference(settings)
    finally:
        with driver.session(database=settings.neo4j_database) as s:
            _cleanup(s)
        driver.close()


@dataclass
class PinnedDemo:
    """The pinned session, the snapshot and the whole-run graph of the published demo."""

    session: Any
    snapshot: Any
    graph: Any

    def network(self, request: Any) -> Any:
        """The network of `request` with the routing tables of the snapshot."""
        from hst.assessment import evaluation as ev
        from hst.core import bgpsource, ospfsource, ribsource

        readers = (
            ribsource.for_snapshot(self.snapshot),
            bgpsource.for_snapshot(self.snapshot),
            ospfsource.for_snapshot(self.snapshot),
        )
        try:
            return ev.load_network(
                self.session, request, rib_source=readers[0], bgp_source=readers[1], ospf_source=readers[2]
            )
        finally:
            for reader in readers:
                reader.close()


@contextmanager
def pinned_demo(settings: Settings, reference: dict) -> Iterator[PinnedDemo]:
    """The published demo, read through the session of the snapshot."""
    from hst import path as pathmod
    from hst.analysis_model.graph import load_graph
    from hst.core import db, snapshot

    with db.session(settings) as raw:
        snap = snapshot.resolve(raw, settings, int(reference["snapshot"]))
        session = pathmod.pinned(raw, snap)
        yield PinnedDemo(session, snap, load_graph(session, snap, reference["manifest_sha256"]))
