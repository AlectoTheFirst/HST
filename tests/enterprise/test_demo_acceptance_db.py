"""The connections of the demo applications get their answers from `symbolic-v2`.

The fixture publishes `estate-v3.yaml` as a new run with `fixture_runs.publish`, as the
demo load does. Each connection of `fixtures/demo-enterprise/apps` is compiled with
`resolve_application` and answered by `assessment.service.execute`, as an application
check does.
"""

from __future__ import annotations

import importlib
import os
import time
from pathlib import Path

import pytest

from hst.core.config import Settings

URI = os.environ.get("NEO4J_TEST_URI")
DEMO = Path(__file__).parents[2] / "fixtures" / "demo-enterprise"
# The bound of one connection and of the whole module, in seconds.
CONNECTION_SECONDS = 60
MODULE_SECONDS = 720

pytestmark = [pytest.mark.db, pytest.mark.skipif(not URI, reason="NEO4J_TEST_URI not set")]

# The answer of each connection and 1 gap code of the answer. The gap is None for a decided answer.
EXPECTED: dict[str, tuple[str, str | None]] = {
    "webshop-production/clients-to-vip": ("not-established", "SOURCE_ATTACHMENT_UNKNOWN"),
    "webshop-production/web-to-api": ("not-established", "MODEL_SCOPE_INCOMPLETE"),
    "webshop-production/api-to-db": ("holds", None),
    "payments-production/clients-to-vip": ("not-established", "SOURCE_ATTACHMENT_UNKNOWN"),
    "payments-production/web-to-api": ("not-established", "MODEL_SCOPE_INCOMPLETE"),
    "payments-production/api-to-db": ("holds", None),
    "claims-portal-production/agents-to-vip": ("not-established", "SOURCE_ATTACHMENT_UNKNOWN"),
    "claims-portal-production/web-to-app": ("holds", None),
    "claims-portal-production/app-to-db": ("not-established", "MODEL_SCOPE_INCOMPLETE"),
    "intranet-production/employees-to-vip": ("not-established", "SOURCE_ATTACHMENT_UNKNOWN"),
    "intranet-production/web-to-db": ("holds", None),
    "intranet-production/web-to-search": ("not-established", "MODEL_SCOPE_INCOMPLETE"),
    "data-warehouse-production/ingest-to-etl": ("not-established", "MODEL_SCOPE_INCOMPLETE"),
    "data-warehouse-production/etl-to-db": ("holds", None),
    "data-warehouse-production/reporting-to-db": ("does-not-hold", None),
}


def _cleanup(s):
    s.run("MATCH ()-[r]->() WHERE r._scope = 'reasoner' DELETE r").consume()
    s.run(
        "MATCH (n:Obj) WHERE n._scope IN ['fixture:estate', 'meta:runs', 'meta:cycle', 'meta:cycles'] "
        "DETACH DELETE n"
    ).consume()


def _requests(reference: dict) -> dict[str, dict]:
    """The compiled request of each connection of the demo applications."""
    from hst.applications.models import BusinessApplicationDefinition
    from hst.applications.resolution import StaticInventoryReader, resolve_application
    from hst.applications.yaml_format import parse_application_source

    requests: dict[str, dict] = {}
    for path in sorted((DEMO / "apps").glob("*.yaml")):
        definition = parse_application_source(path.read_text()).document
        assert isinstance(definition, BusinessApplicationDefinition)
        resolved = resolve_application(
            definition, revision=1, snapshot=reference, reader=StaticInventoryReader({})
        )
        for connection in resolved["connections"]:
            key = f"{definition.id}/{connection['id']}"
            assert connection["readiness"] == "ready", (key, connection["issues"])
            requests[key] = connection["request"]
    return requests


def _measure(settings: Settings, reference: dict, request: dict, seconds: float) -> tuple:
    """The verdict, the sorted gap codes and the stop reason of one connection."""
    from hst.assessment.models import Analyze
    from hst.assessment.service import execute
    from hst.results.words import ANSWER_OF_VALUE

    options = Analyze(kind="evaluate").model_dump(mode="json")
    options["limits"]["max_seconds"] = seconds
    result = execute(
        settings,
        {
            "definition": {"request": request, "mode": "possible", "intents": []},
            "analysis": options,
            "snapshot_refs": [reference],
        },
    )
    value_of_answer = {answer: value for value, answer in ANSWER_OF_VALUE.items()}
    after = result["outcomes"]["after"]["result"]
    return (
        value_of_answer.get(after.get("answer"), str(after.get("answer"))),
        tuple(sorted(result.get("missing_evidence") or ())),
        result.get("stop_reason"),
    )


@pytest.fixture(scope="module")
def answers(tmp_path_factory):
    """The answer of each connection: the verdict, the gap codes and the stop reason.
    A connection after the module bound is `not-measured`. An exception is the answer
    `error` with the exception text."""
    from neo4j import GraphDatabase

    from hst.app import fixture_runs
    from hst.app.crypto import generate_key
    from hst.assessment.service import snapshot_reference
    from hst.core import db as dbmod
    from hst.core.fixtures import load_fixture

    if os.environ.get("HST_SYMBOLIC_REQUIRE") == "1":
        importlib.import_module("dd.cudd")
    else:
        pytest.importorskip("dd.cudd", reason="native symbolic wheel required for these tests")
    live = Settings(_env_file=None).neo4j_uri
    if dbmod.same_endpoint(URI or "", live):
        pytest.exit("NEO4J_TEST_URI is the configured database", returncode=2)
    settings = Settings(
        _env_file=None,
        neo4j_uri=URI,
        neo4j_user=os.environ.get("NEO4J_TEST_USER", "neo4j"),
        neo4j_password=os.environ["NEO4J_TEST_PASSWORD"],
        neo4j_database=os.environ.get("NEO4J_TEST_DATABASE", "neo4j"),
        hst_secret_key=generate_key(),
        hst_data_dir=tmp_path_factory.mktemp("demo-acceptance"),
        analysis_engine="symbolic-v2",
        analysis_timeout_s=CONNECTION_SECONDS,
    )
    driver = GraphDatabase.driver(URI, auth=(settings.neo4j_user, settings.neo4j_password))
    with driver.session(database=settings.neo4j_database) as s:
        dbmod.init_db(s)
        _cleanup(s)
        estate = DEMO / "estate-v3.yaml"
        fixture_runs.publish(s, settings, load_fixture(estate), estate, new_run=True)
    try:
        reference = snapshot_reference(settings)
        deadline = time.monotonic() + MODULE_SECONDS
        measured: dict[str, tuple] = {}
        for key, request in _requests(reference).items():
            if time.monotonic() > deadline:
                measured[key] = ("not-measured", (), None)
                continue
            try:
                measured[key] = _measure(settings, reference, request, CONNECTION_SECONDS)
            except Exception as exc:
                measured[key] = ("error", (f"{type(exc).__name__}: {exc}"[:300],), None)
        yield measured
    finally:
        with driver.session(database=settings.neo4j_database) as s:
            _cleanup(s)
        driver.close()


def test_each_connection_of_the_demo_applications_has_an_expected_answer(answers):
    assert sorted(answers) == sorted(EXPECTED)


def _found(key: str, verdict: str, gaps: tuple[str, ...]) -> tuple[str, object]:
    gap = EXPECTED.get(key, ("", None))[1]
    if gap is None:
        return verdict, gaps or None
    return verdict, gap if gap in gaps else gaps


def test_each_connection_gets_its_expected_answer(answers):
    found = {key: _found(key, verdict, gaps) for key, (verdict, gaps, _stop) in answers.items()}
    stops = {key: stop for key, (_verdict, _gaps, stop) in answers.items() if stop}
    assert found == EXPECTED, stops
