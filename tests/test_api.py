from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from solsoc import __version__  # noqa: E402
from solsoc.api import create_app  # noqa: E402


@pytest.mark.parametrize("path, model", [("/triage", "TriageRequest"), ("/explain", "ExplainRequest")])
def test_post_endpoints_take_a_json_body(path, model):
    """Models defined inside create_app() were read as query parameters: every call got a 422."""
    operation = create_app().openapi()["paths"][path]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["$ref"].endswith(f"/{model}")
    assert not [p for p in operation.get("parameters", []) if p["in"] == "query"]


def test_api_reports_the_package_version():
    assert create_app().version == __version__
