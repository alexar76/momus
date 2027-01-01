"""momus.report@v1 costs money: it returns a whole report or refuses, and its schema says what whole means."""

from __future__ import annotations

from fastapi.testclient import TestClient

from momus.app import build_app
from momus.capabilities import MomusRuntime
from momus.config import MomusConfig


def _app(tmp_path, monkeypatch):
    monkeypatch.setenv("MOMUS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MOMUS_SIGNING_KEY_PATH", str(tmp_path / "k"))
    monkeypatch.setenv("MOMUS_LLM_PROVIDER", "offline")
    return build_app(MomusRuntime(MomusConfig.from_env()))


def test_an_unknown_scan_is_refused_and_not_sold_as_an_answer(tmp_path, monkeypatch):
    spec = {c.capability_id: c for c in __import__("momus.capabilities", fromlist=["build_spec"]).build_spec(
        MomusRuntime(MomusConfig.from_env())).capabilities}
    import asyncio

    import pytest
    with pytest.raises(ValueError, match="unknown_scan"):
        asyncio.run(spec["momus.report@v1"].handler({"scan_id": "no-such-scan"}))


def test_what_is_read_or_bought_names_its_required_members(tmp_path, monkeypatch):
    with TestClient(_app(tmp_path, monkeypatch)) as client:
        tools = {t["capability_id"]: t for t in client.get("/ai-market/v2/manifest").json()["tools"]}
        assert set(tools["momus.report@v1"]["output_schema"]["required"]) == {"scan_id", "counts", "findings", "records"}
        for name in ("momus.findings@v1", "momus.intel@v1"):
            answer = client.post("/ai-market/v2/invoke", json={"capability_id": name, "input": {}}).json()
            assert set(tools[name]["output_schema"]["required"]) <= set(answer["output"]), name
