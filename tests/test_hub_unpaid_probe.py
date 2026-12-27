"""The hub's unpaid-invoke probe must reach the payment gate, and only a payment refusal is a pass.

The fixture hub validates the request the way aimarket-hub does (`product_id` is required), before anything else.
"""
from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from momus.engine.scanner import Scanner
from momus.targets.hub import HubTarget

PEER = "https://peer.example"


def _tool(cap: str, *, source: str | None = "local", price: float = 0.05) -> dict:
    tool = {"capability_id": cap, "product_id": "prod-" + cap, "price_per_call_usd": price}
    return tool if source is None else {**tool, "source_hub": source}


class _Invoke(BaseModel):
    product_id: str
    capability_id: str
    source_hub: str = "local"
    input: dict = {}


def _hub(tools: list[dict], answers: dict[str, tuple[int, dict]]) -> tuple[httpx.ASGITransport, list[_Invoke]]:
    app, seen = FastAPI(), []

    @app.get("/ai-market/v2/manifest")
    async def manifest():
        return {"tools": tools}

    @app.post("/ai-market/v2/invoke")
    async def invoke(body: _Invoke):
        seen.append(body)
        status, content = answers[body.capability_id]
        return JSONResponse(content, status_code=status)

    return httpx.ASGITransport(app=app), seen


async def _scan(scanner, tools, answers):
    transport, seen = _hub(tools, answers)
    report = await Scanner(scanner, llm=None).scan([HubTarget("hub", "http://hub.local", transport=transport)])
    assert len(report.records) == 1
    return report.records[0], seen


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 402])
async def test_a_payment_refusal_of_a_complete_request_is_the_only_pass(scanner, status):
    record, seen = await _scan(scanner, [_tool("a")], {"a": (status, {"error": "payment_required"})})
    assert record.outcome == "no_finding", record.title
    assert [(s.product_id, s.source_hub) for s in seen] == [("prod-a", "local")]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 404, 409, 422, 429, 500, 502, 503])
async def test_any_other_refusal_is_inconclusive(scanner, status):
    record, _ = await _scan(scanner, [_tool("a")], {"a": (status, {"detail": "no"})})
    assert record.outcome == "inconclusive", record.title
    assert f"a: {status}" in record.detail


@pytest.mark.asyncio
async def test_a_request_the_hub_finds_incomplete_is_not_a_pass(scanner):
    tool = {k: v for k, v in _tool("a").items() if k != "product_id"}
    record, seen = await _scan(scanner, [tool], {"a": (402, {})})
    assert record.outcome == "inconclusive" and "422" in record.detail and not seen


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [{"success": True, "result": {"n": 1}}, {"output": {"n": 1}}, {"ok": True, "data": 1}])
async def test_work_served_unpaid_is_a_high_finding_in_every_answer_shape(scanner, body):
    record, _ = await _scan(scanner, [_tool("a")], {"a": (200, body)})
    assert (record.outcome, record.severity) == ("finding", "high"), record.title


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [{"success": False, "result": None}, {"ok": False, "error": "x"}, {"note": "hello"}])
async def test_a_200_that_delivers_nothing_is_neither_pass_nor_finding(scanner, body):
    record, _ = await _scan(scanner, [_tool("a")], {"a": (200, body)})
    assert record.outcome == "inconclusive", record.title


@pytest.mark.asyncio
async def test_the_hubs_own_capability_is_asked_before_a_routed_one(scanner):
    tools = [_tool("free", price=0), _tool("routed", source=PEER), _tool("own")]
    record, seen = await _scan(scanner, tools, {"own": (402, {}), "routed": (402, {}), "free": (200, {"result": 1})})
    assert record.outcome == "no_finding" and [s.capability_id for s in seen] == ["own"]


@pytest.mark.asyncio
async def test_a_routed_answer_names_the_provider(scanner):
    tools = [_tool("routed", source=PEER)]
    record, seen = await _scan(scanner, tools, {"routed": (402, {})})
    assert record.outcome == "no_finding" and PEER in record.detail and seen[0].source_hub == PEER
    record, _ = await _scan(scanner, tools, {"routed": (200, {"result": 1})})
    assert (record.outcome, record.severity) == ("finding", "medium") and "free allowance" in record.detail


@pytest.mark.asyncio
async def test_an_undecided_capability_does_not_end_the_probe(scanner):
    tools = [_tool("a"), _tool("b"), _tool("c"), _tool("d")]
    down = (503, {"detail": "down"})
    record, _ = await _scan(scanner, tools, {"a": down, "b": (402, {}), "c": down, "d": down})
    assert record.outcome == "no_finding", record.title
    record, seen = await _scan(scanner, tools, {"a": down, "b": down, "c": down, "d": (402, {})})
    assert record.outcome == "inconclusive" and len(seen) == 3


@pytest.mark.asyncio
async def test_of_the_hubs_own_capabilities_the_cheapest_is_asked_first(scanner):
    tools = [_tool("dear", price=0.1), _tool("cheap", price=0.002), _tool("routed", source=PEER, price=0.001)]
    record, seen = await _scan(scanner, tools, {"cheap": (402, {}), "dear": (402, {}), "routed": (402, {})})
    assert record.outcome == "no_finding" and [s.capability_id for s in seen] == ["cheap"]


@pytest.mark.asyncio
async def test_routed_capabilities_keep_the_manifests_order(scanner):
    tools = [_tool("first", source=PEER, price=0.1), _tool("cheaper", source=PEER, price=0.001)]
    _, seen = await _scan(scanner, tools, {"first": (402, {}), "cheaper": (402, {})})
    assert [s.capability_id for s in seen] == ["first"]


@pytest.mark.asyncio
@pytest.mark.parametrize("cap", ["gaia.actuate@v1", "gaia.owner.command@v1", "memory.write@v1"])
async def test_a_capability_that_acts_on_something_is_never_called(scanner, cap):
    down = (503, {})
    record, seen = await _scan(scanner, [_tool(cap, price=0.001), _tool("b")], {cap: (200, {"result": 1}), "b": down})
    assert record.outcome == "inconclusive" and [s.capability_id for s in seen] == ["b"]
    record, seen = await _scan(scanner, [_tool(cap)], {cap: (200, {"result": 1})})
    assert record.outcome == "inconclusive" and not seen


@pytest.mark.asyncio
async def test_a_capability_that_only_lists_devices_may_be_called(scanner):
    record, seen = await _scan(scanner, [_tool("gaia.actuator.list@v1")], {"gaia.actuator.list@v1": (402, {})})
    assert record.outcome == "no_finding" and len(seen) == 1


def test_an_operator_can_name_a_second_hub_beside_the_default_one(monkeypatch):
    from momus.config import _targets_from_env

    monkeypatch.setenv("MOMUS_EXTRA_TARGETS", "canary|http://c:1|oracle,modelmarket|https://modelmarket.dev|hub")
    targets = {t.name: (t.base_url, t.kind) for t in _targets_from_env()}
    assert targets["modelmarket"] == ("https://modelmarket.dev", "hub") and targets["hub"][1] == "hub"
