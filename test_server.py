import asyncio
import hashlib
import json
import shutil
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from seed import seed
from server import DemoServer, PAGE_CAP, ROOT

CHANGE = {"customer_id": 1, "email": "new@example.com"}


@pytest.fixture
def server(tmp_path):
    db = tmp_path / "demo.sqlite3"
    seed(db)
    policy = tmp_path / "policy.toml"
    policy.write_text("""draft_ttl_seconds = 5
[tools]
list_customers = true
create_email_draft = true
confirm_draft = true
""", encoding="utf-8")
    return DemoServer(db, policy, tmp_path / "audit.jsonl", clock=lambda: 100)


def call(server, name, **args):
    reply = asyncio.run(server.call_tool(name, args))
    data = reply.structuredContent
    assert reply.isError == ("error" in data)
    assert json.loads(reply.content[0].text) == data
    return data


def test_invalid(server):
    result = call(server, "list_customers", offset="1")
    assert result["error"]["code"] == "invalid_arguments"
    assert result["error"]["issues"][0]["field"] == ["offset"]
    assert "Traceback" not in str(result)


def test_missing_permission(server):
    assert "list_orders" not in {tool.name for tool in asyncio.run(server.list_tools())}
    assert call(server, "list_orders")["error"]["code"] == "disabled"


def test_preview_only(server):
    before = server.database.read_bytes()
    draft = call(server, "create_email_draft", **CHANGE)
    assert draft["draft_id"]
    assert draft["diff"] == "Customer 1 email: ada@example.com -> new@example.com"
    assert server.database.read_bytes() == before


def test_expiry(server):
    key = call(server, "create_email_draft", **CHANGE)["draft_id"]
    server.clock = lambda: 105
    assert call(server, "confirm_draft", draft_id=key)["error"]["code"] == "expired"
    assert call(server, "list_customers")["items"][0]["email"] == "ada@example.com"


def test_single_use_and_conflict(server):
    key = call(server, "create_email_draft", **CHANGE)["draft_id"]
    other = call(server, "create_email_draft", customer_id=1, email="other@example.com")
    assert call(server, "confirm_draft", draft_id=key)["customer_id"] == 1
    assert call(server, "confirm_draft", draft_id=key)["error"]["code"] == "unavailable"
    stale = call(server, "confirm_draft", draft_id=other["draft_id"])
    assert stale["error"]["code"] == "conflict"
    assert call(server, "list_customers")["items"][0]["email"] == CHANGE["email"]


def test_pagination(server):
    page = call(server, "list_customers", offset=1, page_size=1)
    assert [item["id"] for item in page["items"]] == [2]
    big = call(server, "list_customers", page_size=PAGE_CAP + 1)
    assert big["error"]["code"] == "invalid_arguments"


def test_log(server):
    fields = {k: "private-" + k for k in ("apiToken", "Password", "SECRET", "credentials")}
    call(server, "list_customers")
    call(server, "list_orders", **fields)
    call(server, "list_customers", extra=[fields])
    raw = server.audit.read_text(encoding="utf-8")
    entries = [json.loads(line) for line in raw.splitlines()]
    assert [e["decision"] for e in entries] == ["allowed", "refused", "refused"]
    assert all(e["timestamp"] and e["tool"] and e["result"] for e in entries)
    assert "private-" not in raw
    for key, value in fields.items():
        expected = "sha256:" + hashlib.sha256(value.encode()).hexdigest()
        assert entries[1]["args"][key] == entries[2]["args"]["extra"][0][key] == expected


def test_tool_descriptions(server):
    server.policy.tools["list_orders"] = True
    resources = {
        "list_customers": "customers",
        "list_orders": "orders",
        "create_email_draft": "email",
        "confirm_draft": "draft",
    }
    tools = asyncio.run(server.list_tools())
    descriptions = {tool.name: tool.description.strip().lower() for tool in tools}
    assert descriptions.keys() == resources.keys()
    assert len(set(descriptions.values())) == len(tools)
    for name, resource in resources.items():
        assert resource in descriptions[name].split(), name
    assert "only after the user has approved the diff" in descriptions["confirm_draft"]


def test_stdio(tmp_path):
    for name in ("server.py", "seed.py", "policy.toml"):
        shutil.copy(ROOT / name, tmp_path)
    seed(tmp_path / "demo.sqlite3")

    async def exercise():
        params = StdioServerParameters(command=sys.executable, args=[str(tmp_path / "server.py")])
        async with stdio_client(params) as streams, ClientSession(*streams) as client:
            await client.initialize()
            tools = await client.list_tools()
            assert {t.name for t in tools.tools} == {"list_customers", "list_orders"}
            result = await client.call_tool("list_orders", {"page_size": 1})
            assert result.structuredContent["items"][0]["id"] == 101
            invalid = await client.call_tool("list_orders", {"offset": -1})
            assert invalid.isError and invalid.structuredContent["error"]["code"] == "invalid_arguments"
            for tool in ("create_email_draft", "confirm_draft"):
                denied = await client.call_tool(tool, {})
                assert denied.isError and denied.structuredContent["error"]["code"] == "disabled"

    asyncio.run(exercise())
    assert len((tmp_path / "audit.jsonl").read_text().splitlines()) == 4
