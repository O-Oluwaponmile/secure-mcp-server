import asyncio
import hashlib
import io
import json
import shutil
import sqlite3
import sys
from contextlib import closing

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


def test_orders_by_customer(server):
    server.policy.tools["list_orders"] = True

    def ids(**args):
        return [item["id"] for item in call(server, "list_orders", **args)["items"]]

    assert ids() == [101, 102, 103, 104]
    assert ids(customer_id=1) == [101, 103]
    assert ids(customer_id=1, offset=1, page_size=1) == [103]
    assert ids(customer_id=999) == []
    for bad in (0, "1", "1 OR 1=1"):
        assert call(server, "list_orders", customer_id=bad)["error"]["code"] == "invalid_arguments"
    assert call(server, "list_customers", customer_id=1)["error"]["code"] == "invalid_arguments"


def stored_email(server):
    with closing(sqlite3.connect(server.database)) as db:
        return db.execute("SELECT email FROM customers WHERE id = 1").fetchone()[0]


def last_log(server):
    return json.loads(server.audit.read_text(encoding="utf-8").splitlines()[-1])


def test_failure_before_commit(server):
    key = call(server, "create_email_draft", **CHANGE)["draft_id"]
    hidden = server.database.with_suffix(".hidden")
    server.database.rename(hidden)
    result = call(server, "confirm_draft", draft_id=key)
    hidden.rename(server.database)
    assert result["error"]["code"] == "not_saved"
    assert last_log(server)["decision"] == "refused"
    assert stored_email(server) == "ada@example.com"


def test_failure_during_commit(server):
    key = call(server, "create_email_draft", **CHANGE)["draft_id"]
    with closing(sqlite3.connect(server.database)) as reader:
        # An open read blocks the commit until SQLite gives up after five seconds.
        reader.execute("BEGIN")
        reader.execute("SELECT * FROM customers").fetchone()
        result = call(server, "confirm_draft", draft_id=key)
    assert result["error"]["code"] == "unconfirmed"
    assert "Do not retry" in result["error"]["message"]
    assert last_log(server)["decision"] == "unknown"
    assert stored_email(server) == "ada@example.com"


def test_log_cannot_open(server, tmp_path):
    key = call(server, "create_email_draft", **CHANGE)["draft_id"]
    working, server.audit = server.audit, tmp_path  # a folder cannot be opened as a file
    assert call(server, "confirm_draft", draft_id=key)["error"]["code"] == "audit_error"
    assert stored_email(server) == "ada@example.com"
    server.audit = working
    assert call(server, "confirm_draft", draft_id=key)["customer_id"] == 1


def test_log_write_fails_after_update(server):
    class FullDisk(io.StringIO):
        def write(self, text):
            raise OSError("disk full")

        def open(self, *args, **kwargs):
            return FullDisk()

    key = call(server, "create_email_draft", **CHANGE)["draft_id"]
    server.audit = FullDisk()
    result = call(server, "confirm_draft", draft_id=key)
    assert result["error"]["code"] == "unlogged"
    assert "Do not retry" in result["error"]["message"]
    assert stored_email(server) == CHANGE["email"]
    read = call(server, "list_customers")
    assert read["error"]["code"] == "unlogged"
    assert "No customer data changed" in read["error"]["message"]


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


@pytest.fixture
def stdio(tmp_path):
    for name in ("server.py", "seed.py", "policy.toml"):
        shutil.copy(ROOT / name, tmp_path)
    seed(tmp_path / "demo.sqlite3")
    return StdioServerParameters(command=sys.executable, args=[str(tmp_path / "server.py")])


def test_client_sees_hints_and_input_help(stdio, tmp_path):
    policy = tmp_path / "policy.toml"
    policy.write_text(policy.read_text().replace("false", "true"))

    async def exercise():
        async with stdio_client(stdio) as streams, ClientSession(*streams) as client:
            await client.initialize()
            return {tool.name: tool for tool in (await client.list_tools()).tools}

    tools = asyncio.run(exercise())
    hints = {name: (tool.annotations.readOnlyHint, tool.annotations.destructiveHint)
             for name, tool in tools.items()}
    assert hints == {
        "list_customers": (True, None),
        "list_orders": (True, None),
        "create_email_draft": (False, False),
        "confirm_draft": (False, True),
    }
    for tool in tools.values():
        for field, schema in tool.inputSchema["properties"].items():
            assert schema.get("description"), (tool.name, field)
    assert "customer_id" not in tools["list_customers"].inputSchema["properties"]


def test_stdio(stdio, tmp_path):
    async def exercise():
        async with stdio_client(stdio) as streams, ClientSession(*streams) as client:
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
