"""Policy-gated MCP tools for a local demo database."""

import hashlib
import json
import secrets
import sqlite3
import time
import tomllib
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent, Tool
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from seed import DATABASE

ROOT = Path(__file__).resolve().parent
PAGE_CAP = 50


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Policy(StrictModel):
    draft_ttl_seconds: int = Field(gt=0, le=86400)
    tools: dict[str, bool]


class Page(StrictModel):
    offset: int = Field(default=0, ge=0, le=2**63 - 1)
    page_size: int = Field(default=10, ge=1, le=PAGE_CAP)


class EmailChange(StrictModel):
    customer_id: int = Field(gt=0, le=2**63 - 1)
    email: str = Field(max_length=254, pattern=r"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$")


class Confirmation(StrictModel):
    draft_id: str = Field(pattern=r"^[0-9a-f]{32}$")


READS = {
    "list_customers": "SELECT id, name, email FROM customers ORDER BY id LIMIT ? OFFSET ?",
    "list_orders": "SELECT id, customer_id, total_cents FROM orders ORDER BY id LIMIT ? OFFSET ?",
}
SCHEMAS = {
    "list_customers": Page,
    "list_orders": Page,
    "create_email_draft": EmailChange,
    "confirm_draft": Confirmation,
}


@dataclass(frozen=True)
class Draft:
    customer_id: int
    before: str
    after: str
    deadline: float


def redact(value):
    if isinstance(value, list):
        return [redact(item) for item in value]
    if not isinstance(value, dict):
        return value
    clean = {}
    for key, item in value.items():
        if any(word in key.lower() for word in ("token", "password", "secret", "credential")):
            raw = item if isinstance(item, str) else json.dumps(item, sort_keys=True)
            clean[key] = "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()
        else:
            clean[key] = redact(item)
    return clean


def error(code, message, **details):
    return {"error": {"code": code, "message": message, **details}}


class DemoServer(FastMCP):
    def __init__(self, database=DATABASE, policy=ROOT / "policy.toml",
                 audit=ROOT / "audit.jsonl", clock=time.monotonic):
        super().__init__("Customer demo")
        self.policy = Policy.model_validate(tomllib.loads(policy.read_text(encoding="utf-8")))
        self.database = database
        self.audit = audit
        self.clock = clock
        self.drafts: dict[str, Draft] = {}

    def enabled(self, name: str) -> bool:
        return name in SCHEMAS and self.policy.tools.get(name, False)

    async def list_tools(self):
        descriptions = {
            "list_customers": (
                "Returns a page of customers in ascending ID order with names and email "
                "addresses. Use it to find a customer ID or check an email address. "
                "Do not use it to look up order totals."
            ),
            "list_orders": (
                "Returns a page of orders in ascending ID order with customer IDs and "
                "totals in cents. Use it to review purchases. Do not use it to look up "
                "customer names or email addresses."
            ),
            "create_email_draft": (
                "Returns a draft ID, time to expiry in seconds and a diff showing the old "
                "and proposed customer email addresses. Use it to preview a change for "
                "user approval. Do not use it to apply the change."
            ),
            "confirm_draft": (
                "Applies a customer email draft and returns the customer ID and an update "
                "summary. Call only after the user has approved the diff for this draft. "
                "Do not use it to preview a change or retry a consumed draft."
            ),
        }
        return [
            Tool(name=name, description=descriptions[name], inputSchema=model.model_json_schema())
            for name, model in SCHEMAS.items()
            if self.enabled(name)
        ]

    async def call_tool(self, name, arguments):
        # Handle raw arguments here so validation failures also reach the log.
        try:
            with self.audit.open("a", encoding="utf-8") as log:
                try:
                    result = self.dispatch(name, arguments)
                except sqlite3.Error:
                    result = error("database_error", "Check the database and run seed.py if needed.")
                failure = result.get("error")
                entry = {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "tool": name,
                    "args": redact(arguments),
                    "decision": "refused" if failure else "allowed",
                    "result": failure["code"] if failure else result["summary"],
                }
                log.write(json.dumps(entry) + "\n")
        except OSError:
            result = error("audit_error", "Check log access and database state before retrying.")
        return CallToolResult(
            isError="error" in result,
            structuredContent=result,
            content=[TextContent(type="text", text=json.dumps(result))],
        )

    def dispatch(self, name, arguments):
        if not self.enabled(name):
            return error("disabled", "This tool is not enabled by policy.")
        try:
            params = SCHEMAS[name].model_validate(arguments)
        except ValidationError as exc:
            issues = [{"field": list(e["loc"]), "reason": e["msg"]}
                      for e in exc.errors(include_input=False, include_url=False)]
            return error("invalid_arguments", "Correct the listed fields.", issues=issues)

        if isinstance(params, Confirmation):
            return self.confirm(params.draft_id)

        with closing(sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            if isinstance(params, Page):
                rows = db.execute(READS[name], (params.page_size, params.offset))
                items = [dict(row) for row in rows]
                return {"items": items, "summary": f"Returned {len(items)} rows"}

            row = db.execute("SELECT email FROM customers WHERE id = ?",
                             (params.customer_id,)).fetchone()
            if row is None:
                return error("not_found", "Choose an existing customer ID.")
            before = row["email"]
            if before == params.email:
                return error("unchanged", "Choose a different email address.")

        now = self.clock()
        self.drafts = {k: d for k, d in self.drafts.items() if d.deadline > now}
        key = secrets.token_hex(16)
        ttl = self.policy.draft_ttl_seconds
        self.drafts[key] = Draft(params.customer_id, before, params.email, now + ttl)
        return {
            "summary": "Created email draft",
            "draft_id": key,
            "expires_in_seconds": ttl,
            "diff": f"Customer {params.customer_id} email: {before} -> {params.email}",
        }

    def confirm(self, key):
        draft = self.drafts.pop(key, None)
        if draft is None:
            return error("unavailable", "Draft missing, expired or used. Create a new draft.")
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.clock() >= draft.deadline:
                return error("expired", "Draft expired. Create a new draft.")
            updated = db.execute(
                "UPDATE customers SET email = ? WHERE id = ? AND email = ?",
                (draft.after, draft.customer_id, draft.before),
            )
            if updated.rowcount != 1:
                return error("conflict", "Customer record changed. Review a fresh draft.")
        return {"summary": "Updated one customer email", "customer_id": draft.customer_id}


if __name__ == "__main__":
    DemoServer().run(transport="stdio")
