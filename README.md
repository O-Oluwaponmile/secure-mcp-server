# Customer demo MCP server

An MCP client can browse fictional customers and orders in SQLite. With both write
tools enabled, it can also preview a customer email change and apply it in a
separate call. The server uses the official Python SDK's FastMCP over stdio.

## How it works and threat model

Assume one trusted local operator and a client that may send mistaken or
unwanted calls. Anyone who controls the files or process can bypass these checks.

1. **Tool policy.** The server reads `policy.toml` at startup. Only explicitly
   enabled tools appear in discovery. Direct calls to disabled tools are refused.
   Both write tools ship disabled. All callers share the same permissions.
   Each tool also carries MCP annotations that say whether it changes data.
   Clients can use them to decide when to ask a person, but they are hints.
   The policy is what blocks a call.
2. **Argument checks.** Strict Pydantic models reject unknown fields, wrong
   types and out-of-range values. Errors include a code and field guidance.
   The email pattern checks basic shape. It cannot verify ownership or intent.
3. **Bound SQL values.** Fixed statements use SQLite parameters for caller
   values. Reads and previews open the database read-only. This keeps values
   out of SQL syntax, but anyone allowed to read can see all rows.
4. **Page limits.** Both lists sort by ID. Each call returns at most 50 rows
   (default 10). Increase the zero-based offset to continue. `list_orders`
   takes an optional `customer_id` to return one customer's orders. The filter
   is a convenience, not an access control. Repeated calls can still retrieve
   the full dataset.
5. **Draft and confirmation.** A preview holds the old and proposed email in
   memory for 300 seconds by default. Confirmation consumes the ID, even on
   failure, and updates only if the stored email still matches the preview.
   Restarting discards drafts. If the database fails before the commit, the
   error is `not_saved` and the email is unchanged. If the commit itself fails,
   the error is `unconfirmed`, which tells the model to check the stored email
   instead of retrying. A model can make both calls itself. Require
   approval in the client if human review matters. A person can still approve
   a harmful change.
6. **Call log.** The server appends one JSON line per handled call to
   `audit.jsonl`, including refusals. It records UTC time, tool, arguments,
   decision and result summary. The decision is `allowed`, `refused`, or
   `unknown` when a commit fails. If the log cannot be opened, nothing runs. If
   writing to it fails after a call, the error is `unlogged`. For
   `confirm_draft` it warns that the update may be saved. Keys containing token, password, secret or
   credential (any case) trigger SHA-256 hashing of their values, including
   nested fields. Other values, including emails and draft IDs, remain visible.
   Protect the log. Hashes can be guessed, local edits are possible and a
   crash or disk failure can leave a committed update unlogged.

## Run locally

Use Python 3.11 or newer. From the project directory in PowerShell, run

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe seed.py
.\.venv\Scripts\python.exe -m pytest -q
```

On macOS or Linux use `python3` and `.venv/bin/python`. Seeding creates
`demo.sqlite3` next to the scripts and preserves existing rows. Tests use
temporary copies, including a client that launches the server over stdio.

In a local MCP client with stdio support, add a server with the following
settings. Replace both paths with your absolute paths. The client starts the
process and communicates over standard input and output.

```json
{
  "mcpServers": {
    "customer-demo": {
      "command": "C:/portfolio/secure-mcp-server/.venv/Scripts/python.exe",
      "args": ["C:/portfolio/secure-mcp-server/server.py"]
    }
  }
}
```

For Claude Code, run this instead, again with your own absolute paths. It adds
the server for you in the current project. `claude mcp list` shows whether it
connects.

```powershell
claude mcp add customer-demo -- C:/portfolio/secure-mcp-server/.venv/Scripts/python.exe C:/portfolio/secure-mcp-server/server.py
```

Try `list_customers` or `list_orders` with `{"offset":0,"page_size":2}`, or
`list_orders` with `{"customer_id":1}`. Order totals are in cents.

To try a write, set both `create_email_draft` and `confirm_draft` to `true`
in the policy and restart the server. Set `draft_ttl_seconds` between 1 and
86400. Call `create_email_draft` with
`{"customer_id":1,"email":"new@example.com"}`. Review the old and new values.
If approved, call `confirm_draft` with the returned `draft_id` in the same
server process. Check the result with `list_customers`. Restore both flags to
`false` and restart to return to read-only use.

## Check it in the MCP Inspector

The Inspector calls tools directly and shows what a model would receive. It
needs Node.js. From the project directory run

```powershell
npx @modelcontextprotocol/inspector .\.venv\Scripts\python.exe server.py
```

To check from the command line instead, run

```powershell
npx @modelcontextprotocol/inspector --cli .\.venv\Scripts\python.exe server.py --method tools/call --tool-name list_orders --tool-arg customer_id=1
```

Each `--cli` command starts a new server process, and drafts live in memory. Use
the browser view to create and confirm a draft in one session. These calls are
real: they change `demo.sqlite3` and add to `audit.jsonl`.

## License

MIT. See [LICENSE](LICENSE).
