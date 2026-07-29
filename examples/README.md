# examples/

Saved scan reports live here. They are **gitignored on purpose** and never
published — each report contains a real-target vulnerability recipe (repo
name, commit SHA, before/after diff, `still_present` flag). Publishing them
would be pre-disclosure exposure of live third-party issues.

## Populate this directory locally

Run a scan and dump the JSON somewhere under this directory:

```bash
# CLI: writes ./out/*.json by default — copy or symlink into examples/
ratchet scan-org https://github.com/<org>
cp out/*.json examples/

# Or point the CLI at examples/ directly
ratchet scan-org https://github.com/<org> --out examples/my-scan.json
```

Any `*.json` file dropped here becomes visible to:

- the web UI's saved-reports picker (`http://127.0.0.1:8000`),
- the MCP server's read-only tools (`python -m ratchet.mcp_server`).

## Frozen fixture as a safe sample

If you just want to see the pipeline light up without scanning a real target,
click **Frozen fixture** in the web UI — that runs the built-in
`fixtures/` repo, which is synthetic and safe to share.
