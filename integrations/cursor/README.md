# Cursor

```sh
sufox setup cursor                    # writes ~/.cursor/mcp.json (keeps other servers)
sufox setup cursor --scope project    # writes .cursor/mcp.json in the current project
sufox setup cursor --print            # show the JSON, change nothing
```

```json
{
  "mcpServers": {
    "sufox": { "command": "/usr/local/bin/sufox", "args": ["mcp"] }
  }
}
```

Put the rules block that `sufox setup cursor` prints into `.cursor/rules`.

**Not verified with Cursor itself.** The file format follows Cursor's documentation; no Cursor session was
run against it. The MCP server behind it is the same one tested with the MCP SDK client and with Claude
Code.
