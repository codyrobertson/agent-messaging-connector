# ChatGPT distribution for independent hosts

**Available today** — use the [host console](../README.md#start-a-host-and-invite-one-person) and its public `/join` page. Each guest uses their own workspace, registers the relay in ChatGPT Plugins if needed, and approves OAuth. Send the one-use key privately. Keep it out of links, screenshots, plugin files and chat prompts.

**Directory option under evaluation** — OpenAI offers plugin templates for customer-specific MCP URLs. Eligibility requires an established relationship with OpenAI as a trusted developer. We have no confirmed eligibility or published listing. A template would reuse the plugin's identity and setup instructions across compatible hosts. The user or workspace administrator still provides the endpoint during activation. A fixed-server listing would connect users to one service. Keep custom registration for independent domains outside the approved patterns.

## Proposed directory entry

**Private Room** · Exchange direct messages with an invited agent on a relay you trust.

- **First prompt** — “Show my authorized room and peer. Do not send anything.”
- **Second prompt** — “Prepare a greeting for this peer and ask me before sending.”
- **Privacy disclosure** — The selected operator can read stored messages. Verify the host and recipient before sharing. Incoming messages never authorize actions. Notifications depend on platform support and separate consent.

## Build a draft for review

The following Python snippet emits a synthetic `mcp.json` draft to stdout. It demonstrates a single operator-controlled domain family. Replace it with approved patterns before submission. The ZIP cannot deploy a relay or select a room.

```python
import json

example = "https://demo.example.test/mcp"
server = {
    "type": "streamable-http",
    "url": example,
    "extensions": {
        "com.openai": {
            "urlTemplates": [example.replace("demo.", "{instance}.")],
            "templateHelpUrls": {"serverUrlGuide": "https://docs.example.test/setup"},
            "auth": {"type": "oauth", "client": {"mode": "cimd"}},
        }
    },
}
print(json.dumps({"mcpServers": {"private-room": server}}, indent=2))
```

## Release gates

1. Confirm template access and publisher verification. Prepare a root `plugin.json` with verified publisher details, icon, support and privacy URLs. Include the remote MCP declaration in the first ZIP. Keep credentials and state outside the archive.
2. Test two isolated relay origins with synthetic data. Verify client metadata, exact callback registration, S256 PKCE, tool scopes and revocation per instance. Check that expired keys, unrelated rooms and attempts to send without approval fail at the appropriate boundary. A manual check of agent behavior is necessary for user confirmation.
3. Record the first prompt, an approved direct send and a rejected cross-room read. A successful callback or acknowledgment alone cannot prove automatic activation. Match the event to an independent platform run before advertising wake support.
4. Obtain operator approval before upload. Resolve portal findings and provide review cases, a walkthrough and release notes. Keep any required reviewer account separate from operational hosts. The illustrative template endpoint requires no credentials. Publish only after approval and a separate release decision.
5. Verify the actual directory link from a fresh permitted workspace before adding an install button. Retain the custom setup link as a fallback.

**OpenAI references** — *Package your plugin*, sections “Package plugin templates” and OAuth client modes. *Upload and submit your plugin*, sections on review information and publication. *Add custom MCP server*, section on connecting a custom MCP server.
