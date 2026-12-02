# Connect RegistryLens over MCP

[Get a RegistryLens API key](https://global-transit-authority.org/docs). The configs below add the `Bearer` prefix. Supply the raw key when prompted or through the named environment variable. Keep the key out of project files and chat.

## Codex

Merge this block into `~/.codex/config.toml`, make `REGISTRYLENS_API_KEY` available in the environment that starts Codex, and start a fresh session.

```toml
[mcp_servers.registrylens]
url = "https://global-transit-authority.org/mcp"
bearer_token_env_var = "REGISTRYLENS_API_KEY"
```

[Codex MCP setup](https://developers.openai.com/codex/mcp)

## VS Code editor-managed MCP

Add this configuration to `.vscode/mcp.json` in your workspace. Merge the corresponding `inputs` and `servers` entries if the file already exists. Run **MCP: List Servers** from the Command Palette, select **registrylens**, and start it. VS Code prompts for the raw key in a password field.

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "registrylens-key",
      "description": "RegistryLens API key (raw key)",
      "password": true
    }
  ],
  "servers": {
    "registrylens": {
      "type": "http",
      "url": "https://global-transit-authority.org/mcp",
      "headers": {
        "Authorization": "Bearer ${input:registrylens-key}"
      }
    }
  }
}
```

[VS Code MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)

## GitHub Copilot CLI and the native Copilot harness

Use this configuration in the workspace-root `.mcp.json` or in `~/.copilot/mcp-config.json` for personal CLI setup. Merge the new entry under `mcpServers` if the file already exists. Make `REGISTRYLENS_API_KEY` available in the environment that launches Copilot, then start a fresh session. Trust the workspace when you use a project file. Your Copilot account must allow third-party MCP servers. The native harness reads this config directly and cannot use the editor password prompt above. In VS Code, choose **Copilot Global** for personal setup or enable workspace-root MCP configuration for a project file.

```json
{
  "mcpServers": {
    "registrylens": {
      "type": "http",
      "url": "https://global-transit-authority.org/mcp",
      "headers": {
        "Authorization": "Bearer ${REGISTRYLENS_API_KEY}"
      },
      "tools": [
        "*"
      ]
    }
  }
}
```

[Configure Copilot CLI MCP servers](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) · [Configure the VS Code Copilot harness](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)

## Verify the connection

Call `rl_renewal_queue` with these arguments.

```json
{
  "domains": [
    "example.com"
  ]
}
```

A successful call returns a RegistryLens result. Tool discovery can succeed before authentication. If the call reports a missing or invalid key, confirm that you used this product's key and check the client did not add `Bearer` twice.
