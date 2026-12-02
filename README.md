# kali-mcp-tools

`kali-mcp-tools` provides built-in adapters that let a Rust application expose Nmap, sqlmap, and Nuclei through the `kali-mcp-core` tool interface. This crate contains the adapters; the `kali-mcp` application provides the MCP stdio server and CLI.

Each adapter defines a small JSON input schema and constructs an executable plus argument vector. Commands run directly without a shell. The adapters do not install or bundle Nmap, sqlmap, or Nuclei.

## Built-in tools

| Tool name | Required input | Optional input | Behavior |
| --- | --- | --- | --- |
| `nmap_scan` | `target` (host name or IP) | `ports`, `scan_type` (`connect` or `service`) | Uses `-Pn` and `-T3`; defaults to service detection. `ports` accepts comma-separated numbers and ranges, such as `22,80-81`. |
| `sqlmap_check` | `url` (HTTP or HTTPS URL) | — | Runs in batch/smart mode with `risk` and `level` fixed to `1`. |
| `nuclei_scan` | `target` (host or HTTP(S) URL) | `rate_limit` (integer from `1` to `20`, default `5`) | Uses Nuclei's default templates and disables color output. |

The input schemas declare `additionalProperties: false`; the `kali-mcp` server enforces that contract and rejects unknown JSON properties. Adapters also check basic input shape and unsafe command syntax before building a command. These checks do not grant authorization: run scans only against systems you own or have explicit permission to assess.

## Use from Rust

Add the crates to your application:

```toml
[dependencies]
kali-mcp-core = "0.1"
kali-mcp-tools = "0.1"
```

Register the built-in tools and inspect their names and schemas:

```rust,no_run
use kali_mcp_core::ToolRegistry;

let registry = ToolRegistry::new();
kali_mcp_tools::register_all(&registry);

for tool in registry.schemas() {
    println!("{}: {}", tool.name, tool.description);
}
```

This crate does not execute scans by registering tools alone. A host application resolves a registered tool and executes it with a `ToolContext`, which supplies execution settings, a command runner, and an execution-history repository. See [`kali-mcp-core`](https://github.com/hebertcisco/kali-mcp-core) for those contracts and [`kali-mcp`](https://github.com/hebertcisco/kali-mcp) for a complete MCP server.

## Tool input examples

These are JSON argument objects for MCP `tools/call` requests:

```json
{"target":"scan.example.org","ports":"22,80,443","scan_type":"connect"}
```

```json
{"url":"https://app.example.org/item?id=7"}
```

```json
{"target":"https://app.example.org","rate_limit":8}
```

Use only approved targets. The sqlmap adapter fixes its risk and level settings, while the Nuclei adapter caps its rate limit at 20 requests per second.

## Add an adapter

1. Implement `kali_mcp_core::ExternalCommandTool` for a type.
2. Define a JSON input schema and validate each value before using it.
3. Return a `CommandSpec` with a fixed executable and explicit argument values. Never build a shell command string or pass user input through a shell.
4. Register the adapter with `ToolRegistry` and add tests for accepted inputs, rejected inputs, and the exact generated arguments.

`register_all` adds the three built-in adapters to a registry. Applications can register their own adapters separately through `ToolRegistry::register`.

## Build and test

The `kali-mcp-core` dependency must be available from crates.io for a standalone checkout. In this three-repository development checkout, before that dependency is published, use the local core source as a temporary Cargo patch:

```sh
cargo test --config 'patch.crates-io.kali-mcp-core.path="~/workspace/kali-mcp-core"'
cargo clippy --config 'patch.crates-io.kali-mcp-core.path="~/workspace/kali-mcp-core"' --all-targets --all-features -- -D warnings
cargo package --list --allow-dirty --config 'patch.crates-io.kali-mcp-core.path="~/workspace/kali-mcp-core"'
```

Run `cargo fmt --check` and `cargo doc --open` as well. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution and release guidance.

## License and security

This project is licensed under the MIT License; see [LICENSE](LICENSE). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
