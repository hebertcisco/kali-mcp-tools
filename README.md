# kali-mcp-tools

Built-in adapters for Nmap, sqlmap, and Nuclei. Each tool exposes a narrow JSON input schema and builds command arguments without invoking a shell.

## Use

```toml
[dependencies]
kali-mcp-core = "0.1"
kali-mcp-tools = "0.1"
```

```rust,no_run
use kali_mcp_core::ToolRegistry;
let registry = ToolRegistry::new();
kali_mcp_tools::register_all(&registry);
assert_eq!(registry.schemas().len(), 3);
```

To add an adapter, create a module implementing `kali_mcp_core::ExternalCommandTool`, validate and normalize its inputs, return a `CommandSpec` with a fixed executable and explicit argv, then register its `Arc` in `register_all`. Add tests for its schema and generated command. Never interpolate arguments into a shell string. Only scan systems you are authorized to assess.

Run `cargo test` and `cargo doc --open` for development.

## License

MIT; see [LICENSE](LICENSE).
