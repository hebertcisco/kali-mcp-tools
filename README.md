# kali-mcp-tools

Built-in Nmap, sqlmap, and Nuclei adapters for kali-mcp. Each adapter declares a JSON input schema and constructs argv directly, without a shell. Inputs are intentionally narrow and scans must target systems you are authorized to assess.

Register built-ins with `register_all(&registry)`. Add a new adapter module and register its `Arc<dyn Tool>` there. Build and test with `cargo test`. This checkout refers to `kali-mcp-core` through a local path; replace it with the core repository URL/version for standalone clones.
