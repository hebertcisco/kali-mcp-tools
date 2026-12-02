# Contributing

Bug reports and pull requests are welcome. Keep changes focused, document public API changes with Rustdoc, and add regression coverage.

Before submitting, run `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`, and `cargo package --list`.

Crates are released in dependency order: `kali-mcp-core`, then `kali-mcp-tools`, then `kali-mcp`. Update the dependent crate versions in the same change when a dependency release requires it. Publishing is done by the GitHub Actions release workflow after a GitHub release is published or by an explicitly dispatched workflow.
