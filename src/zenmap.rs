use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Stock Zenmap scan profiles. Profile names are passed through as a single
/// argument, so the allowlist keeps the command bounded.
const PROFILES: [&str; 10] = [
    "Regular scan",
    "Quick scan",
    "Quick scan plus",
    "Quick traceroute",
    "Intense scan",
    "Intense scan plus UDP",
    "Intense scan, all TCP ports",
    "Intense scan, no ping",
    "Ping scan",
    "Slow comprehensive scan",
];

pub struct ZenmapTool;
#[async_trait]
impl Tool for ZenmapTool {
    fn name(&self) -> &'static str {
        "zenmap_scan"
    }
    fn description(&self) -> &'static str {
        "Launch Zenmap (Nmap graphical frontend) with a bounded profile against an explicitly authorized host. Requires a graphical display; use nmap_scan on headless hosts."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"IPv4, IPv6, or DNS hostname"},"profile":{"type":"string","description":"Zenmap scan profile, default Regular scan"}},"required":["target"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for ZenmapTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("target is required".into()))?;
        if !valid_target(target) {
            return Err(ToolError::Validation(
                "target must be a single host without flags or shell syntax".into(),
            ));
        }
        let profile = args
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or("Regular scan");
        if !PROFILES.contains(&profile) {
            return Err(ToolError::Validation(format!(
                "profile must be one of: {}",
                PROFILES.join(", ")
            )));
        }
        Ok(CommandSpec {
            program: "zenmap".into(),
            args: vec!["-t".into(), target.into(), "-p".into(), profile.into()],
            env: vec![],
        })
    }
}
fn valid_target(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && !s.chars().any(char::is_whitespace)
        && !s.contains(';')
        && !s.contains('/')
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_bounded_command_with_default_profile() {
        let tool = ZenmapTool;
        let spec = tool
            .build_command(&json!({"target":"scan.example"}))
            .unwrap();
        assert_eq!(spec.program, "zenmap");
        assert_eq!(spec.args, ["-t", "scan.example", "-p", "Regular scan"]);
    }
    #[test]
    fn accepts_stock_profiles() {
        let tool = ZenmapTool;
        let spec = tool
            .build_command(&json!({"target":"scan.example","profile":"Quick scan"}))
            .unwrap();
        assert!(spec.args.contains(&"Quick scan".to_string()));
    }
    #[test]
    fn rejects_flags_paths_and_unknown_profiles() {
        let tool = ZenmapTool;
        for target in ["--help", "-t", "host;id", "host/path", ""] {
            assert!(
                tool.build_command(&json!({"target":target})).is_err(),
                "target should be rejected: {target}"
            );
        }
        assert!(tool
            .build_command(&json!({"target":"host","profile":"nmap -A"}))
            .is_err());
    }
}
