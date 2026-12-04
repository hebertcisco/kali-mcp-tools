use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Use-case presets `spiderfoot -u` selects modules automatically.
const USE_CASES: [&str; 4] = ["all", "footprint", "investigate", "passive"];
/// Output formats `spiderfoot -o` supports. Tab is the upstream default;
/// JSON is the adapter default for machine-readable MCP output.
const OUTPUT_FORMATS: [&str; 3] = ["tab", "csv", "json"];

pub struct SpiderfootTool;
#[async_trait]
impl Tool for SpiderfootTool {
    fn name(&self) -> &'static str {
        "spiderfoot_scan"
    }
    fn description(&self) -> &'static str {
        "Run a bounded SpiderFoot OSINT scan against an explicitly authorized target."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"IP, domain, hostname, subnet, ASN, or email to scan"},"use_case":{"type":"string","enum":["all","footprint","investigate","passive"],"description":"Module preset, default passive"},"output_format":{"type":"string","enum":["tab","csv","json"],"description":"Output format, default json"}},"required":["target"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for SpiderfootTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("target is required".into()))?;
        if !valid_target(target) {
            return Err(ToolError::Validation(
                "target must be a single value without flags or shell syntax".into(),
            ));
        }
        let use_case = args
            .get("use_case")
            .and_then(Value::as_str)
            .unwrap_or("passive");
        if !USE_CASES.contains(&use_case) {
            return Err(ToolError::Validation(
                "use_case must be one of: all,footprint,investigate,passive".into(),
            ));
        }
        let output = args
            .get("output_format")
            .and_then(Value::as_str)
            .unwrap_or("json");
        if !OUTPUT_FORMATS.contains(&output) {
            return Err(ToolError::Validation(
                "output_format must be one of: tab,csv,json".into(),
            ));
        }
        Ok(CommandSpec {
            program: "spiderfoot".into(),
            args: vec![
                "-s".into(),
                target.into(),
                "-u".into(),
                use_case.into(),
                "-o".into(),
                output.into(),
            ],
            env: vec![],
        })
    }
}
fn valid_target(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.starts_with('-') {
        return false;
    }
    !s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\\' | '"' | '\''
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_bounded_command_with_defaults() {
        let tool = SpiderfootTool;
        let spec = tool
            .build_command(&json!({"target":"example.com"}))
            .unwrap();
        assert_eq!(spec.program, "spiderfoot");
        assert_eq!(
            spec.args,
            ["-s", "example.com", "-u", "passive", "-o", "json"]
        );
    }
    #[test]
    fn accepts_documented_option_values() {
        let tool = SpiderfootTool;
        let spec = tool
            .build_command(
                &json!({"target":"192.168.1.1","use_case":"footprint","output_format":"csv"}),
            )
            .unwrap();
        assert!(spec.args.contains(&"footprint".to_string()));
        assert!(spec.args.contains(&"csv".to_string()));
        let spec = tool
            .build_command(&json!({"target":"user@example.com","use_case":"investigate"}))
            .unwrap();
        assert!(spec.args.contains(&"user@example.com".to_string()));
    }
    #[test]
    fn rejects_flags_shell_syntax_and_unknown_enums() {
        let tool = SpiderfootTool;
        for target in ["--help", "-s", "host;id", "host|id", "host$(id)", ""] {
            assert!(
                tool.build_command(&json!({"target":target})).is_err(),
                "target should be rejected: {target}"
            );
        }
        assert!(tool
            .build_command(&json!({"target":"example.com","use_case":"everything"}))
            .is_err());
        assert!(tool
            .build_command(&json!({"target":"example.com","output_format":"xml"}))
            .is_err());
    }
}
