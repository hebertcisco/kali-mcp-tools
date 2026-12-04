use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct MxcheckTool;
#[async_trait]
impl Tool for MxcheckTool {
    fn name(&self) -> &'static str {
        "mxcheck_scan"
    }
    fn description(&self) -> &'static str {
        "Check DNS mail records, TLS posture, blacklist state, and open-relay/SMTP-smuggling exposure of an explicitly authorized mail domain with mxcheck."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"service":{"type":"string","description":"Mail domain to check, e.g. example.com"},"blacklist":{"type":"boolean","description":"Check if the service is on blacklists, default false"},"disable_port_scan":{"type":"boolean","description":"Disable the SMTP port scan (25, 465, 587), default false"},"smuggle":{"type":"boolean","description":"Test for SMTPSmuggling vulnerability, default false"},"dkim_selector":{"type":"string","description":"DKIM selector; when set a DKIM check is performed, e.g. default"}},"required":["service"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for MxcheckTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let service = args
            .get("service")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("service is required".into()))?;
        if !valid_service(service) {
            return Err(ToolError::Validation(
                "service must be a host name without flags, paths, or shell syntax".into(),
            ));
        }
        // -n answers yes to all prompts so MCP execution never blocks on input;
        // -w (TSV report file) and -u (update check) are intentionally omitted.
        let mut argv = vec!["-n".to_string(), "-s".to_string(), service.into()];
        if bool_flag(args, "blacklist")? {
            argv.push("-b".into());
        }
        if bool_flag(args, "disable_port_scan")? {
            argv.push("-p".into());
        }
        if bool_flag(args, "smuggle")? {
            argv.push("-g".into());
        }
        if let Some(selector) = args.get("dkim_selector").and_then(Value::as_str) {
            if !valid_selector(selector) {
                return Err(ToolError::Validation(
                    "dkim_selector must be 1-63 chars of letters, digits, hyphens, or underscores"
                        .into(),
                ));
            }
            argv.extend(["-S".into(), selector.into()]);
        } else if args.get("dkim_selector").is_some() {
            return Err(ToolError::Validation(
                "dkim_selector must be a string".into(),
            ));
        }
        Ok(CommandSpec {
            program: "mxcheck".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_service(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn valid_selector(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn bool_flag(args: &Value, key: &str) -> Result<bool, ToolError> {
    match args.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolError::Validation(format!("{key} must be a boolean"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_default_check_with_no_prompt() {
        let tool = MxcheckTool;
        let spec = tool
            .build_command(&json!({"service": "example.com"}))
            .unwrap();
        assert_eq!(spec.program, "mxcheck");
        assert_eq!(spec.args, ["-n", "-s", "example.com"]);
    }
    #[test]
    fn accepts_optional_flags_and_selector() {
        let tool = MxcheckTool;
        let spec = tool
            .build_command(
                &json!({"service": "example.com", "blacklist": true, "disable_port_scan": true, "smuggle": true, "dkim_selector": "default"}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            ["-n", "-s", "example.com", "-b", "-p", "-g", "-S", "default"]
        );
    }
    #[test]
    fn omits_false_flags() {
        let tool = MxcheckTool;
        let spec = tool
            .build_command(&json!({"service": "example.com", "blacklist": false}))
            .unwrap();
        assert_eq!(spec.args, ["-n", "-s", "example.com"]);
    }
    #[test]
    fn rejects_bad_services_selectors_and_flag_types() {
        let tool = MxcheckTool;
        for service in [
            "--help",
            "-s",
            "example.com;id",
            "example.com/path",
            "exa mple.com",
            "example..com",
            "localhost",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"service": service})).is_err(),
                "service should be rejected: {service}"
            );
        }
        for selector in ["", "-default", "sel;id", "sel id", "a".repeat(64).as_str()] {
            assert!(
                tool.build_command(&json!({"service": "example.com", "dkim_selector": selector}))
                    .is_err(),
                "dkim_selector should be rejected: {selector}"
            );
        }
        for flag in ["blacklist", "disable_port_scan", "smuggle"] {
            assert!(
                tool.build_command(&json!({"service": "example.com", flag: "yes"}))
                    .is_err(),
                "{flag} should reject non-boolean values"
            );
        }
    }
    #[test]
    fn schema_requires_service() {
        let schema = MxcheckTool.input_schema();
        assert_eq!(schema["required"], json!(["service"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
