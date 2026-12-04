use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct AmassTool;
#[async_trait]
impl Tool for AmassTool {
    fn name(&self) -> &'static str {
        "amass_scan"
    }
    fn description(&self) -> &'static str {
        "Run bounded passive Amass enumeration against an explicitly authorized domain."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"domain":{"type":"string","description":"Domain to enumerate, e.g. example.com"},"timeout":{"type":"integer","minimum":1,"maximum":60,"description":"Minutes to run before quitting, default 10"}},"required":["domain"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for AmassTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let domain = args
            .get("domain")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("domain is required".into()))?;
        if !valid_domain(domain) {
            return Err(ToolError::Validation(
                "domain must be a host name without flags, paths, or shell syntax".into(),
            ));
        }
        let timeout = bounded_int(args, "timeout", 1, 60, 10)?;
        Ok(CommandSpec {
            program: "amass".into(),
            args: vec![
                "enum".into(),
                "-passive".into(),
                "-d".into(),
                domain.into(),
                "-timeout".into(),
                timeout.to_string(),
            ],
            env: vec![],
        })
    }
}
fn valid_domain(s: &str) -> bool {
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
fn bounded_int(
    args: &Value,
    key: &str,
    min: u64,
    max: u64,
    default: u64,
) -> Result<u64, ToolError> {
    match args.get(key) {
        None => Ok(default),
        Some(value) => {
            let n = value
                .as_u64()
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation(format!(
                        "{key} must be an integer between {min} and {max}"
                    ))
                })?;
            Ok(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_passive_enum_with_default_timeout() {
        let tool = AmassTool;
        let spec = tool
            .build_command(&json!({"domain":"example.com"}))
            .unwrap();
        assert_eq!(spec.program, "amass");
        assert_eq!(
            spec.args,
            ["enum", "-passive", "-d", "example.com", "-timeout", "10"]
        );
    }
    #[test]
    fn accepts_bounded_timeout() {
        let tool = AmassTool;
        let spec = tool
            .build_command(&json!({"domain":"example.com","timeout":30}))
            .unwrap();
        assert!(spec.args.contains(&"30".to_string()));
    }
    #[test]
    fn rejects_domains_that_are_not_plain_host_names() {
        let tool = AmassTool;
        for domain in [
            "--help",
            "-d",
            "example.com;id",
            "example.com/path",
            "exa mple.com",
            "example..com",
            "localhost",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"domain":domain})).is_err(),
                "domain should be rejected: {domain}"
            );
        }
    }
    #[test]
    fn enforces_bounds_and_types_on_timeout() {
        let tool = AmassTool;
        assert!(tool
            .build_command(&json!({"domain":"example.com","timeout":0}))
            .is_err());
        assert!(tool
            .build_command(&json!({"domain":"example.com","timeout":61}))
            .is_err());
        assert!(tool
            .build_command(&json!({"domain":"example.com","timeout":"30"}))
            .is_err());
    }
    #[test]
    fn schema_requires_domain() {
        let schema = AmassTool.input_schema();
        assert_eq!(schema["required"], json!(["domain"]));
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(schema["properties"]["timeout"]["maximum"], json!(60));
    }
}
