use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct FindomainTool;
#[async_trait]
impl Tool for FindomainTool {
    fn name(&self) -> &'static str {
        "findomain_scan"
    }
    fn description(&self) -> &'static str {
        "Run bounded passive Findomain subdomain enumeration against an explicitly authorized domain."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"Domain to enumerate, e.g. example.com"},"resolved_only":{"type":"boolean","description":"Show only subdomains that resolve, default false"},"show_ip":{"type":"boolean","description":"Show IP addresses of resolved subdomains, default false"},"http_status":{"type":"boolean","description":"Check the HTTP status of subdomains, default false"},"quiet":{"type":"boolean","description":"Suppress informative messages, default false"},"timeout":{"type":"integer","minimum":10,"maximum":600,"description":"Seconds the search across all sources may take, default 120"}},"required":["target"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for FindomainTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("target is required".into()))?;
        if !valid_target(target) {
            return Err(ToolError::Validation(
                "target must be a host name without flags, paths, or shell syntax".into(),
            ));
        }
        let timeout = bounded_int(args, "timeout", 10, 600, 120)?;
        // File output (-o/-u), wordlists, resolvers, config files, database,
        // monitoring, screenshots, and chained tools (nmap/nuclei/ffuf/smtp) are
        // intentionally omitted to keep execution passive and bounded.
        let mut argv = vec!["-t".to_string(), target.into()];
        if bool_flag(args, "resolved_only")? {
            argv.push("-r".into());
        }
        if bool_flag(args, "show_ip")? {
            argv.push("-i".into());
        }
        if bool_flag(args, "http_status")? {
            argv.push("--http-status".into());
        }
        if bool_flag(args, "quiet")? {
            argv.push("-q".into());
        }
        argv.extend(["--source-budget".into(), timeout.to_string()]);
        Ok(CommandSpec {
            program: "findomain".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_target(s: &str) -> bool {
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
fn bool_flag(args: &Value, key: &str) -> Result<bool, ToolError> {
    match args.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolError::Validation(format!("{key} must be a boolean"))),
    }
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
    fn builds_bounded_enumeration_with_defaults() {
        let tool = FindomainTool;
        let spec = tool
            .build_command(&json!({"target":"example.com"}))
            .unwrap();
        assert_eq!(spec.program, "findomain");
        assert_eq!(spec.args, ["-t", "example.com", "--source-budget", "120"]);
    }
    #[test]
    fn accepts_optional_flags_and_timeout() {
        let tool = FindomainTool;
        let spec = tool
            .build_command(
                &json!({"target":"example.com","resolved_only":true,"show_ip":true,"http_status":true,"quiet":true,"timeout":60}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-t",
                "example.com",
                "-r",
                "-i",
                "--http-status",
                "-q",
                "--source-budget",
                "60"
            ]
        );
    }
    #[test]
    fn omits_false_flags() {
        let tool = FindomainTool;
        let spec = tool
            .build_command(
                &json!({"target":"example.com","resolved_only":false,"show_ip":false,"http_status":false,"quiet":false}),
            )
            .unwrap();
        assert_eq!(spec.args, ["-t", "example.com", "--source-budget", "120"]);
    }
    #[test]
    fn rejects_targets_that_are_not_plain_host_names() {
        let tool = FindomainTool;
        for target in [
            "--help",
            "-t",
            "example.com;id",
            "example.com/path",
            "exa mple.com",
            "example..com",
            "localhost",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"target":target})).is_err(),
                "target should be rejected: {target}"
            );
        }
    }
    #[test]
    fn enforces_bounds_and_types() {
        let tool = FindomainTool;
        assert!(tool
            .build_command(&json!({"target":"example.com","timeout":9}))
            .is_err());
        assert!(tool
            .build_command(&json!({"target":"example.com","timeout":601}))
            .is_err());
        assert!(tool
            .build_command(&json!({"target":"example.com","timeout":"60"}))
            .is_err());
        for flag in ["resolved_only", "show_ip", "http_status", "quiet"] {
            assert!(
                tool.build_command(&json!({"target":"example.com", flag:"yes"}))
                    .is_err(),
                "{flag} should reject non-boolean values"
            );
        }
    }
    #[test]
    fn schema_requires_target() {
        let schema = FindomainTool.input_schema();
        assert_eq!(schema["required"], json!(["target"]));
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(schema["properties"]["timeout"]["maximum"], json!(600));
    }
}
