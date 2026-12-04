use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Guessing methods `smtp-user-enum -M` supports.
const MODES: [&str; 3] = ["EXPN", "VRFY", "RCPT"];

pub struct SmtpUserEnumTool;
#[async_trait]
impl Tool for SmtpUserEnumTool {
    fn name(&self) -> &'static str {
        "smtp_user_enum"
    }
    fn description(&self) -> &'static str {
        "Guess a single SMTP username on an explicitly authorized mail host with smtp-user-enum using EXPN, VRFY, or RCPT TO."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"SMTP server host or IP, e.g. mail.example.com"},"username":{"type":"string","description":"Single username to check, e.g. root"},"mode":{"type":"string","enum":["EXPN","VRFY","RCPT"],"description":"Guessing method, default VRFY"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"TCP port the SMTP service runs on, default 25"},"domain":{"type":"string","description":"Domain appended to the username to guess email addresses, e.g. example.com"}},"required":["target","username"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for SmtpUserEnumTool {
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
        let username = args
            .get("username")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("username is required".into()))?;
        if !valid_username(username) {
            return Err(ToolError::Validation(
                "username must be 1-64 chars of letters, digits, dots, underscores, plus signs, or hyphens"
                    .into(),
            ));
        }
        let mode = args.get("mode").and_then(Value::as_str).unwrap_or("VRFY");
        if !MODES.contains(&mode) {
            return Err(ToolError::Validation(
                "mode must be one of: EXPN,VRFY,RCPT".into(),
            ));
        }
        let mut argv = vec![
            "-M".to_string(),
            mode.into(),
            "-u".to_string(),
            username.into(),
            "-t".to_string(),
            target.into(),
        ];
        if let Some(port) = args.get("port") {
            let n = port
                .as_u64()
                .filter(|n| (1..=65535).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation("port must be an integer between 1 and 65535".into())
                })?;
            argv.extend(["-p".into(), n.to_string()]);
        }
        if let Some(domain) = args.get("domain").and_then(Value::as_str) {
            if !valid_domain(domain) {
                return Err(ToolError::Validation(
                    "domain must be a host name without flags, paths, or shell syntax".into(),
                ));
            }
            argv.extend(["-D".into(), domain.into()]);
        } else if args.get("domain").is_some() {
            return Err(ToolError::Validation("domain must be a string".into()));
        }
        Ok(CommandSpec {
            program: "smtp-user-enum".into(),
            args: argv,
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
            || c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\\' | '"' | '\''
            )
    })
}
fn valid_username(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 || s.starts_with('-') || s.starts_with('.') {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_default_vrfy_check() {
        let tool = SmtpUserEnumTool;
        let spec = tool
            .build_command(&json!({"target": "mail.example.com", "username": "root"}))
            .unwrap();
        assert_eq!(spec.program, "smtp-user-enum");
        assert_eq!(
            spec.args,
            ["-M", "VRFY", "-u", "root", "-t", "mail.example.com"]
        );
    }
    #[test]
    fn accepts_mode_port_and_domain() {
        let tool = SmtpUserEnumTool;
        let spec = tool
            .build_command(
                &json!({"target": "192.168.1.25", "username": "admin1", "mode": "EXPN", "port": 2525, "domain": "example.com"}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-M",
                "EXPN",
                "-u",
                "admin1",
                "-t",
                "192.168.1.25",
                "-p",
                "2525",
                "-D",
                "example.com"
            ]
        );
    }
    #[test]
    fn requires_target_and_username() {
        let tool = SmtpUserEnumTool;
        assert!(tool.build_command(&json!({"username": "root"})).is_err());
        assert!(tool
            .build_command(&json!({"target": "mail.example.com"}))
            .is_err());
    }
    #[test]
    fn rejects_bad_targets_usernames_modes_ports_and_domains() {
        let tool = SmtpUserEnumTool;
        for target in ["--help", "-t", "host;id", "host|id", "host id", ""] {
            assert!(
                tool.build_command(&json!({"target": target, "username": "root"}))
                    .is_err(),
                "target should be rejected: {target}"
            );
        }
        for username in [
            "",
            "-root",
            ".root",
            "root;id",
            "root id",
            "root@example.com",
            "a".repeat(65).as_str(),
        ] {
            assert!(
                tool.build_command(&json!({"target": "mail.example.com", "username": username}))
                    .is_err(),
                "username should be rejected: {username}"
            );
        }
        assert!(tool
            .build_command(
                &json!({"target": "mail.example.com", "username": "root", "mode": "LDAP"})
            )
            .is_err());
        for port in [json!(0), json!(65536), json!("25")] {
            assert!(
                tool.build_command(
                    &json!({"target": "mail.example.com", "username": "root", "port": port})
                )
                .is_err(),
                "port should be rejected: {port}"
            );
        }
        for domain in ["localhost", "example..com", "example.com/path", ""] {
            assert!(
                tool.build_command(
                    &json!({"target": "mail.example.com", "username": "root", "domain": domain})
                )
                .is_err(),
                "domain should be rejected: {domain}"
            );
        }
    }
    #[test]
    fn schema_requires_target_and_username() {
        let schema = SmtpUserEnumTool.input_schema();
        assert_eq!(schema["required"], json!(["target", "username"]));
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(
            schema["properties"]["mode"]["enum"],
            json!(["EXPN", "VRFY", "RCPT"])
        );
    }
}
