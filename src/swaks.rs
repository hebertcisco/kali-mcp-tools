use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct SwaksTool;
#[async_trait]
impl Tool for SwaksTool {
    fn name(&self) -> &'static str {
        "swaks_verify"
    }
    fn description(&self) -> &'static str {
        "Verify whether an explicitly authorized SMTP host accepts a recipient address with swaks, stopping after RCPT TO so no mail is ever sent."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"server":{"type":"string","description":"SMTP server host or IP to connect to, e.g. mail.example.com"},"to":{"type":"string","description":"Recipient email address to verify, e.g. user@example.com"},"from":{"type":"string","description":"Envelope sender address, e.g. tester@example.com"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"TCP port the SMTP service runs on, default 25"}},"required":["server","to"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for SwaksTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let server = args
            .get("server")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("server is required".into()))?;
        if !valid_host(server) {
            return Err(ToolError::Validation(
                "server must be a single host without flags or shell syntax".into(),
            ));
        }
        let to = args
            .get("to")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("to is required".into()))?;
        if !valid_email(to) {
            return Err(ToolError::Validation(
                "to must be a single email address without shell syntax".into(),
            ));
        }
        // --quit-after RCPT stops the dialog after RCPT TO so the probe
        // verifies the recipient without ever sending message DATA.
        let mut argv = vec![
            "--server".to_string(),
            server.into(),
            "--to".to_string(),
            to.into(),
        ];
        if let Some(from) = args.get("from").and_then(Value::as_str) {
            if !valid_email(from) {
                return Err(ToolError::Validation(
                    "from must be a single email address without shell syntax".into(),
                ));
            }
            argv.extend(["--from".into(), from.into()]);
        } else if args.get("from").is_some() {
            return Err(ToolError::Validation("from must be a string".into()));
        }
        if let Some(port) = args.get("port") {
            let n = port
                .as_u64()
                .filter(|n| (1..=65535).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation("port must be an integer between 1 and 65535".into())
                })?;
            argv.extend(["--port".into(), n.to_string()]);
        }
        argv.extend(["--quit-after".into(), "RCPT".into()]);
        Ok(CommandSpec {
            program: "swaks".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_host(s: &str) -> bool {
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
fn valid_email(s: &str) -> bool {
    if s.is_empty() || s.len() > 254 || s.starts_with('-') {
        return false;
    }
    if s.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\\' | '"' | '\''
            )
    }) {
        return false;
    }
    let (local, domain) = match s.split_once('@') {
        Some((local, domain)) if !local.is_empty() && !domain.is_empty() => (local, domain),
        _ => return false,
    };
    if s.matches('@').count() != 1 {
        return false;
    }
    if local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
    {
        return false;
    }
    valid_domain(domain)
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
    fn builds_default_recipient_probe() {
        let tool = SwaksTool;
        let spec = tool
            .build_command(&json!({"server": "mail.example.com", "to": "user@example.com"}))
            .unwrap();
        assert_eq!(spec.program, "swaks");
        assert_eq!(
            spec.args,
            [
                "--server",
                "mail.example.com",
                "--to",
                "user@example.com",
                "--quit-after",
                "RCPT"
            ]
        );
    }
    #[test]
    fn accepts_from_and_port() {
        let tool = SwaksTool;
        let spec = tool
            .build_command(
                &json!({"server": "192.168.1.25", "to": "user@example.com", "from": "tester@example.org", "port": 2525}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "--server",
                "192.168.1.25",
                "--to",
                "user@example.com",
                "--from",
                "tester@example.org",
                "--port",
                "2525",
                "--quit-after",
                "RCPT"
            ]
        );
    }
    #[test]
    fn requires_server_and_to() {
        let tool = SwaksTool;
        assert!(tool
            .build_command(&json!({"to": "user@example.com"}))
            .is_err());
        assert!(tool
            .build_command(&json!({"server": "mail.example.com"}))
            .is_err());
    }
    #[test]
    fn rejects_bad_servers_emails_and_ports() {
        let tool = SwaksTool;
        for server in ["--help", "-s", "host;id", "host|id", "host id", ""] {
            assert!(
                tool.build_command(&json!({"server": server, "to": "user@example.com"}))
                    .is_err(),
                "server should be rejected: {server}"
            );
        }
        for address in [
            "",
            "userexample.com",
            "user@@example.com",
            "@example.com",
            "user@",
            "user@localhost",
            ".user@example.com",
            "user..name@example.com",
            "user@example.com;id",
            "user @example.com",
            "a".repeat(65).as_str(),
        ] {
            assert!(
                tool.build_command(&json!({"server": "mail.example.com", "to": address}))
                    .is_err(),
                "to should be rejected: {address}"
            );
            assert!(
                tool
                    .build_command(
                        &json!({"server": "mail.example.com", "to": "user@example.com", "from": address})
                    )
                    .is_err(),
                "from should be rejected: {address}"
            );
        }
        for port in [json!(0), json!(65536), json!("25")] {
            assert!(
                tool.build_command(
                    &json!({"server": "mail.example.com", "to": "user@example.com", "port": port})
                )
                .is_err(),
                "port should be rejected: {port}"
            );
        }
    }
    #[test]
    fn schema_requires_server_and_to() {
        let schema = SwaksTool.input_schema();
        assert_eq!(schema["required"], json!(["server", "to"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
