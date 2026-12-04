use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct RebindTool;

#[async_trait]
impl Tool for RebindTool {
    fn name(&self) -> &'static str {
        "rebind_run"
    }
    fn description(&self) -> &'static str {
        "Run the dns-rebind multiple-A-record attack listener set (DNS, web, callback, proxy) against an explicitly authorized domain and interface; runs until the execution timeout stops it."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"interface":{"type":"string","description":"Network interface to bind to, e.g. eth0"},"domain":{"type":"string","description":"Registered domain name for the attack, e.g. kali.local"},"targets":{"type":"string","description":"Comma-separated target IPv4 addresses, e.g. 192.168.1.1,192.168.1.2 (default client IP)"},"target_port":{"type":"integer","minimum":1,"maximum":65535,"description":"Target port, default 80"},"callback_port":{"type":"integer","minimum":1,"maximum":65535,"description":"Callback port, default 81"},"interval_ms":{"type":"integer","minimum":100,"maximum":60000,"description":"Callback interval in milliseconds, default 2000"},"path":{"type":"string","description":"Initial URL request path, e.g. / (default /)"},"cookie":{"type":"string","description":"Cookie value to set for the client"}},"required":["interface","domain"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for RebindTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let interface = args
            .get("interface")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("interface is required".into()))?;
        if !valid_interface(interface) {
            return Err(ToolError::Validation(
                "interface must be 1-32 chars of letters, digits, dots, underscores, or hyphens"
                    .into(),
            ));
        }
        let domain = args
            .get("domain")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("domain is required".into()))?;
        if !valid_domain(domain) {
            return Err(ToolError::Validation(
                "domain must be a dotted FQDN of letters, digits, dots, and hyphens".into(),
            ));
        }
        // -H (headers file) is omitted like other file inputs elsewhere;
        // -u/-a (server basic-auth credentials) are omitted to keep
        // credential material out of tool inputs.
        let mut argv = vec![
            "-i".to_string(),
            interface.into(),
            "-d".into(),
            domain.into(),
        ];
        if let Some(path) = args.get("path").and_then(Value::as_str) {
            if !valid_path(path) {
                return Err(ToolError::Validation(
                    "path must start with / and contain no whitespace or control characters".into(),
                ));
            }
            argv.extend(["-r".into(), path.into()]);
        } else if args.get("path").is_some() {
            return Err(ToolError::Validation("path must be a string".into()));
        }
        if let Some(targets) = args.get("targets").and_then(Value::as_str) {
            if !valid_targets(targets) {
                return Err(ToolError::Validation(
                    "targets must be comma-separated IPv4 addresses, e.g. 192.168.1.1,192.168.1.2"
                        .into(),
                ));
            }
            argv.extend(["-t".into(), targets.into()]);
        } else if args.get("targets").is_some() {
            return Err(ToolError::Validation("targets must be a string".into()));
        }
        let interval = bounded_int(args, "interval_ms", 100, 60000, 2000)?;
        if interval != 2000 {
            argv.extend(["-n".into(), interval.to_string()]);
        }
        if let Some(port) = args.get("target_port") {
            let n = port
                .as_u64()
                .filter(|n| (1..=65535).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation(
                        "target_port must be an integer between 1 and 65535".into(),
                    )
                })?;
            argv.extend(["-p".into(), n.to_string()]);
        }
        if let Some(port) = args.get("callback_port") {
            let n = port
                .as_u64()
                .filter(|n| (1..=65535).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation(
                        "callback_port must be an integer between 1 and 65535".into(),
                    )
                })?;
            argv.extend(["-c".into(), n.to_string()]);
        }
        if let Some(cookie) = args.get("cookie").and_then(Value::as_str) {
            if !valid_cookie(cookie) {
                return Err(ToolError::Validation(
                    "cookie must be 1-1024 chars without whitespace or control characters".into(),
                ));
            }
            argv.extend(["-C".into(), cookie.into()]);
        } else if args.get("cookie").is_some() {
            return Err(ToolError::Validation("cookie must be a string".into()));
        }
        Ok(CommandSpec {
            program: "dns-rebind".into(),
            args: argv,
            env: vec![],
        })
    }
}

fn valid_interface(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 || s.starts_with('-') || s.starts_with('.') {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn valid_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.starts_with('-') || s.starts_with('.') {
        return false;
    }
    if !s.contains('.') || s.ends_with('.') || s.ends_with('-') || s.contains("..") {
        return false;
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn valid_targets(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 {
        return false;
    }
    let parts: Vec<&str> = s.split(',').collect();
    if parts.len() > 16 {
        return false;
    }
    parts.iter().all(|ip| valid_ipv4(ip))
}

fn valid_ipv4(s: &str) -> bool {
    let octets: Vec<&str> = s.split('.').collect();
    if octets.len() != 4 {
        return false;
    }
    octets.iter().all(|o| {
        !o.is_empty()
            && o.len() <= 3
            && o.bytes().all(|b| b.is_ascii_digit())
            && o.parse::<u8>().is_ok()
    })
}

fn valid_path(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.starts_with('/')
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn valid_cookie(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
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
        Some(value) => value
            .as_u64()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| {
                ToolError::Validation(format!("{key} must be an integer between {min} and {max}"))
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_minimal_command() {
        let tool = RebindTool;
        let spec = tool
            .build_command(&json!({"interface": "eth0", "domain": "kali.local"}))
            .unwrap();
        assert_eq!(spec.program, "dns-rebind");
        assert_eq!(spec.args, ["-i", "eth0", "-d", "kali.local"]);
    }
    #[test]
    fn builds_full_command() {
        let tool = RebindTool;
        let spec = tool
            .build_command(&json!({
                "interface": "eth0",
                "domain": "kali.local",
                "path": "/admin",
                "targets": "192.168.1.1,192.168.1.2",
                "interval_ms": 1000,
                "target_port": 8080,
                "callback_port": 8081,
                "cookie": "session=abc"
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-i",
                "eth0",
                "-d",
                "kali.local",
                "-r",
                "/admin",
                "-t",
                "192.168.1.1,192.168.1.2",
                "-n",
                "1000",
                "-p",
                "8080",
                "-c",
                "8081",
                "-C",
                "session=abc"
            ]
        );
    }
    #[test]
    fn omits_default_interval() {
        let tool = RebindTool;
        let spec = tool
            .build_command(
                &json!({"interface": "eth0", "domain": "kali.local", "interval_ms": 2000}),
            )
            .unwrap();
        assert!(!spec.args.contains(&"-n".to_string()));
    }
    #[test]
    fn rejects_bad_interfaces_domains_and_options() {
        let tool = RebindTool;
        for interface in [
            "",
            "--help",
            "-eth0",
            ".eth0",
            "eth0;id",
            "a".repeat(33).as_str(),
        ] {
            assert!(
                tool.build_command(&json!({"interface": interface, "domain": "kali.local"}))
                    .is_err(),
                "interface should be rejected: {interface}"
            );
        }
        for domain in [
            "",
            "--help",
            "-bad.local",
            "nodot",
            "kali.local;id",
            "ka li.local",
            ".local",
            "kali..local",
        ] {
            assert!(
                tool.build_command(&json!({"interface": "eth0", "domain": domain}))
                    .is_err(),
                "domain should be rejected: {domain}"
            );
        }
        assert!(tool
            .build_command(&json!({"domain": "kali.local"}))
            .is_err());
        assert!(tool.build_command(&json!({"interface": "eth0"})).is_err());
        assert!(tool
            .build_command(
                &json!({"interface": "eth0", "domain": "kali.local", "targets": "999.1.1.1"})
            )
            .is_err());
        assert!(tool
            .build_command(
                &json!({"interface": "eth0", "domain": "kali.local", "targets": "example.com"})
            )
            .is_err());
        assert!(tool
            .build_command(&json!({"interface": "eth0", "domain": "kali.local", "target_port": 0}))
            .is_err());
        assert!(tool
            .build_command(&json!({"interface": "eth0", "domain": "kali.local", "interval_ms": 99}))
            .is_err());
        assert!(tool
            .build_command(&json!({"interface": "eth0", "domain": "kali.local", "path": "admin"}))
            .is_err());
        assert!(tool
            .build_command(&json!({"interface": "eth0", "domain": "kali.local", "cookie": "a b"}))
            .is_err());
    }
    #[test]
    fn schema_requires_interface_and_domain() {
        let schema = RebindTool.input_schema();
        assert_eq!(schema["required"], json!(["interface", "domain"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
