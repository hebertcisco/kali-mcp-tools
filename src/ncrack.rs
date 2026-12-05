use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Service names verified against `ncrack -sL <service>://127.0.0.1`
/// (unknown names print "Service with name ... not supported").
const SERVICES: [&str; 24] = [
    "ssh",
    "rdp",
    "ftp",
    "telnet",
    "http",
    "https",
    "wordpress",
    "pop3",
    "pop3s",
    "imap",
    "cvs",
    "smb",
    "vnc",
    "sip",
    "redis",
    "psql",
    "mqtt",
    "mysql",
    "mssql",
    "mongodb",
    "cassandra",
    "winrm",
    "owa",
    "dicom",
];

pub struct NcrackTool;
#[async_trait]
impl Tool for NcrackTool {
    fn name(&self) -> &'static str {
        "ncrack_crack"
    }
    fn description(&self) -> &'static str {
        "Run bounded online login guessing with ncrack against an explicitly authorized host (comma-separated logins/passwords or files; may lock accounts, use only with permission)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"Target host (hostname or IPv4, e.g. 192.168.1.123)"},"service":{"type":"string","description":"Service to attack, e.g. ssh, ftp, or https (verified ncrack service names)"},"usernames":{"type":"string","description":"Comma-separated login list for --user, e.g. root,admin"},"usernames_file":{"type":"string","description":"Path to a username file (.txt, .lst, .dic, .dict, or .wordlist) for -U"},"passwords":{"type":"string","description":"Comma-separated password list for --pass, e.g. toor,admin123"},"passwords_file":{"type":"string","description":"Path to a password file (.txt, .lst, .dic, .dict, or .wordlist) for -P"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"Non-default service port"},"timing":{"type":"integer","minimum":0,"maximum":5,"description":"Timing template for -T (0 slowest, 5 fastest)"},"exit_on_found":{"type":"boolean","description":"Quit cracking the service after one found credential with -f"}},"required":["target","service"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for NcrackTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("target is required".into()))?;
        if !valid_target(target) {
            return Err(ToolError::Validation(
                "target must be a single hostname or IPv4 address without flags, ports, or shell syntax".into(),
            ));
        }
        let service = args
            .get("service")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("service is required".into()))?;
        if !SERVICES.contains(&service) {
            return Err(ToolError::Validation(
                "service must be one of ncrack's supported service names".into(),
            ));
        }
        match (args.get("usernames"), args.get("usernames_file")) {
            (Some(_), Some(_)) => {
                return Err(ToolError::Validation(
                    "usernames and usernames_file are mutually exclusive".into(),
                ));
            }
            (None, None) => {
                return Err(ToolError::Validation(
                    "one of usernames or usernames_file is required".into(),
                ));
            }
            _ => {}
        }
        match (args.get("passwords"), args.get("passwords_file")) {
            (Some(_), Some(_)) => {
                return Err(ToolError::Validation(
                    "passwords and passwords_file are mutually exclusive".into(),
                ));
            }
            (None, None) => {
                return Err(ToolError::Validation(
                    "one of passwords or passwords_file is required".into(),
                ));
            }
            _ => {}
        }
        if let Some(usernames) = args.get("usernames") {
            let usernames = usernames
                .as_str()
                .ok_or_else(|| ToolError::Validation("usernames must be a string".into()))?;
            if !valid_comma_list(usernames) {
                return Err(ToolError::Validation(
                    "usernames must be 1-64 comma-separated logins of letters, digits, dots, underscores, hyphens, or @".into(),
                ));
            }
        }
        if let Some(usernames_file) = args.get("usernames_file") {
            let usernames_file = usernames_file
                .as_str()
                .ok_or_else(|| ToolError::Validation("usernames_file must be a string".into()))?;
            if !valid_list_path(usernames_file) {
                return Err(ToolError::Validation(
                    "usernames_file must be a single .txt, .lst, .dic, .dict, or .wordlist file path without flags, traversal, or shell syntax".into(),
                ));
            }
        }
        if let Some(passwords) = args.get("passwords") {
            let passwords = passwords
                .as_str()
                .ok_or_else(|| ToolError::Validation("passwords must be a string".into()))?;
            if !valid_password_list(passwords) {
                return Err(ToolError::Validation(
                    "passwords must be 1-64 comma-separated entries without whitespace, control characters, or shell syntax".into(),
                ));
            }
        }
        if let Some(passwords_file) = args.get("passwords_file") {
            let passwords_file = passwords_file
                .as_str()
                .ok_or_else(|| ToolError::Validation("passwords_file must be a string".into()))?;
            if !valid_list_path(passwords_file) {
                return Err(ToolError::Validation(
                    "passwords_file must be a single .txt, .lst, .dic, .dict, or .wordlist file path without flags, traversal, or shell syntax".into(),
                ));
            }
        }
        let port = match args.get("port") {
            None => None,
            Some(n) => {
                let port = n
                    .as_u64()
                    .filter(|p| (1..=65535).contains(p))
                    .ok_or_else(|| {
                        ToolError::Validation("port must be an integer between 1 and 65535".into())
                    })?;
                Some(port)
            }
        };
        let timing = match args.get("timing") {
            None => None,
            Some(n) => {
                let timing = n.as_u64().filter(|t| *t <= 5).ok_or_else(|| {
                    ToolError::Validation("timing must be an integer between 0 and 5".into())
                })?;
                Some(timing)
            }
        };
        let exit_on_found = match args.get("exit_on_found") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ToolError::Validation(
                    "exit_on_found must be a boolean".into(),
                ));
            }
        };
        // -i* (bulk input), --exclude*, -m/-g (per-service options),
        // --proxy, -o* (output files), --save/--resume (session files),
        // --pairwise, --passwords-first, -6 (IPv6), and debug flags are
        // omitted to keep this a bounded single-target check.
        let mut argv = Vec::new();
        if let Some(usernames) = args.get("usernames").and_then(Value::as_str) {
            argv.extend(["--user".into(), usernames.into()]);
        } else if let Some(file) = args.get("usernames_file").and_then(Value::as_str) {
            argv.extend(["-U".into(), file.into()]);
        }
        if let Some(passwords) = args.get("passwords").and_then(Value::as_str) {
            argv.extend(["--pass".into(), passwords.into()]);
        } else if let Some(file) = args.get("passwords_file").and_then(Value::as_str) {
            argv.extend(["-P".into(), file.into()]);
        }
        if let Some(timing) = timing {
            argv.extend(["-T".into(), timing.to_string()]);
        }
        if exit_on_found {
            argv.push("-f".into());
        }
        let mut endpoint = format!("{service}://{target}");
        if let Some(port) = port {
            endpoint.push_str(&format!(":{port}"));
        }
        argv.push(endpoint);
        Ok(CommandSpec {
            program: "ncrack".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_target(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.starts_with('-') {
        return false;
    }
    if s.contains(':') || s.contains('/') {
        return false;
    }
    !s.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '"' | '\'' | '\\'
            )
    })
}
fn valid_comma_list(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    if s.starts_with(',') || s.ends_with(',') || s.contains(",,") {
        return false;
    }
    let parts: Vec<&str> = s.split(',').collect();
    if parts.len() > 64 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 64
            && p.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b'@'
            })
    })
}
fn valid_password_list(s: &str) -> bool {
    if s.is_empty() || s.len() > 2048 {
        return false;
    }
    if s.starts_with(',') || s.ends_with(',') || s.contains(",,") {
        return false;
    }
    let parts: Vec<&str> = s.split(',').collect();
    if parts.len() > 64 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 128
            && !p.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(
                        c,
                        ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '"' | '\'' | '\\'
                    )
            })
    })
}
fn valid_list_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    if ![".txt", ".lst", ".dic", ".dict", ".wordlist"]
        .iter()
        .any(|ext| s.to_ascii_lowercase().ends_with(ext))
    {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    !s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|'
                    | '&'
                    | '`'
                    | '$'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '\\'
                    | '\n'
                    | '\r'
                    | '\t'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_inline_credential_attack() {
        let tool = NcrackTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.1.123",
                "service": "ssh",
                "usernames": "root,admin",
                "passwords": "toor,admin123"
            }))
            .unwrap();
        assert_eq!(spec.program, "ncrack");
        assert_eq!(
            spec.args,
            [
                "--user",
                "root,admin",
                "--pass",
                "toor,admin123",
                "ssh://192.168.1.123"
            ]
        );
    }
    #[test]
    fn builds_file_attack_with_timing_and_port() {
        let tool = NcrackTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.1.123",
                "service": "ftp",
                "usernames_file": "wordlists/users.txt",
                "passwords_file": "wordlists/ftp_passwords.txt",
                "timing": 3,
                "port": 2121,
                "exit_on_found": true
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-U",
                "wordlists/users.txt",
                "-P",
                "wordlists/ftp_passwords.txt",
                "-T",
                "3",
                "-f",
                "ftp://192.168.1.123:2121"
            ]
        );
    }
    #[test]
    fn requires_both_credential_sources() {
        let tool = NcrackTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool
            .build_command(&json!({"target": "192.168.1.1", "service": "ssh"}))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "usernames": "root"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "usernames": "root",
                "usernames_file": "wordlists/u.txt",
                "passwords": "toor"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "usernames": "root",
                "passwords": "toor",
                "passwords_file": "wordlists/p.txt"
            }))
            .is_err());
    }
    #[test]
    fn rejects_bad_targets_services_and_options() {
        let tool = NcrackTool;
        for target in ["", "--help", "192.168.1.1;id", "host name", "host:22"] {
            assert!(
                tool.build_command(
                    &json!({"target": target, "service": "ssh", "usernames": "u", "passwords": "p"})
                )
                .is_err(),
                "target should be rejected: {target}"
            );
        }
        for service in ["", "SSH", "imaps", "postgres", "snmp", "nosuchmod"] {
            assert!(
                tool.build_command(
                    &json!({"target": "192.168.1.1", "service": service, "usernames": "u", "passwords": "p"})
                )
                .is_err(),
                "service should be rejected: {service}"
            );
        }
        for usernames in ["", "root,,admin", ",root", "root,", "ro ot"] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "service": "ssh",
                    "usernames": usernames,
                    "passwords": "p"
                }))
                .is_err(),
                "usernames should be rejected: {usernames}"
            );
        }
        for bad in [json!(-1), json!(6), json!("3")] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "service": "ssh",
                    "usernames": "u",
                    "passwords": "p",
                    "timing": bad
                }))
                .is_err(),
                "timing should be rejected: {bad}"
            );
        }
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "usernames": "u",
                "passwords": "p",
                "exit_on_found": "yes"
            }))
            .is_err());
    }
    #[test]
    fn schema_requires_target_and_service() {
        let schema = NcrackTool.input_schema();
        assert_eq!(schema["required"], json!(["target", "service"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
