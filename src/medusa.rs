use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Module names from `medusa -d`, minus the generic `wrapper` module
/// (arbitrary command execution) and `smtp-vrfy` (user enumeration,
/// different semantics from password guessing).
const MODULES: [&str; 23] = [
    "cvs",
    "ftp",
    "http",
    "imap",
    "mssql",
    "mysql",
    "nntp",
    "pcanywhere",
    "pop3",
    "postgres",
    "rdp",
    "rexec",
    "rlogin",
    "rsh",
    "smbnt",
    "smtp",
    "snmp",
    "ssh",
    "svn",
    "telnet",
    "vmauthd",
    "vnc",
    "web-form",
];

pub struct MedusaTool;
#[async_trait]
impl Tool for MedusaTool {
    fn name(&self) -> &'static str {
        "medusa_crack"
    }
    fn description(&self) -> &'static str {
        "Run bounded online login guessing with medusa against an explicitly authorized host (single login/password or wordlists; may lock accounts, use only with permission)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"Target host (hostname or IP address, e.g. 192.168.1.123)"},"module":{"type":"string","description":"Medusa module to execute, e.g. ssh, ftp, or smbnt (wrapper and smtp-vrfy modules are omitted)"},"username":{"type":"string","description":"Single username to test for -u"},"usernames_file":{"type":"string","description":"Path to a username file (.txt, .lst, .dic, .dict, or .wordlist) for -U"},"password":{"type":"string","description":"Single password to test for -p"},"passwords_file":{"type":"string","description":"Path to a password file (.txt, .lst, .dic, .dict, or .wordlist) for -P"},"combo_file":{"type":"string","description":"Path to a combo file (.txt or .lst) for -C; cannot be combined with username/password inputs"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"Non-default TCP port number for -n"},"tasks":{"type":"integer","minimum":1,"maximum":32,"description":"Total number of logins to test concurrently for -t"},"ssl":{"type":"boolean","description":"Enable SSL with -s"},"exit_on_found":{"type":"boolean","description":"Stop scanning the host after the first valid password with -f"},"module_param":{"type":"string","description":"Single parameter to pass to the module with -m"}},"required":["target","module"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for MedusaTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("target is required".into()))?;
        if !valid_target(target) {
            return Err(ToolError::Validation(
                "target must be a single hostname or IP address without flags, ports, or shell syntax".into(),
            ));
        }
        let module = args
            .get("module")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("module is required".into()))?;
        if !MODULES.contains(&module) {
            return Err(ToolError::Validation(
                "module must be one of medusa's login modules (wrapper and smtp-vrfy are omitted)"
                    .into(),
            ));
        }
        if args.get("combo_file").and_then(Value::as_str).is_some() {
            let combo = args.get("combo_file").and_then(Value::as_str).unwrap();
            if !valid_combo_path(combo) {
                return Err(ToolError::Validation(
                    "combo_file must be a single .txt or .lst file path without flags, traversal, or shell syntax".into(),
                ));
            }
            for key in ["username", "usernames_file", "password", "passwords_file"] {
                if args.get(key).is_some() {
                    return Err(ToolError::Validation(format!(
                        "{key} cannot be combined with combo_file"
                    )));
                }
            }
        } else {
            if args.get("combo_file").is_some() {
                return Err(ToolError::Validation("combo_file must be a string".into()));
            }
            match (args.get("username"), args.get("usernames_file")) {
                (Some(_), Some(_)) => {
                    return Err(ToolError::Validation(
                        "username and usernames_file are mutually exclusive".into(),
                    ));
                }
                (None, None) => {
                    return Err(ToolError::Validation(
                        "one of username or usernames_file is required".into(),
                    ));
                }
                _ => {}
            }
            match (args.get("password"), args.get("passwords_file")) {
                (Some(_), Some(_)) => {
                    return Err(ToolError::Validation(
                        "password and passwords_file are mutually exclusive".into(),
                    ));
                }
                (None, None) => {
                    return Err(ToolError::Validation(
                        "one of password or passwords_file is required".into(),
                    ));
                }
                _ => {}
            }
        }
        if let Some(username) = args.get("username") {
            let username = username
                .as_str()
                .ok_or_else(|| ToolError::Validation("username must be a string".into()))?;
            if !valid_credential(username) {
                return Err(ToolError::Validation(
                    "username must be 1-256 chars without control characters".into(),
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
        if let Some(password) = args.get("password") {
            let password = password
                .as_str()
                .ok_or_else(|| ToolError::Validation("password must be a string".into()))?;
            if !valid_credential(password) {
                return Err(ToolError::Validation(
                    "password must be 1-256 chars without control characters".into(),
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
        let tasks = match args.get("tasks") {
            None => None,
            Some(n) => {
                let tasks = n.as_u64().filter(|t| (1..=32).contains(t)).ok_or_else(|| {
                    ToolError::Validation("tasks must be an integer between 1 and 32".into())
                })?;
                Some(tasks)
            }
        };
        let ssl = flag(args, "ssl")?;
        let exit_on_found = flag(args, "exit_on_found")?;
        let module_param = match args.get("module_param") {
            None => None,
            Some(s) => {
                let param = s
                    .as_str()
                    .ok_or_else(|| ToolError::Validation("module_param must be a string".into()))?;
                if !valid_module_param(param) {
                    return Err(ToolError::Validation(
                        "module_param must be 1-512 chars without whitespace, flags, or shell syntax".into(),
                    ));
                }
                Some(param)
            }
        };
        // -H (multi-target), -O (log file), -e (empty-pass extras),
        // -L (user-parallel), -T (host-parallel), -F (global stop),
        // -Z (resume map), retry/timeout tuning, and verbosity flags are
        // omitted to keep this a bounded single-target check.
        let mut argv = vec!["-h".to_string(), target.into(), "-M".into(), module.into()];
        if let Some(username) = args.get("username").and_then(Value::as_str) {
            argv.extend(["-u".into(), username.into()]);
        } else if let Some(file) = args.get("usernames_file").and_then(Value::as_str) {
            argv.extend(["-U".into(), file.into()]);
        }
        if let Some(password) = args.get("password").and_then(Value::as_str) {
            argv.extend(["-p".into(), password.into()]);
        } else if let Some(file) = args.get("passwords_file").and_then(Value::as_str) {
            argv.extend(["-P".into(), file.into()]);
        }
        if let Some(combo) = args.get("combo_file").and_then(Value::as_str) {
            argv.extend(["-C".into(), combo.into()]);
        }
        if let Some(port) = port {
            argv.extend(["-n".into(), port.to_string()]);
        }
        if let Some(tasks) = tasks {
            argv.extend(["-t".into(), tasks.to_string()]);
        }
        if ssl {
            argv.push("-s".into());
        }
        if exit_on_found {
            argv.push("-f".into());
        }
        if let Some(param) = module_param {
            argv.extend(["-m".into(), param.into()]);
        }
        Ok(CommandSpec {
            program: "medusa".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn flag(args: &Value, key: &str) -> Result<bool, ToolError> {
    match args.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolError::Validation(format!("{key} must be a boolean"))),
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
fn valid_credential(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_control())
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
fn valid_combo_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    if ![".txt", ".lst"]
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
fn valid_module_param(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 || s.starts_with('-') {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_single_credential_attack() {
        let tool = MedusaTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.1.123",
                "module": "ssh",
                "username": "root",
                "password": "toor"
            }))
            .unwrap();
        assert_eq!(spec.program, "medusa");
        assert_eq!(
            spec.args,
            [
                "-h",
                "192.168.1.123",
                "-M",
                "ssh",
                "-u",
                "root",
                "-p",
                "toor"
            ]
        );
    }
    #[test]
    fn builds_wordlist_attack_with_bounds() {
        let tool = MedusaTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.1.123",
                "module": "ftp",
                "usernames_file": "wordlists/users.txt",
                "passwords_file": "wordlists/ftp_passwords.txt",
                "port": 2121,
                "tasks": 4,
                "ssl": true,
                "exit_on_found": true
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-h",
                "192.168.1.123",
                "-M",
                "ftp",
                "-U",
                "wordlists/users.txt",
                "-P",
                "wordlists/ftp_passwords.txt",
                "-n",
                "2121",
                "-t",
                "4",
                "-s",
                "-f"
            ]
        );
    }
    #[test]
    fn builds_combo_attack_with_module_param() {
        let tool = MedusaTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.0.1",
                "module": "web-form",
                "combo_file": "creds/defaults.lst",
                "module_param": "FORM:/login.php"
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-h",
                "192.168.0.1",
                "-M",
                "web-form",
                "-C",
                "creds/defaults.lst",
                "-m",
                "FORM:/login.php"
            ]
        );
    }
    #[test]
    fn requires_credentials_and_rejects_mixed_sources() {
        let tool = MedusaTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool
            .build_command(&json!({"target": "192.168.1.1", "module": "ssh"}))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "module": "ssh",
                "username": "root"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "module": "ssh",
                "username": "root",
                "usernames_file": "wordlists/u.txt",
                "password": "p"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "module": "ssh",
                "combo_file": "creds/a.lst",
                "password": "p"
            }))
            .is_err());
    }
    #[test]
    fn rejects_bad_targets_modules_and_options() {
        let tool = MedusaTool;
        for target in ["", "--help", "192.168.1.1;id", "host name", "host:22"] {
            assert!(
                tool.build_command(
                    &json!({"target": target, "module": "ssh", "username": "u", "password": "p"})
                )
                .is_err(),
                "target should be rejected: {target}"
            );
        }
        for module in ["", "SSH", "wrapper", "smtp-vrfy", "nosuchmod", "smb nt"] {
            assert!(
                tool.build_command(
                    &json!({"target": "192.168.1.1", "module": module, "username": "u", "password": "p"})
                )
                .is_err(),
                "module should be rejected: {module}"
            );
        }
        for bad in [json!(0), json!(65536), json!("22")] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "module": "ssh",
                    "username": "u",
                    "password": "p",
                    "port": bad
                }))
                .is_err(),
                "port should be rejected: {bad}"
            );
        }
        for param in ["", "FORM: /login", "FORM;/login", "-m"] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "module": "web-form",
                    "combo_file": "creds/a.lst",
                    "module_param": param
                }))
                .is_err(),
                "module_param should be rejected: {param}"
            );
        }
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "module": "ssh",
                "username": "u",
                "password": "p",
                "ssl": "yes"
            }))
            .is_err());
    }
    #[test]
    fn schema_requires_target_and_module() {
        let schema = MedusaTool.input_schema();
        assert_eq!(schema["required"], json!(["target", "module"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
