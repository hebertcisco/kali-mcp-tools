use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Services from `hydra -h`, minus proxy/routing modules
/// (`http-proxy`, `http-proxy-urlenum`, `socks5`), the key-file module
/// (`sshkey`, which needs a private key), and user enumeration
/// (`smtp-enum`, different semantics from password guessing).
const SERVICES: [&str; 64] = [
    "adam6500",
    "asterisk",
    "cisco",
    "cisco-enable",
    "cobaltstrike",
    "cvs",
    "firebird",
    "ftp",
    "ftps",
    "http-get",
    "https-get",
    "http-post",
    "https-post",
    "http-head",
    "https-head",
    "http-get-form",
    "https-get-form",
    "http-post-form",
    "https-post-form",
    "icq",
    "imap",
    "imaps",
    "irc",
    "ldap2",
    "ldap2s",
    "ldap3",
    "ldap3s",
    "ldap3-crammd5",
    "ldap3-digestmd5",
    "memcached",
    "mongodb",
    "mssql",
    "mysql",
    "nntp",
    "oracle-listener",
    "oracle-sid",
    "pcanywhere",
    "pcnfs",
    "pop3",
    "pop3s",
    "postgres",
    "radmin2",
    "rdp",
    "redis",
    "rexec",
    "rlogin",
    "rpcap",
    "rsh",
    "rtsp",
    "s7-300",
    "sip",
    "smb",
    "smb2",
    "smtp",
    "smtps",
    "snmp",
    "ssh",
    "svn",
    "teamspeak",
    "telnet",
    "telnets",
    "vmauthd",
    "vnc",
    "xmpp",
];

pub struct HydraTool;
#[async_trait]
impl Tool for HydraTool {
    fn name(&self) -> &'static str {
        "hydra_crack"
    }
    fn description(&self) -> &'static str {
        "Run bounded online login guessing with hydra against an explicitly authorized host (single login/password or wordlists; may lock accounts, use only with permission)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"Target host (hostname or IPv4, e.g. 192.168.1.123)"},"service":{"type":"string","description":"Service module to attack, e.g. ssh, ftp, or http-post-form (see hydra supported services; proxy, sshkey, and smtp-enum modules are omitted)"},"username":{"type":"string","description":"Single login name for -l"},"usernames_file":{"type":"string","description":"Path to a login wordlist file (.txt, .lst, .dic, .dict, or .wordlist) for -L"},"password":{"type":"string","description":"Single password for -p"},"passwords_file":{"type":"string","description":"Path to a password wordlist file (.txt, .lst, .dic, .dict, or .wordlist) for -P"},"combo_file":{"type":"string","description":"Path to a login:pass combo file (.txt or .lst) for -C; cannot be combined with username/password inputs"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"Non-default service port"},"tasks":{"type":"integer","minimum":1,"maximum":32,"description":"Parallel connects per target for -t (default 16)"},"wait_secs":{"type":"integer","minimum":0,"maximum":60,"description":"Wait seconds between connects per thread for -W"},"exit_on_found":{"type":"boolean","description":"Exit after the first found login/password pair with -f"},"service_opt":{"type":"string","description":"Extra service module input appended as service://target/OPT, e.g. a web-form spec"}},"required":["target","service"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for HydraTool {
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
                "service must be one of hydra's supported login modules (proxy, sshkey, and smtp-enum are omitted)".into(),
            ));
        }
        let combo = args.get("combo_file").and_then(Value::as_str);
        if let Some(combo) = combo {
            if !valid_list_path(combo) {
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
        let wait_secs = match args.get("wait_secs") {
            None => None,
            Some(n) => {
                let wait = n.as_u64().filter(|w| *w <= 60).ok_or_else(|| {
                    ToolError::Validation("wait_secs must be an integer between 0 and 60".into())
                })?;
                Some(wait)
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
        let service_opt = match args.get("service_opt") {
            None => None,
            Some(s) => {
                let opt = s
                    .as_str()
                    .ok_or_else(|| ToolError::Validation("service_opt must be a string".into()))?;
                if !valid_service_opt(opt) {
                    return Err(ToolError::Validation(
                        "service_opt must be 1-1024 chars without whitespace, flags, or shell syntax".into(),
                    ));
                }
                Some(opt)
            }
        };
        // -M (multi-target), -o (output file), -R/-I (session restore),
        // -e (empty-pass extras), -u (user loop), -x (bruteforce
        // generation), -S/-O/-K/-q/-v/-d tuning, and proxy env handling
        // are omitted to keep this a bounded single-target check.
        let mut argv = Vec::new();
        if let Some(username) = args.get("username").and_then(Value::as_str) {
            argv.extend(["-l".into(), username.into()]);
        } else if let Some(file) = args.get("usernames_file").and_then(Value::as_str) {
            argv.extend(["-L".into(), file.into()]);
        }
        if let Some(password) = args.get("password").and_then(Value::as_str) {
            argv.extend(["-p".into(), password.into()]);
        } else if let Some(file) = args.get("passwords_file").and_then(Value::as_str) {
            argv.extend(["-P".into(), file.into()]);
        }
        if let Some(combo) = combo {
            argv.extend(["-C".into(), combo.into()]);
        }
        if let Some(tasks) = tasks {
            argv.extend(["-t".into(), tasks.to_string()]);
        }
        if let Some(wait) = wait_secs {
            argv.extend(["-W".into(), wait.to_string()]);
        }
        if exit_on_found {
            argv.push("-f".into());
        }
        let mut url = format!("{service}://{target}");
        if let Some(port) = port {
            url.push_str(&format!(":{port}"));
        }
        if let Some(opt) = service_opt {
            if !opt.starts_with('/') {
                url.push('/');
            }
            url.push_str(opt);
        }
        argv.push(url);
        Ok(CommandSpec {
            program: "hydra".into(),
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
fn valid_service_opt(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                ':' | '/'
                    | '.'
                    | '?'
                    | '='
                    | '&'
                    | '%'
                    | '+'
                    | '-'
                    | '_'
                    | '^'
                    | '~'
                    | '!'
                    | '*'
                    | ','
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_single_credential_attack() {
        let tool = HydraTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.1.123",
                "service": "ssh",
                "username": "root",
                "password": "toor"
            }))
            .unwrap();
        assert_eq!(spec.program, "hydra");
        assert_eq!(
            spec.args,
            ["-l", "root", "-p", "toor", "ssh://192.168.1.123"]
        );
    }
    #[test]
    fn builds_doc_example_with_wordlist_and_tasks() {
        let tool = HydraTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.1.123",
                "service": "ssh",
                "username": "root",
                "passwords_file": "wordlists/unix_passwords.txt",
                "tasks": 6
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-l",
                "root",
                "-P",
                "wordlists/unix_passwords.txt",
                "-t",
                "6",
                "ssh://192.168.1.123"
            ]
        );
    }
    #[test]
    fn builds_combo_attack_with_bounds_and_form_opt() {
        let tool = HydraTool;
        let spec = tool
            .build_command(&json!({
                "target": "192.168.0.1",
                "service": "http-post-form",
                "combo_file": "creds/defaults.lst",
                "port": 8080,
                "wait_secs": 1,
                "exit_on_found": true,
                "service_opt": "/login.php:user=^USER^&pass=^PASS^:F=incorrect"
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-C",
                "creds/defaults.lst",
                "-W",
                "1",
                "-f",
                "http-post-form://192.168.0.1:8080/login.php:user=^USER^&pass=^PASS^:F=incorrect"
            ]
        );
    }
    #[test]
    fn requires_credentials_and_rejects_mixed_sources() {
        let tool = HydraTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool
            .build_command(&json!({"target": "192.168.1.1", "service": "ssh"}))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "username": "root"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "password": "toor"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "username": "root",
                "usernames_file": "wordlists/users.txt",
                "password": "toor"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "username": "root",
                "password": "toor",
                "passwords_file": "wordlists/pw.txt"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "combo_file": "creds/a.lst",
                "username": "root",
                "password": "toor"
            }))
            .is_err());
    }
    #[test]
    fn rejects_bad_targets_services_and_options() {
        let tool = HydraTool;
        for target in [
            "",
            "--help",
            "-n",
            "192.168.1.1;id",
            "host name",
            "host/name",
            "host:22",
            "a".repeat(254).as_str(),
        ] {
            assert!(
                tool.build_command(
                    &json!({"target": target, "service": "ssh", "username": "u", "password": "p"})
                )
                .is_err(),
                "target should be rejected: {target}"
            );
        }
        for service in [
            "",
            "SSH",
            "http_get",
            "socks5",
            "sshkey",
            "smtp-enum",
            "nosuchmod",
        ] {
            assert!(
                tool.build_command(
                    &json!({"target": "192.168.1.1", "service": service, "username": "u", "password": "p"})
                )
                .is_err(),
                "service should be rejected: {service}"
            );
        }
        for bad_file in [
            "",
            "--help",
            "/tmp/a.txt",
            "a/../b.txt",
            "a.txt;id",
            "a.bin",
        ] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "service": "ssh",
                    "username": "u",
                    "passwords_file": bad_file
                }))
                .is_err(),
                "passwords_file should be rejected: {bad_file}"
            );
        }
        for bad in [json!(0), json!(65536), json!("22")] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "service": "ssh",
                    "username": "u",
                    "password": "p",
                    "port": bad
                }))
                .is_err(),
                "port should be rejected: {bad}"
            );
        }
        for bad in [json!(0), json!(33), json!("6")] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "service": "ssh",
                    "username": "u",
                    "password": "p",
                    "tasks": bad
                }))
                .is_err(),
                "tasks should be rejected: {bad}"
            );
        }
        for opt in [
            "",
            "/form a:b",
            "/form;a:b",
            "-x",
            "a".repeat(1025).as_str(),
        ] {
            assert!(
                tool.build_command(&json!({
                    "target": "192.168.1.1",
                    "service": "http-post-form",
                    "username": "u",
                    "password": "p",
                    "service_opt": opt
                }))
                .is_err(),
                "service_opt should be rejected: {opt}"
            );
        }
        assert!(tool
            .build_command(&json!({
                "target": "192.168.1.1",
                "service": "ssh",
                "username": "u",
                "password": "p",
                "exit_on_found": "yes"
            }))
            .is_err());
    }
    #[test]
    fn schema_requires_target_and_service() {
        let schema = HydraTool.input_schema();
        assert_eq!(schema["required"], json!(["target", "service"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
