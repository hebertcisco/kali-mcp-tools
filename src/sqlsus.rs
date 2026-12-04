use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct SqlsusTool;

#[async_trait]
impl Tool for SqlsusTool {
    fn name(&self) -> &'static str {
        "sqlsus_check"
    }
    fn description(&self) -> &'static str {
        "Run read-only MySQL injection enumeration with sqlsus against an explicitly authorized target config; takeover, file access, and dump modes are omitted."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"config_file":{"type":"string","description":"Path to the sqlsus configuration file (.conf or .cfg) for an authorized target, e.g. configs/target.conf"},"commands":{"type":"string","description":"Semicolon-separated read-only enumeration commands, e.g. start;get databases;get tables (default start). Allows start, get, show, use, find, describe, and autoconf only."},"genconf_file":{"type":"string","description":"Path to write a generated default sqlsus configuration file (.conf or .cfg) via sqlsus --genconf; cannot be combined with config_file"}},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for SqlsusTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        if let Some(genconf) = args.get("genconf_file") {
            let path = genconf
                .as_str()
                .ok_or_else(|| ToolError::Validation("genconf_file must be a string".into()))?;
            if !valid_config_path(path) {
                return Err(ToolError::Validation(
                    "genconf_file must be a single .conf or .cfg file path without flags, traversal, or shell syntax".into(),
                ));
            }
            if args.get("config_file").is_some() {
                return Err(ToolError::Validation(
                    "genconf_file and config_file are mutually exclusive".into(),
                ));
            }
            if args.get("commands").is_some() {
                return Err(ToolError::Validation(
                    "genconf_file and commands are mutually exclusive".into(),
                ));
            }
            // sqlsus --genconf <file> writes defaults and exits.
            return Ok(CommandSpec {
                program: "sqlsus".into(),
                args: vec!["--genconf".into(), path.into()],
                env: vec![],
            });
        }
        let config_file = args
            .get("config_file")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ToolError::Validation("one of config_file or genconf_file is required".into())
            })?;
        if !valid_config_path(config_file) {
            return Err(ToolError::Validation(
                "config_file must be a single .conf or .cfg file path without flags, traversal, or shell syntax".into(),
            ));
        }
        let commands = match args.get("commands") {
            None => "start".to_string(),
            Some(value) => {
                let raw = value
                    .as_str()
                    .ok_or_else(|| ToolError::Validation("commands must be a string".into()))?;
                normalize_commands(raw)?
            }
        };
        // select, clone, brute, download, upload, backdoor, eval, !,
        // set, genconf, and replay are omitted to keep this a
        // read-only enumeration adapter.
        Ok(CommandSpec {
            program: "sqlsus".into(),
            args: vec![config_file.into(), "--execute".into(), commands],
            env: vec![],
        })
    }
}

fn valid_config_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if !(lower.ends_with(".conf") || lower.ends_with(".cfg")) {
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
                    | ' '
            )
    })
}

fn normalize_commands(raw: &str) -> Result<String, ToolError> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err(ToolError::Validation(
            "commands must be 1-2048 chars".into(),
        ));
    }
    let parts: Vec<String> = raw.split(';').map(|p| p.trim().to_string()).collect();
    if parts.is_empty() || parts.len() > 20 {
        return Err(ToolError::Validation(
            "commands must contain 1-20 semicolon-separated commands".into(),
        ));
    }
    for part in &parts {
        if part.is_empty() {
            return Err(ToolError::Validation(
                "commands must not contain empty commands".into(),
            ));
        }
    }
    for part in &parts {
        if !valid_readonly_command(part) {
            return Err(ToolError::Validation(format!(
                "unsupported command: {part}; only start, get, show, use, find, describe, and autoconf enumeration commands are allowed"
            )));
        }
    }
    Ok(parts.join(";"))
}

fn valid_readonly_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > 3 {
        return false;
    }
    match tokens[0] {
        "start" => tokens.len() == 1,
        "get" => valid_get(&tokens),
        "show" => valid_show(&tokens),
        "describe" => tokens.len() == 2 && valid_identifier(tokens[1], false),
        "use" => tokens.len() == 2 && valid_identifier(tokens[1], false),
        "find" => tokens.len() == 2 && valid_identifier(tokens[1], true),
        "autoconf" => {
            tokens.len() == 2 && (tokens[1] == "max_sendable" || tokens[1] == "select_columns")
        }
        _ => false,
    }
}

fn valid_get(tokens: &[&str]) -> bool {
    if tokens.len() < 2 || tokens.len() > 3 {
        return false;
    }
    match tokens[1] {
        "databases" | "privs" | "privileges" | "tables" | "db" => tokens.len() == 2,
        "columns" | "count" => match tokens.len() {
            2 => true,
            3 => valid_identifier(tokens[2], false),
            _ => false,
        },
        _ => false,
    }
}

fn valid_show(tokens: &[&str]) -> bool {
    if tokens.len() < 2 || tokens.len() > 3 {
        return false;
    }
    match tokens[1] {
        "target" | "privs" | "databases" | "all" | "tables" => tokens.len() == 2,
        "db" => match tokens.len() {
            2 => true,
            3 => valid_identifier(tokens[2], false),
            _ => false,
        },
        "columns" => tokens.len() == 3 && valid_identifier(tokens[2], false),
        _ => false,
    }
}

fn valid_identifier(s: &str, allow_wildcards: bool) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || b == b'_'
            || b == b'$'
            || (allow_wildcards && (b == b'%' || b == b'_'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_default_start_command() {
        let tool = SqlsusTool;
        let spec = tool
            .build_command(&json!({"config_file": "configs/target.conf"}))
            .unwrap();
        assert_eq!(spec.program, "sqlsus");
        assert_eq!(spec.args, ["configs/target.conf", "--execute", "start"]);
    }
    #[test]
    fn builds_enumeration_command() {
        let tool = SqlsusTool;
        let spec = tool
            .build_command(&json!({
                "config_file": "configs/target.cfg",
                "commands": "start;get databases;get tables;get columns users;show tables"
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "configs/target.cfg",
                "--execute",
                "start;get databases;get tables;get columns users;show tables"
            ]
        );
    }
    #[test]
    fn builds_genconf_command() {
        let tool = SqlsusTool;
        let spec = tool
            .build_command(&json!({"genconf_file": "configs/default.cfg"}))
            .unwrap();
        assert_eq!(spec.program, "sqlsus");
        assert_eq!(spec.args, ["--genconf", "configs/default.cfg"]);
    }
    #[test]
    fn rejects_takeover_and_write_commands() {
        let tool = SqlsusTool;
        for commands in [
            "select * from users",
            "clone",
            "clone users",
            "brute tables",
            "download /etc/passwd",
            "upload local.php remote.php",
            "backdoor",
            "eval 1+1",
            "! id",
            "set cookie abc",
            "genconf out.conf",
            "replay",
            "start;select * from users",
            "start;clone",
            "start;drop table users",
        ] {
            assert!(
                tool.build_command(
                    &json!({"config_file": "configs/target.conf", "commands": commands})
                )
                .is_err(),
                "commands should be rejected: {commands}"
            );
        }
    }
    #[test]
    fn rejects_bad_paths_and_combinations() {
        let tool = SqlsusTool;
        assert!(tool.build_command(&json!({})).is_err());
        for path in [
            "",
            "--help",
            "/etc/sqlsus.conf",
            "configs/../secret.conf",
            "configs/target.conf;id",
            "configs/target.txt",
            "configs/my target.conf",
        ] {
            assert!(
                tool.build_command(&json!({"config_file": path})).is_err(),
                "config_file should be rejected: {path}"
            );
            assert!(
                tool.build_command(&json!({"genconf_file": path})).is_err(),
                "genconf_file should be rejected: {path}"
            );
        }
        assert!(tool
            .build_command(
                &json!({"config_file": "configs/target.conf", "genconf_file": "configs/out.conf"})
            )
            .is_err());
        assert!(tool
            .build_command(&json!({"genconf_file": "configs/out.conf", "commands": "start"}))
            .is_err());
        assert!(tool
            .build_command(&json!({"config_file": "configs/target.conf", "commands": ""}))
            .is_err());
        assert!(tool
            .build_command(
                &json!({"config_file": "configs/target.conf", "commands": "start;;get tables"})
            )
            .is_err());
        assert!(tool
            .build_command(&json!({"config_file": "configs/target.conf", "commands": 123}))
            .is_err());
    }
    #[test]
    fn schema_has_no_required_properties() {
        let schema = SqlsusTool.input_schema();
        assert!(schema.get("required").is_none());
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
