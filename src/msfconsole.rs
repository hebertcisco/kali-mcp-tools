use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Maximum console commands per invocation. Keeps runs bounded like gdb.
const MAX_COMMANDS: usize = 20;

pub struct MsfconsoleTool;

#[async_trait]
impl Tool for MsfconsoleTool {
    fn name(&self) -> &'static str {
        "msfconsole_run"
    }
    fn description(&self) -> &'static str {
        "Run Metasploit console commands in non-interactive batch mode against an explicitly authorized target (quiet, no database)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"resource":{"type":"string","description":"Path to a Metasploit resource script (.rc) to execute"},"commands":{"type":"array","items":{"type":"string"},"maxItems":20,"description":"Console commands to execute, e.g. [\"use auxiliary/scanner/portscan/tcp\", \"run\"]"}},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for MsfconsoleTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let resource = match args.get("resource") {
            None => None,
            Some(Value::String(s)) => {
                if !valid_resource(s) {
                    return Err(ToolError::Validation(
                        "resource must be a single .rc file path without flags, traversal, or shell syntax".into(),
                    ));
                }
                Some(s.clone())
            }
            Some(_) => {
                return Err(ToolError::Validation("resource must be a string".into()));
            }
        };
        let commands = parse_commands(args)?;
        if resource.is_none() && commands.is_empty() {
            return Err(ToolError::Validation(
                "one of resource or commands is required".into(),
            ));
        }
        // -q keeps output clean; -n disables database support so runs stay
        // side-effect free. -x always ends with exit so msfconsole cannot
        // linger on an interactive prompt.
        let mut argv = vec!["-q".to_string(), "-n".to_string()];
        if let Some(path) = resource {
            argv.extend(["-r".into(), path]);
        }
        let mut script = commands.join(";");
        if !script.is_empty() {
            script.push(';');
        }
        script.push_str("exit");
        argv.extend(["-x".into(), script]);
        Ok(CommandSpec {
            program: "msfconsole".into(),
            args: argv,
            env: vec![],
        })
    }
}

fn parse_commands(args: &Value) -> Result<Vec<String>, ToolError> {
    match args.get("commands") {
        None => Ok(vec![]),
        Some(Value::Array(items)) => {
            if items.len() > MAX_COMMANDS {
                return Err(ToolError::Validation(format!(
                    "commands must contain at most {MAX_COMMANDS} entries"
                )));
            }
            if items.is_empty() {
                return Err(ToolError::Validation("commands must not be empty".into()));
            }
            items
                .iter()
                .map(|item| {
                    let cmd = item.as_str().ok_or_else(|| {
                        ToolError::Validation("commands entries must be strings".into())
                    })?;
                    if !valid_command(cmd) {
                        return Err(ToolError::Validation(
                            "commands entries must be 1-512 chars without control characters"
                                .into(),
                        ));
                    }
                    Ok(cmd.to_string())
                })
                .collect()
        }
        Some(_) => Err(ToolError::Validation("commands must be an array".into())),
    }
}

fn valid_command(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && !s.chars().any(|c| c.is_control())
}

fn valid_resource(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    if !s.to_ascii_lowercase().ends_with(".rc") {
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
    fn builds_resource_command_with_exit() {
        let tool = MsfconsoleTool;
        let spec = tool
            .build_command(&json!({"resource": "scripts/scan.rc"}))
            .unwrap();
        assert_eq!(spec.program, "msfconsole");
        assert_eq!(
            spec.args,
            ["-q", "-n", "-r", "scripts/scan.rc", "-x", "exit"]
        );
    }
    #[test]
    fn builds_inline_commands_with_exit() {
        let tool = MsfconsoleTool;
        let spec = tool
            .build_command(&json!({"commands": ["use auxiliary/scanner/portscan/tcp", "run"]}))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-q",
                "-n",
                "-x",
                "use auxiliary/scanner/portscan/tcp;run;exit"
            ]
        );
    }
    #[test]
    fn combines_resource_and_commands() {
        let tool = MsfconsoleTool;
        let spec = tool
            .build_command(&json!({"resource": "scripts/scan.rc", "commands": ["run"]}))
            .unwrap();
        assert_eq!(
            spec.args,
            ["-q", "-n", "-r", "scripts/scan.rc", "-x", "run;exit"]
        );
    }
    #[test]
    fn rejects_missing_inputs_and_bad_paths() {
        let tool = MsfconsoleTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool.build_command(&json!({"commands": []})).is_err());
        for resource in [
            "",
            "--help",
            "/tmp/scan.rc",
            "scripts/../secret.rc",
            "scripts/scan.rc;id",
            "scripts/scan.txt",
        ] {
            assert!(
                tool.build_command(&json!({"resource": resource})).is_err(),
                "resource should be rejected: {resource}"
            );
        }
        assert!(tool
            .build_command(&json!({"commands": ["ok", 42]}))
            .is_err());
        assert!(tool.build_command(&json!({"commands": [""]})).is_err());
        let too_many: Vec<String> = (0..MAX_COMMANDS + 1).map(|i| format!("cmd{i}")).collect();
        assert!(tool.build_command(&json!({"commands": too_many})).is_err());
    }
    #[test]
    fn schema_has_no_required_properties() {
        let schema = MsfconsoleTool.input_schema();
        assert!(schema.get("required").is_none());
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
