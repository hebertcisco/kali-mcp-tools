use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Maximum GDB `-ex` commands per invocation. Keeps batch runs bounded.
const MAX_COMMANDS: usize = 20;
/// Maximum inferior arguments passed after `--args`.
const MAX_INFERIOR_ARGS: usize = 32;

pub struct GdbTool;
#[async_trait]
impl Tool for GdbTool {
    fn name(&self) -> &'static str {
        "gdb_debug"
    }
    fn description(&self) -> &'static str {
        "Run the GNU Debugger in non-interactive batch mode against an explicitly authorized local binary."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"program":{"type":"string","description":"Path to a local executable to debug"},"program_args":{"type":"array","items":{"type":"string"},"maxItems":32,"description":"Arguments passed to the program after --args"},"core_file":{"type":"string","description":"Path to a core dump to analyze with --core"},"commands":{"type":"array","items":{"type":"string"},"maxItems":20,"description":"GDB commands, each passed as -ex, e.g. [\"info files\", \"bt\"]"}},"required":["program"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for GdbTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let program = args
            .get("program")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("program is required".into()))?;
        if !valid_tool_path(program) {
            return Err(ToolError::Validation(
                "program must be a single executable path without flags, traversal, or shell syntax"
                    .into(),
            ));
        }
        let core_file = match args.get("core_file") {
            None => None,
            Some(Value::String(s)) => {
                if !valid_tool_path(s) {
                    return Err(ToolError::Validation(
                        "core_file must be a single file path without flags, traversal, or shell syntax"
                            .into(),
                    ));
                }
                Some(s.clone())
            }
            Some(_) => {
                return Err(ToolError::Validation("core_file must be a string".into()));
            }
        };
        let program_args = parse_string_array(args, "program_args", MAX_INFERIOR_ARGS)?;
        for arg in &program_args {
            if !valid_inferior_arg(arg) {
                return Err(ToolError::Validation(
                    "program_args entries must be 1-512 chars without control characters".into(),
                ));
            }
        }
        let commands = parse_string_array(args, "commands", MAX_COMMANDS)?;
        for command in &commands {
            if !valid_gdb_command(command) {
                return Err(ToolError::Validation(
                    "commands entries must be 1-512 chars without control characters".into(),
                ));
            }
        }
        if core_file.is_some() && !program_args.is_empty() {
            return Err(ToolError::Validation(
                "program_args cannot be used with core_file".into(),
            ));
        }
        // Always batch, quiet, and skip init files so a run cannot hang on
        // an interactive prompt or execute ~/.gdbinit content.
        let mut argv = vec![
            "--batch".to_string(),
            "--quiet".to_string(),
            "--nx".to_string(),
            "--nh".to_string(),
        ];
        if let Some(core) = &core_file {
            argv.push(format!("--core={core}"));
        }
        for command in commands {
            argv.push("-ex".into());
            argv.push(command);
        }
        if core_file.is_some() {
            argv.push("--".into());
            argv.push(program.into());
        } else {
            argv.push("--args".into());
            argv.push(program.into());
            argv.extend(program_args);
        }
        Ok(CommandSpec {
            program: "gdb".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn parse_string_array(args: &Value, key: &str, max_items: usize) -> Result<Vec<String>, ToolError> {
    match args.get(key) {
        None => Ok(vec![]),
        Some(Value::Array(items)) => {
            if items.len() > max_items {
                return Err(ToolError::Validation(format!(
                    "{key} must contain at most {max_items} entries"
                )));
            }
            items
                .iter()
                .map(|item| {
                    item.as_str().map(str::to_string).ok_or_else(|| {
                        ToolError::Validation(format!("{key} entries must be strings"))
                    })
                })
                .collect()
        }
        Some(_) => Err(ToolError::Validation(format!("{key} must be an array"))),
    }
}
fn valid_tool_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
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
fn valid_inferior_arg(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && !s.chars().any(|c| c.is_control())
}
fn valid_gdb_command(s: &str) -> bool {
    !s.is_empty() && s.len() <= 512 && !s.chars().any(|c| c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_batch_command_for_program() {
        let tool = GdbTool;
        let spec = tool
            .build_command(&json!({"program":"samples/target"}))
            .unwrap();
        assert_eq!(spec.program, "gdb");
        assert_eq!(
            spec.args,
            [
                "--batch",
                "--quiet",
                "--nx",
                "--nh",
                "--args",
                "samples/target"
            ]
        );
    }
    #[test]
    fn passes_inferior_args_and_gdb_commands() {
        let tool = GdbTool;
        let spec = tool
            .build_command(
                &json!({"program":"samples/target","program_args":["--help","input.txt"],"commands":["info files","bt","quit"]}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "--batch",
                "--quiet",
                "--nx",
                "--nh",
                "-ex",
                "info files",
                "-ex",
                "bt",
                "-ex",
                "quit",
                "--args",
                "samples/target",
                "--help",
                "input.txt"
            ]
        );
    }
    #[test]
    fn analyzes_core_dump_without_inferior_args() {
        let tool = GdbTool;
        let spec = tool
            .build_command(
                &json!({"program":"samples/target","core_file":"samples/core","commands":["bt"]}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "--batch",
                "--quiet",
                "--nx",
                "--nh",
                "--core=samples/core",
                "-ex",
                "bt",
                "--",
                "samples/target"
            ]
        );
    }
    #[test]
    fn rejects_flags_traversal_and_shell_syntax_in_paths() {
        let tool = GdbTool;
        for program in [
            "--help",
            "-q",
            "samples/../secret",
            "samples/target;id",
            "samples/target|id",
            "samples/target&id",
            "samples/target`id`",
            "samples/target$(id)",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"program":program})).is_err(),
                "program should be rejected: {program}"
            );
        }
        for core_file in ["--core=/tmp/core", "samples/../core", "samples/core;id", ""] {
            assert!(
                tool.build_command(&json!({"program":"samples/target","core_file":core_file}))
                    .is_err(),
                "core_file should be rejected: {core_file}"
            );
        }
    }
    #[test]
    fn rejects_bad_arrays_and_core_with_inferior_args() {
        let tool = GdbTool;
        assert!(tool
            .build_command(&json!({"program":"samples/target","program_args":"--help"}))
            .is_err());
        assert!(tool
            .build_command(&json!({"program":"samples/target","program_args":["ok",42]}))
            .is_err());
        assert!(tool
            .build_command(&json!({"program":"samples/target","commands":"bt"}))
            .is_err());
        assert!(tool
            .build_command(&json!({"program":"samples/target","commands":[""]}))
            .is_err());
        assert!(tool
            .build_command(
                &json!({"program":"samples/target","core_file":"samples/core","program_args":["a"]})
            )
            .is_err());
        let too_many: Vec<String> = (0..MAX_COMMANDS + 1).map(|i| format!("cmd{i}")).collect();
        assert!(tool
            .build_command(&json!({"program":"samples/target","commands":too_many}))
            .is_err());
    }
    #[test]
    fn schema_requires_program() {
        let schema = GdbTool.input_schema();
        assert_eq!(schema["required"], json!(["program"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
