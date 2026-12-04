use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct GhidraTool;
#[async_trait]
impl Tool for GhidraTool {
    fn name(&self) -> &'static str {
        "ghidra_open"
    }
    fn description(&self) -> &'static str {
        "Open an existing Ghidra project (.gpr) in the Ghidra GUI frontend. Requires a graphical display."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"project":{"type":"string","description":"Path to an existing Ghidra project file (.gpr)"},"program":{"type":"string","description":"Program path inside the project to open, e.g. /binary"}},"required":["project"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for GhidraTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let project = args
            .get("project")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("project is required".into()))?;
        if !valid_project(project) {
            return Err(ToolError::Validation(
                "project must be a single .gpr file path without flags, traversal, or shell syntax"
                    .into(),
            ));
        }
        let mut target = project.to_string();
        if let Some(program) = args.get("program").and_then(Value::as_str) {
            if !valid_program(program) {
                return Err(ToolError::Validation(
                    "program must be a project-internal path such as /binary without traversal or shell syntax"
                        .into(),
                ));
            }
            let normalized = if program.starts_with('/') {
                program.to_string()
            } else {
                format!("/{program}")
            };
            target = format!("{target}:{normalized}");
        }
        Ok(CommandSpec {
            program: "ghidra".into(),
            args: vec![target],
            env: vec![],
        })
    }
}
fn valid_project(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    if !s.ends_with(".gpr") {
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
                    | ':'
            )
    })
}
fn valid_program(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 {
        return false;
    }
    if s.contains("..") || s.contains(':') {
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
    fn builds_open_command_for_project_file() {
        let tool = GhidraTool;
        let spec = tool
            .build_command(&json!({"project":"projects/target.gpr"}))
            .unwrap();
        assert_eq!(spec.program, "ghidra");
        assert_eq!(spec.args, ["projects/target.gpr"]);
    }
    #[test]
    fn opens_program_inside_project() {
        let tool = GhidraTool;
        let spec = tool
            .build_command(&json!({"project":"projects/target.gpr","program":"/binary"}))
            .unwrap();
        assert_eq!(spec.args, ["projects/target.gpr:/binary"]);
    }
    #[test]
    fn rejects_flags_traversal_shell_syntax_and_wrong_extension() {
        let tool = GhidraTool;
        for project in [
            "--help",
            "-p",
            "projects/../secret.gpr",
            "projects/target.gpr;id",
            "projects/target.gpr|id",
            "projects/target.gpr:id",
            "projects/target.mtgx",
            "projects/report.txt",
            "projects/project",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"project":project})).is_err(),
                "project should be rejected: {project}"
            );
        }
    }
    #[test]
    fn rejects_bad_program_paths() {
        let tool = GhidraTool;
        for program in [
            "",
            "../binary",
            "/binary;id",
            "/binary|id",
            "/binary:extra",
            "/binary$(id)",
            "/binary`id`",
        ] {
            assert!(
                tool.build_command(&json!({"project":"projects/target.gpr","program":program}))
                    .is_err(),
                "program should be rejected: {program}"
            );
        }
    }
    #[test]
    fn schema_requires_project() {
        let schema = GhidraTool.input_schema();
        assert_eq!(schema["required"], json!(["project"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
