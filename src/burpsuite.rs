use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct BurpsuiteTool;
#[async_trait]
impl Tool for BurpsuiteTool {
    fn name(&self) -> &'static str {
        "burpsuite_open"
    }
    fn description(&self) -> &'static str {
        "Open the Burp Suite GUI frontend for web application security testing. Requires a graphical display."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"project_file":{"type":"string","description":"Path to a Burp Suite project file (.burp); opened if it exists, created as a new project otherwise"}},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for BurpsuiteTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        // Collaborator modes, config files, data directories, extension
        // loading, and diagnostics are intentionally omitted; this adapter
        // only launches the GUI, optionally with a project file.
        let mut argv: Vec<String> = Vec::new();
        match args.get("project_file") {
            None => {}
            Some(Value::String(project_file)) => {
                if !valid_project_file(project_file) {
                    return Err(ToolError::Validation(
                        "project_file must be a single .burp file path without flags, traversal, or shell syntax"
                            .into(),
                    ));
                }
                argv.extend(["--project-file".into(), project_file.clone()]);
            }
            Some(_) => {
                return Err(ToolError::Validation(
                    "project_file must be a string".into(),
                ));
            }
        }
        Ok(CommandSpec {
            program: "burpsuite".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_project_file(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    if !s.ends_with(".burp") {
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
    fn builds_launch_command_with_no_project() {
        let tool = BurpsuiteTool;
        let spec = tool.build_command(&json!({})).unwrap();
        assert_eq!(spec.program, "burpsuite");
        assert!(spec.args.is_empty());
    }
    #[test]
    fn builds_open_command_for_project_file() {
        let tool = BurpsuiteTool;
        let spec = tool
            .build_command(&json!({"project_file":"projects/target.burp"}))
            .unwrap();
        assert_eq!(spec.program, "burpsuite");
        assert_eq!(spec.args, ["--project-file", "projects/target.burp"]);
    }
    #[test]
    fn rejects_flags_traversal_shell_syntax_and_wrong_extension() {
        let tool = BurpsuiteTool;
        for project_file in [
            "--help",
            "--project-file",
            "projects/../secret.burp",
            "projects/target.burp;id",
            "projects/target.burp|id",
            "projects/target.burp&id",
            "projects/target.burp`id`",
            "projects/target.burp$(id)",
            "projects/target.xml",
            "projects/report.txt",
            "projects/project",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"project_file":project_file}))
                    .is_err(),
                "project_file should be rejected: {project_file}"
            );
        }
    }
    #[test]
    fn rejects_non_string_project_file() {
        let tool = BurpsuiteTool;
        assert!(
            tool.build_command(&json!({"project_file":42})).is_err(),
            "project_file should reject non-string values"
        );
    }
    #[test]
    fn schema_takes_optional_project_file_only() {
        let schema = BurpsuiteTool.input_schema();
        assert!(schema.get("required").is_none());
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(
            schema["properties"]["project_file"]["type"],
            json!("string")
        );
    }
}
