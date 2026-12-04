use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Absolute path: the Kali `set` package ships `seautomate` under
/// `/usr/share/set` and does not link it onto `PATH` (only `setoolkit`
/// and the deprecated `se-toolkit` stub are on `PATH`). `CommandSpec`
/// accepts an executable path as well as a bare name.
const SEAUTOMATE: &str = "/usr/share/set/seautomate";

pub struct SetoolkitTool;

#[async_trait]
impl Tool for SetoolkitTool {
    fn name(&self) -> &'static str {
        "setoolkit_run"
    }
    fn description(&self) -> &'static str {
        "Drive the Social-Engineer Toolkit menu non-interactively with a seautomate answer file for an explicitly authorized assessment (requires root; end the file with 99 to exit)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"answer_file":{"type":"string","description":"Path to a seautomate answer file (.txt) with one menu answer per line, e.g. selections/creds-harvester.txt"}},"required":["answer_file"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for SetoolkitTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let answer_file = args
            .get("answer_file")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("answer_file is required".into()))?;
        if !valid_answer_file(answer_file) {
            return Err(ToolError::Validation(
                "answer_file must be a single .txt file path without flags, traversal, or shell syntax".into(),
            ));
        }
        // The answer file is passed as a single argv element; its lines
        // are menu answers only. SET vectors target people, so use this
        // exclusively for assessments with explicit written permission and
        // consenting participants. Operational notes: SET must run as root,
        // accept the ToS once via an interactive `setoolkit` launch first,
        // and end the answer file with 99 (SET's own exit path stops
        // listeners on ports 80/443).
        Ok(CommandSpec {
            program: SEAUTOMATE.into(),
            args: vec![answer_file.into()],
            env: vec![],
        })
    }
}

fn valid_answer_file(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    if !s.to_ascii_lowercase().ends_with(".txt") {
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
    fn builds_automate_command_for_answer_file() {
        let tool = SetoolkitTool;
        let spec = tool
            .build_command(&json!({"answer_file": "selections/creds-harvester.txt"}))
            .unwrap();
        assert_eq!(spec.program, "/usr/share/set/seautomate");
        assert_eq!(spec.args, ["selections/creds-harvester.txt"]);
    }
    #[test]
    fn rejects_missing_and_bad_answer_files() {
        let tool = SetoolkitTool;
        assert!(tool.build_command(&json!({})).is_err());
        for answer_file in [
            "",
            "--help",
            "-f",
            "/tmp/answers.txt",
            "selections/../secret.txt",
            "selections/answers.txt;id",
            "selections/answers.rc",
            "selections/answers",
        ] {
            assert!(
                tool.build_command(&json!({"answer_file": answer_file}))
                    .is_err(),
                "answer_file should be rejected: {answer_file}"
            );
        }
        assert!(tool.build_command(&json!({"answer_file": 42})).is_err());
    }
    #[test]
    fn schema_requires_answer_file() {
        let schema = SetoolkitTool.input_schema();
        assert_eq!(schema["required"], json!(["answer_file"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
