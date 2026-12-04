use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct MaltegoTool;
#[async_trait]
impl Tool for MaltegoTool {
    fn name(&self) -> &'static str {
        "maltego_open"
    }
    fn description(&self) -> &'static str {
        "Open an existing Maltego graph file (.mtgx) in the Maltego GUI frontend. Requires a graphical display."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"graph":{"type":"string","description":"Path to an existing Maltego graph file (.mtgx)"}},"required":["graph"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for MaltegoTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let graph = args
            .get("graph")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("graph is required".into()))?;
        if !valid_graph(graph) {
            return Err(ToolError::Validation(
                "graph must be a single .mtgx file path without flags, traversal, or shell syntax"
                    .into(),
            ));
        }
        Ok(CommandSpec {
            program: "maltego".into(),
            args: vec!["-o".into(), graph.into()],
            env: vec![],
        })
    }
}
fn valid_graph(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    if !s.ends_with(".mtgx") {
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
    fn builds_open_command_for_graph_file() {
        let tool = MaltegoTool;
        let spec = tool
            .build_command(&json!({"graph":"cases/target.mtgx"}))
            .unwrap();
        assert_eq!(spec.program, "maltego");
        assert_eq!(spec.args, ["-o", "cases/target.mtgx"]);
    }
    #[test]
    fn rejects_flags_traversal_shell_syntax_and_wrong_extension() {
        let tool = MaltegoTool;
        for graph in [
            "--help",
            "-o",
            "cases/../secret.mtgx",
            "cases/target.mtgx;id",
            "cases/target.mtgx|id",
            "cases/target.xml",
            "cases/graph",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"graph":graph})).is_err(),
                "graph should be rejected: {graph}"
            );
        }
    }
    #[test]
    fn schema_requires_graph() {
        let schema = MaltegoTool.input_schema();
        assert_eq!(schema["required"], json!(["graph"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
