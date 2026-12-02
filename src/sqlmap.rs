use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};
pub struct SqlmapTool;
#[async_trait]
impl Tool for SqlmapTool {
    fn name(&self) -> &'static str {
        "sqlmap_check"
    }
    fn description(&self) -> &'static str {
        "Run a low-risk SQL injection check on an authorized HTTP URL (risk and level are fixed to 1)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"url":{"type":"string","description":"Authorized http(s) URL"}},"required":["url"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for SqlmapTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let url = args
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("url is required".into()))?;
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url.len() > 2048
            || url.chars().any(char::is_whitespace)
            || url.contains(';')
            || url.starts_with('-')
        {
            return Err(ToolError::Validation(
                "url must be a single http(s) URL without shell syntax".into(),
            ));
        }
        Ok(CommandSpec {
            program: "sqlmap".into(),
            args: vec![
                "--batch".into(),
                "--smart".into(),
                "--risk=1".into(),
                "--level=1".into(),
                "--url".into(),
                url.into(),
            ],
            env: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixes_low_risk_options_and_rejects_invalid_url() {
        let tool = SqlmapTool;
        let spec = tool
            .build_command(&json!({"url":"https://example.test/item?id=1"}))
            .unwrap();
        assert!(spec.args.contains(&"--risk=1".into()));
        assert!(spec.args.contains(&"--level=1".into()));
        assert!(tool.build_command(&json!({"url":"--help"})).is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.test;id"}))
            .is_err());
    }
}
