use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct GophishTool;

#[async_trait]
impl Tool for GophishTool {
    fn name(&self) -> &'static str {
        "gophish_start"
    }
    fn description(&self) -> &'static str {
        "Start the Gophish phishing-training service (admin UI on https://127.0.0.1:3333) for an explicitly authorized awareness exercise with consenting participants."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for GophishTool {
    fn build_command(&self, _args: &Value) -> Result<CommandSpec, ToolError> {
        // gophish-start takes no arguments: it starts the packaged
        // gophish.service via kali-service-start and prints the Web UI
        // URL plus the default admin credentials. The bare `gophish`
        // binary is a deprecated stub pointing here, and stopping the
        // service (`gophish-stop`) is intentionally left to the operator.
        Ok(CommandSpec {
            program: "gophish-start".into(),
            args: vec![],
            env: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_start_command_with_no_args() {
        let tool = GophishTool;
        let spec = tool.build_command(&json!({})).unwrap();
        assert_eq!(spec.program, "gophish-start");
        assert!(spec.args.is_empty());
    }
    #[test]
    fn schema_takes_no_properties() {
        let schema = GophishTool.input_schema();
        assert_eq!(schema["properties"], json!({}));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
