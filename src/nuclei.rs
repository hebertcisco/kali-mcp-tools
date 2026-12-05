use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};
pub struct NucleiTool;
#[async_trait]
impl Tool for NucleiTool {
    fn name(&self) -> &'static str {
        "nuclei_scan"
    }
    fn description(&self) -> &'static str {
        "Run Nuclei against an authorized HTTP(S) target using rate-limited default templates."
    }
    fn input_schema(&self) -> Value {
        let mut properties = json!({"target":{"type":"string","description":"Authorized http(s) URL or host"},"rate_limit":{"type":"integer","minimum":1,"maximum":20}});
        properties.as_object_mut().unwrap().extend(
            crate::http_headers::schema_properties()
                .as_object()
                .unwrap()
                .clone(),
        );
        json!({"type":"object","properties":properties,"required":["target"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for NucleiTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("target is required".into()))?;
        if target.len() > 2048
            || target.starts_with('-')
            || target.chars().any(char::is_whitespace)
            || target.contains(';')
            || target.contains('/')
                && !(target.starts_with("http://") || target.starts_with("https://"))
        {
            return Err(ToolError::Validation(
                "target must be a host or http(s) URL without shell syntax".into(),
            ));
        }
        let rate = args.get("rate_limit").and_then(Value::as_u64).unwrap_or(5);
        if !(1..=20).contains(&rate) {
            return Err(ToolError::Validation(
                "rate_limit must be between 1 and 20".into(),
            ));
        }
        let mut argv = vec![
            "-u".into(),
            target.into(),
            "-rl".into(),
            rate.to_string(),
            "-nc".into(),
        ];
        crate::http_headers::append_nuclei(args, &mut argv)?;
        Ok(CommandSpec {
            program: "nuclei".into(),
            args: argv,
            env: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enforces_rate_limit_and_target_shape() {
        let tool = NucleiTool;
        let spec = tool
            .build_command(&json!({"target":"https://example.test","rate_limit":10}))
            .unwrap();
        assert!(spec.args.contains(&"10".into()));
        assert!(tool
            .build_command(&json!({"target":"host","rate_limit":21}))
            .is_err());
        assert!(tool.build_command(&json!({"target":"--help"})).is_err());
    }
}
