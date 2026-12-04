use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct MsfPatternTool;

#[async_trait]
impl Tool for MsfPatternTool {
    fn name(&self) -> &'static str {
        "msf_pattern"
    }
    fn description(&self) -> &'static str {
        "Create a Metasploit pattern or locate an offset with msf-pattern_create / msf-pattern_offset for authorized exploit development."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"mode":{"type":"string","enum":["create","offset"],"description":"create runs msf-pattern_create; offset runs msf-pattern_offset"},"length":{"type":"integer","minimum":1,"maximum":100000,"description":"Pattern length (required for create, optional for offset)"},"query":{"type":"string","description":"Query to locate for offset mode, e.g. Aa3A or 0x41396141"},"sets":{"type":"string","description":"Custom pattern sets, e.g. ABC,def,123"}},"required":["mode"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for MsfPatternTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let mode = args
            .get("mode")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("mode is required".into()))?;
        if let Some(sets) = args.get("sets").and_then(Value::as_str) {
            if !valid_sets(sets) {
                return Err(ToolError::Validation(
                    "sets must be comma-separated alphanumerics like ABC,def,123".into(),
                ));
            }
        } else if args.get("sets").is_some() {
            return Err(ToolError::Validation("sets must be a string".into()));
        }
        let length = match args.get("length") {
            None => None,
            Some(value) => Some(
                value
                    .as_u64()
                    .filter(|n| (1..=100000).contains(n))
                    .ok_or_else(|| {
                        ToolError::Validation(
                            "length must be an integer between 1 and 100000".into(),
                        )
                    })?,
            ),
        };
        match mode {
            "create" => {
                let length = length.ok_or_else(|| {
                    ToolError::Validation("length is required for create mode".into())
                })?;
                let mut argv = vec!["-l".to_string(), length.to_string()];
                if let Some(sets) = args.get("sets").and_then(Value::as_str) {
                    argv.extend(["-s".into(), sets.into()]);
                }
                Ok(CommandSpec {
                    program: "msf-pattern_create".into(),
                    args: argv,
                    env: vec![],
                })
            }
            "offset" => {
                let query = args.get("query").and_then(Value::as_str).ok_or_else(|| {
                    ToolError::Validation("query is required for offset mode".into())
                })?;
                if !valid_query(query) {
                    return Err(ToolError::Validation(
                        "query must be 1-1024 alphanumerics, e.g. Aa3A or 0x41396141".into(),
                    ));
                }
                let mut argv = vec!["-q".to_string(), query.into()];
                if let Some(length) = length {
                    argv.extend(["-l".into(), length.to_string()]);
                }
                if let Some(sets) = args.get("sets").and_then(Value::as_str) {
                    argv.extend(["-s".into(), sets.into()]);
                }
                Ok(CommandSpec {
                    program: "msf-pattern_offset".into(),
                    args: argv,
                    env: vec![],
                })
            }
            _ => Err(ToolError::Validation(
                "mode must be one of: create,offset".into(),
            )),
        }
    }
}

fn valid_query(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_sets(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 || s.starts_with('-') {
        return false;
    }
    if s.starts_with(',') || s.ends_with(',') || s.contains(",,") {
        return false;
    }
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b',')
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_create_command() {
        let tool = MsfPatternTool;
        let spec = tool
            .build_command(&json!({"mode": "create", "length": 50}))
            .unwrap();
        assert_eq!(spec.program, "msf-pattern_create");
        assert_eq!(spec.args, ["-l", "50"]);
    }
    #[test]
    fn builds_create_with_sets() {
        let tool = MsfPatternTool;
        let spec = tool
            .build_command(&json!({"mode": "create", "length": 50, "sets": "ABC,def,123"}))
            .unwrap();
        assert_eq!(spec.args, ["-l", "50", "-s", "ABC,def,123"]);
    }
    #[test]
    fn builds_offset_command() {
        let tool = MsfPatternTool;
        let spec = tool
            .build_command(&json!({"mode": "offset", "query": "Aa3A"}))
            .unwrap();
        assert_eq!(spec.program, "msf-pattern_offset");
        assert_eq!(spec.args, ["-q", "Aa3A"]);
    }
    #[test]
    fn builds_offset_with_length_and_sets() {
        let tool = MsfPatternTool;
        let spec = tool
            .build_command(&json!({"mode": "offset", "query": "0x41396141", "length": 500, "sets": "ABC,def,123"}))
            .unwrap();
        assert_eq!(
            spec.args,
            ["-q", "0x41396141", "-l", "500", "-s", "ABC,def,123"]
        );
    }
    #[test]
    fn rejects_bad_modes_lengths_queries_and_sets() {
        let tool = MsfPatternTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool.build_command(&json!({"mode": "search"})).is_err());
        assert!(tool.build_command(&json!({"mode": "create"})).is_err());
        assert!(tool.build_command(&json!({"mode": "offset"})).is_err());
        assert!(tool
            .build_command(&json!({"mode": "create", "length": 0}))
            .is_err());
        assert!(tool
            .build_command(&json!({"mode": "create", "length": 100001}))
            .is_err());
        for query in ["", "--help", "Aa3A;id", "Aa 3A"] {
            assert!(
                tool.build_command(&json!({"mode": "offset", "query": query}))
                    .is_err(),
                "query should be rejected: {query}"
            );
        }
        for sets in ["", "--help", "ABC,,def", ",ABC", "ABC,", "ABC;id"] {
            assert!(
                tool.build_command(&json!({"mode": "create", "length": 50, "sets": sets}))
                    .is_err(),
                "sets should be rejected: {sets}"
            );
        }
    }
    #[test]
    fn schema_requires_mode() {
        let schema = MsfPatternTool.input_schema();
        assert_eq!(schema["required"], json!(["mode"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
