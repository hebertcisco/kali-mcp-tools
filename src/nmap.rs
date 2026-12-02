use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct NmapTool;
#[async_trait]
impl Tool for NmapTool {
    fn name(&self) -> &'static str {
        "nmap_scan"
    }
    fn description(&self) -> &'static str {
        "Run a bounded Nmap service scan against an explicitly authorized host."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"IPv4, IPv6, or DNS hostname"},"ports":{"type":"string","description":"Comma-separated ports or ranges, e.g. 22,80,443"},"scan_type":{"type":"string","enum":["connect","service"],"description":"TCP connect scan or service detection"}},"required":["target"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for NmapTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let target = target(args, "target")?;
        let mut argv = vec!["-Pn".to_string(), "-T3".to_string()];
        match args
            .get("scan_type")
            .and_then(Value::as_str)
            .unwrap_or("service")
        {
            "connect" => argv.push("-sT".into()),
            "service" => {
                argv.push("-sT".into());
                argv.push("-sV".into());
            }
            _ => return Err(ToolError::Validation("unsupported scan_type".into())),
        }
        if let Some(ports) = args.get("ports").and_then(Value::as_str) {
            if !valid_ports(ports) {
                return Err(ToolError::Validation(
                    "ports must contain only numbers, commas, and ranges".into(),
                ));
            }
            argv.extend(["-p".into(), ports.into()]);
        }
        argv.extend(["--".into(), target]);
        Ok(CommandSpec {
            program: "nmap".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn target(args: &Value, key: &str) -> Result<String, ToolError> {
    let s = args
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::Validation(format!("{key} is required")))?;
    if s.is_empty()
        || s.len() > 253
        || s.starts_with('-')
        || s.chars().any(char::is_whitespace)
        || s.contains(';')
        || s.contains('/')
    {
        return Err(ToolError::Validation(
            "target must be a single host without flags or shell syntax".into(),
        ));
    }
    Ok(s.into())
}
fn valid_ports(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b == b',' || b == b'-')
        && s.split(',').all(|p| {
            let n: Vec<_> = p.split('-').collect();
            (n.len() == 1 || n.len() == 2)
                && n.iter()
                    .all(|x| !x.is_empty() && x.parse::<u16>().map(|v| v > 0).unwrap_or(false))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn command_uses_allowlisted_args_and_rejects_flags_as_target() {
        let tool = NmapTool;
        let spec = tool
            .build_command(&json!({"target":"scan.example","ports":"22,80-81"}))
            .unwrap();
        assert_eq!(spec.args.last().unwrap(), "scan.example");
        assert!(spec.args.contains(&"-p".into()));
        assert!(tool.build_command(&json!({"target":"--help"})).is_err());
        assert!(tool
            .build_command(&json!({"target":"host","ports":"80;id"}))
            .is_err());
    }
}
