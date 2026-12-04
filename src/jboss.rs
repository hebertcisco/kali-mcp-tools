use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct JbossLinuxTool;
pub struct JbossWinTool;

#[async_trait]
impl Tool for JbossLinuxTool {
    fn name(&self) -> &'static str {
        "jboss_linux_run"
    }
    fn description(&self) -> &'static str {
        "Run jboss-linux against an explicitly authorized JBoss AS host; deploys a JSP webshell via the JMX console, runs remote commands, and prompts for bind/reverse shell upload. Use only with explicit permission."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"JBoss AS host (IP or hostname), e.g. 192.168.1.200"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"JBoss HTTP port, e.g. 8080"}},"required":["target","port"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl Tool for JbossWinTool {
    fn name(&self) -> &'static str {
        "jboss_win_run"
    }
    fn description(&self) -> &'static str {
        "Run jboss-win against an explicitly authorized JBoss AS host; deploys a JSP webshell via the JMX console and prompts for bind/reverse/VNC shell upload. Use only with explicit permission."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"target":{"type":"string","description":"JBoss AS host (IP or hostname), e.g. 192.168.1.225"},"port":{"type":"integer","minimum":1,"maximum":65535,"description":"JBoss HTTP port, e.g. 8080"}},"required":["target","port"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for JbossLinuxTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        // jboss-linux is e.sh: usage is `jboss-linux server port`. It
        // deploys a .war webshell, runs id/uname, then reads the wanted
        // shell type from stdin; with no TTY that prompt stage reads EOF.
        Ok(CommandSpec {
            program: "jboss-linux".into(),
            args: vec![target(args)?, port(args)?],
            env: vec![],
        })
    }
}

#[async_trait]
impl ExternalCommandTool for JbossWinTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        // jboss-win is e2.sh: usage is `jboss-win server port`, same
        // shape as the Linux script with Windows payloads.
        Ok(CommandSpec {
            program: "jboss-win".into(),
            args: vec![target(args)?, port(args)?],
            env: vec![],
        })
    }
}

fn target(args: &Value) -> Result<String, ToolError> {
    let s = args
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::Validation("target is required".into()))?;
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

fn port(args: &Value) -> Result<String, ToolError> {
    args.get("port")
        .and_then(Value::as_u64)
        .filter(|n| (1..=65535).contains(n))
        .map(|n| n.to_string())
        .ok_or_else(|| {
            ToolError::Validation("port must be an integer between 1 and 65535".into())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_linux_command() {
        let tool = JbossLinuxTool;
        let spec = tool
            .build_command(&json!({"target": "192.168.1.200", "port": 8080}))
            .unwrap();
        assert_eq!(spec.program, "jboss-linux");
        assert_eq!(spec.args, ["192.168.1.200", "8080"]);
    }
    #[test]
    fn builds_win_command() {
        let tool = JbossWinTool;
        let spec = tool
            .build_command(&json!({"target": "192.168.1.225", "port": 8080}))
            .unwrap();
        assert_eq!(spec.program, "jboss-win");
        assert_eq!(spec.args, ["192.168.1.225", "8080"]);
    }
    #[test]
    fn rejects_bad_targets_and_ports() {
        for tool_args in [
            json!({}),
            json!({"target": "192.168.1.200"}),
            json!({"port": 8080}),
            json!({"target": "--help", "port": 8080}),
            json!({"target": "-n", "port": 8080}),
            json!({"target": "192.168.1.200;id", "port": 8080}),
            json!({"target": "host name", "port": 8080}),
            json!({"target": "host/name", "port": 8080}),
            json!({"target": "192.168.1.200", "port": 0}),
            json!({"target": "192.168.1.200", "port": 65536}),
            json!({"target": "192.168.1.200", "port": "8080"}),
            json!({"target": "192.168.1.200", "port": true}),
        ] {
            assert!(
                JbossLinuxTool.build_command(&tool_args).is_err(),
                "linux args should be rejected: {tool_args}"
            );
            assert!(
                JbossWinTool.build_command(&tool_args).is_err(),
                "win args should be rejected: {tool_args}"
            );
        }
    }
    #[test]
    fn schemas_require_target_and_port() {
        for schema in [JbossLinuxTool.input_schema(), JbossWinTool.input_schema()] {
            assert_eq!(schema["required"], json!(["target", "port"]));
            assert_eq!(schema["additionalProperties"], json!(false));
        }
    }
    #[test]
    fn tool_names_are_distinct() {
        assert_eq!(JbossLinuxTool.name(), "jboss_linux_run");
        assert_eq!(JbossWinTool.name(), "jboss_win_run");
    }
}
