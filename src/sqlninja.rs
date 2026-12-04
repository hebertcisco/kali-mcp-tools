use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Modes exposed by this adapter. `t` only tests whether the injection
/// works; `f` fingerprints user/xp_cmdshell. Bruteforce, escalation,
/// shells, upload, sqlcmd, and the Metasploit wrapper are omitted.
const MODES: [&str; 2] = ["t", "f"];
/// Debug levels accepted by `sqlninja -d`.
const DEBUG_LEVELS: [&str; 4] = ["1", "2", "3", "all"];

pub struct SqlninjaTool;

#[async_trait]
impl Tool for SqlninjaTool {
    fn name(&self) -> &'static str {
        "sqlninja_check"
    }
    fn description(&self) -> &'static str {
        "Test (t) or fingerprint (f) a Microsoft SQL Server injection with sqlninja against an explicitly authorized target; takeover modes are omitted."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"mode":{"type":"string","enum":MODES,"description":"t runs an injection test; f fingerprints user and xp_cmdshell"},"config_file":{"type":"string","description":"Path to the sqlninja configuration file (.conf)"},"verbose":{"type":"boolean","description":"Verbose output with -v"},"debug":{"type":"string","enum":DEBUG_LEVELS,"description":"Debug level: 1 prints injected commands, 2 raw requests, 3 raw responses, all combines them"}},"required":["mode","config_file"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}

#[async_trait]
impl ExternalCommandTool for SqlninjaTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let mode = args
            .get("mode")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("mode is required".into()))?;
        if !MODES.contains(&mode) {
            return Err(ToolError::Validation("mode must be one of: t,f".into()));
        }
        let config_file = args
            .get("config_file")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("config_file is required".into()))?;
        if !valid_config_file(config_file) {
            return Err(ToolError::Validation(
                "config_file must be a single .conf file path without flags, traversal, or shell syntax".into(),
            ));
        }
        let verbose = match args.get("verbose") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ToolError::Validation("verbose must be a boolean".into()));
            }
        };
        let mut argv = vec![
            "-m".to_string(),
            mode.into(),
            "-f".into(),
            config_file.into(),
        ];
        if verbose {
            argv.push("-v".into());
        }
        if let Some(debug) = args.get("debug").and_then(Value::as_str) {
            if !DEBUG_LEVELS.contains(&debug) {
                return Err(ToolError::Validation(
                    "debug must be one of: 1,2,3,all".into(),
                ));
            }
            argv.extend(["-d".into(), debug.into()]);
        } else if args.get("debug").is_some() {
            return Err(ToolError::Validation("debug must be a string".into()));
        }
        // -p (sa password), -w (bruteforce wordlist), and -g (upload
        // helper) are omitted with the takeover modes to keep this a
        // check-only adapter.
        Ok(CommandSpec {
            program: "sqlninja".into(),
            args: argv,
            env: vec![],
        })
    }
}

fn valid_config_file(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    if !s.to_ascii_lowercase().ends_with(".conf") {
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
    fn builds_test_command() {
        let tool = SqlninjaTool;
        let spec = tool
            .build_command(&json!({"mode": "t", "config_file": "configs/target.conf"}))
            .unwrap();
        assert_eq!(spec.program, "sqlninja");
        assert_eq!(spec.args, ["-m", "t", "-f", "configs/target.conf"]);
    }
    #[test]
    fn builds_fingerprint_with_verbose_and_debug() {
        let tool = SqlninjaTool;
        let spec = tool
            .build_command(&json!({"mode": "f", "config_file": "configs/target.conf", "verbose": true, "debug": "1"}))
            .unwrap();
        assert_eq!(
            spec.args,
            ["-m", "f", "-f", "configs/target.conf", "-v", "-d", "1"]
        );
    }
    #[test]
    fn rejects_takeover_modes_and_bad_inputs() {
        let tool = SqlninjaTool;
        for mode in ["b", "e", "r", "m", "test", "--help", ""] {
            assert!(
                tool.build_command(&json!({"mode": mode, "config_file": "configs/target.conf"}))
                    .is_err(),
                "mode should be rejected: {mode}"
            );
        }
        assert!(tool.build_command(&json!({"mode": "t"})).is_err());
        assert!(tool
            .build_command(&json!({"config_file": "configs/target.conf"}))
            .is_err());
        for config_file in [
            "",
            "--help",
            "/etc/sqlninja.conf",
            "configs/../secret.conf",
            "configs/target.conf;id",
            "configs/target.txt",
        ] {
            assert!(
                tool.build_command(&json!({"mode": "t", "config_file": config_file}))
                    .is_err(),
                "config_file should be rejected: {config_file}"
            );
        }
        for debug in [json!("0"), json!("4"), json!("verbose"), json!(1)] {
            assert!(
                tool.build_command(
                    &json!({"mode": "t", "config_file": "configs/target.conf", "debug": debug})
                )
                .is_err(),
                "debug should be rejected: {debug}"
            );
        }
        assert!(tool
            .build_command(
                &json!({"mode": "t", "config_file": "configs/target.conf", "verbose": "yes"})
            )
            .is_err());
    }
    #[test]
    fn schema_requires_mode_and_config_file() {
        let schema = SqlninjaTool.input_schema();
        assert_eq!(schema["required"], json!(["mode", "config_file"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
