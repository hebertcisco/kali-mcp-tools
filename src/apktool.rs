use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct ApktoolTool;
#[async_trait]
impl Tool for ApktoolTool {
    fn name(&self) -> &'static str {
        "apktool_decode"
    }
    fn description(&self) -> &'static str {
        "Decode an Android APK file with apktool into a project-like directory structure."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"apk_file":{"type":"string","description":"Path to an existing APK file (.apk)"},"output_dir":{"type":"string","description":"Directory to write decoded output to (default apk.out)"},"no_res":{"type":"boolean","description":"Do not decode resources (-r)"},"no_src":{"type":"boolean","description":"Do not decode sources (-s)"},"force":{"type":"boolean","description":"Force delete destination directory (-f)"}},"required":["apk_file"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for ApktoolTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let apk_file = args
            .get("apk_file")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("apk_file is required".into()))?;
        if !valid_apk_file(apk_file) {
            return Err(ToolError::Validation(
                "apk_file must be a single .apk file path without flags, traversal, or shell syntax"
                    .into(),
            ));
        }
        let mut argv = vec!["d".to_string()];
        if flag(args, "force")? {
            argv.push("-f".into());
        }
        if let Some(output_dir) = args.get("output_dir").and_then(Value::as_str) {
            if !valid_output_dir(output_dir) {
                return Err(ToolError::Validation(
                    "output_dir must be a relative directory path without flags, traversal, or shell syntax"
                        .into(),
                ));
            }
            argv.extend(["-o".into(), output_dir.into()]);
        }
        if flag(args, "no_res")? {
            argv.push("-r".into());
        }
        if flag(args, "no_src")? {
            argv.push("-s".into());
        }
        argv.push(apk_file.into());
        Ok(CommandSpec {
            program: "apktool".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn flag(args: &Value, key: &str) -> Result<bool, ToolError> {
    match args.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolError::Validation(format!("{key} must be a boolean"))),
    }
}
fn valid_apk_file(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    if !s.to_ascii_lowercase().ends_with(".apk") {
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
fn valid_output_dir(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 || s.starts_with('-') || s.starts_with('/') {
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
    fn builds_decode_command_for_apk_file() {
        let tool = ApktoolTool;
        let spec = tool
            .build_command(&json!({"apk_file":"samples/app.apk"}))
            .unwrap();
        assert_eq!(spec.program, "apktool");
        assert_eq!(spec.args, ["d", "samples/app.apk"]);
    }
    #[test]
    fn accepts_output_dir_and_decode_flags() {
        let tool = ApktoolTool;
        let spec = tool
            .build_command(
                &json!({"apk_file":"samples/app.apk","output_dir":"out/app","no_res":true,"no_src":true,"force":true}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            ["d", "-f", "-o", "out/app", "-r", "-s", "samples/app.apk"]
        );
    }
    #[test]
    fn rejects_flags_traversal_shell_syntax_and_wrong_extension() {
        let tool = ApktoolTool;
        for apk_file in [
            "--help",
            "-d",
            "samples/../secret.apk",
            "samples/app.apk;id",
            "samples/app.apk|id",
            "samples/app.dex",
            "samples/app.zip",
            "samples/app",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"apk_file":apk_file})).is_err(),
                "apk_file should be rejected: {apk_file}"
            );
        }
    }
    #[test]
    fn rejects_bad_output_dirs_and_flag_types() {
        let tool = ApktoolTool;
        for output_dir in [
            "",
            "-o",
            "/tmp/out",
            "out/../secret",
            "out/app;id",
            "out/app|id",
        ] {
            assert!(
                tool.build_command(&json!({"apk_file":"samples/app.apk","output_dir":output_dir}))
                    .is_err(),
                "output_dir should be rejected: {output_dir}"
            );
        }
        assert!(tool
            .build_command(&json!({"apk_file":"samples/app.apk","force":"yes"}))
            .is_err());
    }
    #[test]
    fn schema_requires_apk_file() {
        let schema = ApktoolTool.input_schema();
        assert_eq!(schema["required"], json!(["apk_file"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
