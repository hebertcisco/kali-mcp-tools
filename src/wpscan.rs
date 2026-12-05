use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// WPScan enumeration tokens accepted by this adapter. Bare `u`/`m` use
/// WPScan's default ID ranges (1-10 / 1-100); explicit ranges such as
/// `u1-5` are rejected to keep validation simple and bounded.
const ENUM_TOKENS: [&str; 12] = [
    "vp", "ap", "p", "vt", "at", "t", "tt", "cb", "dbe", "bf", "u", "m",
];
const DETECTION_MODES: [&str; 3] = ["mixed", "passive", "aggressive"];

pub struct WpscanTool;
#[async_trait]
impl Tool for WpscanTool {
    fn name(&self) -> &'static str {
        "wpscan_scan"
    }
    fn description(&self) -> &'static str {
        "Run a bounded WPScan check against an explicitly authorized WordPress URL."
    }
    fn input_schema(&self) -> Value {
        let mut properties = json!({"url":{"type":"string","description":"Authorized http(s) URL of the WordPress site, e.g. https://example.com"},"enumerate":{"type":"string","description":"Comma-separated enumeration options, e.g. vp,vt (default: basic scan without enumeration)"},"detection_mode":{"type":"string","enum":["mixed","passive","aggressive"],"description":"Detection mode, default mixed"},"throttle":{"type":"integer","minimum":0,"maximum":5000,"description":"Milliseconds to wait between requests, default 0"},"request_timeout":{"type":"integer","minimum":5,"maximum":120,"description":"Request timeout in seconds, default 60"},"max_response_size":{"type":"integer","minimum":1,"maximum":128,"description":"Maximum HTTP response size in MiB, default 16"}});
        properties.as_object_mut().unwrap().extend(
            crate::http_headers::schema_properties()
                .as_object()
                .unwrap()
                .clone(),
        );
        json!({"type":"object","properties":properties,"required":["url"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for WpscanTool {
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
        let detection_mode = args
            .get("detection_mode")
            .and_then(Value::as_str)
            .unwrap_or("mixed");
        if !DETECTION_MODES.contains(&detection_mode) {
            return Err(ToolError::Validation(
                "detection_mode must be one of: mixed,passive,aggressive".into(),
            ));
        }
        let request_timeout = bounded_int(args, "request_timeout", 5, 120, 60)?;
        let max_response_size = bounded_int(args, "max_response_size", 1, 128, 16)?;
        let throttle = bounded_int(args, "throttle", 0, 5000, 0)?;
        // Password attacks (-P/-U), auth material (--http-auth/--wp-auth,
        // --api-token, cookies), proxies, output files, and database updates
        // are intentionally omitted. --no-update avoids a network fetch on
        // every run; --format cli-no-color and --no-banner keep MCP output
        // clean.
        let mut argv = vec![
            "--url".to_string(),
            url.into(),
            "--format".into(),
            "cli-no-color".into(),
            "--no-banner".into(),
            "--no-update".into(),
            "--detection-mode".into(),
            detection_mode.into(),
            "--request-timeout".into(),
            request_timeout.to_string(),
            "--max-response-size".into(),
            max_response_size.to_string(),
        ];
        if throttle > 0 {
            argv.extend(["--throttle".into(), throttle.to_string()]);
        }
        if let Some(enumerate) = args.get("enumerate") {
            let list = enumerate
                .as_str()
                .ok_or_else(|| ToolError::Validation("enumerate must be a string".into()))?;
            if !valid_enumerate(list) {
                return Err(ToolError::Validation(format!(
                    "enumerate must be a comma-separated list of: {}",
                    ENUM_TOKENS.join(",")
                )));
            }
            argv.extend(["--enumerate".into(), list.into()]);
        }
        crate::http_headers::append_wpscan(args, &mut argv)?;
        Ok(CommandSpec {
            program: "wpscan".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_enumerate(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let parts: Vec<&str> = s.split(',').collect();
    if parts.iter().any(|p| !ENUM_TOKENS.contains(p)) {
        return false;
    }
    let plugin_group = ["vp", "ap", "p"];
    let theme_group = ["vt", "at", "t"];
    if parts.iter().filter(|p| plugin_group.contains(p)).count() > 1 {
        return false;
    }
    if parts.iter().filter(|p| theme_group.contains(p)).count() > 1 {
        return false;
    }
    true
}
fn bounded_int(
    args: &Value,
    key: &str,
    min: u64,
    max: u64,
    default: u64,
) -> Result<u64, ToolError> {
    match args.get(key) {
        None => Ok(default),
        Some(value) => {
            let n = value
                .as_u64()
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation(format!(
                        "{key} must be an integer between {min} and {max}"
                    ))
                })?;
            Ok(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_bounded_scan_with_defaults() {
        let tool = WpscanTool;
        let spec = tool
            .build_command(&json!({"url":"https://example.com"}))
            .unwrap();
        assert_eq!(spec.program, "wpscan");
        assert_eq!(
            spec.args,
            [
                "--url",
                "https://example.com",
                "--format",
                "cli-no-color",
                "--no-banner",
                "--no-update",
                "--detection-mode",
                "mixed",
                "--request-timeout",
                "60",
                "--max-response-size",
                "16"
            ]
        );
    }
    #[test]
    fn accepts_enumerate_detection_mode_and_throttle() {
        let tool = WpscanTool;
        let spec = tool
            .build_command(
                &json!({"url":"https://example.com","enumerate":"vp,vt","detection_mode":"passive","throttle":500,"request_timeout":30,"max_response_size":32}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "--url",
                "https://example.com",
                "--format",
                "cli-no-color",
                "--no-banner",
                "--no-update",
                "--detection-mode",
                "passive",
                "--request-timeout",
                "30",
                "--max-response-size",
                "32",
                "--throttle",
                "500",
                "--enumerate",
                "vp,vt"
            ]
        );
    }
    #[test]
    fn rejects_bad_urls() {
        let tool = WpscanTool;
        for url in [
            "--help",
            "example.com",
            "ftp://example.com",
            "https://example.com;id",
            "https://exa mple.com",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"url":url})).is_err(),
                "url should be rejected: {url}"
            );
        }
    }
    #[test]
    fn rejects_bad_enumerate_values() {
        let tool = WpscanTool;
        for enumerate in [
            "ALL",
            "vp;id",
            "vp, vt",
            "vp,vp",
            "vp,ap",
            "vt,at",
            "u1-5",
            "",
            "vp,--help",
        ] {
            assert!(
                tool.build_command(&json!({"url":"https://example.com","enumerate":enumerate}))
                    .is_err(),
                "enumerate should be rejected: {enumerate}"
            );
        }
        assert!(tool
            .build_command(&json!({"url":"https://example.com","enumerate":42}))
            .is_err());
    }
    #[test]
    fn enforces_bounds_types_and_enums() {
        let tool = WpscanTool;
        assert!(tool
            .build_command(&json!({"url":"https://example.com","detection_mode":"stealthy"}))
            .is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.com","request_timeout":4}))
            .is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.com","request_timeout":121}))
            .is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.com","max_response_size":0}))
            .is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.com","max_response_size":129}))
            .is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.com","throttle":5001}))
            .is_err());
        assert!(tool
            .build_command(&json!({"url":"https://example.com","request_timeout":"60"}))
            .is_err());
    }
    #[test]
    fn schema_requires_url() {
        let schema = WpscanTool.input_schema();
        assert_eq!(schema["required"], json!(["url"]));
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(
            schema["properties"]["detection_mode"]["enum"],
            json!(["mixed", "passive", "aggressive"])
        );
    }
}
