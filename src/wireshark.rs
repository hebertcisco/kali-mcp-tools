use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Capture file extensions Wireshark reads. The allowlist keeps the
/// command bounded to existing packet captures.
const EXTENSIONS: [&str; 6] = [".pcap", ".pcapng", ".cap", ".erf", ".pcap.gz", ".pcapng.gz"];

pub struct WiresharkTool;
#[async_trait]
impl Tool for WiresharkTool {
    fn name(&self) -> &'static str {
        "wireshark_open"
    }
    fn description(&self) -> &'static str {
        "Open an existing packet capture file in the Wireshark GUI frontend. Requires a graphical display."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"capture_file":{"type":"string","description":"Path to an existing capture file (.pcap, .pcapng, .cap, or .erf)"},"display_filter":{"type":"string","description":"Wireshark display filter, e.g. http"},"packet_number":{"type":"integer","minimum":1,"description":"Go to this packet number after opening"}},"required":["capture_file"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for WiresharkTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let capture_file = args
            .get("capture_file")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("capture_file is required".into()))?;
        if !valid_capture_file(capture_file) {
            return Err(ToolError::Validation(
                "capture_file must be a single capture file path (.pcap, .pcapng, .cap, or .erf) without flags, traversal, or shell syntax"
                    .into(),
            ));
        }
        let mut argv = vec!["-r".into(), capture_file.into()];
        if let Some(filter) = args.get("display_filter").and_then(Value::as_str) {
            if !valid_display_filter(filter) {
                return Err(ToolError::Validation(
                    "display_filter must be 1-512 chars without control characters, semicolons, backticks, dollar signs, or backslashes"
                        .into(),
                ));
            }
            argv.extend(["-Y".into(), filter.into()]);
        }
        if let Some(packet) = args.get("packet_number") {
            let n = packet
                .as_u64()
                .filter(|n| (1..=1_000_000_000).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation(
                        "packet_number must be an integer between 1 and 1000000000".into(),
                    )
                })?;
            argv.extend(["-g".into(), n.to_string()]);
        }
        Ok(CommandSpec {
            program: "wireshark".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_capture_file(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if !EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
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
fn valid_display_filter(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 {
        return false;
    }
    !s.chars()
        .any(|c| c.is_control() || matches!(c, ';' | '`' | '$' | '\\'))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_open_command_for_capture_file() {
        let tool = WiresharkTool;
        let spec = tool
            .build_command(&json!({"capture_file":"captures/target.pcapng"}))
            .unwrap();
        assert_eq!(spec.program, "wireshark");
        assert_eq!(spec.args, ["-r", "captures/target.pcapng"]);
    }
    #[test]
    fn accepts_display_filter_and_packet_number() {
        let tool = WiresharkTool;
        let spec = tool
            .build_command(
                &json!({"capture_file":"captures/target.pcap","display_filter":"http","packet_number":42}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            ["-r", "captures/target.pcap", "-Y", "http", "-g", "42"]
        );
    }
    #[test]
    fn rejects_flags_traversal_shell_syntax_and_wrong_extension() {
        let tool = WiresharkTool;
        for capture_file in [
            "--help",
            "-r",
            "captures/../secret.pcap",
            "captures/target.pcap;id",
            "captures/target.pcap|id",
            "captures/target.pcap&id",
            "captures/target.pcap`id`",
            "captures/target.pcap$(id)",
            "captures/graph.mtgx",
            "captures/report.txt",
            "captures/graph",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"capture_file":capture_file}))
                    .is_err(),
                "capture_file should be rejected: {capture_file}"
            );
        }
    }
    #[test]
    fn rejects_bad_filters_and_packet_numbers() {
        let tool = WiresharkTool;
        for filter in ["", "http;id", "http`id`", "http$(id)", "http\\id"] {
            assert!(
                tool.build_command(
                    &json!({"capture_file":"captures/target.pcap","display_filter":filter})
                )
                .is_err(),
                "display_filter should be rejected: {filter}"
            );
        }
        for packet in [json!(0), json!(1_000_000_001), json!("42")] {
            assert!(
                tool.build_command(
                    &json!({"capture_file":"captures/target.pcap","packet_number":packet})
                )
                .is_err(),
                "packet_number should be rejected: {packet}"
            );
        }
    }
    #[test]
    fn schema_requires_capture_file() {
        let schema = WiresharkTool.input_schema();
        assert_eq!(schema["required"], json!(["capture_file"]));
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
