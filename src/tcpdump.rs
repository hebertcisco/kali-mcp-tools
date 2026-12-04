use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Capture file extensions tcpdump can read. Matches the Wireshark
/// adapter allowlist so offline analysis stays bounded to packet captures.
const EXTENSIONS: [&str; 6] = [".pcap", ".pcapng", ".cap", ".erf", ".pcap.gz", ".pcapng.gz"];

pub struct TcpdumpTool;
#[async_trait]
impl Tool for TcpdumpTool {
    fn name(&self) -> &'static str {
        "tcpdump_capture"
    }
    fn description(&self) -> &'static str {
        "Capture a bounded number of packets with tcpdump from an interface or inspect an existing capture file, optionally filtered by a BPF expression."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"interface":{"type":"string","description":"Network interface to capture from, e.g. eth0 or any"},"read_file":{"type":"string","description":"Path to an existing capture file (.pcap, .pcapng, .cap, or .erf) to inspect instead of live capture"},"count":{"type":"integer","minimum":1,"maximum":1000,"description":"Maximum packets to capture or print, default 20"},"filter":{"type":"string","description":"BPF filter expression, e.g. tcp port 80"}},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for TcpdumpTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let interface = args.get("interface").and_then(Value::as_str);
        let read_file = args.get("read_file").and_then(Value::as_str);
        match (interface, read_file) {
            (Some(_), Some(_)) => {
                return Err(ToolError::Validation(
                    "interface and read_file are mutually exclusive".into(),
                ));
            }
            (None, None) => {
                return Err(ToolError::Validation(
                    "one of interface or read_file is required".into(),
                ));
            }
            _ => {}
        }
        if let Some(iface) = interface {
            if !valid_interface(iface) {
                return Err(ToolError::Validation(
                    "interface must be 1-32 chars of letters, digits, dots, underscores, or hyphens"
                        .into(),
                ));
            }
        }
        if let Some(file) = read_file {
            if !valid_capture_file(file) {
                return Err(ToolError::Validation(
                    "read_file must be a single capture file path (.pcap, .pcapng, .cap, or .erf) without flags, traversal, or shell syntax"
                        .into(),
                ));
            }
        }
        let count = match args.get("count") {
            None => 20,
            Some(value) => value
                .as_u64()
                .filter(|n| (1..=1000).contains(n))
                .ok_or_else(|| {
                    ToolError::Validation("count must be an integer between 1 and 1000".into())
                })?,
        };
        if let Some(filter) = args.get("filter").and_then(Value::as_str) {
            if !valid_filter(filter) {
                return Err(ToolError::Validation(
                    "filter must be 1-512 chars without control characters, semicolons, backticks, dollar signs, or backslashes".into(),
                ));
            }
        }
        // -n disables DNS resolution so runs stay fast and side-effect free;
        // -c always bounds live captures and offline output.
        let mut argv = vec!["-n".to_string()];
        if let Some(iface) = interface {
            argv.extend(["-i".into(), iface.into()]);
        } else if let Some(file) = read_file {
            argv.extend(["-r".into(), file.into()]);
        }
        argv.extend(["-c".into(), count.to_string()]);
        if let Some(filter) = args.get("filter").and_then(Value::as_str) {
            argv.push(filter.into());
        }
        Ok(CommandSpec {
            program: "tcpdump".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_interface(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 || s.starts_with('-') || s.starts_with('.') {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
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
fn valid_filter(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 || s.starts_with('-') {
        return false;
    }
    !s.chars()
        .any(|c| c.is_control() || matches!(c, ';' | '`' | '$' | '\\'))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_bounded_live_capture_with_defaults() {
        let tool = TcpdumpTool;
        let spec = tool.build_command(&json!({"interface": "eth0"})).unwrap();
        assert_eq!(spec.program, "tcpdump");
        assert_eq!(spec.args, ["-n", "-i", "eth0", "-c", "20"]);
    }
    #[test]
    fn builds_offline_inspection_with_filter_and_count() {
        let tool = TcpdumpTool;
        let spec = tool
            .build_command(
                &json!({"read_file": "captures/target.pcap", "count": 50, "filter": "tcp port 80"}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-n",
                "-r",
                "captures/target.pcap",
                "-c",
                "50",
                "tcp port 80"
            ]
        );
    }
    #[test]
    fn requires_exactly_one_source() {
        let tool = TcpdumpTool;
        assert!(tool.build_command(&json!({"count": 10})).is_err());
        assert!(tool
            .build_command(&json!({"interface": "eth0", "read_file": "captures/target.pcap"}))
            .is_err());
    }
    #[test]
    fn rejects_bad_interfaces_files_counts_and_filters() {
        let tool = TcpdumpTool;
        for interface in [
            "",
            "--help",
            "-eth0",
            ".eth0",
            "eth0;id",
            "eth0 id",
            "a".repeat(33).as_str(),
        ] {
            assert!(
                tool.build_command(&json!({"interface": interface}))
                    .is_err(),
                "interface should be rejected: {interface}"
            );
        }
        for read_file in [
            "--help",
            "-r",
            "captures/../secret.pcap",
            "captures/target.pcap;id",
            "captures/report.txt",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"read_file": read_file}))
                    .is_err(),
                "read_file should be rejected: {read_file}"
            );
        }
        for count in [json!(0), json!(1001), json!("20")] {
            assert!(
                tool.build_command(&json!({"interface": "eth0", "count": count}))
                    .is_err(),
                "count should be rejected: {count}"
            );
        }
        for filter in ["", "-v", "tcp;id", "tcp`id`", "tcp$(id)", "tcp\\port"] {
            assert!(
                tool.build_command(&json!({"interface": "eth0", "filter": filter}))
                    .is_err(),
                "filter should be rejected: {filter}"
            );
        }
    }
    #[test]
    fn schema_has_no_required_properties() {
        let schema = TcpdumpTool.input_schema();
        assert!(schema.get("required").is_none());
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
