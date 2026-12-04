use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

/// Document types metagoofil documents; "ALL" is intentionally not accepted.
const FILE_TYPES: [&str; 9] = [
    "pdf", "doc", "xls", "ppt", "odp", "ods", "docx", "xlsx", "pptx",
];

pub struct MetagoofilTool;
#[async_trait]
impl Tool for MetagoofilTool {
    fn name(&self) -> &'static str {
        "metagoofil_scan"
    }
    fn description(&self) -> &'static str {
        "Search Google for public documents of an authorized domain with metagoofil, optionally downloading a bounded number of them."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"domain":{"type":"string","description":"Domain to search, e.g. example.com"},"file_types":{"type":"string","description":"Comma-separated document types: pdf,doc,xls,ppt,odp,ods,docx,xlsx,pptx"},"search_max":{"type":"integer","minimum":1,"maximum":200,"description":"Maximum search results per file type, default 100"},"download":{"type":"boolean","description":"Download the files instead of only listing their URLs, default false"},"download_limit":{"type":"integer","minimum":1,"maximum":100,"description":"Maximum files to download per file type, default 25; only used when download is true"}},"required":["domain","file_types"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for MetagoofilTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let domain = args
            .get("domain")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("domain is required".into()))?;
        if !valid_domain(domain) {
            return Err(ToolError::Validation(
                "domain must be a host name without flags, paths, or shell syntax".into(),
            ));
        }
        let file_types = args
            .get("file_types")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("file_types is required".into()))?;
        if !valid_file_types(file_types) {
            return Err(ToolError::Validation(format!(
                "file_types must be a comma-separated list of: {}",
                FILE_TYPES.join(",")
            )));
        }
        let search_max = bounded_int(args, "search_max", 1, 200, 100)?;
        let download_limit = bounded_int(args, "download_limit", 1, 100, 25)?;
        let download = match args.get("download") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(ToolError::Validation("download must be a boolean".into())),
        };
        let mut argv = vec![
            "-d".into(),
            domain.into(),
            "-t".into(),
            file_types.into(),
            "-l".into(),
            search_max.to_string(),
        ];
        if download {
            argv.extend(["-n".into(), download_limit.to_string(), "-w".into()]);
        }
        Ok(CommandSpec {
            program: "metagoofil".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn valid_file_types(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.split(',').all(|t| FILE_TYPES.contains(&t))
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
    fn lists_results_by_default_and_downloads_only_on_request() {
        let tool = MetagoofilTool;
        let spec = tool
            .build_command(&json!({"domain":"example.com","file_types":"pdf,docx"}))
            .unwrap();
        assert_eq!(spec.program, "metagoofil");
        assert_eq!(
            spec.args,
            ["-d", "example.com", "-t", "pdf,docx", "-l", "100"]
        );
        assert!(!spec.args.contains(&"-w".into()));
        let spec = tool
            .build_command(&json!({"domain":"example.com","file_types":"pdf","search_max":50,"download":true,"download_limit":10}))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-d",
                "example.com",
                "-t",
                "pdf",
                "-l",
                "50",
                "-n",
                "10",
                "-w"
            ]
        );
    }
    #[test]
    fn rejects_domains_that_are_not_plain_host_names() {
        let tool = MetagoofilTool;
        for domain in [
            "--help",
            "-d",
            "example.com;id",
            "example.com/path",
            "exa mple.com",
            "example..com",
            "example.com.",
            "localhost",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"domain":domain,"file_types":"pdf"}))
                    .is_err(),
                "domain should be rejected: {domain}"
            );
        }
    }
    #[test]
    fn rejects_file_types_outside_the_allowlist() {
        let tool = MetagoofilTool;
        for file_types in ["ALL", "exe", "pdf;id", "pdf, doc", "-t", ""] {
            assert!(
                tool.build_command(&json!({"domain":"example.com","file_types":file_types}))
                    .is_err(),
                "file_types should be rejected: {file_types}"
            );
        }
        assert!(tool
            .build_command(&json!({"domain":"example.com"}))
            .is_err());
    }
    #[test]
    fn enforces_bounds_and_types_on_optional_arguments() {
        let tool = MetagoofilTool;
        let base = |extra: Value| {
            let mut args = json!({"domain":"example.com","file_types":"pdf"});
            for (key, value) in extra.as_object().unwrap() {
                args[key] = value.clone();
            }
            args
        };
        assert!(tool.build_command(&base(json!({"search_max":0}))).is_err());
        assert!(tool
            .build_command(&base(json!({"search_max":201})))
            .is_err());
        assert!(tool
            .build_command(&base(json!({"search_max":"100"})))
            .is_err());
        assert!(tool
            .build_command(&base(json!({"download_limit":101})))
            .is_err());
        assert!(tool
            .build_command(&base(json!({"download_limit":-1})))
            .is_err());
        assert!(tool
            .build_command(&base(json!({"download":"true"})))
            .is_err());
        assert!(tool.build_command(&base(json!({"unknown":1}))).is_ok());
    }
    #[test]
    fn schema_requires_domain_and_file_types() {
        let schema = MetagoofilTool.input_schema();
        assert_eq!(schema["required"], json!(["domain", "file_types"]));
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(schema["properties"]["search_max"]["maximum"], json!(200));
    }
}
