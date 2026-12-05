use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};

pub struct GospiderTool;
#[async_trait]
impl Tool for GospiderTool {
    fn name(&self) -> &'static str {
        "gospider_crawl"
    }
    fn description(&self) -> &'static str {
        "Run a bounded Gospider web crawl against an explicitly authorized site."
    }
    fn input_schema(&self) -> Value {
        let mut properties = json!({"site":{"type":"string","description":"Authorized http(s) URL to crawl, e.g. https://example.com"},"depth":{"type":"integer","minimum":1,"maximum":5,"description":"Maximum recursion depth, default 1"},"concurrent":{"type":"integer","minimum":1,"maximum":10,"description":"Maximum concurrent requests per domain, default 5"},"timeout":{"type":"integer","minimum":5,"maximum":60,"description":"Request timeout in seconds, default 10"},"delay":{"type":"integer","minimum":0,"maximum":5,"description":"Delay in seconds before each new request to a domain, default 0"},"other_source":{"type":"boolean","description":"Find URLs from third parties (Archive.org, CommonCrawl.org, VirusTotal.com, AlienVault.com), default false"},"include_subs":{"type":"boolean","description":"Include subdomains, default false"},"sitemap":{"type":"boolean","description":"Try to crawl sitemap.xml, default false"}});
        properties.as_object_mut().unwrap().extend(
            crate::http_headers::schema_properties()
                .as_object()
                .unwrap()
                .clone(),
        );
        json!({"type":"object","properties":properties,"required":["site"],"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for GospiderTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let site = args
            .get("site")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::Validation("site is required".into()))?;
        if !(site.starts_with("http://") || site.starts_with("https://"))
            || site.len() > 2048
            || site.chars().any(char::is_whitespace)
            || site.contains(';')
            || site.starts_with('-')
        {
            return Err(ToolError::Validation(
                "site must be a single http(s) URL without shell syntax".into(),
            ));
        }
        let depth = bounded_int(args, "depth", 1, 5, 1)?;
        let concurrent = bounded_int(args, "concurrent", 1, 10, 5)?;
        let timeout = bounded_int(args, "timeout", 5, 60, 10)?;
        let delay = bounded_int(args, "delay", 0, 5, 0)?;
        // Site lists (-S), output folders (-o), proxies, custom headers/cookies,
        // burp input, user agents, regex filters, and debug/verbose modes are
        // intentionally omitted to keep execution bounded and non-interactive.
        // -q is always passed so MCP output is a clean URL list.
        let mut argv = vec![
            "-s".to_string(),
            site.into(),
            "-d".into(),
            depth.to_string(),
            "-c".into(),
            concurrent.to_string(),
            "-m".into(),
            timeout.to_string(),
            "-k".into(),
            delay.to_string(),
        ];
        if bool_flag(args, "other_source")? {
            argv.push("-a".into());
        }
        if bool_flag(args, "include_subs")? {
            argv.push("--subs".into());
        }
        if bool_flag(args, "sitemap")? {
            argv.push("--sitemap".into());
        }
        argv.push("-q".into());
        crate::http_headers::append_gospider(args, &mut argv)?;
        Ok(CommandSpec {
            program: "gospider".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn bool_flag(args: &Value, key: &str) -> Result<bool, ToolError> {
    match args.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolError::Validation(format!("{key} must be a boolean"))),
    }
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
    fn builds_bounded_crawl_with_defaults() {
        let tool = GospiderTool;
        let spec = tool
            .build_command(&json!({"site":"https://example.com"}))
            .unwrap();
        assert_eq!(spec.program, "gospider");
        assert_eq!(
            spec.args,
            [
                "-s",
                "https://example.com",
                "-d",
                "1",
                "-c",
                "5",
                "-m",
                "10",
                "-k",
                "0",
                "-q"
            ]
        );
    }
    #[test]
    fn accepts_optional_flags_and_bounds() {
        let tool = GospiderTool;
        let spec = tool
            .build_command(
                &json!({"site":"https://example.com","depth":3,"concurrent":2,"timeout":20,"delay":1,"other_source":true,"include_subs":true,"sitemap":true}),
            )
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-s",
                "https://example.com",
                "-d",
                "3",
                "-c",
                "2",
                "-m",
                "20",
                "-k",
                "1",
                "-a",
                "--subs",
                "--sitemap",
                "-q"
            ]
        );
    }
    #[test]
    fn omits_false_flags() {
        let tool = GospiderTool;
        let spec = tool
            .build_command(
                &json!({"site":"https://example.com","other_source":false,"include_subs":false,"sitemap":false}),
            )
            .unwrap();
        assert!(!spec.args.contains(&"-a".to_string()));
        assert!(!spec.args.contains(&"--subs".to_string()));
        assert!(!spec.args.contains(&"--sitemap".to_string()));
        assert!(spec.args.contains(&"-q".to_string()));
    }
    #[test]
    fn rejects_non_http_urls_and_shell_syntax() {
        let tool = GospiderTool;
        for site in [
            "--help",
            "-s",
            "example.com",
            "ftp://example.com",
            "https://example.com;id",
            "https://exa mple.com",
            "",
        ] {
            assert!(
                tool.build_command(&json!({"site":site})).is_err(),
                "site should be rejected: {site}"
            );
        }
    }
    #[test]
    fn enforces_bounds_and_types() {
        let tool = GospiderTool;
        assert!(tool
            .build_command(&json!({"site":"https://example.com","depth":0}))
            .is_err());
        assert!(tool
            .build_command(&json!({"site":"https://example.com","depth":6}))
            .is_err());
        assert!(tool
            .build_command(&json!({"site":"https://example.com","concurrent":0}))
            .is_err());
        assert!(tool
            .build_command(&json!({"site":"https://example.com","concurrent":11}))
            .is_err());
        assert!(tool
            .build_command(&json!({"site":"https://example.com","timeout":4}))
            .is_err());
        assert!(tool
            .build_command(&json!({"site":"https://example.com","timeout":61}))
            .is_err());
        assert!(tool
            .build_command(&json!({"site":"https://example.com","delay":6}))
            .is_err());
        assert!(tool
            .build_command(&json!({"site":"https://example.com","depth":"3"}))
            .is_err());
        for flag in ["other_source", "include_subs", "sitemap"] {
            assert!(
                tool.build_command(&json!({"site":"https://example.com", flag:"yes"}))
                    .is_err(),
                "{flag} should reject non-boolean values"
            );
        }
    }
    #[test]
    fn schema_requires_site() {
        let schema = GospiderTool.input_schema();
        assert_eq!(schema["required"], json!(["site"]));
        assert_eq!(schema["additionalProperties"], json!(false));
        assert_eq!(schema["properties"]["depth"]["maximum"], json!(5));
    }
}
