use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};
pub struct JohnTool;
#[async_trait]
impl Tool for JohnTool {
    fn name(&self) -> &'static str {
        "john_crack"
    }
    fn description(&self) -> &'static str {
        "Run bounded offline John the Ripper password recovery on hash files you own or are authorized to test (wordlist or mask mode; benchmark and show modes available)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"hash_file":{"type":"string","description":"Path to a hash file (.txt, .hash, or .hashes) from an authorized assessment, e.g. hashes/unshadowed.txt"},"benchmark":{"type":"boolean","description":"Run john benchmark mode (--test) instead of cracking; cannot be combined with hash_file"},"format":{"type":"string","description":"Force hash type with --format, e.g. raw-md5 or sha512crypt (also scopes benchmark)"},"wordlist":{"type":"string","description":"Path to a wordlist file (.txt, .lst, .dict, or .wordlist) for wordlist mode, e.g. wordlists/password.lst"},"rules":{"type":"boolean","description":"Enable word mangling rules with --rules (requires wordlist)"},"mask":{"type":"string","description":"Mask for mask mode with --mask, e.g. ?a?a?a?a (max 64 chars; mutually exclusive with wordlist)"},"show":{"type":"boolean","description":"Show already-cracked passwords with --show instead of cracking"},"max_run_time":{"type":"integer","minimum":1,"maximum":3600,"description":"Gracefully exit after N seconds with --max-run-time (cracking only)"}},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for JohnTool {
    fn build_command(&self, args: &Value) -> Result<CommandSpec, ToolError> {
        let benchmark = match args.get("benchmark") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ToolError::Validation("benchmark must be a boolean".into()));
            }
        };
        let hash_file = args.get("hash_file").and_then(Value::as_str);
        match (hash_file, benchmark) {
            (Some(_), true) => {
                return Err(ToolError::Validation(
                    "hash_file and benchmark are mutually exclusive".into(),
                ));
            }
            (None, false) => {
                return Err(ToolError::Validation(
                    "one of hash_file or benchmark is required".into(),
                ));
            }
            _ => {}
        }
        if let Some(format) = args.get("format") {
            let format = format
                .as_str()
                .ok_or_else(|| ToolError::Validation("format must be a string".into()))?;
            if !valid_format(format) {
                return Err(ToolError::Validation(
                    "format must be 1-64 chars of letters, digits, underscores, or hyphens".into(),
                ));
            }
        }
        if benchmark {
            for key in ["wordlist", "rules", "mask", "show", "max_run_time"] {
                if args.get(key).is_some() {
                    return Err(ToolError::Validation(format!(
                        "{key} cannot be combined with benchmark"
                    )));
                }
            }
            // --test benchmarks; an optional --format scopes it to one
            // hash type instead of all formats. Incremental, single,
            // external, PRINCE, session files, and distributed modes are
            // omitted everywhere in this adapter.
            let mut argv = vec!["--test".to_string()];
            if let Some(format) = args.get("format").and_then(Value::as_str) {
                argv.push(format!("--format={format}"));
            }
            return Ok(CommandSpec {
                program: "john".into(),
                args: argv,
                env: vec![],
            });
        }
        let hash_file = hash_file.unwrap();
        if !valid_hash_path(hash_file) {
            return Err(ToolError::Validation(
                "hash_file must be a single .txt, .hash, or .hashes file path without flags, traversal, or shell syntax".into(),
            ));
        }
        let show = flag(args, "show")?;
        if show {
            for key in ["wordlist", "rules", "mask", "max_run_time"] {
                if args.get(key).is_some() {
                    return Err(ToolError::Validation(format!(
                        "{key} cannot be combined with show"
                    )));
                }
            }
        } else {
            match (args.get("wordlist"), args.get("mask")) {
                (Some(_), Some(_)) => {
                    return Err(ToolError::Validation(
                        "wordlist and mask are mutually exclusive".into(),
                    ));
                }
                (None, None) => {
                    return Err(ToolError::Validation(
                        "one of wordlist or mask is required for cracking".into(),
                    ));
                }
                _ => {}
            }
        }
        if let Some(wordlist) = args.get("wordlist") {
            let wordlist = wordlist
                .as_str()
                .ok_or_else(|| ToolError::Validation("wordlist must be a string".into()))?;
            if !valid_wordlist_path(wordlist) {
                return Err(ToolError::Validation(
                    "wordlist must be a single .txt, .lst, .dict, or .wordlist file path without flags, traversal, or shell syntax".into(),
                ));
            }
            if show {
                return Err(ToolError::Validation(
                    "wordlist cannot be combined with show".into(),
                ));
            }
        }
        let rules = flag(args, "rules")?;
        if rules && (args.get("wordlist").is_none() || show) {
            return Err(ToolError::Validation(
                "rules requires wordlist without show".into(),
            ));
        }
        if let Some(mask) = args.get("mask") {
            let mask = mask
                .as_str()
                .ok_or_else(|| ToolError::Validation("mask must be a string".into()))?;
            if !valid_mask(mask) {
                return Err(ToolError::Validation(
                    "mask must be 1-64 chars without leading flags, whitespace, or control characters".into(),
                ));
            }
        }
        let max_run_time = match args.get("max_run_time") {
            None => None,
            Some(n) => {
                if show {
                    return Err(ToolError::Validation(
                        "max_run_time cannot be combined with show".into(),
                    ));
                }
                let secs = n
                    .as_u64()
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or_else(|| {
                        ToolError::Validation(
                            "max_run_time must be an integer between 1 and 3600".into(),
                        )
                    })?;
                Some(secs)
            }
        };
        let mut argv = Vec::new();
        if let Some(format) = args.get("format").and_then(Value::as_str) {
            argv.push(format!("--format={format}"));
        }
        if show {
            argv.push("--show".into());
        } else {
            if let Some(wordlist) = args.get("wordlist").and_then(Value::as_str) {
                argv.push(format!("--wordlist={wordlist}"));
            }
            if rules {
                argv.push("--rules".into());
            }
            if let Some(mask) = args.get("mask").and_then(Value::as_str) {
                argv.push(format!("--mask={mask}"));
            }
            if let Some(secs) = max_run_time {
                argv.push(format!("--max-run-time={secs}"));
            }
        }
        argv.push(hash_file.into());
        Ok(CommandSpec {
            program: "john".into(),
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
fn valid_format(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn valid_file_path(s: &str, extensions: &[&str]) -> bool {
    if s.is_empty() || s.len() > 1024 || s.starts_with('-') || s.starts_with('/') {
        return false;
    }
    if !extensions
        .iter()
        .any(|ext| s.to_ascii_lowercase().ends_with(ext))
    {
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
fn valid_hash_path(s: &str) -> bool {
    valid_file_path(s, &[".txt", ".hash", ".hashes"])
}
fn valid_wordlist_path(s: &str) -> bool {
    valid_file_path(s, &[".txt", ".lst", ".dict", ".wordlist"])
}
fn valid_mask(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_wordlist_crack_with_rules() {
        let tool = JohnTool;
        let spec = tool
            .build_command(&json!({
                "hash_file": "hashes/unshadowed.txt",
                "format": "sha512crypt",
                "wordlist": "wordlists/password.lst",
                "rules": true
            }))
            .unwrap();
        assert_eq!(spec.program, "john");
        assert_eq!(
            spec.args,
            [
                "--format=sha512crypt",
                "--wordlist=wordlists/password.lst",
                "--rules",
                "hashes/unshadowed.txt"
            ]
        );
    }
    #[test]
    fn builds_mask_crack_with_max_run_time() {
        let tool = JohnTool;
        let spec = tool
            .build_command(&json!({
                "hash_file": "hashes/md5.txt",
                "format": "raw-md5",
                "mask": "?a?a?a?a",
                "max_run_time": 600
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "--format=raw-md5",
                "--mask=?a?a?a?a",
                "--max-run-time=600",
                "hashes/md5.txt"
            ]
        );
    }
    #[test]
    fn builds_show_and_benchmark_commands() {
        let tool = JohnTool;
        let spec = tool
            .build_command(&json!({
                "hash_file": "hashes/md5.txt",
                "format": "raw-md5",
                "show": true
            }))
            .unwrap();
        assert_eq!(spec.args, ["--format=raw-md5", "--show", "hashes/md5.txt"]);
        let spec = tool.build_command(&json!({"benchmark": true})).unwrap();
        assert_eq!(spec.args, ["--test"]);
        let spec = tool
            .build_command(&json!({"benchmark": true, "format": "raw-md5"}))
            .unwrap();
        assert_eq!(spec.args, ["--test", "--format=raw-md5"]);
    }
    #[test]
    fn requires_exactly_one_source_and_matching_inputs() {
        let tool = JohnTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool
            .build_command(&json!({"hash_file": "hashes/a.txt", "benchmark": true}))
            .is_err());
        assert!(tool
            .build_command(&json!({"hash_file": "hashes/a.txt"}))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.txt",
                "wordlist": "wordlists/a.lst",
                "mask": "?a?a"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({"hash_file": "hashes/a.txt", "rules": true}))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.txt",
                "wordlist": "wordlists/a.lst",
                "show": true
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.txt",
                "mask": "?a?a",
                "show": true
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.txt",
                "wordlist": "wordlists/a.lst",
                "max_run_time": 60,
                "show": true
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({"benchmark": true, "max_run_time": 60}))
            .is_err());
        assert!(tool
            .build_command(&json!({"benchmark": true, "wordlist": "wordlists/a.lst"}))
            .is_err());
    }
    #[test]
    fn rejects_bad_paths_formats_masks_and_flag_types() {
        let tool = JohnTool;
        for hash_file in [
            "",
            "--help",
            "/tmp/hashes.txt",
            "hashes/../../secret.txt",
            "hashes/crack.txt;id",
            "hashes/crack.cap",
        ] {
            assert!(
                tool.build_command(&json!({"hash_file": hash_file, "wordlist": "wordlists/a.lst"}))
                    .is_err(),
                "hash_file should be rejected: {hash_file}"
            );
        }
        for format in ["", "--format=raw-md5", "-raw-md5", "raw md5", "raw;md5"] {
            assert!(
                tool.build_command(
                    &json!({"hash_file": "hashes/a.txt", "wordlist": "wordlists/a.lst", "format": format})
                )
                .is_err(),
                "format should be rejected: {format}"
            );
        }
        for mask in ["", "--help", "?a ?a", "a".repeat(65).as_str()] {
            assert!(
                tool.build_command(&json!({"hash_file": "hashes/a.txt", "mask": mask}))
                    .is_err(),
                "mask should be rejected: {mask}"
            );
        }
        for bad in [json!("yes"), json!(1)] {
            assert!(
                tool.build_command(&json!({"benchmark": bad})).is_err(),
                "benchmark should be rejected: {bad}"
            );
            assert!(
                tool.build_command(
                    &json!({"hash_file": "hashes/a.txt", "wordlist": "wordlists/a.lst", "rules": bad})
                )
                .is_err(),
                "rules should be rejected: {bad}"
            );
            assert!(
                tool.build_command(
                    &json!({"hash_file": "hashes/a.txt", "show": bad, "format": "raw-md5"})
                )
                .is_err(),
                "show should be rejected: {bad}"
            );
        }
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.txt",
                "wordlist": "wordlists/a.lst",
                "max_run_time": 0
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.txt",
                "wordlist": "wordlists/a.lst",
                "max_run_time": 3601
            }))
            .is_err());
    }
    #[test]
    fn schema_has_no_required_properties() {
        let schema = JohnTool.input_schema();
        assert!(schema.get("required").is_none());
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
