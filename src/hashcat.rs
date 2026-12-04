use async_trait::async_trait;
use kali_mcp_core::{CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput};
use serde_json::{json, Value};
pub struct HashcatTool;
#[async_trait]
impl Tool for HashcatTool {
    fn name(&self) -> &'static str {
        "hashcat_crack"
    }
    fn description(&self) -> &'static str {
        "Run bounded offline hashcat password recovery on hash files you own or are authorized to test (dictionary or mask brute-force; benchmark mode available)."
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{"hash_file":{"type":"string","description":"Path to a hash file (.txt, .hash, or .hashes) from an authorized assessment, e.g. hashes/example.hash"},"benchmark":{"type":"boolean","description":"Run hashcat benchmark mode (-b) instead of cracking; cannot be combined with hash_file"},"hash_type":{"type":"integer","minimum":0,"maximum":99999,"description":"Hash type number for -m, e.g. 0 for MD5 or 500 for md5crypt (required with hash_file; scopes benchmark when used with it)"},"attack_mode":{"type":"integer","description":"Attack mode for -a: 0 for dictionary (default) or 3 for mask brute-force"},"wordlist":{"type":"string","description":"Path to a wordlist file (.txt, .lst, .dict, or .wordlist) for attack mode 0, e.g. wordlists/rockyou.txt"},"mask":{"type":"string","description":"Mask charset for attack mode 3, e.g. ?a?a?a?a (max 64 chars)"},"rules_file":{"type":"string","description":"Path to a rules file (.rule) for -r with attack mode 0"},"username":{"type":"boolean","description":"Ignore usernames in the hash file with --username"},"show":{"type":"boolean","description":"Show already-cracked hashes from the potfile with --show instead of cracking"},"runtime":{"type":"integer","minimum":1,"maximum":3600,"description":"Abort the session after N seconds with --runtime (cracking only)"}},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, ctx).await
    }
}
#[async_trait]
impl ExternalCommandTool for HashcatTool {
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
        if benchmark {
            for key in [
                "wordlist",
                "mask",
                "rules_file",
                "username",
                "show",
                "runtime",
                "attack_mode",
            ] {
                if args.get(key).is_some() {
                    return Err(ToolError::Validation(format!(
                        "{key} cannot be combined with benchmark"
                    )));
                }
            }
            // -b benchmarks; an optional -m scopes it to one hash type.
            // Combinator/hybrid/PCFG modes, outfile/session/restore tuning,
            // and --force are omitted everywhere in this adapter.
            let mut argv = vec!["-b".to_string()];
            if let Some(n) = args.get("hash_type") {
                argv.extend(["-m".into(), hash_type(n)?]);
            }
            return Ok(CommandSpec {
                program: "hashcat".into(),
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
        let hash_type = args
            .get("hash_type")
            .map(hash_type)
            .transpose()?
            .ok_or_else(|| ToolError::Validation("hash_type is required".into()))?;
        let attack_mode = match args.get("attack_mode") {
            None => 0,
            Some(n) => {
                let mode = n
                    .as_u64()
                    .ok_or_else(|| ToolError::Validation("attack_mode must be 0 or 3".into()))?;
                if mode != 0 && mode != 3 {
                    return Err(ToolError::Validation(
                        "attack_mode must be 0 (dictionary) or 3 (mask)".into(),
                    ));
                }
                mode
            }
        };
        let show = flag(args, "show")?;
        if show {
            for key in ["wordlist", "mask", "rules_file", "runtime", "attack_mode"] {
                if args.get(key).is_some() {
                    return Err(ToolError::Validation(format!(
                        "{key} cannot be combined with show"
                    )));
                }
            }
        } else {
            match (args.get("wordlist"), args.get("mask"), attack_mode) {
                (Some(_), Some(_), _) => {
                    return Err(ToolError::Validation(
                        "wordlist and mask are mutually exclusive".into(),
                    ));
                }
                (Some(_), None, m) if m != 0 => {
                    return Err(ToolError::Validation(
                        "wordlist requires attack mode 0".into(),
                    ));
                }
                (None, Some(_), m) if m != 3 => {
                    return Err(ToolError::Validation("mask requires attack mode 3".into()));
                }
                (None, _, 0) => {
                    return Err(ToolError::Validation(
                        "wordlist is required for attack mode 0".into(),
                    ));
                }
                (_, None, 3) => {
                    return Err(ToolError::Validation(
                        "mask is required for attack mode 3".into(),
                    ));
                }
                _ => {}
            }
        }
        if let Some(wordlist) = args.get("wordlist").and_then(Value::as_str) {
            if !valid_wordlist_path(wordlist) {
                return Err(ToolError::Validation(
                    "wordlist must be a single .txt, .lst, .dict, or .wordlist file path without flags, traversal, or shell syntax".into(),
                ));
            }
        } else if args.get("wordlist").is_some() {
            return Err(ToolError::Validation("wordlist must be a string".into()));
        }
        if let Some(mask) = args.get("mask").and_then(Value::as_str) {
            if !valid_mask(mask) {
                return Err(ToolError::Validation(
                    "mask must be 1-64 chars without leading flags, whitespace, or control characters".into(),
                ));
            }
        } else if args.get("mask").is_some() {
            return Err(ToolError::Validation("mask must be a string".into()));
        }
        if let Some(rules) = args.get("rules_file") {
            let rules = rules
                .as_str()
                .ok_or_else(|| ToolError::Validation("rules_file must be a string".into()))?;
            if !valid_rules_path(rules) {
                return Err(ToolError::Validation(
                    "rules_file must be a single .rule file path without flags, traversal, or shell syntax".into(),
                ));
            }
            if attack_mode != 0 || show {
                return Err(ToolError::Validation(
                    "rules_file requires attack mode 0 without show".into(),
                ));
            }
        }
        let username = flag(args, "username")?;
        if username && benchmark {
            return Err(ToolError::Validation(
                "username cannot be combined with benchmark".into(),
            ));
        }
        let runtime = match args.get("runtime") {
            None => None,
            Some(n) => {
                if show {
                    return Err(ToolError::Validation(
                        "runtime cannot be combined with show".into(),
                    ));
                }
                let secs = n
                    .as_u64()
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or_else(|| {
                        ToolError::Validation(
                            "runtime must be an integer between 1 and 3600".into(),
                        )
                    })?;
                Some(secs)
            }
        };
        let mut argv = vec![
            "-m".to_string(),
            hash_type,
            "-a".into(),
            attack_mode.to_string(),
        ];
        if username {
            argv.push("--username".into());
        }
        if let Some(secs) = runtime {
            argv.push(format!("--runtime={secs}"));
        }
        if show {
            argv.push("--show".into());
        }
        argv.push(hash_file.into());
        if !show {
            if let Some(wordlist) = args.get("wordlist").and_then(Value::as_str) {
                argv.push(wordlist.into());
            } else if let Some(mask) = args.get("mask").and_then(Value::as_str) {
                argv.push(mask.into());
            }
        }
        if let Some(rules) = args.get("rules_file").and_then(Value::as_str) {
            argv.extend(["-r".into(), rules.into()]);
        }
        Ok(CommandSpec {
            program: "hashcat".into(),
            args: argv,
            env: vec![],
        })
    }
}
fn hash_type(value: &Value) -> Result<String, ToolError> {
    value
        .as_u64()
        .filter(|n| *n <= 99999)
        .map(|n| n.to_string())
        .ok_or_else(|| {
            ToolError::Validation("hash_type must be an integer between 0 and 99999".into())
        })
}
fn flag(args: &Value, key: &str) -> Result<bool, ToolError> {
    match args.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolError::Validation(format!("{key} must be a boolean"))),
    }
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
fn valid_rules_path(s: &str) -> bool {
    valid_file_path(s, &[".rule"])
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
    fn builds_dictionary_crack() {
        let tool = HashcatTool;
        let spec = tool
            .build_command(&json!({
                "hash_file": "hashes/example.hash",
                "hash_type": 0,
                "wordlist": "wordlists/rockyou.txt"
            }))
            .unwrap();
        assert_eq!(spec.program, "hashcat");
        assert_eq!(
            spec.args,
            [
                "-m",
                "0",
                "-a",
                "0",
                "hashes/example.hash",
                "wordlists/rockyou.txt"
            ]
        );
    }
    #[test]
    fn builds_mask_crack_with_bounding_flags() {
        let tool = HashcatTool;
        let spec = tool
            .build_command(&json!({
                "hash_file": "hashes/example.hash",
                "hash_type": 500,
                "attack_mode": 3,
                "mask": "?a?a?a?a",
                "username": true,
                "runtime": 600
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-m",
                "500",
                "-a",
                "3",
                "--username",
                "--runtime=600",
                "hashes/example.hash",
                "?a?a?a?a"
            ]
        );
    }
    #[test]
    fn builds_show_and_benchmark_commands() {
        let tool = HashcatTool;
        let spec = tool
            .build_command(&json!({
                "hash_file": "hashes/example.hash",
                "hash_type": 1000,
                "show": true
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            ["-m", "1000", "-a", "0", "--show", "hashes/example.hash"]
        );
        let spec = tool.build_command(&json!({"benchmark": true})).unwrap();
        assert_eq!(spec.args, ["-b"]);
        let spec = tool
            .build_command(&json!({"benchmark": true, "hash_type": 0}))
            .unwrap();
        assert_eq!(spec.args, ["-b", "-m", "0"]);
    }
    #[test]
    fn builds_rules_crack() {
        let tool = HashcatTool;
        let spec = tool
            .build_command(&json!({
                "hash_file": "hashes/example.hash",
                "hash_type": 0,
                "wordlist": "wordlists/rockyou.txt",
                "rules_file": "rules/best.rule"
            }))
            .unwrap();
        assert_eq!(
            spec.args,
            [
                "-m",
                "0",
                "-a",
                "0",
                "hashes/example.hash",
                "wordlists/rockyou.txt",
                "-r",
                "rules/best.rule"
            ]
        );
    }
    #[test]
    fn requires_exactly_one_source_and_matching_inputs() {
        let tool = HashcatTool;
        assert!(tool.build_command(&json!({})).is_err());
        assert!(tool
            .build_command(&json!({"hash_file": "hashes/a.hash", "benchmark": true}))
            .is_err());
        assert!(tool
            .build_command(&json!({"hash_file": "hashes/a.hash"}))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "mask": "?a?a"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "attack_mode": 3,
                "wordlist": "wordlists/rockyou.txt"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "attack_mode": 1,
                "wordlist": "wordlists/rockyou.txt"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "wordlist": "wordlists/rockyou.txt",
                "mask": "?a?a"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "attack_mode": 3,
                "mask": "?a?a",
                "rules_file": "rules/best.rule"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "show": true,
                "wordlist": "wordlists/rockyou.txt"
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({"benchmark": true, "runtime": 60}))
            .is_err());
    }
    #[test]
    fn rejects_bad_paths_modes_and_flag_types() {
        let tool = HashcatTool;
        for hash_file in [
            "",
            "--help",
            "/tmp/hashes.hash",
            "hashes/../../secret.hash",
            "hashes/crack.hash;id",
            "hashes/crack.cap",
        ] {
            assert!(
                tool.build_command(
                    &json!({"hash_file": hash_file, "hash_type": 0, "wordlist": "wordlists/rockyou.txt"})
                )
                .is_err(),
                "hash_file should be rejected: {hash_file}"
            );
        }
        for wordlist in ["", "wordlists/rockyou.bin", "wordlists/../rockyou.txt"] {
            assert!(
                tool.build_command(
                    &json!({"hash_file": "hashes/a.hash", "hash_type": 0, "wordlist": wordlist})
                )
                .is_err(),
                "wordlist should be rejected: {wordlist}"
            );
        }
        for bad_type in [json!(-1), json!(100000), json!("0")] {
            assert!(
                tool.build_command(
                    &json!({"hash_file": "hashes/a.hash", "hash_type": bad_type, "wordlist": "wordlists/rockyou.txt"})
                )
                .is_err(),
                "hash_type should be rejected: {bad_type}"
            );
        }
        for mask in ["", "--help", "?a ?a", "a".repeat(65).as_str()] {
            assert!(
                tool.build_command(
                    &json!({"hash_file": "hashes/a.hash", "hash_type": 0, "attack_mode": 3, "mask": mask})
                )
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
                tool.build_command(&json!({
                    "hash_file": "hashes/a.hash",
                    "hash_type": 0,
                    "wordlist": "wordlists/rockyou.txt",
                    "show": bad
                }))
                .is_err(),
                "show should be rejected: {bad}"
            );
        }
        for bad in [json!(0), json!(3601), json!("60"), json!(true)] {
            assert!(
                tool.build_command(&json!({
                    "hash_file": "hashes/a.hash",
                    "hash_type": 0,
                    "wordlist": "wordlists/rockyou.txt",
                    "runtime": bad
                }))
                .is_err(),
                "runtime should be rejected: {bad}"
            );
        }
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "wordlist": "wordlists/rockyou.txt",
                "runtime": 1
            }))
            .is_ok());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "wordlist": "wordlists/rockyou.txt",
                "runtime": 0
            }))
            .is_err());
        assert!(tool
            .build_command(&json!({
                "hash_file": "hashes/a.hash",
                "hash_type": 0,
                "wordlist": "wordlists/rockyou.txt",
                "runtime": 3601
            }))
            .is_err());
    }
    #[test]
    fn schema_has_no_required_properties() {
        let schema = HashcatTool.input_schema();
        assert!(schema.get("required").is_none());
        assert_eq!(schema["additionalProperties"], json!(false));
    }
}
