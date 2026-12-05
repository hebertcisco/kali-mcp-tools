use kali_mcp_core::ToolError;
use serde_json::{json, Value};

pub fn schema_properties() -> Value {
    json!({
        "user_agent": {"type":"string", "description":"Per-request User-Agent (max 1024 bytes)"},
        "headers": {"type":"object", "description":"Additional HTTP headers; values are never persisted", "additionalProperties":{"type":"string"}},
        "allow_sensitive_headers": {"type":"boolean", "description":"Explicitly allow Authorization and Cookie headers (values are redacted)"}
    })
}

pub fn validated(args: &Value) -> Result<(Option<String>, Vec<(String, String)>), ToolError> {
    let allow_sensitive = match args.get("allow_sensitive_headers") {
        None => false,
        Some(Value::Bool(v)) => *v,
        _ => {
            return Err(ToolError::Validation(
                "allow_sensitive_headers must be a boolean".into(),
            ))
        }
    };
    let ua = args
        .get("user_agent")
        .map(|v| {
            v.as_str()
                .ok_or_else(|| ToolError::Validation("user_agent must be a string".into()))
        })
        .transpose()?;
    if ua.is_some_and(|v| v.is_empty() || v.len() > 1024 || has_forbidden_value(v)) {
        return Err(ToolError::Validation(
            "user_agent must be 1-1024 bytes without CR, LF, or NUL".into(),
        ));
    }
    let mut headers = Vec::new();
    let mut total = ua.map_or(0, str::len);
    if let Some(value) = args.get("headers") {
        let map = value.as_object().ok_or_else(|| {
            ToolError::Validation("headers must be an object of string values".into())
        })?;
        for (name, value) in map {
            let value = value.as_str().ok_or_else(|| {
                ToolError::Validation(format!("header {name:?} must have a string value"))
            })?;
            if name.is_empty() || !name.bytes().all(is_token) {
                return Err(ToolError::Validation(format!(
                    "invalid HTTP header name: {name:?}"
                )));
            }
            if name.eq_ignore_ascii_case("host") {
                return Err(ToolError::Validation(
                    "Host header override is not allowed; target validation remains authoritative"
                        .into(),
                ));
            }
            if name.eq_ignore_ascii_case("content-type") {
                return Err(ToolError::Validation(
                    "Content-Type is unsupported for these tools".into(),
                ));
            }
            if name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("te")
                || name.eq_ignore_ascii_case("trailer")
                || name.eq_ignore_ascii_case("upgrade")
                || name.to_ascii_lowercase().starts_with("proxy-")
            {
                return Err(ToolError::Validation(format!(
                    "HTTP header {name} is not allowed"
                )));
            }
            if (name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie"))
                && !allow_sensitive
            {
                return Err(ToolError::Validation(format!(
                    "{name} is sensitive; set allow_sensitive_headers=true to opt in"
                )));
            }
            if has_forbidden_value(value) {
                return Err(ToolError::Validation(format!(
                    "header {name} value must not contain CR, LF, or NUL"
                )));
            }
            total += name.len() + value.len() + 4;
            if total > 8192 {
                return Err(ToolError::Validation(
                    "combined HTTP headers exceed 8192 bytes".into(),
                ));
            }
            headers.push((name.clone(), value.to_string()));
        }
    }
    Ok((ua.map(str::to_owned), headers))
}

fn has_forbidden_value(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

pub fn append_nuclei(args: &Value, argv: &mut Vec<String>) -> Result<(), ToolError> {
    let (ua, headers) = validated(args)?;
    if let Some(ua) = ua {
        argv.extend(["-H".into(), format!("User-Agent: {ua}")]);
    }
    for (name, value) in headers {
        argv.extend(["-H".into(), format!("{name}: {value}")]);
    }
    Ok(())
}
pub fn append_gospider(args: &Value, argv: &mut Vec<String>) -> Result<(), ToolError> {
    let (ua, headers) = validated(args)?;
    if let Some(ua) = ua {
        argv.extend(["-H".into(), format!("User-Agent: {ua}")]);
    }
    for (name, value) in headers {
        argv.extend(["-H".into(), format!("{name}: {value}")]);
    }
    Ok(())
}
pub fn append_wpscan(args: &Value, argv: &mut Vec<String>) -> Result<(), ToolError> {
    let (ua, headers) = validated(args)?;
    if let Some(ua) = ua {
        argv.extend(["--user-agent".into(), ua]);
    }
    for (name, value) in headers {
        argv.extend(["--headers".into(), format!("{name}: {value}")]);
    }
    Ok(())
}
pub fn append_sqlmap(args: &Value, argv: &mut Vec<String>) -> Result<(), ToolError> {
    let (ua, headers) = validated(args)?;
    if let Some(ua) = ua {
        argv.extend(["--user-agent".into(), ua]);
    }
    if !headers.is_empty() {
        argv.extend([
            "--headers".into(),
            headers
                .into_iter()
                .map(|(n, v)| format!("{n}: {v}"))
                .collect::<Vec<_>>()
                .join("\n"),
        ]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_headers_and_rejects_smuggling_controls() {
        assert!(validated(&json!({"headers":{"X-Example":"ok"}})).is_ok());
        for args in [
            json!({"headers":{"":"x"}}),
            json!({"headers":{"Bad Name":"x"}}),
            json!({"headers":{"X-Test":"value\r\nInjected: yes"}}),
            json!({"headers":{"Host":"other.example"}}),
            json!({"headers":{"Connection":"close"}}),
            json!({"headers":{"X-Large":"x".repeat(8200)}}),
            json!({"headers":{"Authorization":"secret"}}),
        ] {
            assert!(validated(&args).is_err(), "accepted {args}");
        }
    }

    #[test]
    fn sensitive_headers_need_opt_in_and_pass_validation_when_enabled() {
        let args = json!({"headers":{"Authorization":"secret","Cookie":"session=abc"},"allow_sensitive_headers":true});
        assert!(validated(&args).is_ok());
    }
}
