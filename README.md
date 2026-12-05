# kali-mcp-tools

`kali-mcp-tools` is an optional collection of example adapters for the tool-agnostic `kali-mcp-core` interfaces.

Adapters may represent command-line programs, in-process functionality, or integrations with other services. Implement `kali_mcp_core::Tool` for any adapter; implement `ExternalCommandTool` when it should build and run a direct executable plus argument vector. Add any implementation to `ToolRegistry` with `registry.register(Arc::new(MyAdapter))`.

This crate supplies the built-ins through `register_all`. The `kali-mcp` executable calls that function at startup. Custom adapters can be registered by applications that use the core API; the current `kali-mcp` executable does not load plugins or discover adapters dynamically.

## Included adapters

These are the adapters shipped by this crate, not a limit on adapters a registry can contain.

| Tool name | Required input | Optional input | Behavior |
| --- | --- | --- | --- |
| `nmap_scan` | `target` (host name or IP) | `ports`, `scan_type` (`connect` or `service`) | Uses `-Pn` and `-T3`; defaults to service detection. `ports` accepts comma-separated numbers and ranges, such as `22,80-81`. |
| `sqlmap_check` | `url` (HTTP or HTTPS URL) or `request_file` (saved raw HTTP request `.txt` file; exactly one) | `data` (POST body for `--data`, requires `url`), `parameter` (testable parameter(s) for `-p`, e.g. `id`), `cookie` (HTTP Cookie header for `--cookie`), `flush_session` (boolean, adds `--flush-session`) | Runs `sqlmap --batch --smart --risk=1 --level=1 [--flush-session] (--url URL \| -r FILE) [--data DATA] [-p PARAM] [--cookie COOKIE]`. Enumeration, dump, OS-access, proxy, and Tor flags are omitted. |
| `nuclei_scan` | `target` (host or HTTP(S) URL) | `rate_limit` (integer from `1` to `20`, default `5`) | Uses Nuclei's default templates and disables color output. |
| `wpscan_scan` | `url` (HTTP or HTTPS URL) | `enumerate` (comma-separated list, e.g. `vp,vt`), `detection_mode` (`mixed`, `passive`, or `aggressive`, default `mixed`), `throttle` (integer from `0` to `5000`, default `0`), `request_timeout` (integer from `5` to `120`, default `60`), `max_response_size` (integer from `1` to `128`, default `16`) | Runs `wpscan --url URL --format cli-no-color --no-banner --no-update --detection-mode MODE --request-timeout SECS --max-response-size MIB [--throttle MS] [--enumerate LIST]`. Password attacks, auth tokens, proxies, and output files are omitted. |
| `metagoofil_scan` | `domain` (host name), `file_types` (comma-separated types) | `search_max` (integer from `1` to `200`, default `100`), `download` (boolean, default `false`), `download_limit` (integer from `1` to `100`, default `25`) | Searches Google for public documents of the domain. `file_types` accepts only `pdf`, `doc`, `xls`, `ppt`, `odp`, `ods`, `docx`, `xlsx`, and `pptx`; `ALL` is rejected. Without `download`, only result URLs are listed. With `download`, up to `download_limit` files per type are written to the server process's working directory. |
| `spiderfoot_scan` | `target` (IP, domain, hostname, subnet, ASN, or email) | `use_case` (`all`, `footprint`, `investigate`, or `passive`, default `passive`), `output_format` (`tab`, `csv`, or `json`, default `json`) | Runs `spiderfoot -s TARGET -u USE_CASE -o FORMAT` for bounded OSINT collection. |
| `tcpdump_capture` | `interface` or `read_file` (exactly one; interface e.g. `eth0`, file `.pcap`/`.pcapng`/`.cap`/`.erf`) | `count` (integer from `1` to `1000`, default `20`), `filter` (BPF expression, max 512 chars) | Runs `tcpdump -n (-i IFACE \| -r FILE) -c COUNT [FILTER]` for bounded live capture or offline inspection. |
| `mxcheck_scan` | `service` (mail domain, e.g. `example.com`) | `blacklist`, `smuggle`, `disable_port_scan` (booleans, default `false`), `dkim_selector` (DKIM selector, max 63 chars) | Runs `mxcheck -n -s SERVICE [-b] [-p] [-g] [-S SELECTOR]` for DNS/TLS/blacklist/open-relay checks. |
| `smtp_user_enum` | `target` (SMTP host), `username` (single login name) | `mode` (`EXPN`, `VRFY`, or `RCPT`, default `VRFY`), `port` (TCP port, default `25`), `domain` (appended to guess email addresses) | Runs `smtp-user-enum -M MODE -u USER -t TARGET [-p PORT] [-D DOMAIN]` for single-user SMTP enumeration. |
| `swaks_verify` | `server` (SMTP host), `to` (recipient email) | `from` (envelope sender email), `port` (TCP port, default `25`) | Runs `swaks --server SERVER --to TO [--from FROM] [--port PORT] --quit-after RCPT` to verify a recipient without sending mail. |
| `amass_scan` | `domain` (host name) | `timeout` (integer from `1` to `60`, default `10`) | Runs passive enumeration as `amass enum -passive -d DOMAIN -timeout TIMEOUT`. |
| `findomain_scan` | `target` (host name, e.g. `example.com`) | `resolved_only`, `show_ip`, `http_status`, `quiet` (booleans, default `false`), `timeout` (integer from `10` to `600`, default `120`) | Runs passive enumeration as `findomain -t TARGET [-r] [-i] [--http-status] [-q] --source-budget TIMEOUT`. File output, wordlists, custom resolvers, monitoring/database, and chained tools are omitted. |
| `gospider_crawl` | `site` (HTTP or HTTPS URL) | `depth` (integer from `1` to `5`, default `1`), `concurrent` (integer from `1` to `10`, default `5`), `timeout` (integer from `5` to `60`, default `10`), `delay` (integer from `0` to `5`, default `0`), `other_source`, `include_subs`, `sitemap` (booleans, default `false`) | Runs a bounded crawl as `gospider -s SITE -d DEPTH -c CONCURRENT -m TIMEOUT -k DELAY [-a] [--subs] [--sitemap] -q`. Site lists, output folders, proxies, custom headers/cookies, and regex filters are omitted. |
| `gdb_debug` | `program` (path to local executable) | `program_args` (inferior arguments, max 32), `core_file` (core dump path), `commands` (GDB commands via `-ex`, max 20) | Runs `gdb --batch --quiet --nx --nh [-ex CMD]... --args PROGRAM [ARGS...]`, or `--core=CORE -- PROGRAM` for core analysis. |
| `apktool_decode` | `apk_file` (path to `.apk` file) | `output_dir` (decoded output directory), `no_res`, `no_src`, `force` (booleans) | Decodes an APK as `apktool d [-f] [-o DIR] [-r] [-s] APK`. |
| `exploitdb_papers` | — | — | Lists the local Exploit-DB papers archive as `exploitdb-papers` (top-level `docs` and `papers` directories under `/usr/share/exploitdb-papers`). |
| `msfvenom_generate` | `payload` (e.g. `windows/meterpreter/reverse_tcp`) | `format` (allowlisted output format, default `raw`), `arch`, `platform`, `encoder` (e.g. `x86/shikata_ga_nai`), `bad_chars` (hex escapes like `\x00\xff`), `nopsled` (integer `0`-`1024`, default `0`), `space` (integer `1`-`8192`), `iterations` (integer `1`-`10`, default `1`), `options` (object of `KEY: value` payload options such as `LHOST`/`LPORT`, max 32) | Runs `msfvenom -p PAYLOAD [-a ARCH] [--platform PLATFORM] [-e ENCODER] [-b BADCHARS] [-n NOP] [-s SPACE] [-i ITER] [-f FORMAT] [KEY=VAL...]` with stdout output. Template/executable input and output files are omitted. |
| `msfconsole_run` | `resource` (`.rc` file) or `commands` (up to 20 console commands; at least one required) | — | Runs `msfconsole -q -n [-r RESOURCE] -x "CMD;...;exit"` for non-interactive batch execution. Database support is always disabled. |
| `msf_pattern` | `mode` (`create` or `offset`) | `length` (integer `1`-`100000`, required for `create`), `query` (alphanumeric crash string, required for `offset`), `sets` (custom pattern sets like `ABC,def,123`) | Runs `msf-pattern_create -l LENGTH [-s SETS]` or `msf-pattern_offset -q QUERY [-l LENGTH] [-s SETS]` for exploit-development offset calculation. |
| `setoolkit_run` | `answer_file` (seautomate answer file, `.txt`, one menu answer per line) | — | Runs `/usr/share/set/seautomate ANSWER_FILE` (Kali package path; `seautomate` is not on `PATH`, `se-toolkit` is deprecated). Requires root; accept the ToS once via an interactive `setoolkit` launch first. End the file with `99` for a clean exit (SET's exit path stops port 80/443 listeners). Use only for assessments with explicit written permission and consenting participants. |
| `gophish_start` | — | — | Starts the Gophish service as `gophish-start` (admin UI on `https://127.0.0.1:3333`). The bare `gophish` binary is a deprecated stub for this command; stopping the service (`gophish-stop`) is left to the operator. Use only for authorized awareness exercises with consenting participants. |
| `rebind_run` | `interface` (e.g. `eth0`), `domain` (registered FQDN, e.g. `kali.local`) | `targets` (comma-separated IPv4, default client IP), `target_port` (integer `1`-`65535`, default `80`), `callback_port` (integer `1`-`65535`, default `81`), `interval_ms` (integer `100`-`60000`, default `2000`), `path` (initial URL path, default `/`), `cookie` (cookie value for the client) | Runs `dns-rebind -i IFACE -d DOMAIN [-r PATH] [-t IPS] [-n MS] [-p PORT] [-c PORT] [-C COOKIE]`; starts DNS/web/callback/proxy listeners and runs until the execution timeout stops it. Requires privileged ports. Header files and server credentials are omitted. |
| `sqlninja_check` | `mode` (`t` test or `f` fingerprint), `config_file` (`.conf` file) | `verbose` (boolean), `debug` (`1`, `2`, `3`, `all`) | Runs `sqlninja -m MODE -f FILE [-v] [-d LEVEL]`; only test and fingerprint modes. Bruteforce, escalation, shells, upload, sa password, and the Metasploit wrapper are omitted. |
| `sqlsus_check` | `config_file` (`.conf`/`.cfg` file) or `genconf_file` (output `.conf`/`.cfg` path; exactly one) | `commands` (semicolon-separated read-only enumeration, default `start`) | Runs `sqlsus CONFIG --execute COMMANDS` or `sqlsus --genconf FILE`. `commands` allows only `start`, `get` (`databases`, `privs`, `tables`, `columns [table]`, `count [table]`, `db`), `show` (`target`, `privs`, `databases`, `all`, `tables`, `db [name]`, `columns <table>`), `use <db>`, `find <pattern>`, `describe <table>`, and `autoconf` (`max_sendable`, `select_columns`). `select`, `clone`, `brute`, `download`, `upload`, `backdoor`, `eval`, `!`, `set`, and `replay` are omitted. |
| `commix_check` | `url` (HTTP or HTTPS URL) or `request_file` (saved raw HTTP request `.txt` file; exactly one) | `data` (POST body for `--data`, requires `url`), `parameter` (testable parameter(s) for `-p`, e.g. `ip`), `cookie` (HTTP Cookie header for `--cookie`), `flush_session` (boolean, adds `--flush-session`) | Runs `commix --batch --smart --level=1 --disable-coloring [--flush-session] (--url URL \| -r FILE) [--data DATA] [-p PARAM] [--cookie COOKIE]`. Enumeration, file access, OS-command, tamper, proxy, and Tor flags are omitted. |
| `jboss_linux_run` | `target` (JBoss AS host), `port` (TCP port) | — | Runs `jboss-linux TARGET PORT`; deploys a JSP webshell via the JMX console, runs remote `id`/`uname`, and prompts for bind/reverse shell upload. Use only against systems you own or have explicit permission to assess. |
| `jboss_win_run` | `target` (JBoss AS host), `port` (TCP port) | — | Runs `jboss-win TARGET PORT`; deploys a JSP webshell via the JMX console and prompts for bind/reverse/VNC shell upload. Use only against systems you own or have explicit permission to assess. |
| `hashcat_crack` | `hash_file` (hash file) or `benchmark` (boolean; exactly one) | `hash_type` (`-m` number, required with `hash_file`), `attack_mode` (`0` dictionary or `3` mask, default `0`), `wordlist`, `mask`, `rules_file` (`.rule`, mode `0` only), `username` (boolean), `show` (boolean), `runtime` (abort after `1`-`3600` secs) | Runs `hashcat -m N -a MODE [--username] [--runtime=N] [--show] HASHFILE [WORDLIST\|MASK] [-r RULES]` or `hashcat -b [-m N]`. Only dictionary and mask attacks; combinator/hybrid/PCFG, outfile/session/restore tuning, and `--force` are omitted. Use only on hashes you own or are authorized to test. |
| `john_crack` | `hash_file` (hash file) or `benchmark` (boolean; exactly one) | `format` (`--format=NAME`), `wordlist`, `rules` (boolean, requires `wordlist`), `mask` (mutually exclusive with `wordlist`), `show` (boolean), `max_run_time` (`1`-`3600` secs) | Runs `john [--format=F] [--wordlist=FILE [--rules] \| --mask=M] [--max-run-time=N] HASHFILE`, `john [--format=F] --show HASHFILE`, or `john --test [--format=F]`. Incremental/single/external/PRINCE modes and session/distributed flags are omitted. Use only on hashes you own or are authorized to test. |
| `hydra_crack` | `target` (host), `service` (login module) | `username` or `usernames_file` (exactly one), `password` or `passwords_file` (exactly one), or `combo_file` (alone); `port`, `tasks` (`1`-`32`), `wait_secs` (`0`-`60`), `exit_on_found` (boolean), `service_opt` (form spec for web modules) | Runs `hydra [-l/-L] [-p/-P] \| [-C] [-t T] [-W S] [-f] SERVICE://TARGET[:PORT][/OPT]`. Proxy, sshkey, and smtp-enum modules, multi-target, session restore, and output files are omitted. May lock accounts; use only with explicit permission. |
| `medusa_crack` | `target` (host), `module` (login module) | `username` or `usernames_file` (exactly one), `password` or `passwords_file` (exactly one), or `combo_file` (alone); `port`, `tasks` (`1`-`32`), `ssl` (boolean), `exit_on_found` (boolean), `module_param` | Runs `medusa -h TARGET -M MODULE [-u/-U] [-p/-P] \| [-C] [-n PORT] [-t T] [-s] [-f] [-m PARAM]`. Wrapper and smtp-vrfy modules, multi-target, log files, and resume maps are omitted. May lock accounts; use only with explicit permission. |
| `ncrack_crack` | `target` (host), `service` (service name) | `usernames` (comma-separated) or `usernames_file` (exactly one), `passwords` (comma-separated) or `passwords_file` (exactly one); `port`, `timing` (`0`-`5`), `exit_on_found` (boolean) | Runs `ncrack [--user/-U] [--pass/-P] [-T N] [-f] SERVICE://TARGET[:PORT]`. Bulk input, per-service options, proxies, output/session files, and pairwise modes are omitted. May lock accounts; use only with explicit permission. |

Each adapter publishes a JSON input schema. The `kali-mcp` server enforces the schema, including rejecting unknown properties. Adapters also validate basic input shape and command syntax before building a command. These checks do not grant authorization: only run security tools against systems you own or have explicit permission to assess.

## Register built-ins

Add the crates to your Rust application:

```toml
[dependencies]
kali-mcp-core = "0.1"
kali-mcp-tools = "0.1"
```

Register the included examples and inspect their schemas:

```rust,no_run
use kali_mcp_core::ToolRegistry;

let registry = ToolRegistry::new();
kali_mcp_tools::register_all(&registry);

for schema in registry.schemas() {
    println!("{}: {}", schema.name, schema.description);
}
```

`register_all` is a convenience for this crate's built-ins. You can instead register only your own adapters, or add custom adapters to the same registry. A host resolves tools by name and executes them with `ToolContext`, which provides settings, command execution, and history storage. See [`kali-mcp-core`](https://github.com/hebertcisco/kali-mcp-core) for the generic contracts and [`kali-mcp`](https://github.com/hebertcisco/kali-mcp) for the stdio MCP host.

## Create and register an adapter

For an in-process adapter, implement `Tool`. For a wrapper around a command-line program, implement `ExternalCommandTool` and return a `CommandSpec` from `build_command`:

```toml
[dependencies]
kali-mcp-core = "0.1"
async-trait = "0.1"
serde_json = "1"
```

```rust,no_run
use std::sync::Arc;
use async_trait::async_trait;
use kali_mcp_core::{
    CommandSpec, ExternalCommandTool, Tool, ToolContext, ToolError, ToolOutput, ToolRegistry,
};
use serde_json::{json, Value};

struct ExampleAdapter;

#[async_trait]
impl Tool for ExampleAdapter {
    fn name(&self) -> &'static str { "example_adapter" }
    fn description(&self) -> &'static str { "Example adapter; replace with a real capability." }
    fn input_schema(&self) -> Value {
        json!({"type":"object","properties":{},"additionalProperties":false})
    }
    async fn execute(&self, args: Value, context: &ToolContext) -> Result<ToolOutput, ToolError> {
        self.run_external(args, context).await
    }
}

#[async_trait]
impl ExternalCommandTool for ExampleAdapter {
    fn build_command(&self, _args: &Value) -> Result<CommandSpec, ToolError> {
        Ok(CommandSpec {
            program: "example-program".into(),
            args: vec!["--version".into()],
            env: vec![],
        })
    }
}

let registry = ToolRegistry::new();
registry.register(Arc::new(ExampleAdapter));
```

Replace the example executable and arguments with the adapter's fixed command contract. Validate every user-controlled value, pass it as a separate argument, and never interpolate it into a shell command string. Give each adapter a stable, unique name: registering the same name replaces the previous entry.

For a command wrapper, test the input schema, accepted and rejected arguments, and exact generated `program` and `args`. For an in-process adapter, test its behavior and error cases. Keep transport concerns in the host; adapters implement the core tool contract.

## Build and test

The `kali-mcp-core` dependency must be available on crates.io for a standalone checkout. When developing from this three-repository checkout before core is published, use a local Cargo patch:

```sh
cargo test --config 'patch.crates-io.kali-mcp-core.path="../kali-mcp-core"'
cargo clippy --config 'patch.crates-io.kali-mcp-core.path="../kali-mcp-core"' --all-targets --all-features -- -D warnings
cargo package --list --allow-dirty --config 'patch.crates-io.kali-mcp-core.path="../kali-mcp-core"'
```

Run `cargo fmt --check` and `cargo doc --open` as well. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution and release guidance.

## License and security

This project is licensed under the MIT License; see [LICENSE](LICENSE). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
# Per-request HTTP headers

`nuclei_scan`, `gospider_crawl`, `wpscan_scan`, `sqlmap_check`, and
`commix_check` accept optional `user_agent` and `headers` fields. For example:

```json
{
  "target": "https://app.example.test/",
  "user_agent": "Example-Research-Identifier",
  "headers": {
    "X-Bug-Bounty": "researcher-name",
    "Origin": "https://app.example.test"
  }
}
```

Use the tool's normal target field (`target`, `site`, or `url`). Headers are
validated before invoking the scanner: names must use HTTP token characters;
values cannot contain CR, LF, or NUL; combined header data is limited to 8 KiB.
`Host`, hop-by-hop/framing headers, `Proxy-*`, and `Content-Type` are rejected.
`Authorization` and `Cookie` require `allow_sensitive_headers: true`. Their
values are redacted from dry-run commands, persisted arguments, and captured
tool output. `User-Agent` is a regular header value and is visible in dry-run.

For `sqlmap_check` and `commix_check`, request-file headers remain the base
request; explicit `user_agent` and `headers` are also supplied as command-line
overrides. Keep authorization and scope checks in place when using these
fields; they do not change target validation.
