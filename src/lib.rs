mod amass;
mod apktool;
mod burpsuite;
mod exploitdb_papers;
mod findomain;
mod gdb;
mod ghidra;
mod gospider;
mod maltego;
mod metagoofil;
mod msf_pattern;
mod msfconsole;
mod msfvenom;
mod mxcheck;
mod nmap;
mod nuclei;
mod setoolkit;
mod smtp_user_enum;
mod spiderfoot;
mod sqlmap;
mod swaks;
mod tcpdump;
mod wireshark;
mod wpscan;
mod zenmap;

use kali_mcp_core::ToolRegistry;
use std::sync::Arc;

/// Add the built-in adapters to a registry. External crates can register tools the same way.
pub fn register_all(registry: &ToolRegistry) {
    registry.register(Arc::new(nmap::NmapTool));
    registry.register(Arc::new(sqlmap::SqlmapTool));
    registry.register(Arc::new(nuclei::NucleiTool));
    registry.register(Arc::new(amass::AmassTool));
    registry.register(Arc::new(apktool::ApktoolTool));
    registry.register(Arc::new(burpsuite::BurpsuiteTool));
    registry.register(Arc::new(exploitdb_papers::ExploitdbPapersTool));
    registry.register(Arc::new(findomain::FindomainTool));
    registry.register(Arc::new(gdb::GdbTool));
    registry.register(Arc::new(ghidra::GhidraTool));
    registry.register(Arc::new(gospider::GospiderTool));
    registry.register(Arc::new(maltego::MaltegoTool));
    registry.register(Arc::new(metagoofil::MetagoofilTool));
    registry.register(Arc::new(msf_pattern::MsfPatternTool));
    registry.register(Arc::new(msfconsole::MsfconsoleTool));
    registry.register(Arc::new(msfvenom::MsfvenomTool));
    registry.register(Arc::new(mxcheck::MxcheckTool));
    registry.register(Arc::new(spiderfoot::SpiderfootTool));
    registry.register(Arc::new(setoolkit::SetoolkitTool));
    registry.register(Arc::new(smtp_user_enum::SmtpUserEnumTool));
    registry.register(Arc::new(swaks::SwaksTool));
    registry.register(Arc::new(tcpdump::TcpdumpTool));
    registry.register(Arc::new(wireshark::WiresharkTool));
    registry.register(Arc::new(wpscan::WpscanTool));
    registry.register(Arc::new(zenmap::ZenmapTool));
}
