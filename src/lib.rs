mod amass;
mod apktool;
mod commix;
mod exploitdb_papers;
mod findomain;
mod gdb;
mod gophish;
mod gospider;
mod metagoofil;
mod msf_pattern;
mod msfconsole;
mod msfvenom;
mod mxcheck;
mod nmap;
mod nuclei;
mod rebind;
mod setoolkit;
mod smtp_user_enum;
mod spiderfoot;
mod sqlmap;
mod sqlninja;
mod sqlsus;
mod swaks;
mod tcpdump;
mod wpscan;

use kali_mcp_core::ToolRegistry;
use std::sync::Arc;

/// Add the built-in adapters to a registry. External crates can register tools the same way.
pub fn register_all(registry: &ToolRegistry) {
    registry.register(Arc::new(nmap::NmapTool));
    registry.register(Arc::new(sqlmap::SqlmapTool));
    registry.register(Arc::new(sqlninja::SqlninjaTool));
    registry.register(Arc::new(sqlsus::SqlsusTool));
    registry.register(Arc::new(nuclei::NucleiTool));
    registry.register(Arc::new(amass::AmassTool));
    registry.register(Arc::new(apktool::ApktoolTool));
    registry.register(Arc::new(commix::CommixTool));
    registry.register(Arc::new(exploitdb_papers::ExploitdbPapersTool));
    registry.register(Arc::new(findomain::FindomainTool));
    registry.register(Arc::new(gdb::GdbTool));
    registry.register(Arc::new(gophish::GophishTool));
    registry.register(Arc::new(gospider::GospiderTool));
    registry.register(Arc::new(metagoofil::MetagoofilTool));
    registry.register(Arc::new(msf_pattern::MsfPatternTool));
    registry.register(Arc::new(msfconsole::MsfconsoleTool));
    registry.register(Arc::new(msfvenom::MsfvenomTool));
    registry.register(Arc::new(mxcheck::MxcheckTool));
    registry.register(Arc::new(rebind::RebindTool));
    registry.register(Arc::new(spiderfoot::SpiderfootTool));
    registry.register(Arc::new(setoolkit::SetoolkitTool));
    registry.register(Arc::new(smtp_user_enum::SmtpUserEnumTool));
    registry.register(Arc::new(swaks::SwaksTool));
    registry.register(Arc::new(tcpdump::TcpdumpTool));
    registry.register(Arc::new(wpscan::WpscanTool));
}
