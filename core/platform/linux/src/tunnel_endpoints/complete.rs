use std::collections::BTreeSet;
use std::io::Read;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::path::Path;
use std::time::{Duration, Instant};

use nrr_platform_api::PlatformError;

use super::{parse_endpoint, show_tool, HelperRunner, SHOW_TIMEOUT};

const MAX_LINKS: usize = 4096;
const MAX_UEVENT_BYTES: usize = 16 * 1024;
const MAX_HELPER_BYTES: usize = 256 * 1024;
const MAX_ENDPOINTS: usize = 4096;
const BUDGET: Duration = Duration::from_secs(5);

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct TunnelLink {
    name: String,
    index: NonZeroU32,
    tool: &'static str,
}

pub(super) fn run_helper(tool: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let output = crate::command::output_with_limit(tool, args, timeout, MAX_HELPER_BYTES).ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

pub(super) fn read(root: &Path, run: HelperRunner) -> Result<Vec<IpAddr>, PlatformError> {
    let deadline = Instant::now() + BUDGET;
    let links = inventory(root)?;
    let mut endpoints = BTreeSet::new();
    for link in &links {
        let timeout = time_left(deadline)?.min(SHOW_TIMEOUT);
        let args = ["show", link.name.as_str(), "endpoints"];
        let text = run(link.tool, &args, timeout)
            .filter(|text| text.len() <= MAX_HELPER_BYTES)
            .ok_or_else(|| incomplete("kernel tunnel peer read failed or exceeded its limit"))?;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let mut fields = line.split_ascii_whitespace();
            let endpoint = match (fields.next(), fields.next(), fields.next()) {
                (Some(_), Some(endpoint), None) => endpoint,
                _ => return Err(incomplete("kernel tunnel returned a malformed peer record")),
            };
            if endpoint == "(none)" {
                continue;
            }
            endpoints.insert(
                parse_endpoint(endpoint)
                    .ok_or_else(|| incomplete("kernel tunnel returned an unsupported endpoint"))?,
            );
            if endpoints.len() > MAX_ENDPOINTS {
                return Err(incomplete(
                    "kernel tunnel endpoint inventory exceeded its limit",
                ));
            }
        }
    }
    if inventory(root)? != links {
        return Err(incomplete(
            "kernel tunnel interface inventory changed during the read",
        ));
    }
    time_left(deadline)?;
    Ok(endpoints.into_iter().collect())
}

fn time_left(deadline: Instant) -> Result<Duration, PlatformError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| incomplete("kernel tunnel endpoint read exceeded its deadline"))
}

fn inventory(root: &Path) -> Result<Vec<TunnelLink>, PlatformError> {
    let entries = std::fs::read_dir(root)
        .map_err(|_| incomplete("network interface inventory unavailable"))?;
    let mut links = Vec::new();
    for (count, entry) in entries.enumerate() {
        if count >= MAX_LINKS {
            return Err(incomplete("network interface inventory exceeded its limit"));
        }
        let entry =
            entry.map_err(|_| incomplete("network interface inventory could not be read"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| incomplete("network interface name is not UTF-8"))?;
        let mut event = String::new();
        std::fs::File::open(entry.path().join("uevent"))
            .and_then(|file| {
                file.take(MAX_UEVENT_BYTES as u64 + 1)
                    .read_to_string(&mut event)
            })
            .map_err(|_| incomplete("network interface identity could not be read"))?;
        if event.len() > MAX_UEVENT_BYTES {
            return Err(incomplete("network interface identity exceeded its limit"));
        }
        if let Some(link) = read_link(name, &event)? {
            links.push(link);
        }
    }
    links.sort_unstable();
    Ok(links)
}

fn read_link(name: String, event: &str) -> Result<Option<TunnelLink>, PlatformError> {
    let field = |key: &str| {
        let mut values = event.lines().filter_map(|line| line.strip_prefix(key));
        let value = values.next();
        if values.next().is_some() {
            return Err(incomplete(
                "network interface identity contains a duplicate field",
            ));
        }
        Ok(value)
    };
    if field("INTERFACE=")? != Some(name.as_str()) {
        return Err(incomplete(
            "network interface identity differs from its inventory entry",
        ));
    }
    let index = field("IFINDEX=")?
        .and_then(|index| index.parse::<NonZeroU32>().ok())
        .ok_or_else(|| incomplete("network interface index is unavailable"))?;
    let Some(tool) = field("DEVTYPE=")?.and_then(show_tool) else {
        return Ok(None);
    };
    Ok(Some(TunnelLink { name, index, tool }))
}

fn incomplete(detail: &str) -> PlatformError {
    PlatformError::Transient {
        operation: "read complete kernel tunnel endpoints",
        detail: detail.to_owned(),
    }
}
