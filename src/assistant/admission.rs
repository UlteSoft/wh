//! Local hardware facts can narrow a plan. They never authorize an import or driver.
use crate::{
    schema::{hash, read},
    target::{Target, Tool},
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::Deserialize;
use serde_json::Value;
use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Args)]
pub struct Options {
    /// Install the pinned assistant and inspect the target before native verification.
    #[arg(long)]
    pub assist: bool,
    /// Protected local profiles (default /etc/wros-assist/profiles.json when present).
    #[arg(long, requires = "assist")]
    assist_config: Option<PathBuf>,
    /// Require one matching registered Hub profile.
    #[arg(long, requires = "assist")]
    assist_profile: Option<String>,
    /// Require exactly this operator-pinned robot_state release.
    #[arg(long, requires = "assist")]
    assist_native: Option<String>,
    /// Also require ros2_control inventory from the pinned ROS CLI.
    #[arg(long, requires = "assist")]
    assist_controllers: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Capacity {
    cpu_micros: u64,
    memory_bytes: u64,
    pids: u64,
    physical_cores: Option<u64>,
    allowed: String,
}
impl Capacity {
    // The assistant sees the invoking process. The delegated workload subtree may
    // have tighter limits, including those inherited from a different parent.
    fn restrict(&mut self, parent: &Path) -> Result<()> {
        for dir in parent
            .ancestors()
            .take_while(|d| *d != Path::new("/sys/fs/cgroup"))
        {
            for (name, ceiling) in [
                ("memory.max", &mut self.memory_bytes),
                ("pids.max", &mut self.pids),
            ] {
                if dir.join(name).try_exists()? {
                    let value = std::fs::read_to_string(dir.join(name))?;
                    if value.trim() != "max" {
                        *ceiling = (*ceiling).min(value.trim().parse()?);
                    }
                }
            }
            if dir.join("cpu.max").try_exists()? {
                let value = std::fs::read_to_string(dir.join("cpu.max"))?;
                let (amount, period) = value.trim().split_once(' ').context("invalid cpu.max")?;
                if amount != "max" {
                    let quota = amount
                        .parse::<u64>()?
                        .checked_mul(100_000)
                        .and_then(|n| n.checked_div(period.parse().ok()?))
                        .context("invalid CPU quota")?;
                    self.cpu_micros = self.cpu_micros.min(quota);
                }
            }
        }
        if parent.join("cpuset.cpus.effective").try_exists()? {
            let ranges = std::fs::read_to_string(parent.join("cpuset.cpus.effective"))?;
            let mut allowed = Vec::new();
            for block in ranges.trim().split(',') {
                let (first, last) = block.split_once('-').unwrap_or((block, block));
                allowed.push(first.parse::<u32>()?..=last.parse::<u32>()?);
            }
            let mut cores = 0u64;
            for block in self.allowed.split(',') {
                let (first, last) = block.split_once('-').unwrap_or((block, block));
                let first = first.parse::<u32>()?;
                let last = last.parse::<u32>()?;
                ensure!(
                    last < 1_048_576 && first <= last,
                    "invalid assistant CPU set"
                );
                cores += (first..=last)
                    .filter(|cpu| allowed.iter().any(|range| range.contains(cpu)))
                    .count() as u64;
            }
            self.cpu_micros = self.cpu_micros.min(cores * 100_000);
        }
        Ok(())
    }

    fn quota(&self) -> Result<u64> {
        // Same reserve as the assistant. Keep the existing Hub VM memory and pids ceilings.
        ensure!(
            self.memory_bytes >= 640 * 1024 * 1024 && self.pids >= 48,
            "insufficient cgroup memory or process budget for Hub guest"
        );
        let quota = self
            .cpu_micros
            .saturating_sub(self.cpu_micros.div_ceil(10).min(100_000));
        ensure!(quota >= 1000, "insufficient CPU quota for Hub guest");
        Ok(quota.min(100_000_000))
    }
}

#[derive(Deserialize)]
struct Inventory {
    version: u8,
    arch: String,
    clock: String,
    capacity: Capacity,
    devices: Vec<Value>,
    topics: std::collections::BTreeMap<String, String>,
    control: Option<Value>,
}

fn json(cmd: &mut Command) -> Result<Value> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let mut bytes = Vec::new();
    let result = child
        .stdout
        .take()
        .unwrap()
        .take(8_388_609)
        .read_to_end(&mut bytes);
    if result.is_err() || bytes.len() > 8_388_608 {
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("assistant inventory unreadable or too large");
    }
    ensure!(
        child.wait()?.success(),
        "assistant refused target inspection"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

#[derive(PartialEq, Debug)]
pub struct Snapshot {
    pub quota: u64,
    pub native: Option<super::native::Native>,
    fingerprint: String,
}

impl Snapshot {
    pub fn bind_xml(&self, xml: &mut String) {
        // The deployer authenticates the exact manifest. Changing a binding must
        // invalidate an earlier approval even if the CPU budget is unchanged.
        xml.push_str(&format!("<!-- wros-assist-sha256={} -->", self.fingerprint));
    }
}

fn require_interfaces(control: Option<&Value>) -> Result<()> {
    let control = control.context("missing ros2_control report")?;
    let interfaces = control["list_hardware_interfaces"]
        .as_array()
        .context("missing ros2_control hardware interfaces")?;
    ensure!(
        control["list_controllers"].is_array()
            && interfaces
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|row| row.split_whitespace().next())
                .any(|key| key
                    .trim_start_matches('/')
                    .rsplit_once('/')
                    .is_some_and(|(name, kind)| !name.is_empty() && !kind.is_empty())),
        "no named ros2_control hardware interfaces available"
    );
    Ok(())
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .with_context(|| format!("missing assistant {key}"))
}

fn select<'a>(matches: &'a Value, choice: Option<&str>) -> Result<&'a Value> {
    ensure!(
        matches["version"] == 1,
        "unsupported assistant match format"
    );
    let mut rows = matches["profiles"]
        .as_array()
        .context("missing assistant matches")?
        .iter()
        .filter(|p| choice.is_none_or(|id| p["id"] == id));
    let selected = rows
        .next()
        .context("no matching Hub profile; check the device driver, ROS topics and /clock")?;
    ensure!(
        rows.next().is_none(),
        "multiple targets match; specify --assist-profile"
    );
    Ok(selected)
}

fn bind(profile: &Value, path: &Path, t: &Target) -> Result<()> {
    let target = &profile["target"];
    ensure!(
        target["kind"] == "hub" && target["targetId"] == t.target_id,
        "wrong assistant target"
    );
    let wh: Tool = serde_json::from_value(target["wh"].clone())?;
    let config: Tool = serde_json::from_value(target["config"].clone())?;
    ensure!(
        wh.path == std::env::current_exe()? && config.path == path.canonicalize()?,
        "profile must pin this wh executable and the selected target file"
    );
    wh.check()?;
    config.check()
}

fn sample(ros: &Tool, name: &str, message: &str) -> Result<()> {
    ros.check()?;
    let mut child = Command::new("/usr/bin/timeout")
        .args(["--kill-after=1", "8"])
        .arg(&ros.path)
        .args([
            "topic",
            "echo",
            name,
            message,
            "--once",
            "--no-arr",
            "--qos-reliability",
            "best_effort",
            "--qos-durability",
            "volatile",
        ])
        .env_remove("WH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stream = child.stdout.take().unwrap().take(1_048_577);
    let count = std::io::copy(&mut stream, &mut std::io::sink());
    drop(stream);
    let status = child.wait()?;
    ensure!(
        status.success() && (1..=1_048_576).contains(&count?),
        "no fresh ROS input on {name}"
    );
    Ok(())
}

impl Options {
    pub fn inspect(&self, path: &Path, t: &Target, show: bool) -> Result<Option<Snapshot>> {
        if !self.assist {
            return Ok(None);
        }
        let invoke = || super::command(Some(t.hub.clone()), t.ca_file.as_deref());
        let default = Path::new("/etc/wros-assist/profiles.json");
        let config = self.assist_config.as_deref().unwrap_or(default);
        ensure!(
            config.is_absolute(),
            "use an absolute assistant config path"
        );
        let mut inspect = invoke()?;
        inspect.arg("inspect");
        let mut settings = Value::Null;
        let mut selected = Value::Null;
        let mut ros = None;
        if self.assist_config.is_some()
            || self.assist_profile.is_some()
            || self.assist_controllers
            || default.try_exists()?
        {
            let original = read(config, 1_048_576)?;
            // The assistant checks config ownership, paths, duplicate keys, driver identity,
            // topic types, simulation clock progression and ambiguity.
            let matches = json(invoke()?.args(["match", "--hub", "--config"]).arg(config))?;
            ensure!(
                original == read(config, 1_048_576)?,
                "assistant configuration changed"
            );
            let matched = select(&matches, self.assist_profile.as_deref())?;
            settings = serde_json::from_slice(&original)?;
            selected = settings["profiles"]
                .as_array()
                .context("invalid assistant profiles")?
                .iter()
                .find(|p| p["id"] == matched["id"])
                .context("profile changed")?
                .clone();
            bind(&selected, path, t)?;
            if !settings["ros2"].is_null() {
                let tool: Tool = serde_json::from_value(settings["ros2"].clone())?;
                tool.check()?;
                inspect.arg("--ros2").arg(&tool.path);
                ros = Some(tool);
            }
            if self.assist_controllers {
                inspect.arg("--controllers");
            }
        }
        let mut inventory: Inventory = serde_json::from_value(json(&mut inspect)?)?;
        ensure!(
            inventory.version == 1 && inventory.arch == std::env::consts::ARCH,
            "assistant target mismatch"
        );
        inventory
            .capacity
            .restrict(&t.supervision()?.cgroup_parent)?;
        let mut quota = inventory.capacity.quota()?;
        if self.assist_controllers {
            require_interfaces(inventory.control.as_ref())?;
        }
        let mut bound = Vec::new();
        if !selected.is_null() {
            ensure!(
                (selected["mode"] == "simulation") == (inventory.clock == "advancing"),
                "simulation clock changed"
            );
            for sensor in selected["sensors"]
                .as_array()
                .context("invalid sensor profile")?
            {
                let mut candidates = inventory.devices.iter().filter(|d| {
                    ["driver", "bus", "usb", "model", "port", "module", "version"]
                        .iter()
                        .all(|k| sensor.get(*k).is_none_or(|v| d.get(*k) == Some(v)))
                });
                let device = candidates
                    .next()
                    .context("selected sensor disconnected or changed driver")?;
                ensure!(
                    candidates.next().is_none() && !bound.contains(&device),
                    "ambiguous device binding"
                );
                bound.push(device);
            }
            for (name, message) in selected["topics"].as_object().context("invalid topics")? {
                let kind = message.as_str().context("invalid ROS message")?;
                ensure!(
                    inventory.topics.get(name).map(String::as_str) == Some(kind),
                    "ROS topic changed: {name}"
                );
                sample(ros.as_ref().context("pin a ROS CLI")?, name, kind)?;
            }
        }
        let native = if let Some(release) = self.assist_native.as_deref() {
            ensure!(
                selected["target"]["native"]["release"] == release,
                "no approved local native profile for this release"
            );
            ensure!(
                inventory.capacity.memory_bytes >= 896 * 1024 * 1024
                    && inventory.capacity.pids >= 80
                    && quota >= 2000,
                "insufficient combined VM and native driver budget"
            );
            let driver_quota = (quota / 4).max(1000);
            quota -= driver_quota;
            let report = json(
                invoke()?
                    .args(["native", "--config"])
                    .arg(config)
                    .arg("--profile")
                    .arg(field(&selected, "id")?),
            )?;
            ensure!(
                settings == serde_json::from_slice::<Value>(&read(config, 1_048_576)?)?,
                "site settings changed"
            );
            let n =
                super::native::Native::parse(t, config, &selected, report, release, driver_quota)?;
            if show {
                n.describe();
            }
            Some(n)
        } else {
            ensure!(
                selected["target"]["native"].is_null(),
                "native profile requires --assist-native RELEASE"
            );
            None
        };
        if show {
            println!(
                "Assistant {}: {} physical cores, CPU {} us/100ms, cgroup {} MiB, {} devices, clock {}",
                super::VERSION,
                inventory
                    .capacity
                    .physical_cores
                    .map_or("unknown".to_owned(), |n| n.to_string()),
                quota,
                inventory.capacity.memory_bytes / 1048576,
                inventory.devices.len(),
                inventory.clock
            );
            if selected.is_null() {
                println!(
                    "Inventory only. No site profile or native driver authority. Use --assist-config to require sensor bindings."
                );
            } else {
                println!(
                    "Verified profile {} ({})",
                    field(&selected, "id")?,
                    field(&selected, "mode")?
                );
            }
            for dev in &inventory.devices {
                if !dev["candidate"].is_null()
                    && (bound.contains(&dev)
                        || (bound.is_empty()
                            && matches!(
                                dev["bus"].as_str(),
                                Some(
                                    "video4linux"
                                        | "iio"
                                        | "tty"
                                        | "can"
                                        | "spi"
                                        | "i2c"
                                        | "gnss"
                                        | "input"
                                        | "hidraw"
                                        | "counter"
                                )
                            )))
                {
                    println!(
                        "{}:{} driver={} module={} model={}",
                        dev["bus"], dev["port"], dev["driver"], dev["module"], dev["model"]
                    );
                }
            }
            for (name, kind) in &inventory.topics {
                if kind.starts_with("sensor_msgs/") || kind.contains("Joint") {
                    println!("ROS {name:?} {kind:?}");
                }
            }
            if let Some(control) = &inventory.control {
                println!("ros2_control {control}");
            }
        }
        let evidence = serde_json::json!([
            settings,
            selected,
            bound,
            inventory.clock,
            inventory.control,
            native.as_ref().map(|n| n.binding())
        ]);
        Ok(Some(Snapshot {
            quota,
            native,
            fingerprint: hash(&serde_json::to_vec(&evidence)?),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn controller_headings_alone_are_not_joint_interfaces() {
        let mut report = json!({"list_controllers":[],"list_hardware_interfaces":["command interfaces", "state interfaces"]});
        assert!(require_interfaces(None).is_err());
        assert!(require_interfaces(Some(&report)).is_err());
        report["list_hardware_interfaces"] = json!(["  hip/position [available]"]);
        require_interfaces(Some(&report)).unwrap();
    }

    #[test]
    fn require_one_profile() {
        let rows = json!({"version":1,"profiles":[{"id":"a"},{"id":"b"}]});
        assert!(select(&rows, None).is_err());
        assert!(select(&rows, Some("missing")).is_err());
        assert_eq!(select(&rows, Some("b")).unwrap()["id"], "b");
    }
    #[test]
    fn delegated_limits_narrow_the_assistant_estimate() {
        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("child");
        std::fs::create_dir(&child).unwrap();
        std::fs::write(root.path().join("cpu.max"), "300000 200000").unwrap();
        std::fs::write(child.join("cpuset.cpus.effective"), "0,5-7").unwrap();
        std::fs::write(child.join("pids.max"), "100").unwrap();
        let mut cap = Capacity {
            cpu_micros: 800_000,
            memory_bytes: 1 << 30,
            pids: 200,
            physical_cores: Some(8),
            allowed: "1-5".into(),
        };
        cap.restrict(&child).unwrap();
        assert_eq!(cap.quota().unwrap(), 90_000);
        assert_eq!(cap.pids, 100);
        std::fs::write(child.join("cpuset.cpus.effective"), "7").unwrap();
        cap.restrict(&child).unwrap();
        assert!(cap.quota().is_err());
    }

    #[test]
    fn bounded_by_topology_and_cgroup() {
        let mut cap = Capacity {
            cpu_micros: 200_000,
            memory_bytes: 640 << 20,
            pids: 48,
            physical_cores: Some(8),
            allowed: "0-7".into(),
        };
        assert_eq!(cap.quota().unwrap(), 180_000);
        cap.cpu_micros = 8_000_000;
        assert_eq!(cap.quota().unwrap(), 7_900_000);
        cap.pids = 47;
        assert!(cap.quota().is_err());
        cap.pids = 48;
        cap.memory_bytes -= 1;
        assert!(cap.quota().is_err());
    }
}
