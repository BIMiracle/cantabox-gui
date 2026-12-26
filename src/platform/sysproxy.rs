//! 三平台开关系统代理（设计 §9）。HTTP、HTTPS、SOCKS 都指向 mixed-port。
//! 开关只在 macOS 上验证过；Windows 与 Linux 分支没在真机上跑过。
//! `bypass` 是用户加的绕过名单（`store::check_bypass` 校验过），接在缺省的后面。
use crate::store::write_private;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
use std::time::{Duration, Instant};

const HOST: &str = "127.0.0.1";

/// 环境变量按哪种命令行的写法给
#[derive(Clone, Copy)]
pub enum Syntax {
    Unix,
    PowerShell,
    Cmd,
}

/// 粘进终端就能用的一行。`all_proxy` 也写 `http://`：混合端口两种都收，而写成 `socks5://` 的话
/// 没装 SOCKS 支持的程序（如 Python 的 httpx）连别的请求也一起报错
pub fn proxy_env(syntax: Syntax, port: u16) -> String {
    let set = ["http_proxy", "https_proxy", "all_proxy"].map(|name| {
        let url = format!("http://{HOST}:{port}");
        match syntax {
            Syntax::Unix => format!("{name}={url}"),
            Syntax::PowerShell => format!("$env:{name}=\"{url}\""),
            Syntax::Cmd => format!("set \"{name}={url}\""),
        }
    });
    match syntax {
        Syntax::Unix => format!("export {}", set.join(" ")),
        Syntax::PowerShell => set.join("; "),
        Syntax::Cmd => set.join(" & "),
    }
}

/// 生效的系统代理
#[derive(Debug, PartialEq)]
pub struct Now {
    /// macOS 的主网络服务：系统代理按网络服务存，换到新插的网卡就没了。别的平台不分，恒为空
    pub primary: String,
    /// 还指着我们
    pub ours: bool,
}

/// 决定要不要把系统代理设回去（7b 设计 §2.1）
#[derive(Default)]
pub struct Watch {
    primary: Option<String>,
    /// 最近一分钟内重设的时刻
    resets: Vec<Instant>,
    /// 别的程序反复改：停手，等用户再拨一次开关
    pub gave_up: bool,
}

impl Watch {
    /// `guard`：防篡改，只要不是我们就重设；没开的话只有换了网络才重设
    pub fn check(&mut self, now: &Now, guard: bool, at: Instant) -> bool {
        let moved = self.primary.as_ref().is_some_and(|p| *p != now.primary);
        self.primary = Some(now.primary.clone());
        if now.ours || self.gave_up || !(guard || moved) {
            return false;
        }
        self.resets
            .retain(|t| at.duration_since(*t) < Duration::from_secs(60));
        self.gave_up = self.resets.len() >= 3;
        if !self.gave_up {
            self.resets.push(at);
        }
        !self.gave_up
    }
}

/// 几项设置是不是都还是我们写的样子：有一项不是就是被改过，有读不出来的说不准（None）
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn all_ours<const N: usize>(items: [Option<bool>; N]) -> Option<bool> {
    if items.contains(&Some(false)) {
        return Some(false);
    }
    (!items.contains(&None)).then_some(true)
}

/// macOS、Windows 用通配写法
#[cfg_attr(all(unix, not(target_os = "macos")), allow(dead_code))]
pub fn bypass_list() -> Vec<String> {
    let mut v: Vec<String> = ["localhost", "127.0.0.1", "10.*", "192.168.*", "*.local"]
        .map(String::from)
        .into();
    v.extend((16..=31).map(|n| format!("172.{n}.*")));
    v
}

/// 自动代理配置（PAC）。它排在手动设的代理前面，留着的话我们设了也没用：流量照它的走，多半是直连。
/// 所以打开时把它关掉，关闭时放回去。原来的样子记在数据目录的文件里，托盘被杀了，下次启动收拾系统代理时照样还原。
/// 一处是 macOS 的一个网络服务；别的平台整个用户只有一处，名字是空的
// ponytail: 不管“自动发现”（WPAD）：它也排在前面，但开着而网络里没有 PAC 时不起作用，Windows 上又缺省就开着、
// 只存在一段二进制里。真有人的网络里有，再照样收起来
struct Pac<'a> {
    saved: &'a Path,
    /// 现在的样子：读不出来是 None，没开是 `Some(None)`
    get: &'a dyn Fn(&str) -> Option<Option<String>>,
    set: SetPac<'a>,
}

type SetPac<'a> = &'a dyn Fn(&str, Option<&str>) -> Result<(), String>;

impl Pac<'_> {
    fn load(&self) -> BTreeMap<String, String> {
        let text = std::fs::read(self.saved).unwrap_or_default();
        serde_json::from_slice(&text).unwrap_or_default()
    }

    fn save(&self, all: &BTreeMap<String, String>) -> Result<(), String> {
        if all.is_empty() {
            return std::fs::remove_file(self.saved).map_err(|e| e.to_string());
        }
        let text = serde_json::to_vec(all).map_err(|e| e.to_string())?;
        // 网址里可能带口令
        write_private(self.saved, &text).map_err(|e| {
            trf!(
                "无法保存原来的自动代理配置（PAC）：{e}",
                "Cannot save the previous automatic proxy configuration (PAC): {e}"
            )
        })
    }

    fn put_aside(&self, place: &str) -> Result<(), String> {
        // 没开：可能本来就没有，也可能是上次关的。记着的不动
        let Some(Some(was)) = (self.get)(place) else {
            return Ok(());
        };
        let mut all = self.load();
        all.insert(place.into(), was);
        self.save(&all)?; // 先记下再关，中途被杀也还原得回来
        (self.set)(place, None)?;
        // 公司统一管理的设置，命令说成了也可能没变
        match (self.get)(place) {
            Some(Some(_)) => Err(tr!(
                "系统里的自动代理配置（PAC）关不掉，它会盖过 CantaBox 的代理",
                "The automatic proxy configuration (PAC) cannot be turned off, and it overrides the CantaBox proxy"
            )
            .into()),
            _ => Ok(()),
        }
    }

    /// `taken`：别的代理软件已经接了手，放回去会盖过它，只把记着的去掉
    fn put_back(&self, place: &str, taken: bool) -> Result<(), String> {
        let mut all = self.load();
        let Some(was) = all.remove(place) else {
            return Ok(());
        };
        let r = match (self.get)(place) {
            _ if taken => Ok(()),
            // 读不出来的留着，下次再试
            None => return Ok(()),
            // 已经有人打开了，按现在的
            Some(Some(_)) => Ok(()),
            Some(None) => (self.set)(place, Some(&was)),
        };
        r.and_then(|()| self.save(&all)).map_err(|e| {
            trf!(
                "原来的自动代理配置（PAC）没有恢复：{e}",
                "The previous automatic proxy configuration (PAC) was not restored: {e}"
            )
        })
    }
}

#[cfg(unix)]
fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| trf!("无法运行 {cmd}：{e}", "Cannot run {cmd}: {e}"))?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into())
    } else {
        // `networksetup` 把错误写在标准输出，标准错误是空的
        let err = [&o.stderr, &o.stdout]
            .map(|b| String::from_utf8_lossy(b).trim().to_string())
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| o.status.to_string());
        Err(trf!("{cmd} 失败：{err}", "Running {cmd} failed: {err}"))
    }
}

/// `networksetup -listallnetworkservices` 的输出：首行是说明，带 `*` 的是已禁用的服务。
pub fn macos_services(out: &str) -> Vec<String> {
    out.lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(String::from)
        .collect()
}

/// `networksetup -get…` 的输出里的一行
fn macos_field<'a>(out: &'a str, name: &str) -> Option<&'a str> {
    out.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
}

/// `networksetup -get…proxy` 的输出：（开着吗，指向本机的 `port` 吗）。认不出格式是 None
fn macos_points_to(out: &str, port: u16) -> Option<(bool, bool)> {
    let field = |name| macos_field(out, name);
    Some((
        field("Enabled")? == "Yes",
        field("Server")? == HOST && field("Port")? == port.to_string(),
    ))
}

/// `saved`：原来的自动代理设置记在哪个文件里，见 `Pac`
#[cfg(target_os = "macos")]
pub fn set(saved: &Path, port: u16, on: bool, bypass: &[String]) -> Result<(), String> {
    macos_set(&|args| run("networksetup", args), saved, port, on, bypass)
}

/// 现在生效的是不是我们。没网、读不出来是 None。
/// 没开防篡改时也要读：换了网络要跟过去。只起一个 `scutil`
#[cfg(target_os = "macos")]
pub fn now(port: u16, _guard: bool) -> Option<Now> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let script = "open\nshow State:/Network/Global/IPv4\nshow State:/Network/Global/IPv6\nshow State:/Network/Global/Proxies\nquit\n";
    let _ = child.stdin.take()?.write_all(script.as_bytes());
    let out = child.wait_with_output().ok()?;
    macos_now(&String::from_utf8_lossy(&out.stdout), port)
}

/// 上面那几条 `show` 的输出。只看每个字典的第一层：`__SCOPED__` 里是各网卡自己的代理，字段名一样
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_now(out: &str, port: u16) -> Option<Now> {
    let mut depth = 0;
    let mut fields = Vec::new();
    for line in out.lines().map(str::trim) {
        if line == "}" {
            depth -= 1;
        } else {
            if depth == 1 {
                fields.extend(line.split_once(" :").map(|(k, v)| (k, v.trim())));
            }
            depth += i32::from(line.ends_with('{'));
        }
    }
    let get = |name: &str| fields.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
    let port = port.to_string();
    let ours = ["HTTP", "HTTPS", "SOCKS"].iter().all(|k| {
        get(&format!("{k}Enable")) == Some("1")
            && get(&format!("{k}Proxy")) == Some(HOST)
            && get(&format!("{k}Port")) == Some(&port)
    }) && get("ProxyAutoConfigEnable") != Some("1"); // 见 `Pac`
    let primary = get("PrimaryService")?.into();
    Some(Now { primary, ours })
}

/// 每个网络服务都试一遍。开：有一个设成就算开了，不然一个设不了代理的服务（如某些 VPN）会让功能整个不能用；
/// 一个都没成就把设到一半的收回来再报错。关：只关还指着我们的（别的代理软件后来改过的不动，同 `sysdns::restore`），
/// 读不出来的照样关；指着我们却关不掉的才算失败，引擎会记着下次再关。`port` 在关的时候是当初设上去的那个。
/// `networksetup` 是参数，测试里换成假的
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_set(
    networksetup: &dyn Fn(&[&str]) -> Result<String, String>,
    saved: &Path,
    port: u16,
    on: bool,
    bypass: &[String],
) -> Result<(), String> {
    const KINDS: [&str; 3] = ["webproxy", "securewebproxy", "socksfirewallproxy"];
    let services = macos_services(&networksetup(&["-listallnetworkservices"])?);
    let p = port.to_string();
    let bypass = [&bypass_list(), bypass].concat();
    let pac = Pac {
        saved,
        get: &|svc| {
            let out = networksetup(&["-getautoproxyurl", svc]).ok()?;
            let url = macos_field(&out, "URL").unwrap_or_default();
            Some((macos_field(&out, "Enabled")? == "Yes").then(|| url.into()))
        },
        // 关掉时网址还留在系统里，再打开就行
        set: &|svc, on| {
            let state = if on.is_some() { "on" } else { "off" };
            networksetup(&["-setautoproxystate", svc, state]).map(drop)
        },
    };
    let pac_failed = Cell::new(false);
    let turn_on = |svc: &str| {
        for k in KINDS {
            networksetup(&[&format!("-set{k}"), svc, HOST, &p])?;
        }
        let mut args = vec!["-setproxybypassdomains", svc];
        args.extend(bypass.iter().map(String::as_str));
        networksetup(&args)?;
        pac.put_aside(svc).inspect_err(|_| pac_failed.set(true))
    };
    let turn_off = |svc: &str| {
        let (mut r, mut taken) = (Ok(()), false);
        for k in KINDS {
            let now = networksetup(&[&format!("-get{k}"), svc]).ok();
            let now = now.as_deref().and_then(|o| macos_points_to(o, port));
            if let Some((enabled, ours)) = now
                && !(enabled && ours)
            {
                taken |= enabled;
                continue;
            }
            if let Err(e) = networksetup(&[&format!("-set{k}state"), svc, "off"])
                // 状态都读不出来的，多半是不支持代理的服务
                && now.is_some()
            {
                r = Err(e);
            }
        }
        r.and(pac.put_back(svc, taken))
    };
    let failed: Vec<String> = services
        .iter()
        .filter_map(|svc| {
            let r = if on { turn_on(svc) } else { turn_off(svc) };
            r.err()
                .map(|e| trf!("{svc} 没改成：{e}", "{svc} was not changed: {e}"))
        })
        .collect();
    if failed.is_empty() {
        return Ok(());
    }
    if on {
        // PAC 没关掉的那个多半正在用，流量全照 PAC 走，不能说成开了
        if failed.len() < services.len() && !pac_failed.get() {
            eprintln!(
                "cantabox-gui: 部分网络服务没设上系统代理: {}",
                failed.join("; ")
            );
            return Ok(());
        }
        for svc in &services {
            let _ = turn_off(svc);
        }
    }
    Err(failed.join("; "))
}

#[cfg(windows)]
const WINDOWS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// 注册表 `WINDOWS_KEY` 下的值
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, PartialEq)]
enum Val {
    Sz(String),
    Dword(u32),
}

/// 读写这些值，读不到、要删掉都是 None。测试换成假的
#[cfg_attr(not(windows), allow(dead_code))]
struct Registry<'a> {
    get: &'a dyn Fn(&str) -> Option<Val>,
    set: SetVal<'a>,
}

#[cfg_attr(not(windows), allow(dead_code))]
type SetVal<'a> = &'a dyn Fn(&str, Option<Val>) -> Result<(), String>;

#[cfg(windows)]
const REGISTRY: Registry = Registry {
    get: &|name| {
        use crate::platform::windows::{reg_get_dword, reg_get_sz};
        let text = reg_get_sz(WINDOWS_KEY, name).map(Val::Sz);
        text.or_else(|| reg_get_dword(WINDOWS_KEY, name).map(Val::Dword))
    },
    set: &|name, value| {
        use crate::platform::windows::{Reg, reg_delete, reg_set};
        let code = match &value {
            Some(Val::Sz(s)) => reg_set(WINDOWS_KEY, name, Reg::Sz(s)),
            Some(Val::Dword(n)) => reg_set(WINDOWS_KEY, name, Reg::Dword(*n)),
            None => reg_delete(WINDOWS_KEY, name),
        };
        match code {
            0 => Ok(()),
            code => Err(trf!(
                "写系统代理设置失败：错误 {code}",
                "Cannot write the system proxy settings: error {code}"
            )),
        }
    },
};

#[cfg(windows)]
pub fn set(saved: &Path, port: u16, on: bool, bypass: &[String]) -> Result<(), String> {
    let r = windows_set(&REGISTRY, saved, port, on, bypass);
    crate::platform::windows::proxy_changed();
    r
}

/// 没开防篡改就不用看：系统代理不分网卡，换网络不会丢
#[cfg(windows)]
pub fn now(port: u16, guard: bool) -> Option<Now> {
    if !guard {
        return None;
    }
    let ours = windows_ours(&REGISTRY, port)?;
    let primary = String::new();
    Some(Now { primary, ours })
}

#[cfg_attr(not(windows), allow(dead_code))]
fn windows_ours(reg: &Registry, port: u16) -> Option<bool> {
    let server = Val::Sz(format!("{HOST}:{port}"));
    all_ours([
        (reg.get)("ProxyEnable").map(|v| v == Val::Dword(1)),
        (reg.get)("ProxyServer").map(|v| v == server),
        Some(windows_pac(reg).is_none()),
    ])
}

#[cfg_attr(not(windows), allow(dead_code))]
fn windows_pac(reg: &Registry) -> Option<String> {
    match (reg.get)("AutoConfigURL") {
        Some(Val::Sz(url)) if !url.is_empty() => Some(url),
        _ => None,
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn windows_set(
    reg: &Registry,
    saved: &Path,
    port: u16,
    on: bool,
    bypass: &[String],
) -> Result<(), String> {
    let ours = Val::Sz(format!("{HOST}:{port}"));
    let pac = Pac {
        saved,
        get: &|_| Some(windows_pac(reg)),
        set: &|_, url| (reg.set)("AutoConfigURL", url.map(|u| Val::Sz(u.into()))),
    };
    let enable = |on: bool| (reg.set)("ProxyEnable", Some(Val::Dword(on.into())));
    if on {
        (reg.set)("ProxyServer", Some(ours))?;
        let list = [&bypass_list(), bypass].concat().join(";");
        (reg.set)("ProxyOverride", Some(Val::Sz(format!("{list};<local>"))))?;
        let r = pac.put_aside("").and_then(|()| enable(true));
        if r.is_err() {
            let _ = pac.put_back("", false);
        }
        return r;
    }
    let foreign = (reg.get)("ProxyServer").is_some_and(|now| now != ours);
    let enabled = (reg.get)("ProxyEnable") == Some(Val::Dword(1));
    if !foreign {
        // 别的代理软件后来改过的不动（同 `macos_set`）
        enable(false)?;
    }
    pac.put_back("", foreign && enabled)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_kde() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| d.split(':').any(|d| d == "KDE"))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn set(saved: &Path, port: u16, on: bool, bypass: &[String]) -> Result<(), String> {
    if is_kde() {
        return kde_set(&run, saved, port, on, bypass);
    }
    gnome_set(&|args| run("gsettings", args), saved, port, on, bypass)
}

/// 没开防篡改就不用看：系统代理不分网卡，换网络不会丢
#[cfg(all(unix, not(target_os = "macos")))]
pub fn now(port: u16, guard: bool) -> Option<Now> {
    if !guard {
        return None;
    }
    let ours = if is_kde() {
        kde_ours(&run, port)
    } else {
        gnome_ours(&|args| run("gsettings", args), port)
    }?;
    let primary = String::new();
    Some(Now { primary, ours })
}

/// Linux 的缺省绕过名单，两种桌面都认网段写法
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
const LINUX_BYPASS: [&str; 5] = [
    "localhost",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
const GNOME_ROOT: &str = "org.gnome.system.proxy";

#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn gnome_ours(gsettings: &dyn Fn(&[&str]) -> Result<String, String>, port: u16) -> Option<bool> {
    let is = |schema: &str, key: &str, ours: &str| {
        let now = gsettings(&["get", schema, key]).ok()?;
        Some(now.trim().trim_matches('\'') == ours)
    };
    let http = format!("{GNOME_ROOT}.http");
    all_ours([
        is(GNOME_ROOT, "mode", "manual"),
        is(&http, "host", HOST),
        is(&http, "port", &port.to_string()),
    ])
}

/// `gsettings` 是参数，理由同 `macos_set`
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn gnome_set(
    gsettings: &dyn Fn(&[&str]) -> Result<String, String>,
    saved: &Path,
    port: u16,
    on: bool,
    bypass: &[String],
) -> Result<(), String> {
    let set = |schema: &str, key: &str, val: &str| gsettings(&["set", schema, key, val]).map(drop);
    let mode = || {
        let now = gsettings(&["get", GNOME_ROOT, "mode"]).ok()?;
        Some(now.trim().trim_matches('\'').to_string())
    };
    // 手动、自动只能选一样
    let pac = Pac {
        saved,
        get: &|_| Some(mode()?).map(|m| (m == "auto").then_some(m)),
        set: &|_, auto| set(GNOME_ROOT, "mode", auto.unwrap_or("none")),
    };
    if on {
        for s in ["http", "https", "socks"] {
            let schema = format!("{GNOME_ROOT}.{s}");
            set(&schema, "host", HOST)?;
            set(&schema, "port", &port.to_string())?;
        }
        let hosts: Vec<String> = LINUX_BYPASS
            .into_iter()
            .chain(bypass.iter().map(String::as_str))
            .map(|h| format!("'{h}'"))
            .collect();
        set(
            GNOME_ROOT,
            "ignore-hosts",
            &format!("[{}]", hosts.join(", ")),
        )?;
        let r = pac
            .put_aside("")
            .and_then(|()| set(GNOME_ROOT, "mode", "manual"));
        if r.is_err() {
            let _ = pac.put_back("", false);
        }
        return r;
    }
    if gnome_ours(gsettings, port) == Some(false) {
        // 别的代理软件后来改过，不动（同 `macos_set`）
        return pac.put_back("", mode().as_deref() == Some("manual"));
    }
    set(GNOME_ROOT, "mode", "none")?;
    pac.put_back("", false)
}

/// 跑一条命令：名字、参数 → 标准输出
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
type KdeCmd<'a> = &'a dyn Fn(&str, &[&str]) -> Result<String, String>;

/// KDE 的代理存在 `kioslaverc` 里。`tool` 是 `kwriteconfig` 或 `kreadconfig`：先用 Plasma 6 的，没有再用 5 的
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn kde_config(cmd: KdeCmd, tool: &str, key_value: &[&str]) -> Result<String, String> {
    let file = ["--file", "kioslaverc", "--group", "Proxy Settings", "--key"];
    let args = [&file, key_value].concat();
    cmd(&format!("{tool}6"), &args).or_else(|e| cmd(&format!("{tool}5"), &args).map_err(|_| e))
}

/// 地址和端口之间是空格，KDE 自己就这么存
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn kde_address(scheme: &str, port: u16) -> String {
    format!("{scheme}://{HOST} {port}")
}

#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn kde_ours(cmd: KdeCmd, port: u16) -> Option<bool> {
    let is = |key: &str, ours: &str| {
        let now = kde_config(cmd, "kreadconfig", &[key]).ok()?;
        Some(now.trim() == ours)
    };
    all_ours([
        is("ProxyType", "1"),
        is("httpProxy", &kde_address("http", port)),
    ])
}

/// `cmd` 是参数，理由同 `macos_set`。键名与格式对过 KDE 与 Chromium 的源码，没在真机上跑过
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn kde_set(
    cmd: KdeCmd,
    saved: &Path,
    port: u16,
    on: bool,
    bypass: &[String],
) -> Result<(), String> {
    let set = |key: &str, val: &str| kde_config(cmd, "kwriteconfig", &[key, val]).map(drop);
    let kind = || {
        let now = kde_config(cmd, "kreadconfig", &["ProxyType"]).ok()?;
        Some(now.trim().to_string())
    };
    // 几种方式只能选一样：0 不用，1 手动，其余是 PAC、自动发现、环境变量
    let pac = Pac {
        saved,
        get: &|_| Some(kind()?).map(|k| (!["", "0", "1"].contains(&k.as_str())).then_some(k)),
        set: &|_, auto| set("ProxyType", auto.unwrap_or("0")),
    };
    // 让在跑的 KDE 程序重读；通知不到的要重开才生效，不算失败
    let reload = || {
        let _ = cmd(
            "dbus-send",
            &[
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ],
        );
    };
    if on {
        set("httpProxy", &kde_address("http", port))?;
        set("httpsProxy", &kde_address("http", port))?;
        set("socksProxy", &kde_address("socks", port))?;
        // KDE 按后缀比，不认开头的 `*`
        let hosts: Vec<&str> = LINUX_BYPASS
            .into_iter()
            .chain(bypass.iter().map(|h| h.trim_start_matches('*')))
            .collect();
        set("NoProxyFor", &hosts.join(","))?;
        // 为真时上面那项的意思反过来：只有名单里的才走代理
        set("ReversedException", "false")?;
        let r = pac.put_aside("").and_then(|()| set("ProxyType", "1"));
        if r.is_err() {
            let _ = pac.put_back("", false);
        }
        reload();
        return r;
    }
    let foreign = kde_ours(cmd, port) == Some(false);
    if foreign && pac.load().is_empty() {
        return Ok(()); // 别的代理软件后来改过，不动（同 `macos_set`）
    }
    if !foreign {
        set("ProxyType", "0")?;
    }
    let r = pac.put_back("", foreign && kind().as_deref() == Some("1"));
    reload();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// 没有记过东西的文件
    fn saved() -> std::path::PathBuf {
        "/nonexistent/pac.json".into()
    }

    #[test]
    fn proxy_env_cases() {
        for (syntax, port, want) in [
            (
                Syntax::Unix,
                7890,
                "export http_proxy=http://127.0.0.1:7890 https_proxy=http://127.0.0.1:7890 all_proxy=http://127.0.0.1:7890",
            ),
            (
                Syntax::PowerShell,
                17890,
                "$env:http_proxy=\"http://127.0.0.1:17890\"; $env:https_proxy=\"http://127.0.0.1:17890\"; $env:all_proxy=\"http://127.0.0.1:17890\"",
            ),
            // 不加引号的话，`&` 前面的空格会算进值里
            (
                Syntax::Cmd,
                1,
                "set \"http_proxy=http://127.0.0.1:1\" & set \"https_proxy=http://127.0.0.1:1\" & set \"all_proxy=http://127.0.0.1:1\"",
            ),
        ] {
            assert_eq!(proxy_env(syntax, port), want);
        }
    }

    #[test]
    fn macos_services_skips_header_and_disabled() {
        let out = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\nUSB 10/100 LAN\n\n";
        assert_eq!(macos_services(out), vec!["Wi-Fi", "USB 10/100 LAN"]);
    }

    #[test]
    fn bypass_covers_loopback_and_private_ranges() {
        let b = bypass_list();
        for want in [
            "localhost",
            "127.0.0.1",
            "10.*",
            "192.168.*",
            "172.16.*",
            "172.31.*",
            "*.local",
        ] {
            assert!(b.contains(&want.to_string()), "缺 {want}");
        }
        assert!(!b.contains(&"172.32.*".to_string()));
    }

    /// 一个服务出错不能连累别的：开的时候有一个设成就算开了，关的时候全都要试到
    #[test]
    fn every_macos_service_is_tried() {
        const ALL: [&str; 3] = ["Wi-Fi", "USB LAN", "Bridge"];
        // 会失败的服务、它们的代理现在开着吗；开的结果、关的结果（Err 里要有的字）
        for (bad, enabled, on_want, off_want) in [
            (&[][..], true, Ok(()), Ok(())),
            (&["USB LAN"], true, Ok(()), Err("USB LAN")),
            // 不支持代理的服务：关的命令报错，但本来就没开
            (&["USB LAN"], false, Ok(()), Ok(())),
            (&ALL, true, Err("Wi-Fi"), Err("Bridge")),
        ] {
            for (on, want) in [(true, on_want), (false, off_want)] {
                let calls = std::cell::RefCell::new(Vec::new());
                let fake = |args: &[&str]| {
                    if args == ["-listallnetworkservices"] {
                        return Ok(format!("说明\n{}\n*Off\n", ALL.join("\n")));
                    }
                    if args[0] == "-getautoproxyurl" {
                        return Ok("URL: (null)\nEnabled: No\n".into());
                    }
                    calls.borrow_mut().push(args[..2].join(" "));
                    match args[0].starts_with("-get") {
                        true => Ok(format!(
                            "Enabled: {}\nServer: 127.0.0.1\nPort: 7890\n",
                            if enabled { "Yes" } else { "No" }
                        )),
                        // http 那一样能设上，后面的才失败：正好停在一半
                        false if bad.contains(&args[1]) && !args[0].starts_with("-setwebproxy") => {
                            Err("模拟失败".into())
                        }
                        false => Ok(String::new()),
                    }
                };
                let r = macos_set(&fake, &saved(), 7890, on, &[]);
                let what = format!("{bad:?} enabled={enabled} on={on}: {r:?}");
                match want {
                    Ok(()) => assert!(r.is_ok(), "{what}"),
                    Err(w) => assert!(r.unwrap_err().contains(w), "{what}"),
                }
                // 关，或者开失败了要收回：开着的每个服务三样都要关到
                if !enabled && !on {
                    assert!(
                        calls.borrow().iter().all(|c| !c.contains("state")),
                        "{what}"
                    );
                } else if !on || want.is_err() {
                    for svc in ALL {
                        for k in ["webproxy", "securewebproxy", "socksfirewallproxy"] {
                            let c = format!("-set{k}state {svc}");
                            assert!(calls.borrow().contains(&c), "{what}：没有 {c}");
                        }
                    }
                } else {
                    let c = "-setproxybypassdomains Bridge".to_string();
                    assert!(calls.borrow().contains(&c), "{what}：没有 {c}");
                }
            }
        }
        let broken = |_: &[&str]| Err("列不出服务".to_string());
        for on in [true, false] {
            assert!(
                macos_set(&broken, &saved(), 7890, on, &[]).is_err(),
                "列不出服务 on={on}"
            );
        }
    }

    /// 别的代理软件后来改过的不动，不然退出时会把它的代理关掉、流量悄悄直连。读不出来的照样关：
    /// 留着一个指向空端口的代理，整台机器都上不了网
    #[test]
    fn turning_off_leaves_foreign_proxies_alone() {
        // （现在的地址, 端口, 开着吗）；None = 读不出来
        for (now, off) in [
            (Some(("127.0.0.1", "7890", true)), true),
            (Some(("127.0.0.1", "7897", true)), false),
            (Some(("127.0.0.1", "78901", true)), false),
            (Some(("10.0.0.1", "7890", true)), false),
            (Some(("127.0.0.1", "7890", false)), false),
            (None, true),
        ] {
            let calls = std::cell::RefCell::new(Vec::new());
            let macos = |args: &[&str]| {
                if args[0] == "-listallnetworkservices" {
                    return Ok("说明\nWi-Fi\n".to_string());
                }
                if !args[0].starts_with("-get") {
                    calls.borrow_mut().push(args[0].to_string());
                    return Ok(String::new());
                }
                let (host, port, on) = now.ok_or("模拟读不出来")?;
                let on = if on { "Yes" } else { "No" };
                Ok(format!(
                    "Enabled: {on}\nServer: {host}\nPort: {port}\nAuthenticated Proxy Enabled: 0\n"
                ))
            };
            macos_set(&macos, &saved(), 7890, false, &[]).unwrap();
            let want = if off { 3 } else { 0 };
            assert_eq!(calls.borrow().len(), want, "macOS {now:?}: {calls:?}");

            calls.borrow_mut().clear();
            let gnome = |args: &[&str]| {
                if args[0] == "set" {
                    calls.borrow_mut().push(args[1..].join(" "));
                    return Ok(String::new());
                }
                let (host, port, on) = now.ok_or("模拟读不出来")?;
                Ok(match args[2] {
                    "mode" => format!("'{}'\n", if on { "manual" } else { "none" }),
                    "host" => format!("'{host}'\n"),
                    _ => format!("{port}\n"),
                })
            };
            gnome_set(&gnome, &saved(), 7890, false, &[]).unwrap();
            let want: &[&str] = if off {
                &["org.gnome.system.proxy mode none"]
            } else {
                &[]
            };
            assert_eq!(*calls.borrow(), want, "GNOME {now:?}");
            // 看护用的是同一个判断：读不出来的不算被改掉
            let ours = now.map(|_| off);
            assert_eq!(gnome_ours(&gnome, 7890), ours, "GNOME {now:?}");

            calls.borrow_mut().clear();
            let kde = |cmd: &str, args: &[&str]| {
                if !cmd.starts_with("kreadconfig") {
                    calls.borrow_mut().push(cmd.to_string());
                    return Ok(String::new());
                }
                let (host, port, on) = now.ok_or("模拟读不出来")?;
                Ok(match args[5] {
                    "ProxyType" => format!("{}\n", i32::from(on)),
                    _ => format!("http://{host} {port}\n"),
                })
            };
            assert_eq!(kde_ours(&kde, 7890), ours, "KDE {now:?}");
            calls.borrow_mut().clear();
            kde_set(&kde, &saved(), 7890, false, &[]).unwrap();
            assert_eq!(calls.borrow().is_empty(), !off, "KDE {now:?}: {calls:?}");
        }
    }

    const PAC: &str = "http://pac.example/x.pac";

    /// 一台假机器，按各平台自己的命令读写
    enum Fake {
        /// 网络服务 → （手动代理指着谁, PAC 开着吗）
        Mac(RefCell<BTreeMap<&'static str, (Option<String>, bool)>>),
        Win(RefCell<BTreeMap<String, Val>>),
        /// 两种 Linux 桌面都是在几种方式里选一种
        Gnome(RefCell<BTreeMap<String, String>>),
        Kde(RefCell<BTreeMap<String, String>>),
    }

    impl Fake {
        /// 开着 PAC 的四台
        fn with_pac() -> [Fake; 4] {
            let map = |kv: &[(&str, &str)]| {
                RefCell::new(
                    kv.iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                )
            };
            let win = [("AutoConfigURL".to_string(), Val::Sz(PAC.into()))];
            [
                Fake::Mac(RefCell::new(
                    [("LAN", (None, false)), ("Wi-Fi", (None, true))].into(),
                )),
                Fake::Win(RefCell::new(win.into())),
                Fake::Gnome(map(&[("org.gnome.system.proxy mode", "auto")])),
                Fake::Kde(map(&[("ProxyType", "2")])),
            ]
        }

        /// `broken` 是改不动的那一步
        fn set(&self, saved: &Path, on: bool, broken: &str) -> Result<(), String> {
            let fail = |step: &str| match !broken.is_empty() && step.contains(broken) {
                true => Err("模拟失败".to_string()),
                false => Ok(String::new()),
            };
            match self {
                Fake::Mac(all) => macos_set(
                    &|args| {
                        let mut all = all.borrow_mut();
                        if args[0] == "-listallnetworkservices" {
                            let names: Vec<_> = all.keys().copied().collect();
                            return Ok(format!("说明\n{}\n", names.join("\n")));
                        }
                        let (manual, pac) = all.get_mut(args[1]).unwrap();
                        let yes = |on: bool| if on { "Yes" } else { "No" };
                        match args[0] {
                            "-getautoproxyurl" => {
                                return Ok(format!("URL: {PAC}\nEnabled: {}\n", yes(*pac)));
                            }
                            get if get.starts_with("-get") => {
                                let (host, port) =
                                    manual.as_deref().unwrap_or(":0").split_once(':').unwrap();
                                let on = yes(manual.is_some());
                                return Ok(format!(
                                    "Enabled: {on}\nServer: {host}\nPort: {port}\n"
                                ));
                            }
                            _ => {}
                        }
                        fail(&args.join(" "))?;
                        match args[0] {
                            "-setautoproxystate" => *pac = args[2] == "on",
                            "-setproxybypassdomains" => {}
                            state if state.ends_with("state") => *manual = None,
                            _ => *manual = Some(args[2..].join(":")),
                        }
                        Ok(String::new())
                    },
                    saved,
                    7890,
                    on,
                    &[],
                ),
                Fake::Win(all) => windows_set(
                    &Registry {
                        get: &|name| all.borrow().get(name).cloned(),
                        set: &|name, value| {
                            fail(name)?;
                            match value {
                                Some(v) => all.borrow_mut().insert(name.into(), v),
                                None => all.borrow_mut().remove(name),
                            };
                            Ok(())
                        },
                    },
                    saved,
                    7890,
                    on,
                    &[],
                ),
                Fake::Gnome(all) => gnome_set(
                    &|args| {
                        let key = args[1..3].join(" ");
                        if args[0] == "get" {
                            let all = all.borrow();
                            return Ok(format!("'{}'\n", all.get(&key).map_or("", String::as_str)));
                        }
                        fail(&args.join(" "))?;
                        all.borrow_mut().insert(key, args[3].into());
                        Ok(String::new())
                    },
                    saved,
                    7890,
                    on,
                    &[],
                ),
                Fake::Kde(all) => kde_set(
                    &|cmd, args| {
                        if cmd.starts_with("kreadconfig") {
                            return Ok(all.borrow().get(args[5]).cloned().unwrap_or_default());
                        }
                        fail(&args.join(" "))?;
                        if cmd.starts_with("kwriteconfig") {
                            all.borrow_mut().insert(args[5].into(), args[6].into());
                        }
                        Ok(String::new())
                    },
                    saved,
                    7890,
                    on,
                    &[],
                ),
            }
        }

        /// （有没有手动代理开着, PAC 开着吗）
        fn now(&self) -> (bool, bool) {
            match self {
                Fake::Mac(all) => {
                    let all = all.borrow();
                    assert!(!all["LAN"].1, "原来没开的不能打开");
                    (all["Wi-Fi"].0.is_some(), all["Wi-Fi"].1)
                }
                Fake::Win(all) => {
                    let all = all.borrow();
                    let pac = all.get("AutoConfigURL");
                    assert!(pac.is_none_or(|v| *v == Val::Sz(PAC.into())), "{pac:?}");
                    (
                        all.get("ProxyEnable") == Some(&Val::Dword(1)),
                        pac.is_some(),
                    )
                }
                Fake::Gnome(all) => {
                    let all = all.borrow();
                    let mode = &all["org.gnome.system.proxy mode"];
                    (mode == "manual", mode == "auto")
                }
                Fake::Kde(all) => {
                    let all = all.borrow();
                    (all["ProxyType"] == "1", all["ProxyType"] == "2")
                }
            }
        }

        /// 别的代理软件把手动代理改成了它的
        fn taken_over(&self) {
            let set = |all: &RefCell<BTreeMap<String, String>>, k: &str, v: &str| {
                all.borrow_mut().insert(k.into(), v.into())
            };
            match self {
                Fake::Mac(all) => {
                    all.borrow_mut().get_mut("Wi-Fi").unwrap().0 = Some("127.0.0.1:7897".into())
                }
                Fake::Win(all) => {
                    let v = Val::Sz("127.0.0.1:7897".into());
                    all.borrow_mut().insert("ProxyServer".into(), v);
                }
                Fake::Gnome(all) => {
                    set(all, "org.gnome.system.proxy.http port", "7897");
                }
                Fake::Kde(all) => {
                    set(all, "httpProxy", "http://127.0.0.1 7897");
                }
            }
        }
    }

    /// PAC 排在手动代理前面，不关掉的话我们设了也没用；关系统代理时要还回去。
    /// 开两次是托盘被杀、下次启动又设一遍：记着的不能被盖掉
    #[test]
    fn pac_is_put_aside_and_put_back() {
        for times in [1, 2] {
            for m in Fake::with_pac() {
                let d = tempfile::tempdir().unwrap();
                let saved = d.path().join("pac.json");
                for _ in 0..times {
                    m.set(&saved, true, "").unwrap();
                    assert_eq!(m.now(), (true, false));
                }
                m.set(&saved, false, "").unwrap();
                assert_eq!(m.now(), (false, true));
                assert!(!saved.exists(), "还原了就不留");
                // 之后用户自己关掉了 PAC：再开关一次不能又给打开
                match &m {
                    Fake::Mac(all) => all.borrow_mut().get_mut("Wi-Fi").unwrap().1 = false,
                    Fake::Win(all) => drop(all.borrow_mut().remove("AutoConfigURL")),
                    Fake::Gnome(all) => drop(
                        all.borrow_mut()
                            .insert("org.gnome.system.proxy mode".into(), "none".into()),
                    ),
                    Fake::Kde(all) => drop(all.borrow_mut().insert("ProxyType".into(), "0".into())),
                }
                m.set(&saved, true, "").unwrap();
                m.set(&saved, false, "").unwrap();
                assert_eq!(m.now(), (false, false));
            }
        }
    }

    /// 别的代理软件接了手：放回 PAC 会盖过它，不动，也不再记着
    #[test]
    fn pac_stays_off_when_another_proxy_took_over() {
        for m in Fake::with_pac() {
            let d = tempfile::tempdir().unwrap();
            let saved = d.path().join("pac.json");
            m.set(&saved, true, "").unwrap();
            m.taken_over();
            m.set(&saved, false, "").unwrap();
            assert_eq!(m.now(), (true, false));
            assert!(!saved.exists());
        }
    }

    /// 没设成要放回去；没放回去的记着，下次再试。记不下来就不关：关了就再也还不回去
    #[test]
    fn pac_survives_failures() {
        let steps = [
            ["-setwebproxy ", "-setautoproxystate Wi-Fi on"],
            ["ProxyEnable", "AutoConfigURL"],
            ["mode manual", "mode auto"],
            ["ProxyType 1", "ProxyType 2"],
        ];
        for (m, [on, back]) in Fake::with_pac().into_iter().zip(steps) {
            let d = tempfile::tempdir().unwrap();
            let saved = d.path().join("pac.json");
            m.set(&saved, true, on).unwrap_err();
            assert_eq!(m.now(), (false, true), "没设成");
            m.set(Path::new("/nonexistent/pac.json"), true, "")
                .unwrap_err();
            assert_eq!(m.now(), (false, true), "记不下来");

            m.set(&saved, true, "").unwrap();
            m.set(&saved, false, back).unwrap_err();
            assert_eq!(m.now(), (false, false));
            m.set(&saved, false, "").unwrap();
            assert_eq!(m.now(), (false, true), "再试一次");
        }
    }

    /// 用户加的绕过名单接在缺省的后面，缺省的一直在：访问路由器、本机服务不能因此走代理
    #[test]
    fn extra_bypass_entries_follow_the_defaults() {
        let extra = ["*.corp.example".to_string(), "10.8.0.0/16".to_string()];
        let seen = std::cell::RefCell::new(String::new());
        let macos = |args: &[&str]| match args[0] {
            "-listallnetworkservices" => Ok("说明\nWi-Fi\n".to_string()),
            "-setproxybypassdomains" => {
                *seen.borrow_mut() = args[2..].join(",");
                Ok(String::new())
            }
            _ => Ok(String::new()),
        };
        macos_set(&macos, &saved(), 7890, true, &extra).unwrap();
        let want = format!("{},*.corp.example,10.8.0.0/16", bypass_list().join(","));
        assert_eq!(*seen.borrow(), want);

        let gnome = |args: &[&str]| {
            if args[2] == "ignore-hosts" {
                *seen.borrow_mut() = args[3].to_string();
            }
            Ok(String::new())
        };
        gnome_set(&gnome, &saved(), 7890, true, &extra).unwrap();
        assert_eq!(
            *seen.borrow(),
            "['localhost', '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '*.corp.example', '10.8.0.0/16']"
        );
    }

    #[test]
    fn kde_turns_on_with_the_tool_it_has() {
        let extra = ["*.corp.example".to_string()];
        for (missing, tool) in [("", "kwriteconfig6"), ("6", "kwriteconfig5")] {
            let calls = std::cell::RefCell::new(Vec::new());
            let kde = |cmd: &str, args: &[&str]| {
                if !missing.is_empty() && cmd.ends_with(missing) {
                    return Err(format!("没有 {cmd}"));
                }
                if cmd.starts_with("kreadconfig") {
                    return Ok(String::new());
                }
                calls.borrow_mut().push(format!("{cmd} {}", args.join(" ")));
                // 通知不到也只是在跑的程序要重开，不算没设上
                (cmd != "dbus-send")
                    .then(String::new)
                    .ok_or("没有总线".into())
            };
            kde_set(&kde, &saved(), 7890, true, &extra).unwrap();
            let write =
                |kv: &str| format!("{tool} --file kioslaverc --group Proxy Settings --key {kv}");
            assert_eq!(
                *calls.borrow(),
                [
                    write("httpProxy http://127.0.0.1 7890"),
                    write("httpsProxy http://127.0.0.1 7890"),
                    write("socksProxy socks://127.0.0.1 7890"),
                    // KDE 按后缀比，不认开头的星号
                    write("NoProxyFor localhost,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.corp.example"),
                    write("ReversedException false"),
                    // 地址都写好了才打开
                    write("ProxyType 1"),
                    "dbus-send --type=signal /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration string:".into(),
                ]
            );
        }
        let none = |cmd: &str, _: &[&str]| Err(format!("没有 {cmd}"));
        let e = kde_set(&none, &saved(), 7890, true, &[]).unwrap_err();
        assert!(e.contains("kwriteconfig6"), "{e}");
    }

    /// 样本来自真的 `scutil`（macOS 27）：`__SCOPED__` 里是各网卡自己的，不能当成生效的那份
    #[test]
    fn macos_state_cases() {
        let ip = "<dictionary> {\n  PrimaryInterface : en1\n  PrimaryService : AAAA-1\n  Router : 192.168.1.1\n}\n";
        let none = "  No such key\n";
        let kinds = |indent: &str, port: u16, on: bool| {
            let (on, host) = if on { (1, "127.0.0.1") } else { (0, "") };
            ["HTTP", "HTTPS", "SOCKS"]
                .map(|k| {
                    format!(
                        "{indent}{k}Enable : {on}\n{indent}{k}Port : {port}\n{indent}{k}Proxy : {host}\n"
                    )
                })
                .concat()
        };
        let proxies = |global: String, scoped: String| {
            format!(
                "<dictionary> {{\n  ExceptionsList : <array> {{\n    0 : HTTPEnable : 1\n  }}\n{global}  __SCOPED__ : <dictionary> {{\n    en1 : <dictionary> {{\n{scoped}    }}\n  }}\n}}\n"
            )
        };
        let (at2, at6) = ("  ", "      ");
        let on = proxies(kinds(at2, 7890, true), kinds(at6, 7890, true));
        let off = proxies(kinds(at2, 0, false), kinds(at6, 7890, true));
        let other = proxies(kinds(at2, 7897, true), kinds(at6, 7890, true));
        let half = on.replacen("SOCKSEnable : 1", "SOCKSEnable : 0", 1);
        let now = |primary: &str, ours| {
            let primary = primary.into();
            Some(Now { primary, ours })
        };
        for (out, want) in [
            (format!("{ip}{none}{on}"), now("AAAA-1", true)),
            (format!("{ip}{ip}{off}"), now("AAAA-1", false)),
            (format!("{ip}{none}{other}"), now("AAAA-1", false)),
            (format!("{ip}{none}{half}"), now("AAAA-1", false)),
            // 没设过代理时第一层可能根本没有这些字段
            (
                format!(
                    "{ip}{none}{}",
                    proxies(String::new(), kinds(at6, 7890, true))
                ),
                now("AAAA-1", false),
            ),
            // 只有 IPv6 的网络
            (format!("{none}{ip}{on}"), now("AAAA-1", true)),
            (format!("{ip}{none}{none}"), now("AAAA-1", false)),
            // 自动代理配置（PAC）排在手动设的前面，它开着我们就没生效
            (
                format!(
                    "{ip}{none}{}",
                    on.replacen("__SCOPED__", "ProxyAutoConfigEnable : 1\n  __SCOPED__", 1)
                ),
                now("AAAA-1", false),
            ),
            (
                format!(
                    "{ip}{none}{}",
                    on.replacen("__SCOPED__", "ProxyAutoConfigEnable : 0\n  __SCOPED__", 1)
                ),
                now("AAAA-1", true),
            ),
            // 没网：谁都没生效，不能当成被改掉
            (format!("{none}{none}{off}"), None),
            (String::new(), None),
        ] {
            assert_eq!(macos_now(&out, 7890), want, "{out}");
        }
    }

    #[test]
    fn watch_cases() {
        let at = |p: &str, ours| Now {
            primary: p.into(),
            ours,
        };
        // （第几秒, 现状）一串，每步要不要重设
        for (what, guard, steps) in [
            (
                "没开防篡改：只有换了网络才重设",
                false,
                vec![
                    (0, at("a", false), false),
                    (10, at("a", false), false),
                    (20, at("b", false), true),
                    (30, at("b", false), false),
                    (40, at("a", true), false),
                    (50, at("b", false), true),
                ],
            ),
            (
                "防篡改：1 分钟内重设三次还被改掉就停手",
                true,
                vec![
                    (0, at("a", true), false),
                    (10, at("a", false), true),
                    (20, at("a", false), true),
                    (30, at("a", false), true),
                    (40, at("a", false), false),
                    (500, at("a", false), false),
                ],
            ),
            (
                "隔得久的不算",
                true,
                vec![
                    (0, at("a", false), true),
                    (10, at("a", false), true),
                    (20, at("a", true), false),
                    (61, at("a", false), true),
                    (71, at("a", false), true),
                    (81, at("a", false), true),
                    (91, at("a", false), false),
                ],
            ),
        ] {
            let (mut w, start) = (Watch::default(), Instant::now());
            for (sec, now, want) in steps {
                let got = w.check(&now, guard, start + Duration::from_secs(sec));
                assert_eq!(got, want, "{what}：第 {sec} 秒");
            }
            assert_eq!(w.gave_up, guard, "{what}");
        }
    }

    /// 实测 `networksetup` 把错误写在标准输出，标准错误是空的
    #[cfg(unix)]
    #[test]
    fn error_text_falls_back_to_stdout() {
        for script in ["echo why; exit 4", "echo no; echo why >&2; exit 4"] {
            let e = run("sh", &["-c", script]).unwrap_err();
            assert!(e.contains("why") && !e.contains("no"), "{script}: {e}");
        }
    }

    /// 会真的改系统设置，手动跑：cargo test sysproxy -- --ignored
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn macos_roundtrip() {
        let get = || {
            String::from_utf8(
                Command::new("networksetup")
                    .args(["-getwebproxy", "Wi-Fi"])
                    .output()
                    .unwrap()
                    .stdout,
            )
            .unwrap()
        };
        set(&saved(), 7890, true, &[]).unwrap();
        let on = get();
        set(&saved(), 7890, false, &[]).unwrap();
        let off = get();
        assert!(
            on.contains("Enabled: Yes") && on.contains("127.0.0.1") && on.contains("7890"),
            "{on}"
        );
        assert!(off.contains("Enabled: No"), "{off}");
    }
}
