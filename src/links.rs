//! 节点链接（`ss://`、`vmess://` 这些，一条或一份列表）→ Clash 配置。纯函数。
//! 不用 mihomo 自带的转换：它只在节点集里用，开 TUN 时服务读不到那个文件，节点集加载完之前流量还会直连。
//! 字段对照 mihomo 1.19.35 的 `common/convert`。链接里就是口令，报错和日志都不带它。
use crate::config::relay::FORCED;
use crate::subscription::{b64_decode, clean, percent_decode};
use serde_yaml_ng::{Mapping, Value};
use std::collections::HashMap;

pub struct Converted {
    /// 只能经 `serde_yaml_ng` 解析、走 `config::to_mihomo` 交给内核，不能原样喂给 mihomo：
    /// 这里按 YAML 1.2 决定加不加引号，内核还认 1.1 的数字，`1_000` 这样的口令会读成 1000
    pub yaml: String,
    /// 认不出、没转的有几条
    pub skipped: u32,
    /// 只有一个节点时它的名称：粘贴单条链接时当订阅名
    pub only: Option<String>,
}

/// 一份最多这么多个节点：订阅是外来的，不设上限的话内存、界面、自动测速都撑不住
// ponytail: 超过的算进“跳过”；真有这么大的订阅再调
const MAX_NODES: usize = 10_000;

/// 认得的协议。`http(s)` 不在里面：单独一个网址是订阅地址
pub(crate) const SCHEMES: [&str; 17] = [
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "anytls",
    "socks",
    "socks5",
    "socks5h",
    "naive",
    "naive+https",
    "naive+quic",
    "snell",
];

/// 一行开头的协议（小写）和后面的部分
fn scheme(line: &str) -> Option<(&'static str, &str)> {
    let (s, rest) = line.trim().split_once("://")?;
    let known = SCHEMES.into_iter().find(|k| s.eq_ignore_ascii_case(k))?;
    Some((known, rest))
}

fn decoded(s: &str) -> Option<String> {
    String::from_utf8(b64_decode(s)?).ok()
}

/// 是节点链接就给出明文：原样，或整份 base64 解开后
pub fn text(body: &str) -> Option<String> {
    // Windows 上存的文件开头可能带 BOM
    let body = body.trim_start_matches('\u{feff}');
    if is_list(body) {
        return Some(body.into());
    }
    let compact: String = body.split_whitespace().collect();
    decoded(&compact).filter(|plain| is_list(plain))
}

/// 有以链接开头的行，整份又不是别的东西。网页、Clash 或 sing-box 的配置里也可能有这样一行
/// （说明文字、多行字符串），当链接列表拆就把人家的内容换掉了
fn is_list(t: &str) -> bool {
    entries(t).any(|l| scheme(l).is_some()) && !t.trim_start().starts_with('<') && !is_config(t)
}

/// 一份列表里的各条。多行的原样按行分，节点名里可以有 `tg://…`；整段只有一行的多半是粘进
/// 单行输入框的，用 `pieces` 拆
fn entries(text: &str) -> impl Iterator<Item = &str> {
    let text = text.trim();
    let one = !text.contains('\n');
    let lines = (!one).then(|| text.lines().map(str::trim));
    let pasted = one.then(|| pieces(text));
    lines
        .into_iter()
        .flatten()
        .chain(pasted.into_iter().flatten())
}

fn is_config(t: &str) -> bool {
    // 别名展开能撑爆内存，数过才能解析；大到被拒的也不会是链接列表
    crate::config::check_size(t).is_err()
        || serde_yaml_ng::from_str::<Value>(t).is_ok_and(|v| {
            let keys = ["proxies", "proxy-providers", "outbounds"];
            keys.iter().any(|k| v.get(k).is_some())
        })
}

pub fn convert(text: &str) -> Result<Converted, String> {
    let (mut nodes, mut names, mut skipped) = (Vec::new(), Vec::new(), 0);
    // 组名、内核自带的出站名不能和节点重
    let mut taken: HashMap<String, u32> = [
        "PROXY",
        "AUTO",
        "GLOBAL",
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
    ]
    .map(|name| (name.to_string(), 2))
    .into();
    for line in entries(text) {
        let Some((hint, mut node)) = scheme(line).and_then(|(s, rest)| parse(s, rest)) else {
            // `STATUS=…` 这类说明行不算
            skipped += u32::from(line.contains("://"));
            continue;
        };
        if nodes.len() == MAX_NODES {
            skipped += 1;
            continue;
        }
        let mut name = clean(&hint, 64);
        if name.is_empty() {
            let server = node["server"].as_str().unwrap_or_default();
            let port = node["port"].as_u64().unwrap_or_default();
            name = match server.contains(':') {
                true => clean(&format!("[{server}]:{port}"), 64),
                false => clean(&format!("{server}:{port}"), 64),
            };
        }
        let name = unused_name(&name, &mut taken);
        set(&mut node, "name", name.clone());
        names.push(Value::from(name));
        // ponytail: 一条内核不认的节点（加密方式之类）会让整份过不了自检，报错里有是第几个；
        // 要跳过坏节点，就按报错里的序号去掉再试
        nodes.push(Value::from(node));
    }
    let only = match names.as_slice() {
        [one] => one.as_str().map(String::from),
        _ => None,
    };
    if nodes.is_empty() {
        return Err(tr!(
            "里面没有认得的节点链接",
            "It has no node links we recognize"
        )
        .into());
    }
    let mut select = Mapping::new();
    set(&mut select, "name", "PROXY");
    set(&mut select, "type", "select");
    let mut choices = vec![Value::from("AUTO")];
    choices.extend(names.iter().cloned());
    set(&mut select, "proxies", choices);
    let mut auto = Mapping::new();
    set(&mut auto, "name", "AUTO");
    set(&mut auto, "type", "url-test");
    set(&mut auto, "proxies", names);
    set(&mut auto, "url", "https://www.gstatic.com/generate_204");
    set(&mut auto, "interval", 300);
    let rules = [
        "GEOIP,LAN,DIRECT,no-resolve",
        "GEOSITE,cn,DIRECT",
        "GEOIP,CN,DIRECT",
        "MATCH,PROXY",
    ];
    let mut config = Mapping::new();
    set(&mut config, "proxies", nodes);
    set(
        &mut config,
        "proxy-groups",
        vec![select, auto]
            .into_iter()
            .map(Value::from)
            .collect::<Vec<_>>(),
    );
    set(
        &mut config,
        "rules",
        rules.into_iter().map(Value::from).collect::<Vec<_>>(),
    );
    Ok(Converted {
        yaml: serde_yaml_ng::to_string(&config).map_err(|e| e.to_string())?,
        skipped,
        only,
    })
}

/// 单行输入框把粘贴的换行换成空格，几条链接会挤在一行。整行当一条的话，后面的内容会进前一条：口令、
/// 令牌进了节点名称，或者并进最后一个参数。空白后面又是一条链接的，从那里断开，认不得的协议也断。
/// 网址要看情况，节点名里常有官网地址：这一段还没到 `#名称`，或者网址带查询串（令牌常在那里）才断
// ponytail: 名称后面跟着的网址，令牌写在路径里的分不出来，会留在名称里；要躲开就一行一条
fn pieces(line: &str) -> impl Iterator<Item = &str> {
    // `named`：这一段里出现过 `#`。记着它，不回头扫：单行的正文也可能是面板给的，回扫是平方级
    let (mut cuts, mut at, mut named) = (vec![0], 0, false);
    for word in line.split_inclusive(char::is_whitespace) {
        let starts_link = word.split_once("://").is_some_and(|(s, _)| {
            let scheme = |b: u8| b.is_ascii_alphanumeric() || b"+.-".contains(&b);
            let web = s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https");
            !s.is_empty() && s.bytes().all(scheme) && (!web || !named || word.contains('?'))
        });
        if at > 0 && starts_link {
            cuts.push(at);
            named = false;
        }
        named |= word.contains('#');
        at += word.len();
    }
    cuts.push(line.len());
    (1..cuts.len()).map(move |i| line[cuts[i - 1]..cuts[i]].trim())
}

/// `name` 没人用就是它，有就在后面加编号。`taken`：用掉的名字 → 它再重名时从几号试起。
/// 记着号才不会每次从 2 试起：几万条同名时那是平方级
fn unused_name(name: &str, taken: &mut HashMap<String, u32>) -> String {
    let mut free = name.to_string();
    if let Some(mut n) = taken.get(name).copied() {
        while taken.contains_key(&free) {
            free = format!("{name} {n}");
            n += 1;
        }
        taken.insert(name.into(), n);
    }
    taken.insert(free.clone(), 2);
    free
}

/// 名称（可能是空的）和节点；认不出是 None
fn parse(scheme: &str, rest: &str) -> Option<(String, Mapping)> {
    match scheme {
        "ss" => ss(rest),
        "trojan" => trojan(rest),
        "vless" => xray("vless", rest),
        "vmess" => vmess(rest),
        "ssr" => ssr(rest),
        "hysteria" => hysteria(rest),
        // ponytail: `hysteria2+realm` 没认（算作跳过），要时照上游的 `realm-opts` 补
        "hysteria2" | "hy2" => hysteria2(rest),
        "tuic" => tuic(rest),
        "anytls" => anytls(rest),
        "socks" | "socks5" | "socks5h" => socks(rest),
        "naive" | "naive+https" => naive(rest, false),
        "naive+quic" => naive(rest, true),
        "snell" => snell(rest),
        _ => None,
    }
}

// ---- 拆链接 ----

/// `协议://` 后面的部分拆开。用户部分原样给，各协议的解码办法不一样
struct Link {
    user: String,
    host: String,
    /// 主机后面冒号后的原文
    port: String,
    query: Vec<(String, String)>,
    name: String,
}

impl Link {
    /// 没有的参数是空串
    fn get(&self, key: &str) -> &str {
        let found = self.query.iter().find(|(k, _)| k == key);
        found.map_or("", |(_, v)| v)
    }

    fn port(&self) -> Option<u16> {
        number(&self.port)
    }
}

fn number(port: &str) -> Option<u16> {
    port.parse().ok().filter(|p| *p != 0)
}

fn split(rest: &str) -> Option<Link> {
    let (rest, name) = rest.split_once('#').unwrap_or((rest, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    // 先找 @：没转义的 base64 口令里可能有 `/`
    let (user, at) = rest.rsplit_once('@').unwrap_or(("", rest));
    let at = at.split('/').next()?;
    let (host, port) = match at.strip_prefix('[') {
        Some(v6) => {
            let (host, port) = v6.split_once(']')?;
            (host, port.strip_prefix(':').unwrap_or(""))
        }
        None => at.split_once(':').unwrap_or((at, "")),
    };
    let host = percent_decode(host);
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let pairs = query.split('&').filter_map(|kv| kv.split_once('='));
    let decode = |s: &str| percent_decode(&s.replace('+', " "));
    Some(Link {
        user: user.into(),
        host,
        port: port.into(),
        query: pairs.map(|(k, v)| (decode(k), decode(v))).collect(),
        name: percent_decode(name),
    })
}

// ---- 拼节点 ----

fn set(m: &mut Mapping, key: &str, value: impl Into<Value>) {
    m.insert(key.into(), value.into());
}

/// 空的不写：内核的缺省值就是空
fn put(m: &mut Mapping, key: &str, value: &str) {
    if !value.is_empty() {
        set(m, key, value);
    }
}

/// 逗号分开的单子
fn list(m: &mut Mapping, key: &str, value: &str) {
    if !value.is_empty() {
        set(
            m,
            key,
            value.split(',').map(Value::from).collect::<Vec<_>>(),
        );
    }
}

/// 只有一项的单子：内核这几个字段要单子，链接里只给一个
fn single(m: &mut Mapping, key: &str, value: &str) {
    if !value.is_empty() {
        set(m, key, vec![Value::from(value)]);
    }
}

/// 子表里什么都没有就整个不写
fn nest(m: &mut Mapping, key: &str, value: Mapping) {
    if !value.is_empty() {
        set(m, key, value);
    }
}

fn truthy(value: &str) -> bool {
    matches!(value, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

fn flag(m: &mut Mapping, key: &str, on: bool) {
    if on {
        set(m, key, true);
    }
}

/// `name` 先占位，排在最前，`convert` 里填
fn base(kind: &str, server: &str, port: u16) -> Mapping {
    let mut m = Mapping::new();
    set(&mut m, "name", "");
    set(&mut m, "type", kind);
    set(&mut m, "server", server);
    set(&mut m, "port", port);
    m
}

// ---- 各协议 ----

/// 三种写法：用户部分是 `方法:密码` 的 base64、明文，或 `@` 在内整段 base64
fn ss(rest: &str) -> Option<(String, Mapping)> {
    let pair = |s: &str| {
        let (a, b) = s.split_once(':')?;
        Some((a.to_string(), b.to_string()))
    };
    let (body, tail) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    let (link, (method, password)) = if body.contains('@') {
        let link = split(rest)?;
        let secret = match link.user.split_once(':') {
            Some((m, p)) => (percent_decode(m), percent_decode(p)),
            None => pair(&decoded(&percent_decode(&link.user))?)?,
        };
        (link, secret)
    } else {
        // 解出来的是明文，不再做 `%` 解码；里面的 `#`、`?` 是密码的一部分，先把它和主机分开
        let plain = decoded(&percent_decode(body.trim_end_matches('/')))?;
        let (user, at) = plain.rsplit_once('@')?;
        (split(&format!("{at}{tail}"))?, pair(user)?)
    };
    let mut m = base("ss", &link.host, link.port()?);
    set(&mut m, "cipher", method);
    set(&mut m, "password", password);
    set(&mut m, "udp", true);
    let uot = link.get("uot") == "1" || link.get("udp-over-tcp") == "true";
    flag(&mut m, "udp-over-tcp", uot);
    // `名称;键=值;…`。写了插件却拼不出内核要的设置，就整条不要：丢掉插件等于换了一种节点
    let plugin = link.get("plugin");
    if !plugin.is_empty() {
        let (plugin, args) = plugin.split_once(';').unwrap_or((plugin, ""));
        let arg = |key: &str| {
            let mut pairs = args.split(';').filter_map(|kv| kv.split_once('='));
            pairs.find(|(k, _)| *k == key).map_or("", |(_, v)| v)
        };
        let either = |a, b| Some(arg(a)).filter(|v| !v.is_empty()).unwrap_or(arg(b));
        let mut opts = Mapping::new();
        if plugin.contains("obfs") {
            let mode = Some(arg("obfs")).filter(|m| matches!(*m, "http" | "tls"))?;
            set(&mut m, "plugin", "obfs");
            set(&mut opts, "mode", mode);
            put(&mut opts, "host", arg("obfs-host"));
        } else if plugin.contains("v2ray-plugin") {
            // 不写方式就是插件自己的缺省 websocket；别的方式内核不认
            if !matches!(either("mode", "obfs"), "" | "websocket") {
                return None;
            }
            set(&mut m, "plugin", "v2ray-plugin");
            set(&mut opts, "mode", "websocket");
            put(&mut opts, "host", either("host", "obfs-host"));
            put(&mut opts, "path", arg("path"));
            // 上游看整串里有没有 `tls` 三个字，域名里带它也算；这里只认单独的那一项
            let on = |a: &str| a == "tls" || a.strip_prefix("tls=").is_some_and(truthy);
            flag(&mut opts, "tls", args.split(';').any(on));
        } else {
            return None;
        }
        set(&mut m, "plugin-opts", opts);
    }
    Some((link.name, m))
}

fn trojan(rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    // 整个用户部分就是密码：没转义的冒号也算在内（上游只取冒号前面）
    let password = percent_decode(&link.user);
    if password.is_empty() {
        return None;
    }
    let mut m = base("trojan", &link.host, link.port()?);
    set(&mut m, "password", password);
    set(&mut m, "udp", true);
    put(&mut m, "sni", link.get("sni"));
    list(&mut m, "alpn", link.get("alpn"));
    flag(
        &mut m,
        "skip-cert-verify",
        truthy(link.get("allowInsecure")),
    );
    let network = link.get("type").to_ascii_lowercase();
    put(&mut m, "network", &network);
    match network.as_str() {
        "ws" | "httpupgrade" => {
            let opts = ws_opts(&mut m, &network, link.get("path"), link.get("host"));
            nest(&mut m, "ws-opts", opts);
        }
        "grpc" => {
            let mut opts = Mapping::new();
            put(&mut opts, "grpc-service-name", link.get("serviceName"));
            nest(&mut m, "grpc-opts", opts);
        }
        _ => {}
    }
    let fp = Some(link.get("fp")).filter(|v| !v.is_empty());
    set(&mut m, "client-fingerprint", fp.unwrap_or("chrome"));
    put(&mut m, "fingerprint", link.get("pcs"));
    Some((link.name, m))
}

/// `ws-opts`。httpupgrade 在内核里也是 ws，另加一个开关
fn ws_opts(m: &mut Mapping, network: &str, path: &str, host: &str) -> Mapping {
    let (mut opts, mut headers) = (Mapping::new(), Mapping::new());
    put(&mut opts, "path", path);
    put(&mut headers, "Host", host);
    nest(&mut opts, "headers", headers);
    if network == "httpupgrade" {
        set(m, "network", "ws");
        set(&mut opts, "v2ray-http-upgrade", true);
    }
    opts
}

/// ws 早发数据
fn early_data(opts: &mut Mapping, network: &str, ed: Option<u32>, eh: &str) {
    match ed {
        Some(ed) if network == "ws" => {
            set(opts, "max-early-data", ed);
            set(opts, "early-data-header-name", "Sec-WebSocket-Protocol");
        }
        Some(_) => set(opts, "v2ray-http-upgrade-fast-open", true),
        None => {}
    }
    put(opts, "early-data-header-name", eh);
}

/// vless、vmess 的链接写法（Xray 的分享格式，`XTLS/Xray-core` 讨论 716）
fn xray(kind: &str, rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    let uuid = percent_decode(link.user.split(':').next()?);
    if uuid.is_empty() {
        return None;
    }
    let mut m = base(kind, &link.host, link.port()?);
    set(&mut m, "uuid", uuid);
    set(&mut m, "udp", true);
    let security = link.get("security").to_ascii_lowercase();
    if security.ends_with("tls") || security == "reality" {
        set(&mut m, "tls", true);
        let fp = Some(link.get("fp")).filter(|v| !v.is_empty());
        set(&mut m, "client-fingerprint", fp.unwrap_or("chrome"));
        list(&mut m, "alpn", link.get("alpn"));
        put(&mut m, "fingerprint", link.get("pcs"));
    }
    put(&mut m, "servername", link.get("sni"));
    if !link.get("pbk").is_empty() {
        let mut reality = Mapping::new();
        set(&mut reality, "public-key", link.get("pbk"));
        put(&mut reality, "short-id", link.get("sid"));
        let pq = link.get("support-x25519mlkem768");
        flag(&mut reality, "support-x25519mlkem768", truthy(pq));
        set(&mut m, "reality-opts", reality);
    }
    match link.get("packetEncoding") {
        "none" => {}
        "packet" => set(&mut m, "packet-addr", true),
        _ => set(&mut m, "xudp", true),
    }
    let mut network = link.get("type").to_ascii_lowercase();
    if network.is_empty() {
        network = "tcp".into();
    }
    if network == "tcp" && link.get("headerType").eq_ignore_ascii_case("http") {
        network = "http".into();
    } else if network == "http" {
        network = "h2".into();
    }
    set(&mut m, "network", network.as_str());
    let (path, host) = (link.get("path"), link.get("host"));
    let or_root = if path.is_empty() { "/" } else { path };
    let mut opts = Mapping::new();
    let key = match network.as_str() {
        "http" => {
            put(&mut opts, "method", link.get("method"));
            single(&mut opts, "path", or_root);
            let mut headers = Mapping::new();
            single(&mut headers, "Host", host);
            nest(&mut opts, "headers", headers);
            "http-opts"
        }
        "h2" => {
            set(&mut opts, "path", or_root);
            single(&mut opts, "host", host);
            "h2-opts"
        }
        "ws" | "httpupgrade" => {
            opts = ws_opts(&mut m, &network, path, host);
            let ed = match link.get("ed") {
                "" => None,
                ed => Some(ed.parse().ok()?),
            };
            early_data(&mut opts, &network, ed, link.get("eh"));
            "ws-opts"
        }
        "grpc" => {
            put(&mut opts, "grpc-service-name", link.get("serviceName"));
            "grpc-opts"
        }
        // ponytail: `extra` 里那一大串调优参数没转（上游 `parseXHTTPExtra`），靠它才能连的节点用不了；要时照着补
        "xhttp" => {
            put(&mut opts, "path", path);
            put(&mut opts, "host", host);
            put(&mut opts, "mode", link.get("mode"));
            "xhttp-opts"
        }
        _ => "",
    };
    nest(&mut m, key, opts);
    if kind == "vless" {
        put(&mut m, "flow", &link.get("flow").to_ascii_lowercase());
        put(&mut m, "encryption", link.get("encryption"));
    } else {
        set(&mut m, "alterId", 0);
        let cipher = Some(link.get("encryption")).filter(|v| !v.is_empty());
        set(&mut m, "cipher", cipher.unwrap_or("auto"));
    }
    Some((link.name, m))
}

/// 两种写法：和 vless 一样的链接，或 v2rayN 的 base64 JSON
fn vmess(rest: &str) -> Option<(String, Mapping)> {
    let (body, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    // base64 里没有 `@`；名称里可以有
    if body.contains('@') {
        return xray("vmess", rest);
    }
    let json = b64_decode(body.trim_end_matches('/'))?;
    let v: serde_json::Value = serde_json::from_slice(&json).ok()?;
    // 端口、aid 有的面板写数字，有的写字符串
    let get = |key: &str| match &v[key] {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let (server, uuid) = (get("add"), get("id"));
    if server.is_empty() || uuid.is_empty() {
        return None;
    }
    let mut m = base("vmess", &server, number(&get("port"))?);
    set(&mut m, "uuid", uuid);
    set(&mut m, "udp", true);
    set(&mut m, "xudp", true);
    set(&mut m, "alterId", get("aid").parse::<u16>().unwrap_or(0));
    let cipher = Some(get("scy")).filter(|c| !c.is_empty());
    set(&mut m, "cipher", cipher.unwrap_or_else(|| "auto".into()));
    // 多数写 `"tls"`，也有面板写布尔
    let tls = v["tls"] == true || get("tls").to_ascii_lowercase().ends_with("tls");
    flag(&mut m, "tls", tls);
    if tls || v["tls"].is_string() {
        list(&mut m, "alpn", &get("alpn"));
    }
    put(&mut m, "servername", &get("sni"));
    let mut network = get("net").to_ascii_lowercase();
    if get("type") == "http" {
        network = "http".into();
    } else if network == "http" {
        network = "h2".into();
    }
    put(&mut m, "network", &network);
    let (path, host) = (get("path"), get("host"));
    let or_root = if path.is_empty() { "/" } else { &path };
    let mut opts = Mapping::new();
    let key = match network.as_str() {
        "http" => {
            single(&mut opts, "path", or_root);
            let mut headers = Mapping::new();
            single(&mut headers, "Host", &host);
            nest(&mut opts, "headers", headers);
            "http-opts"
        }
        "h2" => {
            set(&mut opts, "path", or_root);
            single(&mut opts, "host", &host);
            "h2-opts"
        }
        "ws" | "httpupgrade" => {
            // 早发数据的设置带在路径里，`ed` 拿出来后从路径里去掉
            let (file, query) = or_root.split_once('?').unwrap_or((or_root, ""));
            let mut ed = None;
            let kept: Vec<_> = query
                .split('&')
                .filter(
                    |kv| match kv.strip_prefix("ed=").and_then(|v| v.parse().ok()) {
                        Some(n) => {
                            ed = Some(n);
                            false
                        }
                        None => !kv.is_empty(),
                    },
                )
                .collect();
            let path = match (ed, kept.is_empty()) {
                (None, _) => or_root.to_string(),
                (_, true) => file.to_string(),
                (_, false) => format!("{file}?{}", kept.join("&")),
            };
            opts = ws_opts(&mut m, &network, &path, &host);
            let eh = query.split('&').find_map(|kv| kv.strip_prefix("eh="));
            early_data(&mut opts, &network, ed, &percent_decode(eh.unwrap_or("")));
            "ws-opts"
        }
        "grpc" => {
            put(&mut opts, "grpc-service-name", &path);
            "grpc-opts"
        }
        _ => "",
    };
    nest(&mut m, key, opts);
    let name = Some(get("ps")).filter(|n| !n.is_empty());
    Some((name.unwrap_or_else(|| percent_decode(fragment)), m))
}

fn hysteria2(rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    // 端口可以是一段（`443,5000-6000`）：第一个当端口，整段给内核跳着用
    let port = match link.port.split([',', '-']).next()? {
        "" => 443,
        first => number(first)?,
    };
    let mut m = base("hysteria2", &link.host, port);
    let hops = link.port.contains([',', '-']);
    put(
        &mut m,
        "ports",
        if hops { &link.port } else { link.get("mport") },
    );
    put(&mut m, "password", &percent_decode(&link.user));
    put(&mut m, "obfs", link.get("obfs"));
    put(&mut m, "obfs-password", link.get("obfs-password"));
    put(&mut m, "sni", link.get("sni"));
    flag(&mut m, "skip-cert-verify", truthy(link.get("insecure")));
    list(&mut m, "alpn", link.get("alpn"));
    put(&mut m, "fingerprint", link.get("pinSHA256"));
    put(&mut m, "up", link.get("up"));
    put(&mut m, "down", link.get("down"));
    Some((link.name, m))
}

fn hysteria(rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    let speed = |short, long| {
        Some(link.get(short))
            .filter(|v| !v.is_empty())
            .unwrap_or(link.get(long))
    };
    let (up, down) = (speed("up", "upmbps"), speed("down", "downmbps"));
    // 内核两个都要，缺一个整份配置就过不了自检
    if up.is_empty() || down.is_empty() {
        return None;
    }
    let mut m = base("hysteria", &link.host, link.port()?);
    put(&mut m, "auth_str", link.get("auth"));
    put(&mut m, "sni", link.get("peer"));
    flag(&mut m, "skip-cert-verify", truthy(link.get("insecure")));
    set(&mut m, "up", up);
    set(&mut m, "down", down);
    put(&mut m, "protocol", link.get("protocol"));
    put(&mut m, "obfs", link.get("obfs"));
    list(&mut m, "alpn", link.get("alpn"));
    Some((link.name, m))
}

/// `uuid:密码` 是版本 5，只有一段的是版本 4 的 token
fn tuic(rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    if link.user.is_empty() {
        return None;
    }
    let mut m = base("tuic", &link.host, link.port()?);
    match link.user.split_once(':') {
        Some((uuid, password)) => {
            set(&mut m, "uuid", percent_decode(uuid));
            set(&mut m, "password", percent_decode(password));
        }
        None => set(&mut m, "token", percent_decode(&link.user)),
    }
    set(&mut m, "udp", true);
    put(
        &mut m,
        "congestion-controller",
        link.get("congestion_control"),
    );
    put(&mut m, "udp-relay-mode", link.get("udp_relay_mode"));
    list(&mut m, "alpn", link.get("alpn"));
    put(&mut m, "sni", link.get("sni"));
    flag(&mut m, "disable-sni", link.get("disable_sni") == "1");
    Some((link.name, m))
}

fn anytls(rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    let password = percent_decode(link.user.split_once(':').map_or(&link.user, |(_, p)| p));
    if password.is_empty() {
        return None;
    }
    let mut m = base("anytls", &link.host, link.port()?);
    set(&mut m, "password", password);
    put(&mut m, "sni", link.get("sni"));
    flag(&mut m, "skip-cert-verify", link.get("insecure") == "1");
    put(&mut m, "fingerprint", link.get("hpkp"));
    set(&mut m, "udp", true);
    Some((link.name, m))
}

/// 整个是 base64：`主机:端口:协议:加密:混淆:密码/?参数`，密码和参数又各自是 base64
fn ssr(rest: &str) -> Option<(String, Mapping)> {
    let (body, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let plain = decoded(body.trim_end_matches('/'))?;
    let (main, args) = plain.split_once("/?").unwrap_or((&plain, ""));
    // 从右往左拆：IPv6 的服务器地址里有冒号
    let mut fields = main.rsplitn(6, ':');
    let mut field = || fields.next();
    let (password, obfs, method, protocol) = (field()?, field()?, field()?, field()?);
    let (port, server) = (field()?, field()?.trim_matches(['[', ']']));
    if server.is_empty() {
        return None;
    }
    let arg = |key: &str| {
        let mut pairs = args.split('&').filter_map(|kv| kv.split_once('='));
        let value = pairs
            .find(|(k, _)| *k == key)
            .map(|(_, v)| percent_decode(v));
        value.and_then(|v| decoded(&v)).unwrap_or_default()
    };
    let mut m = base("ssr", server, number(port)?);
    set(&mut m, "cipher", method);
    set(&mut m, "password", decoded(password)?);
    set(&mut m, "obfs", obfs);
    set(&mut m, "protocol", protocol);
    set(&mut m, "udp", true);
    put(&mut m, "obfs-param", &arg("obfsparam"));
    put(&mut m, "protocol-param", &arg("protoparam"));
    let name = Some(arg("remarks")).filter(|n| !n.is_empty());
    Some((name.unwrap_or_else(|| percent_decode(fragment)), m))
}

fn socks(rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    let (username, password) = match link.user.split_once(':') {
        Some((name, password)) => (percent_decode(name), percent_decode(password)),
        // 有的写法把 `用户:密码` 整个做了 base64
        None => {
            let user = percent_decode(&link.user);
            match decoded(&user).as_deref().and_then(|p| p.split_once(':')) {
                Some((name, password)) => (name.into(), password.into()),
                None => (user, String::new()),
            }
        }
    };
    let mut m = base("socks5", &link.host, link.port()?);
    put(&mut m, "username", &username);
    put(&mut m, "password", &password);
    Some((link.name, m))
}

/// naive 和 snell 没有官方的链接写法，按常见的认
fn naive(rest: &str, quic: bool) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    let (username, password) = link.user.split_once(':')?;
    let (username, password) = (percent_decode(username), percent_decode(password));
    // 中转时两个都要，缺了整份配置应用不上
    if username.is_empty() || password.is_empty() {
        return None;
    }
    let port = match link.port.as_str() {
        "" => 443,
        port => number(port)?,
    };
    let mut m = base("naive", &link.host, port);
    set(&mut m, "username", username);
    set(&mut m, "password", password);
    put(&mut m, "sni", link.get("sni"));
    flag(&mut m, "quic", quic);
    if link.get("uot") == "0" {
        set(&mut m, "udp-over-tcp", false);
    }
    Some((link.name, m))
}

fn snell(rest: &str) -> Option<(String, Mapping)> {
    let link = split(rest)?;
    let user = Some(percent_decode(&link.user)).filter(|u| !u.is_empty());
    let psk = user.unwrap_or_else(|| link.get("psk").into());
    let version = match link.get("version") {
        "" => 4,
        v => v.parse::<u8>().ok().filter(|v| (1..=6).contains(v))?,
    };
    if psk.is_empty() {
        return None;
    }
    let mut m = base("snell", &link.host, link.port()?);
    set(&mut m, "psk", psk);
    set(&mut m, "version", version);
    if !matches!(link.get("obfs"), "" | "none" | "off") {
        let mut opts = Mapping::new();
        set(&mut opts, "mode", link.get("obfs"));
        put(&mut opts, "host", link.get("obfs-host"));
        set(&mut m, "obfs-opts", opts);
    }
    if version >= 4 {
        put(&mut m, "userkey", link.get("userkey"));
        if version == 6 {
            put(&mut m, "mode", link.get("mode"));
        }
        // 版本 4 起交给 sing-box；更早的 sing-box 不支持，留给 mihomo
        set(&mut m, FORCED, true);
    }
    Some((link.name, m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::b64;
    use serde_yaml_ng::Value;

    const UUID: &str = "11111111-2222-3333-4444-555555555555";
    const PSK: &str = "0123456789abcdef0123456789abcdef";
    /// reality 的公钥要是 32 字节的 base64url，内核才认
    const PBK: &str = "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc";

    /// 一种写法一条：链接，和转出来的整个节点
    fn cases() -> Vec<(String, String)> {
        let ss = |rest: &str| format!("ss://{}@{rest}", b64(b"aes-128-gcm:pw"));
        let node = |name: &str, server: &str, port: u16, rest: &str| {
            format!(
                "{{name: {name}, type: ss, server: {server}, port: {port}, cipher: aes-128-gcm, password: pw, udp: true{rest}}}"
            )
        };
        let pcs = "ab".repeat(32);
        let vless = |q: &str| format!("vless://{UUID}@a.example:443?{q}");
        let vless_node = |name: &str, rest: &str| {
            format!(
                "{{name: {name}, type: vless, server: a.example, port: 443, uuid: {UUID}, udp: true, {rest}}}"
            )
        };
        let vmess = |json: &str| format!("vmess://{}", b64(json.replace("ID", UUID).as_bytes()));
        let vmess_node = |name: &str, port: u16, rest: &str| {
            format!(
                "{{name: '{name}', type: vmess, server: a.example, port: {port}, uuid: {UUID}, udp: true, xudp: true, {rest}}}"
            )
        };
        let tls = "tls: true, client-fingerprint: chrome";
        let url = |s: &str| {
            b64(s.as_bytes())
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_")
        };
        let ssr = format!(
            "a.example:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:{}/?obfsparam={}&protoparam={}&remarks={}&group={}",
            url("pw"),
            url("o.example"),
            url("1:x"),
            url("名 ssr"),
            url("g")
        );
        let mut all = vec![
            // ss：用户部分 base64、明文、整段 base64；插件、IPv6、名称
            (ss("a.example:8388#ss1"), node("ss1", "a.example", 8388, "")),
            (
                "ss://2022-blake3-aes-128-gcm:MTIzNDU2Nzg5MDEyMzQ1Ng%3D%3D@a.example:8388#ss2".into(),
                "{name: ss2, type: ss, server: a.example, port: 8388, cipher: 2022-blake3-aes-128-gcm, password: 'MTIzNDU2Nzg5MDEyMzQ1Ng==', udp: true}".into(),
            ),
            // 这条带补位的 `=`：上游只认不带的，这里两种都收
            (
                format!("ss://{}#ss3", b64(b"chacha20-ietf-poly1305:p@w@a.example:8389")),
                "{name: ss3, type: ss, server: a.example, port: 8389, cipher: chacha20-ietf-poly1305, password: 'p@w', udp: true}".into(),
            ),
            (
                ss("a.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dh.example&uot=1#obfs"),
                node("obfs", "a.example", 8388, ", udp-over-tcp: true, plugin: obfs, plugin-opts: {mode: http, host: h.example}"),
            ),
            (
                ss("a.example:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dh.example%3Bpath%3D%2Fws%3Btls&udp-over-tcp=true#v2"),
                node("v2", "a.example", 443, ", udp-over-tcp: true, plugin: v2ray-plugin, plugin-opts: {mode: websocket, host: h.example, path: /ws, tls: true}"),
            ),
            (ss("[2001:db8::1]:8388#%E9%A6%99"), node("香", "'2001:db8::1'", 8388, "")),
            (ss("a.example:8390").replace("ss://", "SS://"), node("'a.example:8390'", "a.example", 8390, "")),
            // trojan。ws 的 `Host` 上游没带，链接里给了就该带上
            (
                format!("trojan://p%40w%3A1@a.example:443?sni=s.example&alpn=h2%2Chttp%2F1.1&allowInsecure=1&type=ws&path=%2Fws&host=h.example&fp=firefox&pcs={pcs}#tj"),
                format!("{{name: tj, type: trojan, server: a.example, port: 443, password: 'p@w:1', udp: true, sni: s.example, alpn: [h2, http/1.1], skip-cert-verify: true, network: ws, ws-opts: {{path: /ws, headers: {{Host: h.example}}}}, client-fingerprint: firefox, fingerprint: {pcs}}}"),
            ),
            (
                "trojan://007@a.example:443?type=grpc&serviceName=svc#tj-grpc".into(),
                "{name: tj-grpc, type: trojan, server: a.example, port: 443, password: '007', udp: true, network: grpc, grpc-opts: {grpc-service-name: svc}, client-fingerprint: chrome}".into(),
            ),
            (
                "trojan://pw@a.example:443/?type=httpupgrade&path=%2Fup#tj-up".into(),
                "{name: tj-up, type: trojan, server: a.example, port: 443, password: pw, udp: true, network: ws, ws-opts: {path: /up, v2ray-http-upgrade: true}, client-fingerprint: chrome}".into(),
            ),
            // vless
            (
                vless(&format!("security=reality&sni=s.example&pbk={PBK}&sid=0123abcd&flow=XTLS-RPRX-VISION&encryption=none&type=tcp&fp=safari#reality")),
                vless_node("reality", &format!("tls: true, client-fingerprint: safari, servername: s.example, reality-opts: {{public-key: {PBK}, short-id: 0123abcd}}, xudp: true, network: tcp, flow: xtls-rprx-vision, encryption: none")),
            ),
            (
                vless("security=tls&type=ws&path=%2Fws&host=h.example&ed=2048&packetEncoding=packet&alpn=h2#ws"),
                vless_node("ws", &format!("{tls}, alpn: [h2], packet-addr: true, network: ws, ws-opts: {{path: /ws, headers: {{Host: h.example}}, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}}")),
            ),
            (
                vless("type=httpupgrade&ed=1&eh=X-Early#up"),
                vless_node("up", "xudp: true, network: ws, ws-opts: {v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true, early-data-header-name: X-Early}"),
            ),
            (
                vless("type=tcp&headerType=http&host=h.example&path=%2Fp&method=GET#obfs-http"),
                vless_node("obfs-http", "xudp: true, network: http, http-opts: {method: GET, path: [/p], headers: {Host: [h.example]}}"),
            ),
            (
                vless("security=tls&type=http&host=h.example#h2"),
                vless_node("h2", &format!("{tls}, xudp: true, network: h2, h2-opts: {{path: /, host: [h.example]}}")),
            ),
            (
                vless("security=tls&type=grpc&serviceName=gs&packetEncoding=none#grpc"),
                vless_node("grpc", &format!("{tls}, network: grpc, grpc-opts: {{grpc-service-name: gs}}")),
            ),
            (
                vless("security=tls&type=xhttp&path=%2Fx&host=h.example&mode=auto#xhttp"),
                vless_node("xhttp", &format!("{tls}, xudp: true, network: xhttp, xhttp-opts: {{path: /x, host: h.example, mode: auto}}")),
            ),
            // vmess：链接写法
            (
                format!("vmess://{UUID}@a.example:443?security=tls&type=ws&path=%2Fv&host=h.example&encryption=zero#vm-url"),
                format!("{{name: vm-url, type: vmess, server: a.example, port: 443, uuid: {UUID}, udp: true, {tls}, xudp: true, network: ws, ws-opts: {{path: /v, headers: {{Host: h.example}}}}, alterId: 0, cipher: zero}}"),
            ),
            // vmess：base64 的 JSON，端口、aid 是字符串或数字
            (
                vmess(r#"{"v":"2","ps":"vm","add":"a.example","port":"443","id":"ID","aid":"0","scy":"auto","net":"ws","type":"none","host":"h.example","path":"/ws?ed=2048","tls":"tls","sni":"s.example","alpn":"h2"}"#),
                vmess_node("vm", 443, "alterId: 0, cipher: auto, tls: true, alpn: [h2], servername: s.example, network: ws, ws-opts: {path: /ws, headers: {Host: h.example}, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}"),
            ),
            (
                vmess(r#"{"ps":"vm-http","add":"a.example","port":80,"id":"ID","aid":1,"scy":"aes-128-gcm","net":"tcp","type":"http","host":"h.example","path":"/p","tls":""}"#),
                vmess_node("vm-http", 80, "alterId: 1, cipher: aes-128-gcm, network: http, http-opts: {path: [/p], headers: {Host: [h.example]}}"),
            ),
            (
                vmess(r#"{"ps":"vm-h2","add":"a.example","port":443,"id":"ID","net":"http","host":"h.example","tls":"tls"}"#),
                vmess_node("vm-h2", 443, "alterId: 0, cipher: auto, tls: true, network: h2, h2-opts: {path: /, host: [h.example]}"),
            ),
            (
                vmess(r#"{"ps":"vm-grpc","add":"a.example","port":443,"id":"ID","net":"grpc","path":"gs","tls":"tls"}"#),
                vmess_node("vm-grpc", 443, "alterId: 0, cipher: auto, tls: true, network: grpc, grpc-opts: {grpc-service-name: gs}"),
            ),
            // 没有 `ps`：上游整条丢掉，这里用“主机:端口”
            (
                vmess(r#"{"add":"a.example","port":8443,"id":"ID","net":"httpupgrade","path":"/u?ed=1&x=2"}"#),
                vmess_node("a.example:8443", 8443, "alterId: 0, cipher: auto, network: ws, ws-opts: {path: '/u?x=2', v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}"),
            ),
        ];
        let more = [
            // hysteria2：端口缺省 443，整个用户部分是密码
            (
                format!("hysteria2://p%40w+@a.example?sni=s.example&obfs=salamander&obfs-password=op&insecure=1&pinSHA256={pcs}&up=10&down=100&alpn=h3#hy2"),
                format!("{{name: hy2, type: hysteria2, server: a.example, port: 443, password: 'p@w+', sni: s.example, obfs: salamander, obfs-password: op, skip-cert-verify: true, fingerprint: {pcs}, up: '10', down: '100', alpn: [h3]}}"),
            ),
            (
                "hy2://user:pw@a.example:443,5000-6000/?sni=s.example#hop".into(),
                "{name: hop, type: hysteria2, server: a.example, port: 443, ports: '443,5000-6000', password: 'user:pw', sni: s.example}".into(),
            ),
            // `mport` 是一些面板的写法，上游不读
            (
                "hy2://pw@[2001:db8::1]:8443?mport=5000-6000#mport".into(),
                "{name: mport, type: hysteria2, server: '2001:db8::1', port: 8443, ports: 5000-6000, password: pw}".into(),
            ),
            (
                "hysteria://a.example:8443?auth=secret&peer=s.example&insecure=1&upmbps=10&downmbps=50&protocol=udp&obfs=xyz&alpn=h3#hy1".into(),
                "{name: hy1, type: hysteria, server: a.example, port: 8443, auth_str: secret, sni: s.example, skip-cert-verify: true, up: '10', down: '50', protocol: udp, obfs: xyz, alpn: [h3]}".into(),
            ),
            (
                format!("tuic://{UUID}:p%40w@a.example:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=s.example&disable_sni=1#tuic"),
                format!("{{name: tuic, type: tuic, server: a.example, port: 443, uuid: {UUID}, password: 'p@w', udp: true, congestion-controller: bbr, udp-relay-mode: native, alpn: [h3], sni: s.example, disable-sni: true}}"),
            ),
            (
                "tuic://tok@a.example:443#tuic4".into(),
                "{name: tuic4, type: tuic, server: a.example, port: 443, token: tok, udp: true}".into(),
            ),
            // 上游另外写了内核并不认的 `username`
            (
                format!("anytls://p%40w@a.example:443?sni=s.example&insecure=1&hpkp={pcs}#any"),
                format!("{{name: any, type: anytls, server: a.example, port: 443, password: 'p@w', sni: s.example, skip-cert-verify: true, fingerprint: {pcs}, udp: true}}"),
            ),
            (
                format!("ssr://{}", url(&ssr)),
                "{name: 名 ssr, type: ssr, server: a.example, port: 8388, cipher: aes-256-cfb, password: pw, obfs: tls1.2_ticket_auth, protocol: auth_aes128_md5, udp: true, obfs-param: o.example, protocol-param: '1:x'}".into(),
            ),
            // socks。上游不解用户部分里的 `%`，还会给不走 TLS 的节点写 `skip-cert-verify`
            (
                "socks5://u:p%40w@a.example:1080#s5".into(),
                "{name: s5, type: socks5, server: a.example, port: 1080, username: u, password: 'p@w'}".into(),
            ),
            (
                format!("socks://{}@a.example:1080#s64", b64(b"u:pw")),
                "{name: s64, type: socks5, server: a.example, port: 1080, username: u, password: pw}".into(),
            ),
            (
                "socks5h://a.example:1081".into(),
                "{name: 'a.example:1081', type: socks5, server: a.example, port: 1081}".into(),
            ),
            // naive、snell 上游不认
            (
                "naive+https://us%40r:p%40w@a.example:8443?sni=s.example#naive".into(),
                "{name: naive, type: naive, server: a.example, port: 8443, username: 'us@r', password: 'p@w', sni: s.example}".into(),
            ),
            (
                "naive://u:p@a.example?uot=0#naive-h2".into(),
                "{name: naive-h2, type: naive, server: a.example, port: 443, username: u, password: p, udp-over-tcp: false}".into(),
            ),
            (
                "naive+quic://u:p@a.example:443#naive-quic".into(),
                "{name: naive-quic, type: naive, server: a.example, port: 443, username: u, password: p, quic: true}".into(),
            ),
            (
                format!("snell://{PSK}@a.example:443?version=4&obfs=http&obfs-host=h.example&userkey=uk#sn4"),
                format!("{{name: sn4, type: snell, server: a.example, port: 443, psk: {PSK}, version: 4, obfs-opts: {{mode: http, host: h.example}}, userkey: uk, cantabox-relay: true}}"),
            ),
            (
                format!("snell://a.example:443?psk={PSK}&obfs=none#sn-query"),
                format!("{{name: sn-query, type: snell, server: a.example, port: 443, psk: {PSK}, version: 4, cantabox-relay: true}}"),
            ),
            (
                format!("snell://{PSK}@a.example:443?version=6&mode=unshaped#sn6"),
                format!("{{name: sn6, type: snell, server: a.example, port: 443, psk: {PSK}, version: 6, mode: unshaped, cantabox-relay: true}}"),
            ),
            // v3 sing-box 不支持，留给 mihomo
            (
                format!("snell://{PSK}@a.example:443?version=3&obfs=tls#sn3"),
                format!("{{name: sn3, type: snell, server: a.example, port: 443, psk: {PSK}, version: 3, obfs-opts: {{mode: tls}}}}"),
            ),
        ];
        all.extend(more);
        all
    }

    fn yaml(text: &str) -> Value {
        serde_yaml_ng::from_str(text).unwrap()
    }

    #[test]
    fn converts_common_links() {
        for (link, want) in cases() {
            let c = convert(&link).unwrap_or_else(|e| panic!("{want}: {e}"));
            assert_eq!(
                (yaml(&c.yaml)["proxies"][0].clone(), c.skipped),
                (yaml(&want), 0)
            );
        }
    }

    fn names_and_skipped(body: &str) -> (Vec<String>, u32) {
        let c = convert(&text(body).unwrap_or_else(|| panic!("认不出是链接：{body}"))).unwrap();
        let v = yaml(&c.yaml);
        let names = v["proxies"].as_sequence().unwrap().iter();
        let names = names.map(|p| p["name"].as_str().unwrap().to_string());
        (names.collect(), c.skipped)
    }

    /// 输入框把粘贴的换行换成空格。整行当一条的话，后面的内容会进前一条：口令、令牌进了节点名称
    #[test]
    fn links_pasted_on_one_line() {
        let ss = |tail: &str| format!("ss://{}@a.example:8388{tail}", b64(b"aes-128-gcm:pw"));
        for (line, names, skipped) in [
            (
                format!(
                    "{}  {}\tmierus://u:pw@a.example",
                    ss("#香港 01"),
                    ss("#官网 https://a.example")
                ),
                // 节点名里的官网地址不是又一条链接
                &["香港 01", "官网 https://a.example"][..],
                1,
            ),
            // 开头不是认得的链接
            (format!("mierus://u:pw@a.example {}", ss("#a")), &["a"], 1),
            (format!("STATUS=x {}\r\n", ss("#a")), &["a"], 0),
            (
                format!("https://panel.example/help {}", ss("#a")),
                &["a"],
                1,
            ),
            // 带查询串的网址可能带着令牌
            (
                format!(
                    "{} https://sub.example/api?token=SECRET {}",
                    ss("#A"),
                    ss("#B")
                ),
                &["A", "B"],
                1,
            ),
            // 没写名称的后面跟网址
            (
                format!("{} https://a.example", ss("")),
                &["a.example:8388"],
                1,
            ),
        ] {
            let want = (names.iter().map(|n| n.to_string()).collect(), skipped);
            assert_eq!(names_and_skipped(&line), want, "{line}");
        }
        // 网址不能并进最后一个参数
        let line = "trojan://pw@a.example:443?sni=s.example https://a.example";
        let c = convert(&text(line).unwrap()).unwrap();
        assert_eq!(yaml(&c.yaml)["proxies"][0]["sni"], "s.example");
        assert_eq!(c.only.as_deref(), Some("a.example:443"));
    }

    /// 多行的列表一行一条：节点名里有什么都原样
    #[test]
    fn names_in_a_list_are_not_split() {
        let ss = |tail: &str| format!("ss://{}@a.example:8388{tail}", b64(b"aes-128-gcm:pw"));
        let list = format!(
            "{}\n{}\n",
            ss("#群 tg://resolve?domain=abc"),
            ss("#官网 https://a.example/?ref=1 ss://不是链接")
        );
        let names = [
            "群 tg://resolve?domain=abc",
            "官网 https://a.example/?ref=1 ss://不是链接",
        ];
        for body in [list.clone(), b64(list.as_bytes())] {
            assert_eq!(
                names_and_skipped(&body),
                (names.map(String::from).into(), 0)
            );
        }
    }

    #[test]
    fn lists() {
        let one = |name: &str| format!("ss://{}@a.example:8388#{name}", b64(b"aes-128-gcm:pw"));
        let list = format!(
            "STATUS=剩余流量 1G\r\n{}\r\n{}\r\n\r\n{}\r\nmierus://u:p@a.example?port=1&protocol=TCP\r\n",
            one("%E5%90%8D"),
            one("%E5%90%8D"),
            one("PROXY")
        );
        let encoded = b64(list.as_bytes());
        // 明文、base64、按 76 个字换行的 base64、带 BOM
        let wrapped: Vec<_> = encoded
            .as_bytes()
            .chunks(76)
            .map(String::from_utf8_lossy)
            .collect();
        for body in [
            list.clone(),
            encoded.clone(),
            wrapped.join("\n"),
            format!("\u{feff}{list}"),
        ] {
            let c = convert(&text(&body).unwrap()).unwrap();
            assert_eq!(c.skipped, 1);
            let v = yaml(&c.yaml);
            let names: Vec<_> = v["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .map(|p| p["name"].as_str().unwrap())
                .collect();
            assert_eq!(names, ["名", "名 2", "PROXY 2"]);
            assert_eq!(
                v["proxy-groups"],
                yaml(
                    "[{name: PROXY, type: select, proxies: [AUTO, 名, 名 2, PROXY 2]}, {name: AUTO, type: url-test, proxies: [名, 名 2, PROXY 2], url: 'https://www.gstatic.com/generate_204', interval: 300}]"
                )
            );
            assert_eq!(
                v["rules"],
                yaml(
                    "['GEOIP,LAN,DIRECT,no-resolve', 'GEOSITE,cn,DIRECT', 'GEOIP,CN,DIRECT', 'MATCH,PROXY']"
                )
            );
        }
        // 缺了内核要的东西只跳过那一条：留着整份都过不了自检
        for bad in [
            "ss://YWVzLTEyOC1nY206cHc@a.example#no-port",
            "trojan://a.example:443#no-password",
            "hysteria://a.example:443?auth=x&upmbps=1#no-down",
            "naive://u@a.example:443#no-password",
            "snell://a.example:443?version=4#no-psk",
            "snell://k@a.example:443?version=9#no-such-version",
            "snell://k@a.example#no-port",
            // 认不出的插件、缺了插件方式的：丢掉插件就成了另一种节点
            "ss://YWVzLTEyOC1nY206cHc@a.example:443?plugin=shadow-tls%3Bhost%3Dh.example#shadow-tls",
            "ss://YWVzLTEyOC1nY206cHc@a.example:443?plugin=shadow-tls#shadow-tls-bare",
            "ss://YWVzLTEyOC1nY206cHc@a.example:443?plugin=obfs-local#obfs-no-mode",
            "ss://YWVzLTEyOC1nY206cHc@a.example:443?plugin=v2ray-plugin%3Bmode%3Dquic#quic",
        ] {
            let c = convert(&format!("{}\n{bad}", one("x"))).unwrap();
            assert_eq!(c.skipped, 1, "{bad}");
            assert_eq!(yaml(&c.yaml)["proxies"].as_sequence().unwrap().len(), 1);
        }
        // 一条都认不出：报错里不带链接的内容
        let e = convert("mierus://u:SECRET@a.example?port=1&protocol=TCP\nss://SECRET\ntrojan://SECRET@a.example").err().unwrap();
        assert!(!e.contains("SECRET") && !e.contains("a.example"), "{e}");
        for other in [
            "proxies: []",
            "https://x/sub",
            "http://x/sub",
            "/a/b",
            "<html>",
            "",
        ] {
            assert!(text(other).is_none(), "{other}");
        }
        // 别名炸弹不能解析，也不当链接列表
        let (ones, refs) = ("x,".repeat(1000), "*a,".repeat(1000));
        assert!(text(&format!("a: &a [{ones}]\nb: [{refs}]\nnote: |\n  ss://x\n")).is_none());
        // 网页和别的配置里也会有以链接开头的行；整份 base64 过的也一样
        for other in [
            "<textarea>\nss://x\n</textarea>",
            "  <!DOCTYPE html>\nvless://x",
            "proxies: []\nnote: |\n  ss://x\n",
            "proxy-providers: {}\nnote: |\n  ss://x\n",
            "outbounds: []\nnote: |\n  ss://x\n",
        ] {
            assert!(text(other).is_none(), "{other}");
            assert!(text(&b64(other.as_bytes())).is_none(), "base64：{other}");
        }
    }

    /// 节点名，按顺序
    fn names(c: &Converted) -> Vec<String> {
        let v = yaml(&c.yaml);
        let nodes = v["proxies"].as_sequence().unwrap().iter();
        nodes.map(|p| p["name"].as_str().unwrap().into()).collect()
    }

    /// 组名、内核自带的出站名，节点不能占；带编号的名字被占了就接着往后
    #[test]
    fn taken_names_are_numbered() {
        let one = |name: &str| format!("trojan://pw@a.example:443#{name}");
        for reserved in [
            "PROXY",
            "AUTO",
            "GLOBAL",
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "PASS",
            "COMPATIBLE",
        ] {
            let c = convert(&one(reserved)).unwrap();
            assert_eq!(names(&c), [format!("{reserved} 2")]);
        }
        let c = convert(&["x 2", "x", "x", "x"].map(one).join("\n")).unwrap();
        assert_eq!(names(&c), ["x 2", "x", "x 3", "x 4"]);
    }

    /// 几万条同名的列表不能卡住：每次都从 2 试起是平方级（32000 条实测 19 秒）
    #[test]
    fn same_names_stay_quick() {
        let mut taken = Default::default();
        let start = std::time::Instant::now();
        let mut last = String::new();
        for i in 0..20_000 {
            last = unused_name("同名", &mut taken);
            assert!(start.elapsed().as_secs() < 10, "10 秒只起了 {i} 个名字");
        }
        assert_eq!(last, "同名 20000");
    }

    #[test]
    fn at_most_ten_thousand_nodes() {
        let lines: Vec<_> = (0..10_001)
            .map(|i| format!("trojan://pw@a.example:443#n{i}"))
            .collect();
        for (count, skipped) in [(10_000, 0), (10_001, 1)] {
            let c = convert(&lines[..count].join("\n")).unwrap();
            assert_eq!((names(&c).len(), c.skipped), (10_000, skipped));
        }
    }

    /// `tls` 单独写、写 `=1`、写 `=true` 都算开；没写方式的是 v2ray-plugin 自己的缺省 websocket
    #[test]
    fn v2ray_plugin_spellings() {
        for (args, want) in [
            ("%3Btls", "{mode: websocket, tls: true}"),
            ("%3Btls%3D1", "{mode: websocket, tls: true}"),
            ("%3Btls%3Dtrue", "{mode: websocket, tls: true}"),
            ("%3Btls%3D0", "{mode: websocket}"),
            ("", "{mode: websocket}"),
        ] {
            let link = format!("ss://YWVzLTEyOC1nY206cHc@a.example:443?plugin=v2ray-plugin{args}");
            let node = yaml(&convert(&link).unwrap().yaml)["proxies"][0].clone();
            assert_eq!(node["plugin"].as_str(), Some("v2ray-plugin"), "{args}");
            assert_eq!(node["plugin-opts"], yaml(want), "{args}");
        }
    }

    #[test]
    fn vmess_json_tls_can_be_a_bool_and_the_name_can_have_an_at() {
        let node = |tls: &str, fragment: &str| {
            let json = format!(
                r#"{{"add":"a.example","port":443,"id":"{UUID}","tls":{tls},"alpn":"h2"}}"#
            );
            let c = convert(&format!("vmess://{}{fragment}", b64(json.as_bytes()))).unwrap();
            yaml(&c.yaml)["proxies"][0].clone()
        };
        let on = node("true", "#me@home");
        assert_eq!(on["name"].as_str(), Some("me@home"));
        assert_eq!(on["tls"], Value::from(true));
        assert_eq!(on["alpn"], yaml("[h2]"));
        assert!(node("false", "").get("tls").is_none());
    }

    /// 转出来的是 YAML 1.2：`1_000` 不带引号，交给内核前要经 `to_mihomo` 写成字符串
    #[test]
    fn number_like_passwords_stay_strings() {
        let c = convert("trojan://1_000@a.example:443").unwrap();
        let relay = crate::config::relay::RelayParams::fresh();
        let (settings, params) = (Default::default(), Default::default());
        let built = crate::config::build_cantabox(&c.yaml, &settings, &params, &relay).unwrap();
        let v: serde_json::Value = serde_json::from_str(&built.mihomo).unwrap();
        assert_eq!(v["proxies"][0]["password"], "1_000");
    }

    /// 上面全部节点转出来的配置，按应用里走的路（CantaBox 类型）生成后过两个真内核的自检
    #[test]
    fn kernel_accepts_it() {
        use crate::config::relay::RelayParams;
        use crate::kernel::{Flavor, check};
        let find = |var: &str, name: &str| {
            let p = std::env::var_os(var)
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("spikes/relay/bin")
                        .join(name)
                });
            p.exists().then_some(p)
        };
        let links: Vec<_> = cases().into_iter().map(|(link, _)| link).collect();
        let c = convert(&links.join("\n")).unwrap();
        assert_eq!(c.skipped, 0);
        let (settings, params) = (Default::default(), Default::default());
        let relay_params = RelayParams::fresh();
        let built =
            crate::config::build_cantabox(&c.yaml, &settings, &params, &relay_params).unwrap();
        let relay = built.relay.unwrap();
        assert_eq!(relay.summary, "naive ×3、snell ×3");
        let d = tempfile::tempdir().unwrap();
        if let Some(bin) = find("CANTABOX_MIHOMO", "mihomo") {
            // 规则要读地理数据，缺了内核会联网去下
            use crate::update::geo::testing::{files, install};
            install(d.path(), &files("a.example"));
            let file = d.path().join("c.yaml");
            std::fs::write(&file, built.mihomo).unwrap();
            check(Flavor::Mihomo, &bin, d.path(), &file).unwrap();
        } else {
            eprintln!("跳过 mihomo：找不到内核（设置 CANTABOX_MIHOMO）");
        }
        if let Some(bin) = find("CANTABOX_SINGBOX", "sing-box") {
            let file = d.path().join("s.json");
            std::fs::write(&file, relay.singbox_json).unwrap();
            check(Flavor::SingBox, &bin, d.path(), &file).unwrap();
        } else {
            eprintln!("跳过 sing-box：找不到内核（设置 CANTABOX_SINGBOX）");
        }
    }
}
