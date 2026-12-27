//! 内核的起、停、接管、看护，和起不来时换回上一份可用配置。
use super::nodes::aim_global;
use super::{Engine, Inner, SB_GOOD};
use crate::config::{self, RunParams};
use crate::kernel::{Flavor, Kernel};
use crate::service::{self, Req, Resp, ServiceState, gateway};
use crate::store::{RunInfo, Settings, SideRun, write_private};
use std::path::Path;
use std::sync::TryLockError;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant, SystemTime};

/// 内核起来又退出、反复这样的，隔多久说一次
const QUIT_QUIET: Duration = Duration::from_secs(600);

/// 从 sing-box 的可用配置读回控制接口，回退时按原样重起
pub(super) fn singbox_run_params(path: &Path) -> Option<RunParams> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let api = &v["experimental"]["clash_api"];
    Some(RunParams {
        controller_port: api["external_controller"]
            .as_str()?
            .rsplit(':')
            .next()?
            .parse()
            .ok()?,
        secret: api["secret"].as_str()?.to_string(),
        ..Default::default()
    })
}

/// 从 good.yaml 读回 mihomo 的控制接口与密钥
fn mihomo_run_params(path: &Path) -> Option<RunParams> {
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&std::fs::read(path).ok()?).ok()?;
    Some(RunParams {
        controller_port: v
            .get("external-controller")?
            .as_str()?
            .rsplit(':')
            .next()?
            .parse()
            .ok()?,
        secret: v.get("secret")?.as_str()?.to_string(),
        ..Default::default()
    })
}

/// 切模式只改内核接口、不重写可用配置，按它重起（换内核、回退）前把模式补进去。
/// 不能等起来后再 PATCH：mihomo 先开控制接口、后读完配置，启动中的 PATCH 会被配置里的旧模式盖掉
/// （实测 400 次丢 3 次），它还会按当时的监听端口重建监听
fn sync_mode(good: &Path, mode: &str) -> Option<()> {
    let mut v: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&std::fs::read(good).ok()?).ok()?;
    if v.get("mode")?.as_str()? != mode {
        v["mode"] = mode.into();
        write_private(good, config::to_mihomo(&v).ok()?.as_bytes()).ok()?;
    }
    Some(())
}

/// 回退后还原“兼容模式”文案：sing-box 出站类型就是 relay 汇总里用的名字。
/// 按入站用户数，不按出站数：一个用户是一个节点，而一个节点可能还有 UDP 用的出站和 urltest 组
fn relay_summary(path: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let outs = v["outbounds"].as_array()?;
    let mut counts: Vec<(String, usize)> = vec![];
    for u in v["inbounds"][0]["users"].as_array()? {
        let o = outs.iter().find(|o| o["tag"] == u["username"])?;
        let t = o["type"].as_str()?.to_string();
        match counts.iter_mut().find(|c| c.0 == t) {
            Some(c) => c.1 += 1,
            None => counts.push((t, 1)),
        }
    }
    Some(
        counts
            .iter()
            .map(|(l, c)| format!("{l} ×{c}"))
            .collect::<Vec<_>>()
            .join(tr!("、", ", ")),
    )
}

/// 回退只接受位置与设置一致的好配置（3a 设计 §4.3 失败规则）：开着 TUN 时退回用户位置 = 流量悄悄直连；
/// 关着 TUN 时含 TUN 的配置只能交给服务，又违背设置。不一致就什么都不起，报错、关系统代理、60 秒后重试
fn placement_ok(f: Flavor, good: &Path, s: &Settings) -> bool {
    std::fs::read_to_string(good).is_ok_and(|c| config::wants_tun(f, &c) == s.tun)
}

impl Engine {
    /// 换过内核文件后停掉内核、按上一份可用配置重起。原来有中转的，中转也得起来
    pub(super) fn restart_good(&self, g: &mut Inner, relay: bool) -> Result<(), String> {
        self.make_way(g, &self.store.load_settings());
        // 旁路由的旧内核这时还在跑（留给服务换）：没换成不能算起来了
        let kept = g.kernel.as_ref().map(Kernel::pid);
        g.crashed = false;
        self.restore_good(g);
        let new = Self::running(g) && g.kernel.as_ref().map(Kernel::pid) != kept;
        if new && (!relay || g.relay.is_some()) {
            g.error = None;
            g.retry_apply_at = None;
            Ok(())
        } else {
            Err(tr!("内核起不来", "The core did not start").into())
        }
    }

    /// 在跑的主内核位置与设置一致（开 TUN = 在服务里）。不一致只能停旧起新：
    /// root 与非 root 不能热切换（3a 设计 §4.3）
    pub(super) fn placed(&self, g: &Inner, s: &Settings) -> bool {
        g.kernel.as_ref().is_some_and(|k| k.in_service() == s.tun)
            && !g.restart
            && !self.side_moved(g, s)
    }

    /// 主内核放在哪由配置内容决定（3a 设计 §4.3）：要 TUN 就交给服务（root）起，否则自己起。
    /// `cfg` 只会是引擎自己写的候选/好配置（合并键已展开，`wants_tun` 才看得准）。中转不走这里，永远在用户位置。
    /// 等它应答要好几秒，进程一起来就先落盘：这期间托盘没了，下次启动才找得到它。
    /// 服务里的不用记：下次启动时按孤儿经服务停掉
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_kernel(
        &self,
        g: &mut Inner,
        f: Flavor,
        bin: &Path,
        home: &Path,
        cfg: &Path,
        p: &RunParams,
        log: &Path,
    ) -> Result<Kernel, String> {
        let content = std::fs::read_to_string(cfg)
            .map_err(|e| trf!("读取配置失败：{e}", "Cannot read the config: {e}"))?;
        if config::wants_tun(f, &content) {
            let s = self.store.load_settings();
            let side = self.side_want(g.side.as_ref(), &s)?;
            let dev = side.as_ref().map(|x| x.dev.as_str());
            let k = Kernel::spawn_in_service(f, &self.svc.socket, &content, p, dev).inspect_err(
                |_| {
                    // 服务换内核换到一半失败时旧的已经停了：丢掉句柄，不算它自己退出的
                    if g.kernel.as_mut().is_some_and(|k| k.exited()) {
                        g.kernel = None;
                        g.crashed = false;
                    }
                },
            )?;
            g.restart = false;
            // 排除清单的基准在内核起来之后再取一遍：服务是停旧内核之前算的，带着旧内核的 TUN。前后两次都有的
            // 才算，起的这一会儿插上的网卡下次看护就看得出来
            g.side = side.map(|mut x| {
                if let Some(dirs) = self.side.get()
                    && let Ok(after) = gateway::others_in(&dirs.nics, &x.dev)
                {
                    x.others.retain(|n| after.contains(n));
                }
                x
            });
            Ok(k)
        } else {
            let r = Kernel::spawn(f, bin, home, cfg, p, log, |r| {
                g.starting = Some(r);
                self.persist_run(g);
            });
            g.starting = None;
            match &r {
                Ok(_) => (g.side, g.restart) = (None, false),
                Err(_) => self.persist_run(g), // 成功的由 `after_start` 落盘
            }
            r
        }
    }

    /// 起中转。同 `start_kernel`，进程一起来就记作“换到一半”，由调用方换好后清掉
    pub(super) fn start_relay(
        &self,
        g: &mut Inner,
        bin: &Path,
        cfg: &Path,
        p: &RunParams,
    ) -> Result<Kernel, String> {
        let dir = self.store.singbox_dir();
        let log = dir.join("singbox.log");
        let _ = std::fs::write(&log, "");
        let r = Kernel::spawn(Flavor::SingBox, bin, &dir, cfg, p, &log, |r| {
            g.relay_spare = Some(r);
            self.persist_run(g);
        });
        if r.is_err() {
            g.relay_spare = None;
            self.persist_run(g);
        }
        r
    }

    pub(super) fn stop_kernels(g: &mut Inner) {
        for mut k in g.kernel.take().into_iter().chain(g.relay.take()) {
            k.stop();
        }
        g.compat = None;
        g.crashed = false; // 之前退出过的也不用说了：现在停是我们要的
    }

    pub(super) fn persist_run(&self, g: &Inner) {
        let proxy = self.sysproxy_port();
        let r = match (&g.kernel, &g.params) {
            (Some(k), Some(p)) => RunInfo {
                pid: k.pid(),
                port: p.controller_port,
                secret: p.secret.clone(),
                proxy_applied: proxy.is_some(),
                proxy_port: *proxy,
                relay: g.relay.as_ref().map(Kernel::proc_ref),
                compat: g.compat.clone(),
                relay_spare: g.relay_spare.clone(),
                starting: g.starting.clone(),
                singbox: k.flavor == Flavor::SingBox,
                service: k.in_service(),
                gateway: g.side.clone().filter(|_| k.in_service()).map(|x| SideRun {
                    note: k.note.clone(),
                    ..x
                }),
            },
            _ if proxy.is_some() || g.relay_spare.is_some() || g.starting.is_some() => {
                RunInfo {
                    pid: 0,
                    port: 0,
                    secret: String::new(),
                    proxy_applied: proxy.is_some(),
                    proxy_port: *proxy,
                    // 换主内核的半路上旧中转还活着，也要记着
                    relay: g.relay.as_ref().map(Kernel::proc_ref),
                    compat: None,
                    relay_spare: g.relay_spare.clone(),
                    starting: g.starting.clone(),
                    singbox: false,
                    service: false,
                    gateway: None,
                }
            }
            _ => return self.store.clear_run(),
        };
        let _ = self.store.save_run(&r);
    }

    /// 内核起来（或接管）后的收尾：落盘运行信息、恢复各组选择、让系统代理与设置一致。
    pub(super) fn after_start(&self, g: &mut Inner, s: &Settings) {
        self.persist_run(g);
        g.applied += 1;
        if let Some(k) = &g.kernel {
            g.mode_switch = match k.flavor {
                Flavor::Mihomo => true, // 模式写在配置里
                Flavor::SingBox => {
                    // cache.db 里记着上次的模式，启动后以设置为准
                    let _ = k.api.set_mode(&s.mode);
                    k.api
                        .configs()
                        .is_ok_and(|c| c["mode-list"].as_array().is_some_and(|l| l.len() > 1))
                }
            };
        }
        if let (Some(k), Some(m)) = (
            &g.kernel,
            s.active.as_deref().and_then(|id| self.find_sub(id)),
        ) {
            for (group, name) in &m.selected {
                let _ = k.api.select(group, name); // 组或节点已不存在是正常的
            }
            if s.mode == "global" {
                aim_global(k, &m);
            }
        }
        let proxied = self.sysproxy_port().is_some();
        if s.system_proxy != proxied || Self::proxy_failed(g) {
            let _ = self.set_proxy(g, s.system_proxy);
        }
    }

    pub fn start(&self) -> Result<(), String> {
        let mut g = self.g();
        g.started = true;
        let s = self.store.load_settings();
        if self.store.settings_broken() {
            let e = tr!(
                "设置文件损坏，已按缺省设置启动；下次改设置时原文件另存为 settings.bad.json",
                "The settings file is damaged; using defaults. The old file is kept as settings.bad.json at the next change"
            );
            g.error = Some(e.into());
        }
        let wanted = s.active.is_some() && self.side_on(&s);
        if let Some(info) = self.store.load_run() {
            *self.sysproxy_port() = info
                .proxy_applied
                .then(|| info.proxy_port.unwrap_or(s.mixed_port));
            // 上次在换 sing-box 的过程中被杀：无法判断 mihomo 指向哪个，停掉换到一半的，整体重来
            let in_flight = info.relay_spare.is_some();
            let adopt = |r: &crate::store::ProcRef| Kernel::adopt(Flavor::SingBox, r, None);
            if let Some(mut sp) = info.relay_spare.as_ref().and_then(adopt) {
                sp.stop();
            }
            // 上次没等到它应答：凭密钥确认是它才能停（pid 可能已被别的进程用了），所以给它几秒。
            // ponytail: 过了 3 秒仍不应答（sing-box 首次启动在下规则集）就不管了，它可能晚些占住混合端口，
            // 那时启动会报端口被占；真有人碰到再放到后台多等一会儿
            if let Some(r) = &info.starting {
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    if let Some(mut k) = adopt(r) {
                        k.stop();
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            let flavor = if info.singbox {
                Flavor::SingBox
            } else {
                Flavor::Mihomo
            };
            let main = crate::store::ProcRef {
                pid: info.pid,
                port: info.port,
                secret: info.secret.clone(),
            };
            let svc = info.service.then_some(self.svc.socket.as_path());
            if let Some(mut k) = Kernel::adopt(flavor, &main, svc) {
                let relay = info.relay.as_ref().map(adopt);
                // 中转已死：接管来的 mihomo 配置指向空端口，不接管，整体重来。
                // 位置与设置不符（托盘在开关 TUN 的半路被杀）同样整体重来：接管了就成了开着 TUN 跑非 TUN 内核
                // （或反过来），之后的应用若失败也不会再纠正（3a 设计 §4.3 失败规则）
                let misplaced = k.in_service() != s.tun;
                let whole = !(in_flight || misplaced || matches!(relay, Some(None)));
                // 要重来的是旁路由内核时不在这里停（停了服务就撤阻断规则）：留着，下面起新的时由服务换
                if whole || wanted && k.in_service() {
                    g.params = Some(RunParams {
                        controller_port: info.port,
                        secret: info.secret,
                        ..Default::default()
                    });
                    k.note = info.gateway.as_ref().and_then(|x| x.note.clone());
                    g.kernel = Some(k);
                    g.side = info.gateway;
                } else {
                    k.stop();
                }
                if whole {
                    g.relay = relay.flatten();
                    g.compat = info.compat;
                    self.after_start(&mut g, &s);
                    return Ok(());
                }
                g.restart = g.kernel.is_some();
            }
            // mihomo 没接管上而 sing-box 还活着：别留着孤儿进程
            if let Some(mut r) = info.relay.as_ref().and_then(adopt) {
                r.stop();
            }
            if info.proxy_applied {
                let _ = self.set_proxy(&mut g, false); // 内核已不在，别让系统代理指向空端口
            }
        }
        // 服务里若还有手上没有的内核（run.json 丢了、接管不上），就是孤儿，可能还占着 TUN；用户态杀不了
        // root 进程，经服务停（3a 设计 §4.3）。要作为旁路由的不停：起新的时服务自己换，停了就撤阻断规则
        let sock = &self.svc.socket;
        if !wanted {
            // 过期的服务也能应答 `Status`、`Stop`（这两个的形状永远兼容）
            if self.side.get().is_some() {
                self.stop_router(); // 没有内核也可能还留着转发开关和阻断规则
            } else if matches!(
                service::state(sock),
                ServiceState::Ready | ServiceState::Outdated
            ) && matches!(
                service::call(sock, &Req::Status),
                Ok(Resp::Status { running: true, .. })
            ) {
                let _ = service::call(sock, &Req::Stop);
            }
        }
        if s.active.is_none() {
            return Ok(());
        }
        // 有可用配置就是以前跑起来过：这次多半是开机自动打开的，人没在看，没起来要说。
        // 要在应用之前看：成了会换掉它
        let ran = self.store.mihomo_dir().join("good.yaml").exists()
            || self.store.singbox_dir().join(SB_GOOD).exists();
        let r = self.apply_locked(&mut g);
        if let Err(e) = &r
            && ran
            && !Self::running(&mut g)
        {
            self.tell_down(e);
        }
        r
    }

    fn restore_singbox(&self, g: &mut Inner, good: &Path) {
        let s = self.store.load_settings();
        let (Ok(bin), Some(params)) = (&self.path(Flavor::SingBox), singbox_run_params(good))
        else {
            return;
        };
        if !placement_ok(Flavor::SingBox, good, &s) {
            return;
        }
        let dir = self.store.singbox_dir();
        self.make_way(g, &s);
        if let Ok(k) = self.start_kernel(
            g,
            Flavor::SingBox,
            bin,
            &dir,
            good,
            &params,
            &dir.join("main.log"),
        ) {
            g.kernel = Some(k);
            g.params = Some(params);
            self.after_start(g, &s);
        }
    }

    /// 内核没在跑、新配置又起不来：换回上一份能用的（good.yaml + singbox/good.json，或 main-good.json）。
    /// good.yaml 里写死的是当时的控制接口与密钥，所以要从它读回来，不能用新生成的。
    /// 好配置的位置与设置不一致就什么都不起（见 `placement_ok`）。
    pub(super) fn restore_good(&self, g: &mut Inner) {
        // 只在主内核没在跑、或者就要换掉它时调用：旧中转无论恢复成不成都没用了，留着会成孤儿
        if let Some(mut r) = g.relay.take() {
            r.stop();
        }
        g.compat = None;
        let sb_good = self.store.singbox_dir().join(SB_GOOD);
        if sb_good.exists() {
            return self.restore_singbox(g, &sb_good);
        }
        let Ok(bin) = &self.path(Flavor::Mihomo) else {
            return;
        };
        let s = self.store.load_settings();
        let (home, sdir) = (self.store.mihomo_dir(), self.store.singbox_dir());
        let (good, sgood) = (home.join("good.yaml"), sdir.join("good.json"));
        let Some(params) = mihomo_run_params(&good) else {
            return;
        };
        if !placement_ok(Flavor::Mihomo, &good, &s) {
            return;
        }
        let _ = sync_mode(&good, &s.mode);
        let mut relay = None;
        if sgood.exists() {
            let (Ok(sb), Some(p)) = (&self.path(Flavor::SingBox), singbox_run_params(&sgood))
            else {
                return;
            };
            match self.start_relay(g, sb, &sgood, &p) {
                Ok(k) => relay = Some(k),
                Err(_) => return,
            }
        }
        self.make_way(g, &s);
        let started = self.start_kernel(
            g,
            Flavor::Mihomo,
            bin,
            &home,
            &good,
            &params,
            &home.join("mihomo.log"),
        );
        g.relay_spare = None;
        match started {
            Ok(k) => {
                g.kernel = Some(k);
                g.params = Some(params);
                g.compat = relay.as_ref().and_then(|_| relay_summary(&sgood));
                g.relay = relay;
                self.after_start(g, &s);
            }
            Err(_) => {
                if let Some(mut r) = relay {
                    r.stop();
                }
                self.persist_run(g);
            }
        }
    }

    /// 托盘每 10 秒调用：看护内核（设计 §6）。
    pub fn tick(&self) {
        let mut g = self.g();
        let (mono, wall) = g.tick_at;
        g.tick_at = (Instant::now(), SystemTime::now());
        // 刚唤醒：挂钟走了而单调时钟没走（macOS/Linux 的单调时钟睡眠时暂停）
        let slept = g.tick_at.1.duration_since(wall).unwrap_or_default()
            > mono.elapsed() + Duration::from_secs(5);
        if slept {
            g.quit_quiet_until = None; // `Instant` 睡眠时不走：睡前的提醒不能压住唤醒后的崩溃
        }
        let mut s = self.store.load_settings();
        // 运行中手改出来的空网卡名：记下在用的那块。取不到的话应用时会报
        let _ = self.pin_dev(&mut s, g.side.as_ref());
        let has_bin = s
            .active
            .as_deref()
            .and_then(|id| self.find_sub(id))
            .is_some_and(|m| match m.kind.as_str() {
                "singbox" => self.path(Flavor::SingBox).is_ok(),
                _ => self.path(Flavor::Mihomo).is_ok(),
            });
        if has_bin {
            // 位置与设置不符也算不健康：一个 tick 内停旧起新；重试仍受 retry_apply_at 节制，
            // 回退仍受 placement_ok 限制（不会退回另一位置）
            let healthy = Self::running(&mut g)
                && self.placed(&g, &s)
                && (!slept || g.kernel.as_ref().is_some_and(|k| k.api.alive()));
            let may_retry = g.retry_apply_at.is_none_or(|t| Instant::now() >= t);
            if healthy {
                g.crashed = false; // 别的操作已经把它救回来了
            }
            if !healthy && may_retry {
                let quit = std::mem::take(&mut g.crashed);
                // 在跑过才说。一直起不来的已经说过，启动时没起来的由 `start` 说，用户操作时没起来的他看到了
                let lost = quit || g.kernel.is_some();
                self.make_way(&mut g, &s);
                // 旁路由的内核这时还留着：也要停旧起新，卡住的内核热重载救不回来
                g.restart = g.kernel.is_some();
                // ponytail: mihomo 与 sing-box 没起来时都是 60 秒重试一次；设计 §6 写“按退避重启”，要指数退避就改这里
                let r = self.apply_locked(&mut g);
                // 留着的旧内核让 `apply_locked` 以为不用等：别每个 tick 都重试
                if r.is_err() && !self.placed(&g, &s) {
                    g.retry_apply_at = Some(Instant::now() + Duration::from_secs(60));
                }
                if lost {
                    self.tell_restart(&mut g, quit, r);
                }
            } else if healthy && may_retry && g.relay.as_mut().is_some_and(|r| r.exited()) {
                // 只有中转挂了：走重载路径（新 sing-box → 重载 mihomo → 停旧），mihomo 进程不重启
                let _ = self.apply_locked(&mut g);
            }
        }
    }

    /// 看护重起过在跑的内核，告诉用户。`quit`：它是自己退出的，不是看护停掉的。
    /// 不说死其间的流量去了哪：开着 TUN 时直接连出去，只开系统代理时多半是连不上
    fn tell_restart(&self, g: &mut Inner, quit: bool, r: Result<(), String>) {
        // 正在装卸服务、换内核：内核是跟着停的，结果由那边说。拿不到才算，不等
        if matches!(self.toggling.try_lock(), Err(TryLockError::WouldBlock)) {
            return;
        }
        match (Self::running(g), r) {
            (true, _) if quit => {
                let now = Instant::now();
                if g.quit_quiet_until.is_some_and(|t| now < t) {
                    return;
                }
                g.quit_quiet_until = Some(now + QUIT_QUIET);
                self.alert(
                    tr!("内核意外退出", "The core quit unexpectedly"),
                    tr!(
                        "已重新启动。中断期间的流量可能没有经过代理",
                        "It has been restarted. Traffic in the meantime may not have gone through the proxy"
                    ),
                );
            }
            (false, Err(e)) => self.tell_down(&e),
            _ => {}
        }
    }

    /// 原因放在后面：内核自检的报错可能很长，通知会截断，要紧的那句不能被截掉
    fn tell_down(&self, e: &str) {
        let body = trf!(
            "流量现在不经过代理。原因：{e}",
            "Traffic is not going through the proxy now. Reason: {e}"
        );
        self.alert(tr!("内核未运行", "The core is not running"), &body);
    }

    /// 托盘退出（含注销、关机，见 `platform::on_exit`）。可能被调用两次
    pub fn shutdown(&self) {
        // 先关代理：注销、关机时系统只给几秒，停内核可能要等，正在起内核、重载的话引擎锁也要等
        self.quitting.store(true, Relaxed);
        let off = || {
            let mut applied = self.sysproxy_port();
            let Some(port) = *applied else { return };
            let bypass = self.store.load_settings().proxy_bypass;
            if (self.proxy.set)(port, false, &bypass).is_ok() {
                *applied = None;
                // 下面还在等的时候被杀，下次启动要知道已经关了
                if let Some(run) = self.store.load_run() {
                    let _ = self.store.save_run(&RunInfo {
                        proxy_applied: false,
                        proxy_port: None,
                        ..run
                    });
                }
            }
        };
        off();
        let upgrading = self.handed_over.load(Relaxed);
        let mut g = self.g();
        off(); // 刚才没关成的再试一次
        // 应用内升级：旁路由的内核和阻断规则留给新版接管。停内核（给服务发 `Stop`）会撤规则、还原转发，
        // 本来就开着转发的机器上，新版起来之前设备就直连了
        if upgrading && g.side.is_some() && g.kernel.as_ref().is_some_and(|k| k.in_service()) {
            self.persist_run(&g);
            self.quitting.store(false, Relaxed);
            return;
        }
        let owns = g.kernel.is_some() || g.relay.is_some() || self.sysproxy_port().is_some();
        Self::stop_kernels(&mut g);
        g.params = None;
        // 还没接管就退出：记录是上次的，留给下次启动收拾
        if g.started || owns {
            // 退出应用要让系统恢复原样，内核早就崩了的旁路由也一样
            self.stop_router();
            self.persist_run(&g); // 代理没关成就留着记录，下次启动再关
        }
        self.quitting.store(false, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::engine::ServiceCfg;
    use crate::engine::testing::{
        Down, GOOD, SB, SUPERSET, T, engine_on, engine_with_sb, idle, main_of, mihomo_pid,
        port_open, relay_creds, relay_pid, serve, socks_auth, t, t2, test_singbox, told,
        tun_setting,
    };
    #[cfg(unix)]
    use crate::engine::testing::{
        GOOD_BA, bare, engine_at, main_in_service, now_of, svc_engine, svc_status, t_svc,
    };
    use crate::kernel::kill9;
    #[cfg(unix)]
    use crate::kernel::{free_port, pid_alive};
    use crate::store::Store;
    #[cfg(unix)]
    use std::net::TcpListener;

    #[test]
    fn adopts_both_kernels_after_tray_killed() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        t.eng.add_sub("x", &url, "cantabox", None).unwrap();
        let (mh, sb) = (mihomo_pid(&t.eng), relay_pid(&t).unwrap());
        // 模拟托盘被杀：Engine 没有机会清理
        let e2 = engine_on(&t.store, &t.bin, &t.calls);
        e2.start().unwrap();
        assert_eq!(mihomo_pid(&e2), mh);
        assert_eq!(
            e2.inner.lock().unwrap().relay.as_ref().unwrap().pid(),
            sb,
            "不能再起第二个 sing-box"
        );
        assert_eq!(e2.status().compat.as_deref(), Some("naive ×1"));
    }

    #[test]
    fn relay_dead_at_start_is_not_adopted() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        t.eng.add_sub("x", &url, "cantabox", None).unwrap();
        let (mh, sb) = (mihomo_pid(&t.eng), relay_pid(&t).unwrap());
        let old_mh_ref = t
            .eng
            .inner
            .lock()
            .unwrap()
            .kernel
            .as_ref()
            .unwrap()
            .proc_ref();
        kill9(sb);
        let e2 = engine_on(&t.store, &t.bin, &t.calls);
        e2.start().unwrap();
        assert!(
            Kernel::adopt(Flavor::Mihomo, &old_mh_ref, None).is_none(),
            "配置指向空端口的旧 mihomo 应已停"
        );
        assert_ne!(mihomo_pid(&e2), mh);
        let new_sb = e2.inner.lock().unwrap().relay.as_ref().unwrap().pid();
        assert_ne!(new_sb, sb);
        assert!(e2.status().running);
        e2.shutdown();
    }

    #[test]
    fn tick_restarts_dead_relay_only() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        t.eng.add_sub("x", &url, "cantabox", None).unwrap();
        let (mh, sb) = (mihomo_pid(&t.eng), relay_pid(&t).unwrap());
        kill9(sb);
        t.eng.tick();
        assert_eq!(mihomo_pid(&t.eng), mh, "mihomo 不重启");
        assert_ne!(relay_pid(&t).unwrap(), sb);
        let (port, pw) = relay_creds(&t);
        assert!(socks_auth(port, "n0", &pw));
    }

    #[test]
    fn tick_backs_off_after_relay_restart_failure() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        let id = t.eng.add_sub("x", &url, "cantabox", None).unwrap().id();
        let sb = relay_pid(&t).unwrap();
        let meta = t.eng.subs().into_iter().find(|m| m.id == id).unwrap();
        let bad = SUPERSET.replace(
            "password: p}",
            "password: p, quic: true, congestion-controller: nonsense}",
        );
        t.store.save_sub(&meta, Some(&bad)).unwrap();
        kill9(sb);
        t.eng.tick();
        assert!(t.eng.status().error.is_some());
        assert!(t.eng.status().running, "mihomo 仍在跑");
        // 内容恢复正常，但 60 秒退避内不重试
        t.store.save_sub(&meta, Some(SUPERSET)).unwrap();
        t.eng.tick();
        assert!(
            t.eng.inner.lock().unwrap().relay.as_mut().unwrap().exited(),
            "退避期内不应重起"
        );
    }

    /// 接管来的内核一时没应答（负载高、换页）不是退出了。当成退出又停不掉它，新内核就一直报端口被占。
    /// 真要停的时候，不应答的也要停掉
    #[cfg(unix)]
    #[test]
    fn adopted_kernel_survives_a_slow_answer() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("a", &url, "mihomo", None).unwrap();
        let pid = mihomo_pid(&t.eng);
        let signal = |s| unsafe { libc::kill(pid as i32, s) };
        let e = engine_on(&t.store, &t.bin, &t.calls);
        e.start().unwrap();
        signal(libc::SIGSTOP);
        e.tick();
        signal(libc::SIGCONT);
        let after = e.inner.lock().unwrap().kernel.as_ref().map(|k| k.pid());
        signal(libc::SIGSTOP);
        e.shutdown();
        // 它是 `t.eng` 的子进程，死了要由那边回收。系统先让它查不到、再让父进程收得到，中间差一点点
        let gone = {
            let mut g = t.eng.inner.lock().unwrap();
            let k = g.kernel.as_mut().unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            while !k.exited() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            k.exited()
        };
        signal(libc::SIGKILL);
        assert_eq!((after, gone), (Some(pid), true));
        assert!(t.store.load_run().is_none());
    }

    /// 上次托盘崩溃、内核还在，这次还没来得及接管就退出（马上注销、套接字建不起来）：
    /// 记录要留着，不然旧内核成了孤儿，系统代理也没人关
    #[test]
    fn shutdown_before_start_keeps_the_record() {
        let (_d, store, eng) = idle();
        let run = serde_json::json!({
            "pid": 1, "port": 1, "secret": "s", "proxy_applied": true, "proxy_port": 9527
        });
        store
            .save_run(&serde_json::from_value(run).unwrap())
            .unwrap();
        eng.shutdown();
        assert!(store.load_run().is_some());
    }

    #[test]
    fn shutdown_stops_both_and_clears_run() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        t.eng.add_sub("x", &url, "cantabox", None).unwrap();
        let (mh_ref, sb_ref) = {
            let g = t.eng.inner.lock().unwrap();
            (
                g.kernel.as_ref().unwrap().proc_ref(),
                g.relay.as_ref().unwrap().proc_ref(),
            )
        };
        assert!(t.store.load_run().unwrap().relay.is_some());
        t.eng.shutdown();
        assert!(Kernel::adopt(Flavor::Mihomo, &mh_ref, None).is_none());
        assert!(Kernel::adopt(Flavor::SingBox, &sb_ref, None).is_none());
        assert!(t.store.load_run().is_none());
    }

    /// 内核（mihomo）被杀、新配置又起不来时，换回上一份能用的：good.yaml 里写死的是当时的控制接口，不能用新生成的
    #[test]
    fn falls_back_to_last_good_when_candidate_cannot_start() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        let id = t.eng.add_sub("x", &url, "mihomo", None).unwrap().id();
        let meta = t.eng.subs().into_iter().find(|m| m.id == id).unwrap();
        t.store
            .save_sub(&meta, Some("proxies:\n  - {name: n, type: naive}\n"))
            .unwrap();
        kill9(mihomo_pid(&t.eng));
        t.eng.tick();
        assert!(t.eng.status().running, "应换回上一份能用的配置");
        assert!(t.eng.status().error.is_some(), "失败原因仍要报告");
    }

    #[test]
    fn falls_back_to_last_good_pair_in_compat_mode() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        let id = t.eng.add_sub("x", &url, "cantabox", None).unwrap().id();
        let meta = t.eng.subs().into_iter().find(|m| m.id == id).unwrap();
        let bad = SUPERSET.replace(
            "password: p}",
            "password: p, quic: true, congestion-controller: nonsense}",
        );
        t.store.save_sub(&meta, Some(&bad)).unwrap();
        kill9(mihomo_pid(&t.eng));
        t.eng.tick();
        assert!(t.eng.status().running);
        assert_eq!(t.eng.status().compat.as_deref(), Some("naive ×1"));
        let (port, pw) = relay_creds(&t);
        assert!(socks_auth(port, "n0", &pw), "回退后中转也要在");
        assert!(relay_pid(&t).is_some());
    }

    #[test]
    fn restart_during_swap_cleans_everything() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        t.eng.add_sub("x", &url, "cantabox", None).unwrap();
        let (mh, sb) = (mihomo_pid(&t.eng), relay_pid(&t).unwrap());
        // 模拟托盘在“新 sing-box 已起、mihomo 还没切过去”时被杀：run.json 里记着换到一半的那个
        let r = crate::config::relay::RelayParams::fresh();
        let mut root = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(SUPERSET).unwrap();
        let relay = crate::config::relay::split(root.as_mapping_mut().unwrap(), &r)
            .unwrap()
            .unwrap();
        let dir = t.store.singbox_dir();
        let cfg = dir.join("spare.json");
        std::fs::write(&cfg, relay.singbox_json).unwrap();
        let spare = Kernel::spawn(
            Flavor::SingBox,
            &test_singbox().unwrap(),
            &dir,
            &cfg,
            &RunParams {
                controller_port: r.controller_port,
                secret: r.secret.clone(),
                ..Default::default()
            },
            &dir.join("spare.log"),
            |_| {},
        )
        .unwrap();
        let mut info = t.store.load_run().unwrap();
        info.relay_spare = Some(spare.proc_ref());
        t.store.save_run(&info).unwrap();
        let spare_ref = spare.proc_ref();
        std::mem::forget(spare);
        let e2 = engine_on(&t.store, &t.bin, &t.calls);
        e2.start().unwrap();
        assert!(
            Kernel::adopt(Flavor::SingBox, &spare_ref, None).is_none(),
            "换到一半的 sing-box 应被停掉"
        );
        assert_ne!(mihomo_pid(&e2), mh, "状态不明时不接管，整体重来");
        assert_ne!(e2.inner.lock().unwrap().relay.as_ref().unwrap().pid(), sb);
        assert!(e2.status().running);
        e2.shutdown();
    }

    /// 托盘在等内核应答时没了：下次启动要停掉那个内核，不然它一直占着混合端口
    #[test]
    fn kernel_left_mid_start_is_stopped_next_time() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        assert!(crate::kernel::wait_port(t.store.load_settings().mixed_port));
        let left = t.eng.inner.lock().unwrap().kernel.take().unwrap();
        let old = left.proc_ref();
        std::mem::forget(left);
        t.store
            .save_run(&RunInfo {
                pid: 0,
                port: 0,
                secret: String::new(),
                proxy_applied: false,
                proxy_port: None,
                relay: None,
                compat: None,
                relay_spare: None,
                starting: Some(old.clone()),
                singbox: false,
                service: false,
                gateway: None,
            })
            .unwrap();
        let e2 = Down(engine_on(&t.store, &t.bin, &t.calls));
        let r = e2.start();
        let alive = Kernel::adopt(Flavor::Mihomo, &old, None);
        let gone = alive.is_none();
        if let Some(mut k) = alive {
            k.stop();
        }
        assert!(gone, "启动到一半的内核应被停掉");
        r.unwrap();
        assert_ne!(mihomo_pid(&e2), old.pid);
        assert!(t.store.load_run().unwrap().starting.is_none());
    }

    /// 内核进程一起来就要落盘：等它应答的这几秒里托盘没了，下次启动才找得到它
    #[cfg(unix)]
    #[test]
    fn starting_kernel_is_recorded_before_it_answers() {
        use std::os::unix::fs::PermissionsExt;
        for (kind, body) in [("mihomo", GOOD), ("singbox", SB), ("cantabox", SUPERSET)] {
            let d = tempfile::tempdir().unwrap();
            let store = Store::new(d.path().join("data")).unwrap();
            store
                .save_settings(&Settings {
                    mixed_port: free_port(),
                    ..Default::default()
                })
                .unwrap();
            // 自检通过、起来后从不应答的内核
            let fake = d.path().join("fake");
            std::fs::write(
                &fake,
                "#!/bin/sh\ncase \"$1 $2\" in \"-d \"*|*\" run\") exec sleep 60;; esac\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
            let eng = engine_with_sb(&store, &fake, Ok(fake.clone()), &Default::default());
            let (url, _) = serve(body);
            let adding = std::thread::spawn(move || eng.add_sub("x", &url, kind, None));
            let deadline = Instant::now() + Duration::from_secs(5);
            let pid = loop {
                let run = store.load_run();
                if let Some(r) = run.and_then(|i| i.starting.or(i.relay_spare)) {
                    break r.pid;
                }
                assert!(Instant::now() < deadline, "{kind}：启动期间没有落盘");
                std::thread::sleep(Duration::from_millis(10));
            };
            assert!(pid_alive(pid), "{kind}");
            kill9(pid);
            assert!(adding.join().unwrap().is_err(), "{kind}");
            assert!(store.load_run().is_none(), "{kind}：没起来就不该再记着");
        }
    }

    /// 设置读不出来时按缺省值启动，要让用户知道，而不是像刚装好一样
    #[test]
    fn unreadable_settings_show_an_error() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path().to_path_buf()).unwrap();
        std::fs::write(d.path().join("settings.json"), "{\"active\": \"a").unwrap();
        let eng = engine_on(&store, Path::new("/nonexistent"), &Default::default());
        eng.start().unwrap();
        let e = eng.status().error.unwrap_or_default();
        assert!(e.contains("settings.bad.json"), "{e}");
    }

    #[test]
    fn adopts_running_kernel_after_tray_killed() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let pid = t.eng.inner.lock().unwrap().kernel.as_ref().unwrap().pid();
        // 模拟托盘被杀：Engine 不会有机会清理
        let e2 = engine_on(&t.store, &t.bin, &t.calls);
        e2.start().unwrap();
        assert_eq!(e2.inner.lock().unwrap().kernel.as_ref().unwrap().pid(), pid);
        assert!(e2.status().running);
    }

    #[test]
    fn tick_restarts_dead_kernel() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let pid = t.eng.inner.lock().unwrap().kernel.as_ref().unwrap().pid();
        kill9(pid);
        t.eng.tick();
        assert!(t.eng.status().running);
        assert_ne!(
            t.eng.inner.lock().unwrap().kernel.as_ref().unwrap().pid(),
            pid
        );
    }

    /// 内核自己退出，起回来了说一次；起不来说一次为什么，之后一直起不来不再说
    #[test]
    fn a_crashed_core_is_told() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let once = |want: &str| {
            let got = told(&t.eng);
            assert!(got.len() == 1 && got[0].contains(want), "{got:?}");
        };
        let retry = || {
            t.eng.g().retry_apply_at = None;
            t.eng.tick();
        };
        retry();
        assert_eq!(told(&t.eng), [""; 0]);

        // 画菜单时先看到的，也要说
        kill9(mihomo_pid(&t.eng));
        assert!(!t.eng.status().running);
        t.eng.tick();
        once("已重新启动");
        retry();
        assert_eq!(told(&t.eng), [""; 0]);

        t.eng.set_path(Flavor::Mihomo, Ok("/nonexistent".into()));
        kill9(mihomo_pid(&t.eng));
        t.eng.tick();
        let down = "内核未运行：流量现在不经过代理。原因：无法运行 mihomo";
        once(down);
        retry();
        retry();
        assert_eq!(told(&t.eng), [""; 0], "一直起不来");

        t.eng.set_path(Flavor::Mihomo, Ok(t.bin.clone()));
        retry();
        assert!(t.eng.status().running);
        assert_eq!(told(&t.eng), [""; 0]);
        t.eng.set_path(Flavor::Mihomo, Ok("/nonexistent".into()));
        kill9(mihomo_pid(&t.eng));
        t.eng.tick();
        once(down);
    }

    /// 起来又退出、一直这样的，不能每 10 秒弹一条
    #[test]
    fn a_core_that_keeps_crashing_is_not_told_every_time() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let crash = || {
            kill9(mihomo_pid(&t.eng));
            t.eng.tick();
            assert!(t.eng.status().running);
            told(&t.eng).len()
        };
        assert_eq!([crash(), crash(), crash()], [1, 0, 0]);
        let until = t.eng.g().quit_quiet_until.unwrap();
        assert!(until > Instant::now() + Duration::from_secs(9 * 60));
        t.eng.g().quit_quiet_until = Some(Instant::now()); // 时候到了
        assert_eq!([crash(), crash()], [1, 0]);
        // 睡过一觉（挂钟走了而单调时钟没走）：唤醒后的头一次崩溃不能被睡前那条压掉
        t.eng.g().tick_at.1 = SystemTime::now() - Duration::from_secs(3600);
        assert_eq!(crash(), 1);
    }

    /// 以前跑起来过，这次开机却没起来：人多半不在看，要说一次。没用过的、没有订阅的不说，
    /// 之后看护重试、用户自己再点启用也不说
    #[test]
    fn a_core_that_cannot_start_at_launch_is_told() {
        let (good, sb_good) = (Some("mihomo/good.yaml"), Some("singbox/main-good.json"));
        for (active, ran, want) in [
            (Some("a"), good, 1),
            (Some("a"), sb_good, 1),
            (Some("a"), None, 0),
            (None, good, 0),
        ] {
            let (_d, store, eng) = idle();
            let sub = r#"{"id":"a","name":"x","url":"u"}"#;
            let sub = serde_json::from_str(sub).unwrap();
            store.save_sub(&sub, Some(GOOD)).unwrap();
            let settings = Settings {
                active: active.map(String::from),
                ..Default::default()
            };
            store.save_settings(&settings).unwrap();
            // 内容读不出来，换回上一份也起不来
            if let Some(ran) = ran {
                let good = store.dir().join(ran);
                std::fs::create_dir_all(good.parent().unwrap()).unwrap();
                std::fs::write(good, "{}").unwrap();
            }
            let _ = eng.start();
            let got = told(&eng);
            assert_eq!(got.len(), want, "{active:?} {ran:?} {got:?}");
            assert!(got.iter().all(|s| s.starts_with("内核未运行：")), "{got:?}");
            for _ in 0..2 {
                eng.g().retry_apply_at = None;
                eng.tick();
            }
            eng.activate("a").unwrap_err();
            eng.tick();
            assert!(!eng.status().running);
            assert_eq!(told(&eng), [""; 0], "{active:?} {ran:?}");
        }
    }

    /// 用户自己的操作把它救回来了，或者已经退出、正在退出：都不再说
    #[test]
    fn a_crash_overtaken_by_the_user_is_not_told() {
        let Some(t) = t() else { return };
        let (url, _) = serve(GOOD);
        let id = t.eng.add_sub("x", &url, "mihomo", None).unwrap().id();
        for user in [
            (|t, id| t.eng.activate(id).unwrap()) as fn(&T, &str),
            |t, _| t.eng.shutdown(),
            |t, _| t.eng.quitting.store(true, Relaxed),
        ] {
            kill9(mihomo_pid(&t.eng));
            assert!(!t.eng.status().running);
            user(&t, &id);
            t.eng.tick();
            assert!(t.eng.status().running);
            assert_eq!(told(&t.eng), [""; 0]);
            assert!(
                !t.eng.g().crashed,
                "留着的话，下次看护停掉它时会说成意外退出"
            );
        }
    }

    /// 重装服务会连里面的内核一起停掉。等授权的时候看护照样在跑，它看到了、重起了都不说；
    /// 没装成的也一样，结果由那次操作自己说
    #[cfg(unix)]
    #[test]
    fn a_core_stopped_with_the_service_is_not_told() {
        use std::sync::{Arc, OnceLock, Weak};
        let Some(mut t) = t_svc() else { return };
        tun_setting(&t, true);
        let eng: Arc<OnceLock<Weak<Engine>>> = Default::default();
        let (weak, socket) = (eng.clone(), t.socket.clone());
        let installed = std::sync::atomic::AtomicBool::new(false);
        let install = move || {
            let e = weak.get().unwrap().upgrade().unwrap();
            kill9(svc_status(&socket).1);
            assert!(!e.status().running);
            e.tick();
            kill9(svc_status(&socket).1);
            // 第一次没装成，第二次成了
            match installed.swap(true, Relaxed) {
                false => Err("用户取消".into()),
                true => Ok(()),
            }
        };
        let svc = ServiceCfg {
            install: Box::new(install),
            ..ServiceCfg::noop(t.socket.clone())
        };
        let sb = Err("测试里不用 sing-box".into());
        t.t.eng = engine_at(&t.store, &t.bin, sb, &t.calls, svc);
        eng.set(Arc::downgrade(&t.eng)).unwrap();
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        for ok in [false, true] {
            assert_eq!(t.eng.update_service().is_ok(), ok);
            t.eng.g().retry_apply_at = None;
            t.eng.tick();
            assert!(main_in_service(&t.eng));
            assert_eq!(told(&t.eng), [""; 0], "{ok}");
        }
    }

    #[test]
    fn singbox_adopted_after_tray_killed_and_restarted_when_dead() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SB);
        t.eng.add_sub("x", &url, "singbox", None).unwrap();
        let (pid, _) = main_of(&t.eng);
        let e2 = engine_on(&t.store, &t.bin, &t.calls);
        e2.start().unwrap();
        assert_eq!(main_of(&e2), (pid, Flavor::SingBox));
        kill9(pid);
        t.eng.tick();
        assert!(t.eng.status().running);
        assert_ne!(main_of(&t.eng).0, pid);
        assert_eq!(main_of(&t.eng).1, Flavor::SingBox);
    }

    // ---- TUN：内核按配置内容放在服务或用户位置（3a 设计 §4.3）----

    /// 服务里起的内核同样先查端口（`busy_mixed_port_is_an_error_for_both_kernels` 只走用户态）
    #[cfg(unix)]
    #[test]
    fn busy_mixed_port_is_an_error_in_the_service() {
        let Some(t) = t_svc() else { return };
        tun_setting(&t, true);
        let port = t.store.load_settings().mixed_port;
        let busy = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let (url, _) = serve(GOOD);
        let e = t.eng.add_sub("x", &url, "mihomo", None).unwrap_err();
        assert!(e.contains("占用"), "{e}");
        assert!(!svc_status(&t.socket).0);
        drop(busy);
        let id = t.store.list_subs().remove(0).id;
        t.eng.activate(&id).unwrap();
        assert!(main_in_service(&t.eng));
    }

    #[cfg(unix)]
    #[test]
    fn tun_kernel_runs_in_service_and_toggle_moves_it() {
        let Some(t) = t_svc() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let user_pid = mihomo_pid(&t.eng);
        assert!(!main_in_service(&t.eng));
        tun_setting(&t, true);
        t.eng.apply().unwrap();
        assert!(main_in_service(&t.eng));
        assert_eq!(svc_status(&t.socket), (true, mihomo_pid(&t.eng)));
        assert!(!pid_alive(user_pid), "位置变了要停旧起新");
        assert!(t.store.load_run().unwrap().service, "接管时要知道经服务停");
        tun_setting(&t, false);
        t.eng.apply().unwrap();
        assert!(!main_in_service(&t.eng));
        assert!(!svc_status(&t.socket).0, "服务里的内核应已停");
        assert!(port_open(&t));
        assert!(!t.store.load_run().unwrap().service);
    }

    #[cfg(unix)]
    #[test]
    fn reload_in_service_keeps_pid() {
        let Some(t) = t_svc() else { return };
        tun_setting(&t, true);
        let (url, _) = serve(GOOD);
        let id = t.eng.add_sub("x", &url, "mihomo", None).unwrap().id();
        let pid = mihomo_pid(&t.eng);
        assert!(main_in_service(&t.eng));
        assert_eq!(now_of(&t, "PROXY"), "a");
        let meta = t.eng.subs().into_iter().find(|m| m.id == id).unwrap();
        t.store.save_sub(&meta, Some(GOOD_BA)).unwrap();
        t.eng.apply().unwrap();
        assert_eq!(mihomo_pid(&t.eng), pid, "同一位置只重载，不重启");
        assert_eq!(now_of(&t, "PROXY"), "b");
    }

    #[cfg(unix)]
    #[test]
    fn adopt_service_kernel_after_tray_killed() {
        let Some(t) = t_svc() else { return };
        tun_setting(&t, true);
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let pid = mihomo_pid(&t.eng);
        // 模拟托盘被杀：旧 Engine 没有机会清理，此后也不能再碰它（它手里的是同一个内核）
        let e2 = Down(svc_engine(&t, &t.socket));
        e2.start().unwrap();
        assert!(main_in_service(&e2));
        assert_eq!(mihomo_pid(&e2), pid);
        e2.shutdown();
        assert!(!svc_status(&t.socket).0, "接管来的内核要经服务停");
    }

    #[cfg(unix)]
    #[test]
    fn orphan_service_kernel_is_stopped_when_run_json_missing() {
        let Some(t) = t_svc() else { return };
        tun_setting(&t, true);
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let api_of = |e: &Engine| e.inner.lock().unwrap().kernel.as_ref().unwrap().api.clone();
        let old = api_of(&t.eng);
        t.store.clear_run();
        let e2 = Down(svc_engine(&t, &t.socket));
        e2.start().unwrap();
        assert!(!old.alive(), "旧 pid 的控制接口不该再应答");
        assert_eq!(svc_status(&t.socket), (true, mihomo_pid(&e2)), "只有一个");
        // TUN 也关了（新内核不经服务，Start 不会顺手替掉旧的）：孤儿只能靠启动时的清理
        let old = api_of(&e2);
        t.store.clear_run();
        tun_setting(&t, false);
        let e3 = Down(svc_engine(&t, &t.socket));
        e3.start().unwrap();
        assert!(!old.alive());
        assert!(!svc_status(&t.socket).0, "服务里不该再有内核");
        assert!(!main_in_service(&e3));
    }

    /// 应用升级后服务算过期，但里面的孤儿内核还是要停（6c 设计 §2）
    #[cfg(unix)]
    #[test]
    fn orphan_kernel_in_outdated_service_is_stopped() {
        let d = tempfile::tempdir().unwrap();
        let socket = d.path().join("s.sock");
        let seen = service::testing::fake(&socket, "0.0.0");
        let (_d, eng) = bare(ServiceCfg::noop(socket));
        eng.start().unwrap();
        assert!(seen.lock().unwrap().contains(&"Stop"), "{seen:?}");
    }

    /// 托盘在开关 TUN 的半路被杀（设置已存、内核还没换）：重启时不能接管位置不对的内核就算完，
    /// 要停掉它按设置重起（3a 设计 §4.3 失败规则：开着 TUN 不能跑非 TUN 内核）
    #[cfg(unix)]
    #[test]
    fn misplaced_kernel_is_not_adopted() {
        let Some(t) = t_svc() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        // 旧内核是本测试进程的子进程，被 e2 停掉后在回收前仍是僵尸，kill -0 判断不了；看控制接口
        let old = t
            .eng
            .inner
            .lock()
            .unwrap()
            .kernel
            .as_ref()
            .unwrap()
            .api
            .clone();
        tun_setting(&t, true);
        let e2 = Down(svc_engine(&t, &t.socket));
        e2.start().unwrap();
        assert!(main_in_service(&e2));
        assert!(!old.alive(), "位置不对的旧内核应已停");
        assert_eq!(svc_status(&t.socket), (true, mihomo_pid(&e2)));
        // 反过来：服务里的内核，设置已关 TUN
        tun_setting(&t, false);
        let e3 = Down(svc_engine(&t, &t.socket));
        e3.start().unwrap();
        assert!(!main_in_service(&e3));
        assert!(!svc_status(&t.socket).0);
        assert!(port_open(&t));
    }

    #[test]
    fn service_down_with_tun_does_not_fall_back() {
        // 套接字指向不存在的文件
        let Some(t) = t() else { return };
        let mut s = t.store.load_settings();
        s.system_proxy = true;
        t.store.save_settings(&s).unwrap();
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        assert!(port_open(&t), "先在用户位置跑，留下一份非 TUN 的好配置");
        tun_setting(&t, true);
        let e = t.eng.apply().unwrap_err();
        assert!(e.contains("TUN 服务"), "{e}");
        assert!(!t.eng.status().running);
        assert!(!port_open(&t), "不能退回用户位置的内核");
        assert_eq!(t.calls.lock().unwrap().last().map(|c| c.1), Some(false));
    }

    #[cfg(unix)]
    #[test]
    fn tick_restarts_service_kernel() {
        let Some(t) = t_svc() else { return };
        tun_setting(&t, true);
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let pid = mihomo_pid(&t.eng);
        kill9(pid); // 测试里的服务是普通用户身份，杀得掉它的内核
        t.eng.tick();
        assert!(main_in_service(&t.eng));
        assert_ne!(mihomo_pid(&t.eng), pid);
        assert!(
            t.eng
                .inner
                .lock()
                .unwrap()
                .kernel
                .as_ref()
                .unwrap()
                .api
                .alive()
        );
        assert_eq!(svc_status(&t.socket), (true, mihomo_pid(&t.eng)));
    }

    /// 看护也核对位置：内核在跑但位置与设置不符（如卸载前关 TUN 的应用在动手前就失败，旧 TUN 内核还在服务里；
    /// 或开关失败改回设置时，在跑的内核其实已在新位置），一个 tick 内按设置停旧起新
    #[cfg(unix)]
    #[test]
    fn tick_moves_misplaced_kernel() {
        let Some(t) = t_svc() else { return };
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        assert!(!main_in_service(&t.eng));
        tun_setting(&t, true);
        t.eng.tick();
        assert!(main_in_service(&t.eng), "开着 TUN 不能留在用户位置");
        assert_eq!(svc_status(&t.socket), (true, mihomo_pid(&t.eng)));
        // 反过来：服务里的内核，设置已关 TUN
        tun_setting(&t, false);
        t.eng.tick();
        assert!(!main_in_service(&t.eng));
        assert!(!svc_status(&t.socket).0, "服务里的内核应已停");
        assert!(port_open(&t));
    }

    /// 兼容模式开 TUN：主内核进服务，中转仍由我们以用户身份起（3a 报告实测不回环），
    /// 旧中转随旧内核一起停
    #[cfg(unix)]
    #[test]
    fn tun_with_relay_keeps_relay_in_user_space() {
        let Some(t) = t_svc() else { return };
        if test_singbox().is_none() {
            return;
        }
        let (url, _) = serve(SUPERSET);
        t.eng.add_sub("x", &url, "cantabox", None).unwrap();
        let old_relay = relay_pid(&t).unwrap();
        tun_setting(&t, true);
        t.eng.apply().unwrap();
        assert!(main_in_service(&t.eng));
        let relay_in_service =
            |e: &Engine| e.inner.lock().unwrap().relay.as_ref().unwrap().in_service();
        assert!(!relay_in_service(&t.eng));
        assert!(!pid_alive(old_relay), "旧中转应随旧内核停掉");
        let (port, pw) = relay_creds(&t);
        assert!(socks_auth(port, "n0", &pw));
        assert_eq!(t.eng.status().compat.as_deref(), Some("naive ×1"));
    }

    /// 开 TUN 在动任何东西之前就失败（这里：要换新中转却找不到 sing-box）：旧 mihomo 与它的中转原样继续，
    /// 不能只剩一个指向空端口的 mihomo
    #[test]
    fn failed_tun_toggle_keeps_old_pair() {
        let Some(t) = t2() else { return };
        let (url, _) = serve(SUPERSET);
        t.eng.add_sub("x", &url, "cantabox", None).unwrap();
        let (mh, sb) = (mihomo_pid(&t.eng), relay_pid(&t).unwrap());
        let e2 = Down(engine_with_sb(
            &t.store,
            &t.bin,
            Err("没有 sing-box".into()),
            &t.calls,
        ));
        e2.start().unwrap(); // 接管这一对
        tun_setting(&t, true);
        let e = e2.apply().unwrap_err();
        assert!(e.contains("sing-box"), "{e}");
        assert_eq!(mihomo_pid(&e2), mh);
        assert_eq!(e2.inner.lock().unwrap().relay.as_ref().unwrap().pid(), sb);
        let (port, pw) = relay_creds(&t);
        assert!(socks_auth(port, "n0", &pw), "中转要还在");
    }

    #[cfg(unix)]
    #[test]
    fn restore_good_requires_matching_placement() {
        let Some(t) = t_svc() else { return };
        tun_setting(&t, true);
        let (url, _) = serve(GOOD);
        t.eng.add_sub("x", &url, "mihomo", None).unwrap();
        let good = std::fs::read_to_string(t.store.mihomo_dir().join("good.yaml")).unwrap();
        assert!(config::wants_tun(Flavor::Mihomo, &good));
        let restore_after = |tun| {
            Engine::stop_kernels(&mut t.eng.g());
            tun_setting(&t, tun);
            t.eng.restore_good(&mut t.eng.g());
        };
        // 含 TUN 的好配置，设置不开 TUN：既不能交给用户位置，也不能回到服务里
        restore_after(false);
        assert!(!t.eng.status().running);
        assert!(!svc_status(&t.socket).0);
        // 反过来：非 TUN 的好配置，设置开着 TUN：也不起
        t.eng.apply().unwrap();
        assert!(!main_in_service(&t.eng));
        restore_after(true);
        assert!(!t.eng.status().running);
        assert!(!port_open(&t));
    }
}
