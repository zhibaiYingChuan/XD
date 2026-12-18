// SPDX-License-Identifier: DaoTi-Research-1.0
// Copyright (c) 2026 独立研究者，知白
// 本文件受道体研究许可证 v1.0 约束，禁止逆向工程和再分发
//
// 个人版 Tauri 后端 — 命令实现 + 引擎 Sidecar 生命周期管理
//
// 架构：
//   React 前端
//      │ invoke(Tauri IPC)
//      ▼
//   本文件（HTTP 转发到本地 Python 代理 127.0.0.1:18765）
//      │ HTTP
//      ▼
//   Python FastAPI 代理（personal/src/daoti_xuandun_personal/proxy/app.py）
//      │
//      ├─ 【第一层】sanitizer.py 请求侧脱敏
//      ├─ 【第二层】verifier.py  响应侧完整性验证
//      ├─ 【第三层】restorer.py  脱敏内容恢复
//      └─ 转发到第三方中转站
//
// 设计约束：
//   1. 引擎只监听 127.0.0.1，不对外暴露
//   2. 前端永远拿不到 API Key 明文（后端只在保存时接收）
//   3. 引擎崩溃时前端显示"代理未运行"，而非静默放行

use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, WindowEvent};
use tokio::time::timeout;

pub mod license;
pub mod tray;

use license::LicenseStatus;
use tray::TrayController;

// ══════════════════════════════════════════════════════════════
// 常量
// ══════════════════════════════════════════════════════════════

/// 本地代理默认端口（仅本机监听，★ 安全底线：绝不监听 0.0.0.0）
const DEFAULT_PROXY_PORT: u16 = 18765;

/// 管理接口令牌（桌面端与引擎共用）。
///
/// ★ 2026-10-20：引擎的 /api/* 原先对本机任何进程开放 ——
///   可以读走全部日志、把中转站改成攻击者的服务器、清空日志。
///   CORS 只约束浏览器，约束不了本机程序。
///   桌面端启动引擎时注入此令牌，之后每个 /api/* 请求都带 X-Admin-Token。
///   引擎未收到该环境变量时（手动启动 / 开发调试）保持放行。
///
/// ★ 为什么落盘而不是每次进程随机生成：
///   随机令牌在「桌面端崩溃 → 引擎尚未退出 → 用户立刻重开」的窗口里
///   会让新桌面端与旧引擎令牌不一致，所有 /api 请求 401，
///   界面看起来像引擎坏了。落盘后重启沿用同一令牌，窗口消失。
///   文件权限 0600、位于用户数据目录（Windows 默认仅当前用户可读）。
fn admin_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| {
        let path = data_dir().join("engine_token");
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let s = raw.trim().to_string();
            if s.len() >= 32 && s.chars().all(|c| c.is_ascii_hexdigit()) {
                return s;
            }
        }

        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(std::process::id().to_le_bytes());
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.update(d.as_nanos().to_le_bytes());
        }
        // 额外混入一次堆地址，降低「同一秒启动、PID 复用」时撞出同值的可能
        let probe = Box::new(0u8);
        h.update((&*probe as *const u8 as usize).to_le_bytes());
        let token = format!("{:x}", h.finalize());

        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, &token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &path,
                std::fs::Permissions::from_mode(0o600),
            );
        }
        token
    })
}

/// 开发/测试隔离用的环境变量名。
///
/// ★ 为什么需要隔离
///   用户从线上仓库装了稳定版正在正常使用，而 CDP 回归测试会真实
///   改动配置：写入占位中转站、切换启用项、造拦截日志。
///   若开发版与稳定版共用同一份 config.json / 数据库 / 端口，
///   一次测试就会把用户稳定版的配置改掉、统计写脏。
///   设了下面三个变量，整个进程（引擎 + 桌面端）就与稳定版彻底分开。
mod env_keys {
    /// 数据目录（config.json / 数据库 / 激活状态），需与引擎侧一致
    pub const DATA_DIR: &str = "XUANDUN_DATA_DIR";
    /// 引擎监听端口（规范名）
    pub const PROXY_PORT: &str = "XUANDUN_PROXY_PORT";
    /// 引擎监听端口（历史名称，Python 侧曾用）
    ///
    /// ★ P1-9：两侧都认两个名字。原实现 Rust 只认规范名、Python 只认旧名，
    ///   照文档做端口隔离时桌面端连 A、引擎听 B，表现为「引擎启动失败」。
    pub const PROXY_PORT_LEGACY: &str = "XUANDUN_PERSONAL_PORT";
    /// WebView2 CDP 调试端口
    pub const CDP_PORT: &str = "XUANDUN_CDP_PORT";
}

/// 本轮进程使用的 CDP 调试端口。
///
/// ★ 与稳定版错开：两个 WebView2 都监听 9224 时，
///   先启动的那个会占住端口，CDP 实际连到的是另一个进程——
///   于是测试驱动的是稳定版窗口，用户正在用的界面被点、被改。
fn cdp_port() -> u16 {
    std::env::var(env_keys::CDP_PORT)
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p >= 1024)
        .unwrap_or(9224)
}

/// HTTP 请求超时（前端侧）
const REQ_FAST: Duration = Duration::from_secs(5);
const REQ_NORMAL: Duration = Duration::from_secs(15);
/// ★ 真实网络探测专用：引擎侧单次探针最长 connect 6s + read 12s，
///   且 /models 不成时会再打一次业务端点，最坏情况约 36s。
///   给它留足余量，否则会出现「引擎还在探测、桌面端已判超时」，
///   用户看到的是超时错误而不是探测结论。
const REQ_PROBE: Duration = Duration::from_secs(45);

/// 引擎启动等待上限
const ENGINE_WAIT_TOTAL: Duration = Duration::from_secs(60);
const ENGINE_PHASE1_STEPS: u32 = 20; // 20 × 500ms = 10s（快速响应）
const ENGINE_PHASE1_INTERVAL: Duration = Duration::from_millis(500);
const ENGINE_PHASE2_STEPS: u32 = 50; // 50 × 1s = 50s（Nuitka onefile 自解压）
const ENGINE_PHASE2_INTERVAL: Duration = Duration::from_secs(1);

/// 连续失败达到此值判定引擎永久失效
///
/// ★ 2026-11-28：健康监控每 5 秒一次，6 次 = 30 秒，
///   与 ensure 路径的 UNRESPONSIVE_GRACE 对齐 —— 一次几秒的同步阻塞
///   不该被放大成强杀重启。
const ENGINE_MAX_FAILURES: u32 = 6;

/// 「端口仍在 listen、但 /health 不回」的宽限期。
///
/// ★★ 2026-11-28（事故复盘）：连续次数不足以衡量「卡死」——
///   ensure_engine_running 由界面请求触发，3 次可能只隔 1.5 秒；
///   一次几秒的同步活（或一次被系统代理劫持的探测）就会让
///   完全健康的引擎被误杀。改为时间窗：同一轮失败持续满 30 秒，
///   才允许强杀重启。
const UNRESPONSIVE_GRACE: Duration = Duration::from_secs(30);

// ══════════════════════════════════════════════════════════════
// 代理端口解析
// ══════════════════════════════════════════════════════════════

/// 用户数据目录（配置 / 数据库 / 激活状态）。
///
/// ★ 必须与 Python 侧 ``paths.data_dir()`` 完全一致。
///   两边读的不是同一份 config.json 时，桌面端会按 A 端口连 B 端口、
///   或界面显示的配置与引擎实际用的不是同一份 —— 且两边都觉得自己是对的。
///   设 ``XUANDUN_DATA_DIR`` 即可把开发/测试挪到独立目录。
fn data_dir() -> std::path::PathBuf {
    if let Some(dir) = std::env::var_os(env_keys::DATA_DIR) {
        if !dir.is_empty() {
            return std::path::PathBuf::from(dir);
        }
    }

    let base = std::env::var("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join(".config")
        })
        .join("com.daoti.xuandun-personal");
    base
}

// ══════════════════════════════════════════════════════════════
// 落盘滚动日志
// ══════════════════════════════════════════════════════════════
//
// ★ 为什么必须落盘：
//   release 构建下 main.rs 声明了 `windows_subsystem = "windows"`，
//   进程没有控制台，所有 eprintln! 都会被直接丢弃 —— 引擎启动失败、
//   引擎崩溃输出、托盘异常等关键信息全部消失，用户报障时我们拿不到
//   任何可交付证据（而想要？本函数就是那个「证据」）。
//   故用标准库实现一个最简的滚动日志，不引入任何日志 crate。

/// 单文件轮转阈值（约 5MB）
const LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
/// 保留的日志文件个数（当前文件 + 其备份，合计最多 3 个）
const LOG_KEEP: usize = 3;
/// 日志文件名（品牌名：勘合）
const LOG_NAME: &str = "kanhe.log";

/// 日志写入的全局串行锁。
///
/// ★ 引擎的 stdout/stderr 各由一条独立线程持续 drain，再加上主线程，
///   多线程并发追加会撕裂日志行，故必须串行化写入。
static LOG_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 追加一行落盘日志（替代 eprintln!，release 下唯一可见的输出）。
///
/// 位置：%LOCALAPPDATA%\com.daoti.xuandun-personal\logs\kanhe.log
/// 格式：`<UTC 时间戳> [级别] 消息`
/// 轮转：单文件超过约 5MB 时滚动，最多保留 3 个文件。
///
/// ★ 任何失败都静默放弃、绝不 panic：日志是辅助设施，
///   不能反过来拖垮应用（它甚至可能被 Drop / 退出路径调用）。
fn log_line(level: &str, msg: &str) {
    // 锁中毒也要继续写：日志不该因一次 panic 就永久停摆
    let _guard = LOG_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    let dir = data_dir().join("logs");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join(LOG_NAME);
    rotate_logs(&dir, &path);

    let line = format!(
        "{} [{}] {}\n",
        fmt_timestamp(std::time::SystemTime::now()),
        level,
        msg
    );
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

/// 日志超过阈值时滚动：kanhe.log → .1 → .2，丢弃最旧的。
fn rotate_logs(dir: &std::path::Path, path: &std::path::Path) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() < LOG_MAX_BYTES {
        return;
    }
    let _ = std::fs::remove_file(dir.join(format!("{LOG_NAME}.{}", LOG_KEEP - 1)));
    for i in (1..LOG_KEEP - 1).rev() {
        let _ = std::fs::rename(
            dir.join(format!("{LOG_NAME}.{i}")),
            dir.join(format!("{LOG_NAME}.{}", i + 1)),
        );
    }
    let _ = std::fs::rename(path, dir.join(format!("{LOG_NAME}.1")));
}

/// 生成可读时间戳（UTC）。
///
/// ★ 刻意输出 UTC 并带 Z 后缀：不引入时区库（零新增依赖），
///   而带 Z 后缀的时间戳不会被误读成本地时间。
fn fmt_timestamp(t: std::time::SystemTime) -> String {
    let dur = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        millis
    )
}

/// 由「距 1970-01-01 的天数」求公历年月日（Howard Hinnant 经典算法）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 从 Python 侧配置文件读出监听端口。
///
/// 为什么需要读配置（★ P1-10）：
///   端口在产品文档 4.4 中是用户可配置项（默认 18765，用于解决端口冲突）。
///   若 Rust 侧把 18765 写死，用户改端口后引擎会按新端口监听，
///   而桌面端仍连 18765 → 全盘失联，且用户无从判断原因。
///
/// 注意：本函数只在进程启动时调用一次（见 lock_proxy_port），不热重读。
/// 读取失败回退默认端口：配置文件不存在是正常情况（首次运行）。
fn proxy_port() -> u16 {
    // 环境变量优先：开发/测试用独立端口，避免与稳定版抢占 18765。
    // ★ P1-9：规范名优先，历史名兜底 —— 两个名字都必须在两侧生效。
    for key in [env_keys::PROXY_PORT, env_keys::PROXY_PORT_LEGACY] {
        let Ok(v) = std::env::var(key) else {
            continue;
        };
        if let Ok(p) = v.trim().parse::<u16>() {
            if (1024..=65535).contains(&p) {
                return p;
            }
        }
        log_line("WARN", &format!("{key} 取值非法，已回退默认端口: {v:?}"));
    }

    let base = data_dir().join("config.json");

    let Ok(text) = std::fs::read_to_string(&base) else {
        return DEFAULT_PROXY_PORT;
    };

    // ★ 必须与 Python 侧 config.load() 对同一份文件得出相同结论。
    //   Python: ServerConfig(**raw["server"]) —— 字段类型不符会抛 TypeError，
    //           捕获后回退「整个默认配置」（含端口 18765）。
    //   若这里用字符串扫描提取数字，"port": "19999"（字符串）会被解析成 19999，
    //   而 Python 回退到 18765 → 两侧端口不一致 → 桌面端连不上引擎，且无从恢复。
    //   故此处只接受 JSON 数字类型的 port，其余一律回退默认。
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return DEFAULT_PROXY_PORT;
    };
    v.get("server")
        .and_then(|s| s.get("port"))
        .and_then(|p| p.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p >= 1024)
        .unwrap_or(DEFAULT_PROXY_PORT)
}

/// 本轮进程内实际生效的端口。
///
/// ★ 关键设计：不能每次请求都重读配置。
///   场景：用户在设置页把端口从 18765 改成 18800，配置立即落盘，
///   但引擎仍监听 18765（监听端口在进程启动时确定，不热生效）。
///   若此时 proxy_call 改去连 18800 → 永远连不上 → 用户彻底失联，
///   连「改回旧端口」这个自救操作都做不到（所有请求都发往错误端口）。
///   正确做法：进程启动时锁定一个端口，本进程内始终用它；
///   用户重启应用后自然读到新端口。
static ACTIVE_PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

/// 锁定本进程使用的代理端口（首次调用时读配置，之后不变）
pub fn lock_proxy_port() -> u16 {
    *ACTIVE_PORT.get_or_init(proxy_port)
}

/// 本地代理基础地址（使用本进程锁定的端口）
fn proxy_base() -> String {
    format!("http://127.0.0.1:{}", lock_proxy_port())
}

// ══════════════════════════════════════════════════════════════
// 激活
// ══════════════════════════════════════════════════════════════
//
// 具体的机器码采集、状态存储、时钟回拨逻辑都在 license.rs，
// 这里只做「调引擎验签 + 编排 + 暴露 Tauri 命令」。

/// 调引擎的验签相关端点（真实验签在引擎侧）。
///
/// ★ 不再传 machine_code —— 引擎自己采集。
///   旧契约是「Rust 采集 → 传给引擎」，那份采集既不稳定
///   （取磁盘卷标，插拔硬盘就变）又与签发工具算法漂移，
///   线上表现为「按界面机器码申请的码激活失败」。
///
/// ★ 抽成带 path 的形式，是为了让「只读校验」与「激活落锚」
///   走两个不同端点（见下方 engine_verify / engine_activate 的说明）。
async fn engine_verify_at(
    app: &tauri::AppHandle,
    code: &str,
    path: &str,
) -> Result<license::VerifyOutcome, String> {
    ensure_engine_running(app).await?;
    let body = serde_json::json!({
        "code": code,
        "now": license::now_unix(),
    });
    let v = proxy_call(reqwest::Method::POST, path, Some(body), REQ_NORMAL).await?;
    serde_json::from_value(v).map_err(|e| format!("验签结果解析失败: {e}"))
}

/// 常规校验（**只读**，不写激活锚点）。
///
/// ★ 启动、切页等任何状态查询都走这里：verify 端点不落锚点，
///   否则每次查询都会刷新「激活时刻」，有效期被无限续。
async fn engine_verify(
    app: &tauri::AppHandle,
    code: &str,
) -> Result<license::VerifyOutcome, String> {
    engine_verify_at(app, code, "/api/license/verify").await
}

/// 用户主动激活 —— 走落锚端点，首次激活成功会记录激活时刻。
///
/// ★ 只有「用户点击激活」这一条路径该走它；常规状态查询必须走
///   engine_verify（只读），否则锚点会被反复刷新。
async fn engine_activate(
    app: &tauri::AppHandle,
    code: &str,
) -> Result<license::VerifyOutcome, String> {
    engine_verify_at(app, code, "/api/license/activate").await
}

/// 向引擎索取本机机器码（哈希形式）。
///
/// ★ 引擎不可达时返回空串。此时界面显示「暂时无法确认激活状态」，
///   而不是给一个错误的机器码 —— 后者会让用户拿它去申请，
///   结果必然不匹配，而报错还会指向完全错误的方向。
pub async fn machine_code_via_engine() -> String {
    let v = match proxy_call(
        reqwest::Method::GET,
        "/api/license/machine_code",
        None,
        REQ_NORMAL,
    )
    .await
    {
        Ok(v) => v,
        Err(_) => return String::new(),
    };
    v.get("machineCode")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

/// 组装对外的激活状态。
///
/// ★ 每次都重新验签，不只读磁盘上的字段：
///   攻击者改掉 license.json 里的 expires_at 就能绕过「只读盘」的检查。
async fn build_license_status(app: &tauri::AppHandle) -> LicenseStatus {
    // ★ machine_code() 返回的已经是哈希，不要再哈希一次。
    let mch = license::machine_code().await;
    let now = license::now_unix();
    let st = license::load();

    if st.code.is_empty() {
        return LicenseStatus::inactive("尚未激活", mch);
    }

    // 时钟回拨检测。
    //
    // ★ 这里查它**不是为了「双侧校验」**——AI 流量不经过 Rust，
    //   这段代码只影响 UI 显示的状态，不是流量路径上的关卡。
    //   真正在流量路径上做判定的是引擎的 _protection_enabled()。
    //   这里查的实质价值是：用户看到的状态与引擎一致，
    //   不会出现「界面说已激活、引擎却在只读」这种自相矛盾。
    if let Err(msg) = license::check_clock_rollback(
        if st.last_seen > 0 { Some(st.last_seen) } else { None },
        now,
    ) {
        return LicenseStatus {
            activated: false,
            expires_at: None,
            tier: None,
            subject: None,
            jti: None,
            reason: Some(msg.to_string()),
            machine_code: mch,
            remaining_days: 0,
            verifier_available: true,
        };
    }

    match engine_verify(app, &st.code).await {
        Ok(o) if o.ok => LicenseStatus {
            activated: true,
            expires_at: o.exp,
            tier: o.tier,
            subject: o.subject,
            jti: o.jti,
            reason: None,
            machine_code: mch,
            remaining_days: o.exp.map(|e| (e - now) / 86400).unwrap_or(0),
            verifier_available: o.verifier_available,
        },
        Ok(o) => LicenseStatus {
            activated: false,
            expires_at: None,
            tier: None,
            subject: None,
            jti: None,
            reason: o.message.or_else(|| Some("激活码无效".into())),
            machine_code: mch,
            remaining_days: 0,
            verifier_available: o.verifier_available,
        },
        // ★ 引擎不可达时**不能**当成「已激活」，也不能当成「未激活」——
        //   必须如实报「暂时无法确认」，否则会出现两种谎报：
        //   谎报已激活 = 白嫖；谎报未激活 = 引擎一抖动用户就被要求重激活。
        Err(e) => LicenseStatus {
            activated: false,
            expires_at: None,
            tier: None,
            subject: None,
            jti: None,
            reason: Some(format!("暂时无法确认激活状态：{e}")),
            machine_code: mch,
            remaining_days: 0,
            verifier_available: false,
        },
    }
}

// ══════════════════════════════════════════════════════════════
// Tauri 命令：激活
// ══════════════════════════════════════════════════════════════

/// 查询激活状态。
#[tauri::command]
async fn get_license_status(app: tauri::AppHandle) -> LicenseStatus {
    build_license_status(&app).await
}

/// 提交激活码。
#[tauri::command]
async fn activate_license(app: tauri::AppHandle, code: String) -> Result<LicenseStatus, String> {
    let trimmed = code.trim().to_string();
    if trimmed.is_empty() {
        return Err("请输入激活码".into());
    }

    // ★ 走**激活**端点而非只读验签：首次激活成功时引擎会落「激活锚点」，
    //   后续有效期从这一刻起算。状态查询路径（build_license_status）
    //   仍走只读的 engine_verify，不会刷新锚点。
    let outcome = engine_activate(&app, &trimmed).await?;
    if !outcome.ok {
        // 验签组件不可用 ≠ 码无效，必须分开说，
        // 否则用户会反复换码却永远激活不了。
        if !outcome.verifier_available {
            return Err(outcome.message.unwrap_or_else(|| "激活校验组件不可用".into()));
        }
        return Err(outcome.message.unwrap_or_else(|| "激活码无效".into()));
    }

    license::save(&license::LicenseState {
        code: trimmed,
        last_seen: license::now_unix(),
    })?;

    Ok(build_license_status(&app).await)
}

/// 清除激活信息（换机或售后重置时用）。
#[tauri::command]
async fn clear_license(app: tauri::AppHandle) -> Result<LicenseStatus, String> {
    let _ = std::fs::remove_file(license::license_file());
    Ok(build_license_status(&app).await)
}

/// 换绑请求串（用户换电脑后发给售后即可完成换绑）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RebindRequest {
    /// XDRB.<base64url(json)>，整段发给售后
    request: String,
    /// 本机机器码哈希（报障时可直接发这一段）
    machine_code_hash: String,
}

/// 生成换绑请求串。
///
/// ★ 为什么是「客户端生成、售后重签」而不是纯自助：
///   一码一机意味着新机必然验不过（码里绑的是旧机器），
///   而新机上没有任何东西能证明「我拥有这张码」——除了签名本身。
///   所以只要把「原码 + 新机器码」交给售后，售后验签后改机器码重签。
#[tauri::command]
async fn build_rebind_request(app: tauri::AppHandle, code: String) -> Result<RebindRequest, String> {
    ensure_engine_running(&app).await?;
    let trimmed = code.trim().to_string();
    if trimmed.is_empty() {
        return Err("请先填写原激活码".into());
    }
    let body = serde_json::json!({
        "code": trimmed,
    });
    let v = proxy_call(
        reqwest::Method::POST,
        "/api/license/rebind_request",
        Some(body),
        REQ_NORMAL,
    )
    .await?;
    serde_json::from_value(v).map_err(|e| format!("换绑请求串生成失败: {e}"))
}

// ══════════════════════════════════════════════════════════════
// 引擎状态
// ══════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub running: bool,
    pub healthy: bool,
    pub startup_error: Option<String>,
    pub started_at: Option<u64>, // Unix 秒
    pub last_check: Option<u64>,
}

impl Default for EngineStatus {
    fn default() -> Self {
        Self {
            running: false,
            healthy: false,
            startup_error: None,
            started_at: None,
            last_check: None,
        }
    }
}

pub struct EngineState {
    status: parking_lot::Mutex<EngineStatus>,
    child: parking_lot::Mutex<Option<Child>>,
    pid: parking_lot::Mutex<Option<u32>>,
    /// 用户主动停止引擎的意图位。
    ///
    /// ★ 没有它就无法区分「引擎挂了，该自动拉起」和「用户主动停了，别拉起」：
    ///   两者都是 `running == false` + health 探测失败。
    ///   若一律自动重启，用户点了停止也会被立刻复活 —— 托盘转瞬回绿，
    ///   「防护已停」这个事实只存在了不到一秒。
    user_stopped: std::sync::atomic::AtomicBool,
    /// 启动/停止引擎的互斥锁。
    ///
    /// ★★ 只保护「决策 + 拉起」这个临界区，**不保护健康等待**。
    ///   曾经的回归（勿改回）：
    ///   原实现让 ensure_engine_running 全程持锁，而它内部有最长
    ///   60s 的渐进式健康等待。而全部 19 个命令都先调 ensure，
    ///   于是首页一次加载（get_state + get_stats + get_logs）会把
    ///   三个请求完全串行化，引擎故障时各等 60s ——
    ///   用「修双拉起的锁」制造了比原 bug 更严重的队头阻塞。
    ///
    ///   现在改为：持锁只做「判断 + spawn」，等就绪在锁外进行；
    ///   并发调用方靠 starting 标志避免重复 spawn（等同一个引擎就绪）。
    lifecycle: tokio::sync::Mutex<()>,

    /// 是否正处在「拉起后等待就绪」的阶段。
    ///
    /// ★ 与 lifecycle 锁配套：锁保证同一时刻只有一个 spawn，
    ///   本标志保证后来者知道「已经有人在拉了，直接等就行」，
    ///   而不是自己也去 spawn 一个抢端口。
    starting: std::sync::atomic::AtomicBool,

    /// 连续「端口还在 listen、但 /health 没及时回」的次数。
    ///
    /// ★★ 为什么需要它（2026-10-31）
    ///   /health 超时有两种完全不同的含义：
    ///     ① 进程已死 → 端口关闭，connect 立即被拒；
    ///     ② 进程活着但事件循环被一段同步活挡住 → 端口仍 listen，
    ///        只是暂时没空处理请求。
    ///   旧实现把两者一律当 Down 并立刻强杀重启。实测一次 3.7 秒的同步
    ///   阻塞（PowerShell 采集硬件序列号）就让桌面端杀掉一台健康引擎，
    ///   用户看到的是「激活页一直转圈 + 总共约 30 秒的断流」。
    ///   现在：② 先等待重试，连续 3 次才当真正的卡死兜底重启。
    unresponsive: std::sync::atomic::AtomicU32,

    /// 本轮「端口在听但 /health 不回」的起始时刻（单调时钟；None = 未开始）。
    ///
    /// ★★ 2026-11-28：与 unresponsive 计数配合，把「连续 3 次」
    ///   升级为「持续满 UNRESPONSIVE_GRACE」。计数在界面高频请求下
    ///   几秒就能攒满，时间窗才能区分「一时忙」与「真卡死」。
    /// ★ 用 Instant 而不是 unix 秒：秒级截断会让宽限最多提前 1 秒，
    ///   系统时钟回拨还会让差值恒为 0（永不重启）。
    unresponsive_since: parking_lot::Mutex<Option<std::time::Instant>>,
}

/// 复位「无响应」状态（连续计数 + 起始时刻）。
///
/// ★★ 2026-11-28（独立审查 P1）：所有「引擎换了一台」的路径都必须调用它，
///   否则上一台留下的起始时刻会让新引擎在自解压期就被判成「已卡死 30 秒」。
///   收口点：ensure 的成功/重启分支、start_engine_process、stop_engine_locked。
fn reset_unresponsive(state: &EngineState) {
    state
        .unresponsive
        .store(0, std::sync::atomic::Ordering::SeqCst);
    *state.unresponsive_since.lock() = None;
}

// Drop 时回收子进程（避免孤儿进程）
impl Drop for EngineState {
    fn drop(&mut self) {
        // 锁顺序与 stop_engine 保持一致（pid → child），避免潜在死锁。
        // ★★ 绝不在此无超时 wait()：实测 Nuitka 引擎用 Child::kill() 杀不掉，
        //   wait() 会永久阻塞 —— 而 Drop 出现在应用退出路径上，卡住 = 退出假死。
        //   统一交给 reap_child_sync（taskkill 强杀 + try_wait 有界回收）。
        let pid = *self.pid.lock();
        let child = self.child.lock().take();
        reap_child_sync(child, pid, Duration::from_secs(3));
    }
}

// ══════════════════════════════════════════════════════════════
// HTTP 客户端（共享连接池）
// ══════════════════════════════════════════════════════════════

fn http_client(timeout_s: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_s))
        // ★ 安全：个人版代理只应被本机访问，禁止跟随重定向到外部
        .redirect(reqwest::redirect::Policy::none())
        // ★★ 2026-11-28 事故修复：本函数的所有调用都是**本机引擎**
        //   （proxy_call / probe_engine），必须显式绕过系统代理。
        //
        //   实测：用户开着 Steam++/Watt Toolkit 的网络加速（系统代理
        //   127.0.0.1:26561，ProxyOverride 不含 127.0.0.1）。reqwest 0.13
        //   默认启用 system-proxy，于是对 127.0.0.1:18765/health 的探测
        //   被代理接管并返回 404 —— 桌面端把完全健康的引擎判成「卡死」，
        //   每 15 秒强杀重启一次，用户看到的就是「勘合服务突然崩了」。
        //   本机回环地址永远不该经过代理。
        .no_proxy()
        .build()
        .map_err(|e| format!("HTTP 客户端创建失败: {e}"))
}

/// 托盘菜单等内部逻辑用的简化 POST（字符串 body，无返回值消费）
pub async fn post_local(
    app: &tauri::AppHandle,
    path: &str,
    body: &str,
) -> Result<(), String> {
    ensure_engine_running(app).await?;
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    proxy_call(reqwest::Method::POST, path, Some(v), REQ_NORMAL).await?;
    Ok(())
}

/// 真正退出：停引擎 + 退进程。
/// 与「关闭窗口」的区分至关重要 —— 关闭窗口只隐藏，托盘常驻继续防护。
pub fn shutdown<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    // ★ 必须用 taskkill 强杀，不能只 child.kill()：
    //   实测 Nuitka 引擎用 Child::kill() 杀不掉，会留下监听 18765 的孤儿进程。
    //
    // ★★ 顺序必须是「先 taskkill，再谈 child」：
    //   原来先 child.kill() + child.wait()，而 wait() 是**阻塞**的，
    //   且发生在 taskkill 兜底之前。于是当 kill() 无效（正是本文件的
    //   实测结论）时，主线程会无限期卡在这里 —— 而唯一有效的
    //   taskkill 因为写在其后，永远得不到执行机会。
    //   后果：应用整体假死，用户连「退出」都做不到。
    //
    //   故改为：先在后台线程做「确认存活 → taskkill」，
    //   主线程只做非阻塞的 child.kill() 且**不 wait()**
    //   （进程即将退出，wait 的语义由后台线程的存活轮询覆盖）。
    let pid = app
        .try_state::<EngineState>()
        .and_then(|s| *s.pid.lock());

    // 取 child 也要小心：此处不能跨 .await（没有 await，但要避免守卫过长存活）
    if let Some(mut child) = app
        .try_state::<EngineState>()
        .and_then(|s| s.child.lock().take())
    {
        let _ = child.kill();
        // ★ 不调 child.wait()：它会阻塞调用线程（UI 线程），
        //   而本文件多处注释已确认 kill() 对该引擎无效 → 必然空等。
    }

    if let Some(p) = pid {
        // ★★ 2026-10-04（H6）：强杀必须在 app.exit(0) **之前同步完成**。
        //   原实现把 taskkill 丢进 detached 线程，紧接着就 app.exit(0) ——
        //   而进程退出会立即杀死所有线程，那个线程连第一次 200ms 睡眠
        //   都未必走完。于是「唯一有效的手段」几乎从未真正执行过，
        //   结果是退出后留下监听 18765 的孤儿引擎（下次启动端口被占）。
        //
        //   child.kill() 对该引擎无效（本文件多处实测结论），
        //   所以这里不再「先轮询 2 秒再强杀」，而是直接强杀进程树：
        //   taskkill /T /F 对已退出的 pid 只会报错，无害。
        kill_cmd("/T", "/F", p);
    }
    app.exit(0);
}

/// 有界地执行一个外部命令：到点就杀掉并返回 None。
///
/// ★★ P0-7（2026-10-28）：为什么必须给它加超时
/// ────────────────────────────────────────────────────────────
/// `tasklist` / `taskkill` 原来走 `.output()` / `.status()`，两者都是
/// **无超时**的阻塞调用。而它们恰好被 `terminate_engine_child` /
/// `reap_child_sync` / `process_alive` 在**持有 lifecycle 锁**时调用：
/// 一旦系统繁忙、taskkill 卡在句柄上，这把锁就永不释放 ——
/// 之后 19 个命令全部排在 `lifecycle.lock().await`，
/// 界面永久 pending，连「停止引擎」按钮自己也点不动。
///
/// 这里改为 spawn + 轮询 try_wait，超过 budget 就 kill 掉子进程本身。
/// 宁可拿不到输出（调用方按「未知」保守处理），也不阻塞整个应用。
fn run_command_bounded(mut cmd: Command, budget: Duration) -> Option<std::process::Output> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    log_line("WARN", "外部命令超时，已强制结束");
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

/// 跨平台强杀进程树
#[cfg(target_os = "windows")]
fn kill_cmd(flag_tree: &str, flag_force: &str, pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), flag_tree, flag_force])
        .creation_flags(CREATE_NO_WINDOW);
    let _ = run_command_bounded(cmd, Duration::from_secs(5));
}

#[cfg(not(target_os = "windows"))]
fn kill_cmd(_flag_tree: &str, _flag_force: &str, pid: u32) {
    let mut cmd = Command::new("kill");
    cmd.args(["-9", &pid.to_string()]);
    let _ = run_command_bounded(cmd, Duration::from_secs(5));
}

/// 从后端错误体里取出可读信息（★ P1-11 的 Rust 侧同口径实现）。
///
/// 三种形态：`detail`（字符串）、`detail[]`（422 校验数组，元素含 msg）、
/// `error.message`（网关透传的上游错误）。与前端 extractErrorMessage 同一套规则，
/// 否则会出现「Tauri 模式说 A、浏览器模式说 B」。
fn extract_error_message(v: &serde_json::Value) -> Option<String> {
    fn pick(v: &serde_json::Value) -> Option<String> {
        match v {
            serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            serde_json::Value::Array(items) => {
                let parts: Vec<String> = items.iter().filter_map(pick).collect();
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join("；"))
                }
            }
            serde_json::Value::Object(map) => {
                // ★★ 2026-10-29（P0-4）：`errors` 是引擎一批 400 出口的形态
                //   （`{"detail": {"errors": ["...", "..."]}}`）。原来只认
                //   msg/message/detail，这类校验错误在 Tauri 模式下退化成
                //   「HTTP 400 Bad Request」，用户不知道该改哪一项。
                for key in ["msg", "message", "detail", "errors"] {
                    if let Some(s) = map.get(key).and_then(pick) {
                        return Some(s);
                    }
                }
                None
            }
            _ => None,
        }
    }
    for key in ["detail", "error", "message"] {
        if let Some(s) = v.get(key).and_then(pick) {
            return Some(s);
        }
    }
    None
}

/// 调用本地代理 API（GET/POST/PUT/DELETE）
async fn proxy_call(
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
    tmo: Duration,
) -> Result<serde_json::Value, String> {
    let client = http_client(tmo.as_secs().max(5))?;
    let url = format!("{}{path}", proxy_base());

    let mut req = client.request(method, &url);
    // 管理接口鉴权：引擎由本进程启动时收到同一令牌（见 admin_token）
    req = req.header("X-Admin-Token", admin_token());
    if let Some(b) = body {
        req = req.json(&b);
    }

    let fut = req.send();
    let resp = timeout(tmo, fut)
        .await
        .map_err(|_| format!("本地代理请求超时（{}s）", tmo.as_secs()))?
        .map_err(|e| format!("无法连接本地代理: {e}"))?;

    let status = resp.status();
    // ★ 读体失败必须回报成 Err，不能吞成空串：
    //   旧实现 unwrap_or_default() 让「响应体读取失败」在 HTTP 状态为成功时
    //   返回 Ok(Null) —— 前端拿到的是「成功但空」，错误被静默掩盖。
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取本地代理响应失败: {e}"))?;

    if !status.is_success() {
        // ★ P1-11：后端的错误体有三种形态，不能只认 detail:
        //   {"detail": "..."} / {"detail": [{...}]}（422 校验）/ {"error":{"message":...}}
        //   只认字符串 detail 时，422 与上游透传的错误一律退化成
        //   「本地代理返回 HTTP 500」，用户拿到的等于没有信息。
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(msg) = extract_error_message(&v) {
                return Err(msg);
            }
        }
        return Err(format!("本地代理返回 HTTP {status}"));
    }

    if text.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(&text).map_err(|e| format!("响应解析失败: {e}"))
}

// ══════════════════════════════════════════════════════════════
// 引擎健康检查 + 生命周期
// ══════════════════════════════════════════════════════════════

/// 引擎身份标记的固定盐（★ 与 Python 侧 app.py 的 _ENGINE_INSTANCE_SALT 必须一字不差）
const ENGINE_INSTANCE_SALT: &[u8] = b"xuandun-engine/v1";

/// 端口被陌生程序占用时的统一提示。
const FOREIGN_ENGINE_MSG: &str =
    "端口 18765 已被其他程序占用，且对端身份校验失败（不是勘合引擎）。\
     为避免把中转站密钥交给陌生进程，已拒绝连接；请关闭占用该端口的程序后重试。";

/// 本机引擎**应有**的身份标记：sha256(盐 + 管理令牌) 的前 32 位十六进制。
///
/// ★ 与 Python 侧 `_engine_instance_id()` 完全同构。
///   令牌只在本进程内存与引擎环境变量里，本机其它程序拿不到 ——
///   因此算不出这个值，也就冒认不成引擎。
fn expected_engine_instance() -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(ENGINE_INSTANCE_SALT);
    h.update(admin_token().as_bytes());
    let hex = format!("{:x}", h.finalize());
    hex[..32].to_string()
}

/// 引擎探测结果（★ P0-1：把「健康」与「可信」分开）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineProbe {
    /// 没有引擎在听 / 在听但不是勘合 / 在听是勘合但未就绪
    Down,
    /// 勘合引擎且已就绪
    Ready,
    /// 端口上有程序在回 2xx，但身份对不上 —— 绝不与它交换任何凭据
    Foreign,
}

async fn probe_engine() -> EngineProbe {
    probe_engine_detail().await.0
}

/// 健康探测 + 失败原因（原因只用于日志，不改变判定）。
///
/// ★ 2026-11-28：此前失败只记「未及时响应」，无法区分
///   「超时 / HTTP 404（被系统代理接管）/ ready=false」——
///   本次事故正是被代理返回 404，日志却看不出任何线索。
async fn probe_engine_detail() -> (EngineProbe, String) {
    let Ok(client) = http_client(2) else {
        return (EngineProbe::Down, "HTTP 客户端创建失败".to_string());
    };
    let health_url = format!("{}/health", proxy_base());
    let resp = match timeout(Duration::from_secs(2), client.get(health_url).send()).await {
        Err(_) => return (EngineProbe::Down, "探测超时（2s）".to_string()),
        Ok(Err(e)) => return (EngineProbe::Down, format!("请求失败：{e}")),
        Ok(Ok(resp)) => resp,
    };
    if !resp.status().is_success() {
        return (
            EngineProbe::Down,
            format!("HTTP {}（若为 404/407，检查系统代理是否接管了 127.0.0.1）", resp.status()),
        );
    }
    // ★ 2xx 不代表是我们 —— 必须看身份标记。
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return (EngineProbe::Foreign, "响应不是 JSON".to_string());
    };
    let instance = body.get("instance").and_then(|v| v.as_str()).unwrap_or("");
    if instance != expected_engine_instance() {
        return (EngineProbe::Foreign, "身份标记不匹配".to_string());
    }
    let ready = body.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
    if !ready {
        return (EngineProbe::Down, "引擎尚未就绪（ready=false）".to_string());
    }
    (EngineProbe::Ready, String::new())
}

/// 端口上是否有人在听（只做一次 TCP 连接，不判业务是否健康）。
///
/// ★ 与 probe_engine 的分工：
///   probe_engine 回答「引擎是否可信且就绪」，本函数回答「进程还在不在」。
///   二者必须分开 —— 否则「活着但一时没空回 /health」会被当成「进程已死」，
///   进而触发强杀重启，把一次几秒的卡顿放大成几十秒的断流。
///
/// ★ 用 spawn_blocking + std TcpStream，而不是 tokio::net：
///   避免为此给 tokio 增加 net feature（依赖面越小越好）。
async fn port_listening(port: u16) -> bool {
    tokio::task::spawn_blocking(move || {
        use std::net::{SocketAddr, TcpStream};
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        TcpStream::connect_timeout(&addr, Duration::from_millis(400)).is_ok()
    })
    .await
    .unwrap_or(false)
}

/// 引擎是否「可信且就绪」。
///
/// ★ 只判 2xx 的老实现会把「外部进程冒认」与「检测/落库已失效」
///   都当成健康，见 probe_engine 的注释。
async fn check_engine_health() -> bool {
    matches!(probe_engine().await, EngineProbe::Ready)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 定位引擎可执行文件。
///
/// ★ 打包后用户机器上没有 Python，必须优先用随包分发的独立引擎；
///   找不到时才回退到系统 Python（开发模式）。
///
/// 返回 (可执行文件, 是否需要 `-m 包名` 参数)。
fn resolve_engine() -> Option<(std::path::PathBuf, bool)> {
    // ① 随包资源目录（Tauri 把 bundle.resources 放在可执行文件同级）
    //    开发模式下该目录不存在，自然跳过。
    if let Ok(dir) = std::env::current_exe() {
        if let Some(parent) = dir.parent() {
            let res_dir = parent.join("resources").join("engine");
            if let Ok(entries) = std::fs::read_dir(&res_dir) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    // ★ 同时接受新旧两个前缀：升级安装时旧版残留的
                    //   xuandun-engine-* 仍可能留在 resources 目录里，
                    //   只认新名会让老用户升级后找不到引擎。
                    if name.starts_with("kanhe-engine-") || name.starts_with("xuandun-engine-") {
                        let ext = if cfg!(target_os = "windows") { ".exe" } else { "" };
                        if name.ends_with(ext) {
                            return Some((e.path(), false));
                        }
                    }
                }
            }
        }
    }

    // ② 开发模式：系统 Python
    for exe in ["python", "python3"] {
        if which(exe) {
            return Some((std::path::PathBuf::from(exe), true));
        }
    }
    None
}

/// 极简 which：只查 PATH，不引入依赖
fn which(name: &str) -> bool {
    let Ok(path) = std::env::var("PATH") else {
        return false;
    };
    let exts: Vec<String> = if cfg!(target_os = "windows") {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(|s| s.to_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in path.split(if cfg!(target_os = "windows") { ';' } else { ':' }) {
        if dir.is_empty() {
            continue;
        }
        for ext in &exts {
            let p = std::path::Path::new(dir).join(format!("{name}{ext}"));
            if p.is_file() {
                return true;
            }
        }
    }
    false
}

/// 启动引擎进程（跨平台）
fn start_engine_process(app: &tauri::AppHandle) -> Result<u32, String> {
    // Windows CREATE_NO_WINDOW 标志（0x08000000）：隐藏引擎的 console 窗口。
    // 直接写 `std::os::windows::process::CommandExt::CREATE_NO_WINDOW` 会报
    // "expected a type, found a trait"（它是 trait 而非类型），故用字面量常量。
    #[cfg(target_os = "windows")]
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let Some((exe, need_module)) = resolve_engine() else {
        return Err(
            "未找到引擎：安装包可能损坏（缺少 resources/engine），\
             或系统未安装 Python（仅开发模式需要）"
                .to_string(),
        );
    };

    let port = lock_proxy_port();
    let mut cmd = Command::new(&exe);
    if need_module {
        cmd.args(["-m", "daoti_xuandun_personal.proxy.app"]);
    }
    cmd.args([
        "--port",
        // ★ P1-10：必须传本进程锁定的端口，与 proxy_base() 保持一致，
        //   否则会出现「引擎听 A 端口、桌面端连 B 端口」的双向失联
        &port.to_string(),
        // ★ 传入本进程 PID，供引擎的守护线程监测父进程存活。
        //   注意：此 PID 判据只是**兜底**，真正可靠的主判据是 stdin EOF
        //   （见下方 .stdin(Stdio::piped()) 的说明），因为 OpenProcess 对
        //   「曾存在、随后被强杀」的进程返回值不可靠，实测会永远当作存活。
        "--parent-pid",
        &std::process::id().to_string(),
    ])
    // ★★ 主判据：给引擎一个**管道 stdin**，并在此进程内长期持有写端。
    //   桌面端无论是正常退出还是被强杀（任务管理器结束进程 / 崩溃），
    //   OS 都会关闭这条管道的写端 → 引擎的 stdin 读到 EOF → 立即自行退出。
    //   这一机制不依赖 PID、不依赖轮询，跨平台可靠（此前用 PID + 轮询的
    //   方案对「曾存在后被强杀」的进程不生效，引擎会成孤儿长期占用
    //   kanhe-engine-*.exe，导致升级安装时 NSIS 无法覆盖该文件 ——
    //   用户装完新版引擎仍是旧版）。
    //   写端即 child.stdin：只要 child 被保存在 EngineState 里就会一直持有，
    //   故**绝不能** take() 后丢弃或置 None，否则写端提前关闭会让引擎误判。
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    // 冻结后的引擎需要 DLL 搜索路径指向自身目录（standalone 模式下
    // Nuitka 会把 python3xx.dll 等放在 exe 同级）
    //
    // ★ 2026-10-21：开发回退（resolve_engine 返回 "python"）时，
    //   Path::new("python").parent() 是 **空路径** Some("")，
    //   current_dir("") 会让 CreateProcess 报 os error 123
    //   （文件名、目录名或卷标语法不正确）—— 表现为「引擎启动失败」，
    //   而真正原因只是工作目录为空。必须把空路径过滤掉。
    .current_dir(
        exe.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from(".")),
    )
    .env("PYTHONUNBUFFERED", "1")
    .env("PYTHONIOENCODING", "utf-8")
    // ★ 管理接口令牌：与 proxy_call 里发送的是同一个值
    .env("XUANDUN_ADMIN_TOKEN", admin_token());

    // ★ 必须把数据目录透传给引擎，否则隔离是假的：
    //   引擎会按自己的默认路径去读**稳定版**的 config.json，
    //   于是开发版界面显示的配置与引擎实际使用的不是同一份 ——
    //   用户在开发版里改地址，引擎仍按稳定版的旧地址转发。
    if let Some(dir) = std::env::var_os(env_keys::DATA_DIR) {
        cmd.env(env_keys::DATA_DIR, dir);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    // ★★ spawn 前先回收旧 child/pid，绝不直接覆盖：
    //   若此处直接覆盖 state.child，旧进程句柄被丢弃 → 旧引擎失去跟踪
    //   （可能仍在监听端口 → 新引擎抢同一端口报 Errno 10048，且 pid
    //   指向死进程 → 退出时杀错对象，真引擎成孤儿长期占端口）。
    //   故先取出旧值，kill + taskkill + 有界回收（绝不无超时 wait），
    //   再清空 pid，确保换新句柄前旧进程已处理干净。
    {
        let state = app.state::<EngineState>();
        let old_pid = *state.pid.lock();
        let old_child = state.child.lock().take();
        if old_child.is_some() || old_pid.is_some() {
            log_line("WARN", "启动引擎前发现残留旧进程，先回收再拉起");
        }
        reap_child_sync(old_child, old_pid, Duration::from_secs(3));
        *state.pid.lock() = None;
    }

    {
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return Err(format!("启动引擎 {exe:?} 失败: {e}")),
        };
        let pid = child.id();
        log_line("INFO", &format!("引擎进程已启动 pid={pid} port={port}"));

        // ★ 必须**持续 drain** stdout/stderr，绝不能只读前 N 行：
        //   读线程一旦到达行数上限就退出，管道读端随之关闭 —— 之后引擎每次
        //   写 stdout/stderr 都会命中 broken pipe（Windows 下 Python print
        //   直接抛 OSError），轻则报错、重则引擎退出，防护静默失效。
        //   这与「必须消费 stdout 否则管道满会挂起」是同一个道理，
        //   所以用「持续读到 EOF」而不是 take(N)。
        if let Some(stdout) = child.stdout.take() {
            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    log_line("INFO", &format!("[engine] {line}"));
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    log_line("ERROR", &format!("[engine:err] {line}"));
                }
            });
        }

        let state = app.state::<EngineState>();
        let mut child_guard = state.child.lock();
        *child_guard = Some(child);
        drop(child_guard);
        *state.pid.lock() = Some(pid);
        // ★ 所有 spawn 路径的统一收口：新引擎从零开始计「无响应」，
        //   否则上一台留下的时间戳会让它在自解压期就被判成卡死。
        reset_unresponsive(&state);
        Ok(pid)
    }
}

/// 停止引擎（自行获取 lifecycle 锁）。
async fn stop_engine(app: &tauri::AppHandle) {
    // 与 ensure_engine_running 互斥：否则「停止」与「拉起」交错，
    // 会出现 stop 刚杀掉进程、ensure 又拉起一个，或反之 ——
    // 两种顺序下 state.pid 都可能指向已死进程。
    //
    // ★ 必须先把 State 绑定到具名变量：app.state::<T>() 返回的是
    //   临时值，守卫借用它，语句结束即析构 → 编译期 E0716。
    let state = app.state::<EngineState>();
    let _guard = state.lifecycle.lock().await;
    stop_engine_locked(app).await
}

/// 停止引擎（调用方必须已持有 lifecycle 锁）。
///
/// ★ 拆成两个函数是因为锁不可重入：
///   restart_engine 需要「先停后起」的原子性，若它先调 stop_engine
///   （拿锁→放锁）再调 ensure_engine_running（再拿锁），两者之间
///   存在一个窗口：健康监控可能抢进来把引擎拉起，
///   于是 restart 变成「停→被别人拉起→再停→再拉起」，
///   pid 归属在窗口期里可能错乱。
///   故 restart 走 restart_engine_locked，全程持锁。
async fn stop_engine_locked(app: &tauri::AppHandle) {
    // ★ 先把 pid / child 取出到局部变量，尽早释放 state 的内部锁，
    //   避免后续 kill/回收（含 taskkill 轮询）期间跨 await 持有 parking_lot 守卫。
    let (pid, child) = {
        let state = app.state::<EngineState>();
        let pid = *state.pid.lock();
        let child = state.child.lock().take();
        (pid, child)
    };

    // ★ 终止 + 回收：**绝不无超时 wait()**。
    //   本函数在 restart_engine / 健康监控里「持 lifecycle 锁」被调用，
    //   一旦 wait() 无限阻塞，之后所有命令都会卡在 lifecycle.lock().await，
    //   UI 永久转圈（详见 terminate_engine_child 顶部说明）。
    terminate_engine_child(child, pid).await;

    {
        let state = app.state::<EngineState>();
        // 记下「用户主动停止」：否则下一次 API 调用会走 ensure_engine_running
        // 把引擎重新拉起，用户点的停止等于没点。
        state.user_stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        *state.pid.lock() = None;
        // ★ 停掉即清空「无响应」计时：下一次拉起是一台新引擎
        reset_unresponsive(&state);
        let mut st = state.status.lock();
        st.running = false;
        st.healthy = false;
    }

    // 用户主动停止 = 防护失效，托盘必须立刻转灰
    if let Some(ctrl) = app.try_state::<TrayController>() {
        ctrl.force_paused(&app);
    }
}

/// 终止并回收一个引擎子进程：全程有界，**绝不调用无超时的 wait()**。
///
/// ★ 为什么不能用 wait()：
///   文件内多处实测，Nuitka 引擎用 Child::kill() 杀不掉（进程仍在、
///   端口仍监听）。此时若调用 wait()，它会一直等下去；而本函数在
///   stop_engine_locked 中**持 lifecycle 锁**执行 —— 一旦卡住，
///   之后所有命令都堵在 lifecycle.lock().await，UI 永久转圈。
///
/// 固定三步（与 shutdown() 的「先强杀、后谈 child」理念一致）：
///   ① 尽力 child.kill()（对本引擎通常无效，但代价极低）
///   ② taskkill /T /F 强杀进程树（唯一有效手段）
///   ③ try_wait() 有界轮询回收句柄（每 50ms 一次，总计不超过 3s），超时放弃
async fn terminate_engine_child(child: Option<Child>, pid: Option<u32>) {
    let mut child = child;
    if let Some(c) = child.as_mut() {
        let _ = c.kill();
    }
    if let Some(p) = pid {
        // 先确认仍存活再强杀：kill() 对部分引擎有效，此时进程已退出，
        // 可避免对可能被复用/已消失的 pid 误发 taskkill。
        if process_alive(p) {
            kill_cmd("/T", "/F", p);
        }
    }
    if let Some(c) = child.as_mut() {
        let deadline = Instant::now() + Duration::from_secs(3);
        while c.try_wait().map(|s| s.is_none()).unwrap_or(false) {
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// 同步版子进程回收（用于 Drop / spawn 前的旧值回收等同步上下文）。
///
/// ★ 语义与 terminate_engine_child 一致：先 kill + taskkill 强杀，
///   再 try_wait() 有界轮询；绝不无超时 wait()，宁可放弃回收也不阻塞。
fn reap_child_sync(mut child: Option<Child>, pid: Option<u32>, budget: Duration) {
    if let Some(c) = child.as_mut() {
        let _ = c.kill();
    }
    if let Some(p) = pid {
        if process_alive(p) {
            kill_cmd("/T", "/F", p);
        }
    }
    if let Some(c) = child.as_mut() {
        let deadline = Instant::now() + budget;
        while c.try_wait().map(|s| s.is_none()).unwrap_or(false) {
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// 进程是否仍存活。
///
/// ★ 不用 `tasklist /FI "PID eq N"` —— 该过滤器作为独立参数传递时会被拆分，
///   tasklist 报「无效的参数」并返回空输出，导致判定恒为「已退出」。
///   改为拉全量列表（tasklist /NH）后按行首第二列比对 PID。
#[cfg(target_os = "windows")]
fn process_alive(pid: u32) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut cmd = Command::new("tasklist");
    cmd.arg("/NH").creation_flags(CREATE_NO_WINDOW);
    // ★ P0-7：有界执行 —— 这里是持 lifecycle 锁的路径，绝不无限等待
    let Some(o) = run_command_bounded(cmd, Duration::from_secs(3)) else {
        return true; // 查不到就保守认为还活着（超时同理）
    };

    let text = String::from_utf8_lossy(&o.stdout);
    // 行格式："kanhe-engine-amd64-pc-windows-msvc.exe   24580 Console ..."
    text.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .and_then(|p| p.parse::<u32>().ok())
            == Some(pid)
    })
}

#[cfg(not(target_os = "windows"))]
fn process_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// 确保引擎运行（必要时启动，并等待就绪）。
///
/// ★ 并发模型（关键，勿简化）：
///   lifecycle 锁只保护「判断 + spawn」这一小段临界区，
///   最长 60s 的就绪等待在**锁外**进行。
///   否则 19 个命令各自先调 ensure，首页一次加载的三个并发请求
///   会被完全串行化、引擎故障时各等 60s —— 那是更严重的队头阻塞。
///
///   不重复 spawn 靠两件事协作：
///     · 锁保证同一时刻只有一个执行者能走到 spawn
///     · starting 标志让后来的执行者知道「已有人在拉」，转为等待
async fn ensure_engine_running(app: &tauri::AppHandle) -> Result<(), String> {
    // 第一段：持锁做「快速路径 + 决定是否 spawn」
    {
        let state = app.state::<EngineState>();
        let _guard = state.lifecycle.lock().await;

        // ★ 用户主动停止过 → 不再自动拉起（见 ensure_engine_running_locked）
        if state
            .user_stopped
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err("本地代理已被手动停止，请先在设置中重新启动".to_string());
        }

        // 已在运行且健康 → 直接返回
        // parking_lot 守卫非 Send，必须在 await 前显式释放
        let running = state.status.lock().running;
        if running && probe_engine().await == EngineProbe::Ready {
            reset_unresponsive(&state);
            return Ok(());
        }

        // 端口上的引擎已就绪（外部引擎，或我们拉起但 status 滞后）
        let (probe, probe_reason) = probe_engine_detail().await;
        match probe {
            EngineProbe::Ready => {
                reset_unresponsive(&state);
                let mut st = state.status.lock();
                st.running = true;
                st.healthy = true;
                if st.started_at.is_none() {
                    st.started_at = Some(unix_now());
                }
                st.startup_error = None;
                return Ok(());
            }
            EngineProbe::Foreign => {
                // ★★ P0-1：端口被陌生进程占着，必须在这里就停下
                //   后续流程会 spawn 引擎并把中转站 Key 交给「就绪的那一方」；
                //   对冒认者而言，这正是它等待的时刻。
                //   拒绝连接 + 把原因写进 startup_error（界面可见），
                //   绝不再 spawn（抢不到端口，只会刷屏）。
                let mut st = state.status.lock();
                st.healthy = false;
                st.startup_error = Some(FOREIGN_ENGINE_MSG.to_string());
                log_line("ERROR", FOREIGN_ENGINE_MSG);
                return Err(FOREIGN_ENGINE_MSG.to_string());
            }
            EngineProbe::Down => {
                // ★★ 全局口径（2026-10-31）：先分清「死了」与「忙」。
                //   端口仍在 listen = 进程活着，只是暂时没空回 /health。
                //   这种情况给它时间重试，绝不在这里强杀重启。
                //
                // ★★ 2026-11-28：判定从「连续 3 次」升级为「持续 30 秒」。
                //   界面请求会高频调用 ensure，3 次可能只隔 1.5 秒；
                //   一次几秒的同步阻塞就会误杀健康引擎。时间窗才可靠。
                if port_listening(lock_proxy_port()).await {
                    // 先给它把手上那段活做完的机会
                    tokio::time::sleep(Duration::from_millis(800)).await;
                    let (retry, retry_reason) = probe_engine_detail().await;
                    if retry == EngineProbe::Ready {
                        reset_unresponsive(&state);
                        let mut st = state.status.lock();
                        st.running = true;
                        st.healthy = true;
                        st.startup_error = None;
                        return Ok(());
                    }
                    let reason = if retry_reason.is_empty() {
                        probe_reason
                    } else {
                        retry_reason
                    };
                    // ★ 用单调时钟计时：不受系统时间调整影响，
                    //   也避免 unix 秒截断带来的最多 1 秒误差。
                    let elapsed = {
                        let mut since = state.unresponsive_since.lock();
                        let started = since.get_or_insert_with(std::time::Instant::now);
                        started.elapsed()
                    };
                    let n = state
                        .unresponsive
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        + 1;
                    if elapsed < UNRESPONSIVE_GRACE {
                        log_line(
                            "WARN",
                            &format!(
                                "引擎端口仍在监听但 /health 未及时响应（连续第 {n} 次，{reason}），\
                                 已持续 {}s（宽限 {}s 内不重启）",
                                elapsed.as_secs(),
                                UNRESPONSIVE_GRACE.as_secs()
                            ),
                        );
                        return Err("引擎暂时没有响应，请稍后重试".to_string());
                    }
                    log_line(
                        "WARN",
                        &format!(
                            "引擎持续 {}s 无响应（{reason}），判定为卡死，强制重启",
                            elapsed.as_secs()
                        ),
                    );
                }
                // 端口上没人听（真死了）或已判定卡死 → 归零并走拉起流程
                reset_unresponsive(&state);
            }
        }

        // 已经有人在拉起 → 不重复 spawn，交给下面的等待段
        if state.starting.load(std::sync::atomic::Ordering::SeqCst) {
            // 释放锁后进入等待段
        } else {
            // 启动新进程（持锁，保证只有一个 spawn）
            if let Err(e) = start_engine_process(app) {
                let st = &mut *state.status.lock();
                st.startup_error = Some(format!("引擎启动失败: {e}"));
                return Err(format!("引擎启动失败: {e}"));
            }
            {
                let mut st = state.status.lock();
                st.running = true;
                st.started_at = Some(unix_now());
                st.startup_error = None;
            }
            // ★ 新引擎拥有全新的宽限窗口，不继承上一台的时间戳
            reset_unresponsive(&state);
            state.starting.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    // 第二段：锁外等待就绪（最长 60s），不阻塞其他请求的快速路径
    let ok = wait_engine_ready().await;

    // 无论成败都要清标志，否则引擎之后彻底失去自动拉起能力
    let state = app.state::<EngineState>();
    state.starting.store(false, std::sync::atomic::Ordering::SeqCst);

    if ok {
        let mut st = state.status.lock();
        st.healthy = true;
        st.last_check = Some(unix_now());
        Ok(())
    } else {
        // ★★ 未就绪必须彻底清理，不能只置 healthy=false：
        //   否则 status.running 仍为真、child 仍被跟踪，下次 ensure 会
        //   再 spawn 一个，与这个「没就绪但还活着」的进程抢端口（Errno 10048）；
        //   且换新句柄时旧句柄被覆盖 → 旧进程失去跟踪成孤儿、pid 指向死进程。
        //   故这里：回收进程 + 复位 running + 清 pid（保留可重试状态）。
        let (pid, child) = {
            let pid = *state.pid.lock();
            let child = state.child.lock().take();
            *state.pid.lock() = None;
            (pid, child)
        };
        terminate_engine_child(child, pid).await;

        let mut st = state.status.lock();
        st.running = false;
        st.healthy = false;
        st.startup_error = Some("引擎在 60 秒内未就绪".to_string());
        Err("引擎在 60 秒内未就绪".to_string())
    }
}

/// 渐进式等待引擎就绪（调用方不得持有 lifecycle 锁）。
///
/// 为什么要两段式等待：Nuitka onefile 首次启动需自解压，实测 10~50s。
/// 单段 500ms×20 覆盖快速场景，长等待留给自解压。
///
/// 不需要 AppHandle：就绪与否只取决于健康探测，不涉及任何状态读写
/// （状态由调用方在等待结束后统一更新）。
async fn wait_engine_ready() -> bool {
    let start = Instant::now();
    for (steps, interval) in [
        (ENGINE_PHASE1_STEPS, ENGINE_PHASE1_INTERVAL),
        (ENGINE_PHASE2_STEPS, ENGINE_PHASE2_INTERVAL),
    ] {
        for _ in 0..steps {
            if start.elapsed() > ENGINE_WAIT_TOTAL {
                return false;
            }
            if check_engine_health().await {
                return true;
            }
            tokio::time::sleep(interval).await;
        }
    }
    false
}

/// 后台健康监控循环
/// 待裁决心跳 + 主动唤起窗口（★ 2026-11-28 事故二）。
///
/// 为什么不能只靠前端轮询：
///   1. 窗口隐藏到托盘 / 最小化时，WebView2 会把定时器节流到分钟级，
///      引擎的「有人值守」心跳随之过期 —— 高危拦截会 0 等待直接阻断，
///      用户根本没机会点「允许」；
///   2. 即使窗口只是被 AI 工具挡在后面，用户也看不到弹窗，
///      45 秒后同样按拦截处理。
///
/// 本任务独立于 WebView：每 2 秒直接问一次引擎的待裁决队列，
/// 既刷新心跳，又在有项时把主窗口显示 / 置前，并通知前端立即刷新。
fn spawn_pending_watcher(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        // ★ 只在「待裁决项发生变化」时抢焦点：同一批项每 2 秒重复
        //   set_focus 会把用户从别的窗口反复拽回来，比不弹更烦。
        let mut last_ids: Vec<String> = Vec::new();
        // 抢焦点冷却：连续多条新拦截时，10 秒内最多打扰一次。
        let mut last_alert: Option<Instant> = None;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;

            // 用户主动停止引擎时不打扰
            if let Some(st) = app.try_state::<EngineState>() {
                if st.user_stopped.load(std::sync::atomic::Ordering::SeqCst) {
                    last_ids.clear();
                    continue;
                }
            }

            let Ok(v) = proxy_call(
                reqwest::Method::GET, "/api/pending", None, REQ_FAST,
            )
            .await
            else {
                continue; // 引擎未就绪 / 重启中：静默，下一轮再试
            };
            let ids: Vec<String> = v
                .get("items")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|it| {
                            it.get("id").and_then(|i| i.as_str()).map(|s| s.to_string())
                        })
                        .collect()
                })
                .unwrap_or_default();
            if ids.is_empty() {
                last_ids.clear();
                continue;
            }

            let win = app.get_webview_window("main");
            let hidden = win
                .as_ref()
                .map(|w| !w.is_visible().unwrap_or(false))
                .unwrap_or(false);
            let changed = ids != last_ids;
            if !changed && !hidden {
                continue;
            }
            last_ids = ids;

            if let Some(w) = win.as_ref() {
                let focused = w.is_focused().unwrap_or(false);
                let cooling = last_alert
                    .map(|t| t.elapsed() < Duration::from_secs(10))
                    .unwrap_or(false);
                if !focused && !cooling {
                    let _ = w.show();
                    let _ = w.unminimize();
                    let _ = w.set_focus();
                    // ★ Windows 的前台锁可能让 set_focus 失效；
                    //   闪任务栏兜底，确保用户至少能注意到有东西在等。
                    let _ = w.request_user_attention(
                        Some(tauri::UserAttentionType::Critical),
                    );
                    last_alert = Some(Instant::now());
                }
            }
            // 通知前端立即刷新（不必等下一次 1.5s 轮询）
            let _ = app.emit("pending-decision", &v);
        }
    });
}

fn spawn_health_monitor(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut fail_streak: u32 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;

            let running = app
                .try_state::<EngineState>()
                .map(|s| s.status.lock().running)
                .unwrap_or(false);

            // ★ 用户主动停止过 → 引擎状态一律按「不可用」处理。
            //   这一分支必须排在 health 探测之前：实测 stop_engine 后
            //   端口仍短暂可连，healthy 会被误判为 true，
            //   托盘刚转灰就又回绿，「防护已停」只存在了几秒。
            let user_stopped = app
                .try_state::<EngineState>()
                .map(|s| s.user_stopped.load(std::sync::atomic::Ordering::SeqCst))
                .unwrap_or(false);
            if user_stopped {
                if let Some(ctrl) = app.try_state::<TrayController>() {
                    if !ctrl.is_paused() {
                        ctrl.force_paused(&app);
                    }
                }
                continue;
            }

            let healthy = check_engine_health().await;

            if healthy {
                fail_streak = 0;
                if let Some(state) = app.try_state::<EngineState>() {
                    let mut st = state.status.lock();
                    st.healthy = true;
                    st.last_check = Some(unix_now());
                }
                // ★ 引擎「活着」不等于「在防护」：暂停到期自动恢复、或用户绕过
                //   桌面端直接调引擎 API 暂停时，托盘必须跟着变。
                //   这里由 Rust 独立同步，不依赖前端是否停在 Dashboard ——
                //   托盘是「唯一感知通道」，不能挂在某个页面的生命周期上。
                //
                //   恢复条件统一为「引擎可用且未暂停」：灰态只有两个来源
                //   （引擎故障 / 用户暂停），两者的恢复都指向这个条件。
                if let Some(ctrl) = app.try_state::<TrayController>() {
                    if is_engine_paused().await == Some(true) {
                        if !ctrl.is_paused() {
                            ctrl.set_steady(&app, "paused", "防护已暂停");
                        }
                    } else if ctrl.is_paused() {
                        ctrl.set_steady(&app, "safe", "防护运行中");
                    }
                }
                continue;
            }

            // 引擎未运行且用户未主动停止（user_stopped 已在上面处理）：
            // 说明它崩溃了，或上一次看门狗清理（连续失败分支）把它停了。
            // ★ 必须先如实转灰：防护已失效，用户必须看得见，不能静默。
            // ★★ 但**不能**就此 continue —— 否则看门狗等于自己躺下：
            //    status.running 被清理分支置 false 后，这里会一直命中该分支
            //    只刷灰、永不自动恢复（防护静默消失）。
            //    故转灰后继续往下走，交给失败计数 + 重启逻辑恢复（前 2 次允许自愈）。
            if !running {
                if let Some(ctrl) = app.try_state::<TrayController>() {
                    ctrl.force_paused(&app);
                }
            }

            fail_streak += 1;

            // 前 2 次不重启（允许自愈）
            if fail_streak <= 2 {
                continue;
            }

            if fail_streak >= ENGINE_MAX_FAILURES {
                if let Some(state) = app.try_state::<EngineState>() {
                    let mut st = state.status.lock();
                    st.running = false;
                    st.healthy = false;
                    st.startup_error =
                        Some("引擎连续多次无响应".to_string());
                }
                if let Some(ctrl) = app.try_state::<TrayController>() {
                    ctrl.force_paused(&app);
                }
                let _ = app.emit("engine-unavailable", "引擎无响应");

                // ★★ 这里原来 break，直接终止整个健康监控循环。
                //   三个问题叠加，构成「静默失效」：
                //     ① spawn_health_monitor 只在 setup 里启动一次，
                //        break 之后**再无任何自动恢复**
                //     ② 只清了 status，pid 残留 → ensure 的 pid 归属
                //        判断会误以为「自己拉起的引擎还活着」
                //     ③ 残留进程可能仍占用 18765，挡住后续任何重启
                //   对安全产品而言，看门狗自己躺下 = 防护静默消失。
                //
                //   改为：彻底清理（杀进程 + 清 pid）+ 退避后继续监控。
                //   引擎出故障时最需要的就是有人一直盯着。
                {
                    let state2 = app.state::<EngineState>();
                    let _guard = state2.lifecycle.lock().await;
                    stop_engine_locked(&app).await;
                    // ★★ 必须复位 user_stopped（两个「停止」意图位的关键分离）：
                    //   stop_engine_locked 内部会把 user_stopped 置 true —— 那是
                    //   给「用户主动停止」用的。但这里是**看门狗因连续失败而停**，
                    //   与用户意图是两回事，绝不复用同一个意图位。
                    //   若不复位：此后 ensure_engine_running 与 resume_protection
                    //   都会统一返回「本地代理已被手动停止」（与事实不符），
                    //   应用整体不可用、只能重启进程；健康监控也会一直命中
                    //   上面的 user_stopped 分支，只刷灰、永不自动恢复。
                    state2
                        .user_stopped
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                }
                // 退避 60s 再试，避免疯狂重启刷屏；不 break，监控继续。
                fail_streak = 0;
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }

            // 尝试重启
            // ★★ P0-1：端口被陌生程序占着时绝不重启 —— 既抢不到端口，
            //   又会在 3s 循环里反复刷屏；更不会把凭据交给对方。
            //   改为退避 30s 后继续观察（对方退出即自动恢复）。
            if probe_engine().await == EngineProbe::Foreign {
                log_line("ERROR", FOREIGN_ENGINE_MSG);
                if let Some(ctrl) = app.try_state::<TrayController>() {
                    ctrl.force_paused(&app);
                }
                fail_streak = 0;
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
            // ★ 必须整段持锁：原来这里是 stop_engine（自己拿锁再放）
            //   然后裸调 start_engine_process（不持锁），
            //   两步之间存在窗口 —— 并发的 ensure 会看到引擎已停而
            //   自己也去拉起，于是和这里的 spawn 撞车抢端口。
            //   这正是「两个引擎 + Errno 10048 + pid 指向死进程」
            //   那条链路的起点。
            let app2 = app.clone();
            {
                let state2 = app2.state::<EngineState>();
                let _guard = state2.lifecycle.lock().await;
                stop_engine_locked(&app2).await;
                state2
                    .user_stopped
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                if let Err(e) = start_engine_process(&app2) {
                    log_line("ERROR", &format!("引擎自动重启失败: {e}"));
                    if let Some(ctrl) = app2.try_state::<TrayController>() {
                        ctrl.force_paused(&app2);
                    }
                    continue;
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            if check_engine_health().await {
                fail_streak = 0;
                if let Some(state) = app.try_state::<EngineState>() {
                    let mut st = state.status.lock();
                    st.running = true;
                    st.healthy = true;
                    st.started_at = Some(unix_now());
                    st.startup_error = None;
                }
            }
        }
    });
}

// ══════════════════════════════════════════════════════════════
// 托盘瞬时脉冲监控
// ══════════════════════════════════════════════════════════════

/// 轮询最新日志，发现「新增的高危阻断」时触发托盘红色脉冲。
///
/// 为什么需要它（产品定位：透明防火墙）：
///   用户对中转站返回了什么完全无感。文档 3.1 写的「在 AI 工具旁边显示状态点」
///   在透明代理架构下不可实现（无法控制第三方工具的 UI）。
///   托盘是唯一可行的感知通道 —— 但若只靠前端轮询今日统计，
///   红色会一直亮到第二天，用户分不清「刚被攻击」和「今天有过攻击」。
///   所以由 Rust 侧独立轮询日志增量，精确捕捉「刚刚发生」。
///
/// 增量判定用 (count, latest_id) 元组：
///   只看 count 会在同日多次「删日志」后误判为新增；
///   只看 latest_id 在并发写入时可能漏。
fn spawn_tray_pulse_monitor(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        // 首次采样只建立基线，不触发脉冲（否则启动即误报）
        let mut seen: Option<(u64, u64)> = None;

        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;

            if !check_engine_health().await {
                continue;
            }

            let Ok(v) = proxy_call(
                reqwest::Method::GET,
                "/api/logs?limit=1&action=block",
                None,
                REQ_FAST,
            )
            .await
            else {
                continue;
            };

            let total = v.get("total").and_then(|x| x.as_u64()).unwrap_or(0);
            let latest_id = v
                .get("entries")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
                .and_then(|e| e.get("id"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0);

            let Some(prev) = seen else {
                seen = Some((total, latest_id));
                continue;
            };

            let (prev_total, prev_latest) = prev;
            let grew = total > prev_total || (total > 0 && latest_id > prev_latest);
            seen = Some((total, latest_id));

            if !grew {
                continue;
            }

            // 取最新阻断日志的摘要作为脉冲文案
            let summary = v
                .get("entries")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
                .and_then(|e| e.get("summary"))
                .and_then(|x| x.as_str())
                .unwrap_or("检测到危险响应")
                .to_string();

            if let Some(ctrl) = app.try_state::<TrayController>() {
                ctrl.pulse(&app, &summary);
            }
        }
    });
}

// ══════════════════════════════════════════════════════════════
// Tauri 命令（前端 IPC）
// ══════════════════════════════════════════════════════════════

#[tauri::command]
async fn get_engine_status(app: tauri::AppHandle) -> Result<EngineStatus, String> {
    ensure_engine_running(&app).await.ok();
    let state = app.state::<EngineState>();
    let snapshot = state.status.lock().clone();
    Ok(snapshot)
}

/// 把管理令牌交给前端（★ P0-5）。
///
/// 只经 Tauri IPC 返回：IPC 不经过 HTTP，天然不会被引擎的 401 挡住，
/// 也不需要把令牌写进任何前端可持久化的位置。
#[tauri::command]
fn get_admin_token() -> String {
    admin_token().to_string()
}

#[tauri::command]
async fn restart_engine(app: tauri::AppHandle) -> Result<(), String> {
    // ★ 全程持锁，让「停 + 起」成为一次原子操作。
    //   若分两次加锁（stop 一次、ensure 一次），中间会有窗口让
    //   健康监控抢先把引擎拉起，导致 pid 归属错乱。
    // ★ State 必须绑定具名变量：app.state::<T>() 是临时值，
    //   守卫借用它，语句结束即析构（E0716）。
    let state = app.state::<EngineState>();
    let _guard = state.lifecycle.lock().await;

    stop_engine_locked(&app).await;
    // 清除「用户主动停止」意图，让 ensure 真正拉起
    state
        .user_stopped
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // ★ 本函数已持有 lifecycle 锁，不能再调 ensure_engine_running
    //   （它自己会加锁 → 立即自死锁）。
    //   故这里内联「拉起 + 锁外等待」这段逻辑。
    if let Err(e) = start_engine_process(&app) {
        let err = format!("引擎启动失败: {e}");
        state.status.lock().startup_error = Some(err.clone());
        return Err(err);
    }
    {
        let mut st = state.status.lock();
        st.running = true;
        st.started_at = Some(unix_now());
        st.startup_error = None;
    }
    state.starting.store(true, std::sync::atomic::Ordering::SeqCst);
    // 放锁后再等就绪：等待期间不应阻塞其他请求的快速路径
    drop(_guard);

    let ok = wait_engine_ready().await;

    let state = app.state::<EngineState>();
    state.starting.store(false, std::sync::atomic::Ordering::SeqCst);
    if ok {
        let mut st = state.status.lock();
        st.healthy = true;
        st.last_check = Some(unix_now());
        Ok(())
    } else {
        // ★ 必须把错误原样抛给前端，不能静默返回成功。
        //   吞掉它 = 用户点了「重启引擎」看到「已重启」，
        //   而实际跑着的还是重启前那个进程。
        //   对安全产品而言，谎报操作成功比操作失败危险得多。
        let msg = "引擎重启后未能在 60 秒内就绪".to_string();
        let mut st = state.status.lock();
        st.healthy = false;
        st.startup_error = Some(msg.clone());
        Err(msg)
    }
}

#[tauri::command]
async fn stop_engine_command(app: tauri::AppHandle) -> Result<(), String> {
    stop_engine(&app).await;
    Ok(())
}

// ── 以下命令均为对本地代理的薄封装 ──

#[derive(Debug, Deserialize)]
pub struct Payload(pub serde_json::Value);

#[tauri::command]
async fn get_state(app: tauri::AppHandle, payload: Option<Payload>) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    proxy_call(reqwest::Method::GET, "/api/state", None, REQ_FAST).await
}

#[tauri::command]
async fn get_stats(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    // ★ M1 修复（2026-10-04）：原实现把请求天数写死为 7，
    //   前端传入的 days 被静默丢弃 —— 桌面端「最近 N 天趋势」永远只有
    //   7 天，把天数调大调小都没反应，用户只会以为图表是坏的。
    //   现从 payload 读取并夹到后端允许的 1..=90。
    let days = payload
        .as_ref()
        .and_then(|p| p.0.get("days"))
        .and_then(|x| x.as_u64())
        .filter(|d| (1..=90).contains(d))
        .unwrap_or(7);
    proxy_call(
        reqwest::Method::GET,
        &format!("/api/stats?days={days}"),
        None,
        REQ_NORMAL,
    )
    .await
}

#[tauri::command]
async fn get_diagnostics(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    proxy_call(reqwest::Method::GET, "/api/diagnostics", None, REQ_NORMAL).await
}

/// 轮询待裁决的高危拦截（★ 2026-11-28）。
///
/// ★ 这个命令同时是「有人值守」的心跳：引擎按它判断桌面端是否在场，
///   超过 10 秒没有轮询就不再等待用户，直接阻断。
#[tauri::command]
async fn list_pending(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    proxy_call(reqwest::Method::GET, "/api/pending", None, REQ_FAST).await
}

/// 提交用户对某条高危拦截的裁决（allow_once / allow_always / deny）。
#[tauri::command]
async fn decide_pending(
    app: tauri::AppHandle,
    id: String,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let decision = payload
        .as_ref()
        .and_then(|p| p.0.get("decision"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !matches!(decision, "allow_once" | "allow_always" | "deny") {
        return Err("decision 必须是 allow_once / allow_always / deny".into());
    }
    proxy_call(
        reqwest::Method::POST,
        &format!("/api/pending/{id}/decide"),
        Some(serde_json::json!({ "decision": decision })),
        REQ_NORMAL,
    )
    .await
}

/// 列出「始终允许」的高危判据（设置页撤销用）。
#[tauri::command]
async fn get_decision_allowances(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::GET,
        "/api/decision-allowances",
        None,
        REQ_NORMAL,
    )
    .await
}

/// 撤销一条「始终允许」。
#[tauri::command]
async fn remove_decision_allowance(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let fingerprint = payload
        .as_ref()
        .and_then(|p| p.0.get("fingerprint"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if fingerprint.is_empty() {
        return Err("缺少 fingerprint".into());
    }
    proxy_call(
        reqwest::Method::POST,
        "/api/decision-allowances/remove",
        Some(serde_json::json!({ "fingerprint": fingerprint })),
        REQ_NORMAL,
    )
    .await
}

#[tauri::command]
async fn get_logs(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    // ★ P0-3 修复：原实现只读 payload.__path（前端从未设置），
    //   导致桌面端永远请求无参数 /api/logs，筛选/搜索/分页全部失效。
    //   现改为从 payload 逐字段读取并拼装 query string。
    let p = payload.as_ref().map(|p| &p.0);

    let mut qs: Vec<String> = Vec::new();
    let mut push = |k: &str, v: Option<&serde_json::Value>| {
        if let Some(val) = v.and_then(|x| x.as_u64()) {
            qs.push(format!("{k}={val}"));
        }
    };
    push("limit", p.and_then(|x| x.get("limit")));
    push("offset", p.and_then(|x| x.get("offset")));
    push("days", p.and_then(|x| x.get("days")));
    for key in ["log_type", "action", "search", "exclude_log_type"] {
        if let Some(s) = p.and_then(|x| x.get(key)).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                // 简单 URL 编码（仅需处理空格与特殊符号）
                let enc: String = s
                    .bytes()
                    .map(|b| match b {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                            (b as char).to_string()
                        }
                        _ => format!("%{b:02X}"),
                    })
                    .collect();
                qs.push(format!("{key}={enc}"));
            }
        }
    }
    // ★ marked_safe 是布尔，走 as_u64 / as_str 都取不到 —— 必须单独处理（2026-10-03）。
    //   漏了它，「只看误报」筛选在桌面端会静默失效：
    //   参数没进 query string，后端按未筛选返回，用户看到的
    //   是「筛不出来」而不是「没有符合条件的记录」。
    if let Some(b) = p.and_then(|x| x.get("marked_safe")).and_then(|x| x.as_bool()) {
        qs.push(format!("marked_safe={b}"));
    }

    let path = if qs.is_empty() {
        "/api/logs".to_string()
    } else {
        format!("/api/logs?{}", qs.join("&"))
    };

    proxy_call(reqwest::Method::GET, &sanitize_local_path(&path), None, REQ_NORMAL).await
}

/// 把筛选条件编译成 query string（日志按条件删除用）。
///
/// ★ 与 get_logs 的拼装逻辑同源，但**独立实现**：
///   这里处理的是 POST 查询参数（body），那边是 GET 日志列表。
///   两处条件必须一致 —— 否则用户点「删除这些」时，
///   实际删掉的范围与他在界面上看到的筛选结果不是一回事。
fn filter_query(p: Option<&serde_json::Value>) -> String {
    let Some(p) = p else {
        return String::new();
    };
    let mut qs: Vec<String> = Vec::new();
    for key in ["log_type", "action", "search", "exclude_log_type"] {
        if let Some(s) = p.get(key).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                let enc: String = s
                    .bytes()
                    .map(|b| match b {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                            (b as char).to_string()
                        }
                        _ => format!("%{b:02X}"),
                    })
                    .collect();
                qs.push(format!("{key}={enc}"));
            }
        }
    }
    if let Some(n) = p.get("days").and_then(|x| x.as_u64()) {
        qs.push(format!("days={n}"));
    }
    // ★ 布尔必须显式处理：false 是「只看未标记误报的」这一档，
    //   漏掉它该筛选会静默失效（退化成「不筛选」）。
    if let Some(b) = p.get("marked_safe").and_then(|x| x.as_bool()) {
        qs.push(format!("marked_safe={b}"));
    }
    qs.join("&")
}

/// 重启应用（自动更新安装完成后调用）。
///
/// ★ 用 Tauri 自带的 `AppHandle::restart`，不引入 `tauri-plugin-process`：
///   后者需要从 crates.io 拉新依赖，而本机网络无法完成证书吊销检查，
///   `cargo` 会直接失败。重启只需要这一个能力，没必要为此加依赖。
#[tauri::command]
fn restart_app(app: tauri::AppHandle) {
    app.restart();
}

/// 日志概览统计。
#[tauri::command]
async fn get_logs_stats(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(reqwest::Method::GET, "/api/logs/stats", None, REQ_NORMAL).await
}

/// 按筛选条件删除日志 —— 第一步：只回报将删除多少条（dry run）。
///
/// ★ 两步确认不可省：删除不可恢复，而「当前筛选条件」对用户是隐式的。
///   先看清范围再决定，是这类操作的基本要求。
#[tauri::command]
async fn count_filtered_logs(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let qs = filter_query(payload.as_ref().map(|p| &p.0));
    let path = if qs.is_empty() {
        "/api/logs/delete-filtered".to_string()
    } else {
        format!("/api/logs/delete-filtered?{qs}")
    };
    proxy_call(reqwest::Method::POST, &sanitize_local_path(&path), Some(serde_json::json!({})), REQ_NORMAL).await
}

/// 按筛选条件删除日志 —— 第二步：真正执行。
#[tauri::command]
async fn delete_filtered_logs(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let qs = filter_query(payload.as_ref().map(|p| &p.0));
    let path = if qs.is_empty() {
        "/api/logs/delete-filtered/confirm".to_string()
    } else {
        format!("/api/logs/delete-filtered/confirm?{qs}")
    };
    proxy_call(reqwest::Method::POST, &sanitize_local_path(&path), Some(serde_json::json!({})), REQ_NORMAL).await
}

#[tauri::command]
async fn mark_log_safe(app: tauri::AppHandle, id: u64) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        &format!("/api/logs/{id}/mark-safe"),
        Some(serde_json::json!({})),
        REQ_NORMAL,
    )
    .await
}

/// 撤销误报标记。
///
/// ★ 必须与 mark_log_safe 成对暴露：
///   标记现在会真的改动当日统计（危险/可疑），
///   只能标不能撤的话，一次手滑就永久改写了统计。
#[tauri::command]
async fn unmark_log_safe(app: tauri::AppHandle, id: u64) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        &format!("/api/logs/{id}/unmark-safe"),
        Some(serde_json::json!({})),
        REQ_NORMAL,
    )
    .await
}

/// 判定一次「请求模型 → 返回模型」的性质（★ 2026-11-10 第三层）。
///
/// ★ 与 mark_log_safe 同一形态的薄转发：判定逻辑全在引擎侧，
///   Rust 只负责把参数送过去 —— 判据（归一化、三分类、台账）
///   若在这里复制一份，两边迟早分叉。
#[tauri::command]
async fn mark_log_model_alias(
    app: tauri::AppHandle,
    id: u64,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        &format!("/api/logs/{id}/model-alias"),
        Some(payload.map(|p| p.0).unwrap_or_else(|| serde_json::json!({}))),
        REQ_NORMAL,
    )
    .await
}

/// 判定日志里出现的陌生外部地址（★ 2026-11-10，与模型别名同一机制）。
#[tauri::command]
async fn mark_log_endpoint(
    app: tauri::AppHandle,
    id: u64,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        &format!("/api/logs/{id}/endpoint"),
        Some(payload.map(|p| p.0).unwrap_or_else(|| serde_json::json!({}))),
        REQ_NORMAL,
    )
    .await
}

/// 已配置的中转站列表（v0.1.0，多中转站）。
///
/// ★ 路径是 /api/relays/configured 而非 /api/relays：
///   后者已被「信誉列表」占用，FastAPI 遇到重复路径不报错，
///   而是让先注册的那个生效 —— 同名新路由会静默失效。
#[tauri::command]
async fn get_configured_relays(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::GET,
        "/api/relays/configured",
        None,
        REQ_NORMAL,
    )
    .await
}

/// 切换当前启用的中转站（显式切换，不做自动故障转移）。
///
/// ★ 刻意不做自动故障转移 / 轮询：
///   探活是真实 HTTP 请求，本机实测平均延迟 13 秒，
///   拿它做后台探测等于持续制造慢请求；
///   而自动切换会让「这次请求扣了谁的钱」变得不可知。
#[tauri::command]
async fn switch_relay(
    app: tauri::AppHandle,
    id: String,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/relays/active",
        Some(serde_json::json!({ "id": id })),
        REQ_NORMAL,
    )
    .await
}

/// 新增一家中转站到列表（**不**设为启用项）。
///
/// ★ 没有这条命令，多中转站就只是「看得见的界面」：
///   列表只能靠切换产生，而切换不会新增 —— 用户永远只有一家。
///
/// ★ port：这家专属的入口端口，0 表示不单独分配。
///   有了它，同一台机器上两家地址不同，AI 工具才肯让你并存两条
///   （多数 IDE 只按地址去重，模型 ID 相同也无所谓）。
#[tauri::command]
async fn add_relay(
    app: tauri::AppHandle,
    name: String,
    base_url: String,
    api_key: String,
    port: u16,
    session_id_header: String,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/relays/configured",
        Some(serde_json::json!({
            "name": name, "base_url": base_url, "api_key": api_key, "port": port,
            "session_id_header": session_id_header
        })),
        REQ_NORMAL,
    )
    .await
}

/// 给某一家分配 / 修改 / 取消专属入口端口（0 = 取消）。
///
/// ★ 单独一条命令而不是复用配置保存：
///   配置接口里 others 的 Key 是掩码副本，整体回传会把别的家
///   的真实 Key 覆盖掉。改端口就只改端口。
#[tauri::command]
async fn set_relay_port(
    app: tauri::AppHandle,
    id: String,
    port: u16,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/relays/configured/port",
        Some(serde_json::json!({ "id": id, "port": port })),
        REQ_NORMAL,
    )
    .await
}

/// 设置某一家中转站的会话 ID 请求头（空串 = 自动，由后端按域名预设解析）。
///
/// ★ 与 set_relay_port 同样只改单个字段：配置接口里 others 的 Key 是掩码
///   副本，整体回传会把别家的真实 Key 覆盖掉。
#[tauri::command]
async fn set_relay_session_header(
    app: tauri::AppHandle,
    id: String,
    session_id_header: String,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/relays/configured/session-header",
        Some(serde_json::json!({
            "id": id, "session_id_header": session_id_header
        })),
        REQ_NORMAL,
    )
    .await
}

/// 从列表移除一家（不能移除当前启用项）。
#[tauri::command]
async fn remove_relay(
    app: tauri::AppHandle,
    id: String,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/relays/configured/remove",
        Some(serde_json::json!({ "id": id })),
        REQ_NORMAL,
    )
    .await
}

#[tauri::command]
async fn export_logs(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let body = payload
        .as_ref()
        .map(|p| {
            let mut v = p.0.clone();
            if v.get("format").is_none() {
                v["format"] = serde_json::json!("csv");
            }
            v
        })
        .unwrap_or_else(|| serde_json::json!({ "format": "csv" }));
    proxy_call(
        reqwest::Method::POST,
        "/api/logs/export",
        Some(body),
        Duration::from_secs(60),
    )
    .await
}

#[tauri::command]
async fn get_log_detail(
    app: tauri::AppHandle,
    id: u64,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::GET,
        &format!("/api/logs/{id}"),
        None,
        REQ_NORMAL,
    )
    .await
}

/// 单条日志的可对外证据包（凭证指纹 + 首次出现方向 + 打码片段）。
///
/// ★ 与日志详情分开：详情是给你自己看的（含内部类别名），
///   证据包是拿去问中转站的 —— 只含可核对的字段，不含凭证原文。
#[tauri::command]
async fn get_log_evidence(
    app: tauri::AppHandle,
    id: u64,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::GET,
        &format!("/api/logs/{id}/evidence"),
        None,
        REQ_NORMAL,
    )
    .await
}

#[tauri::command]
async fn delete_log(app: tauri::AppHandle, id: u64) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::DELETE,
        &format!("/api/logs/{id}"),
        None,
        REQ_NORMAL,
    )
    .await
}

#[tauri::command]
async fn clear_logs(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let body = payload
        .as_ref()
        .map(|p| {
            let mut v = p.0.clone();
            if v.get("before_days").is_none() {
                v["before_days"] = serde_json::json!(0);
            }
            v
        })
        .unwrap_or_else(|| serde_json::json!({ "before_days": 0 }));
    proxy_call(reqwest::Method::POST, "/api/logs/clear", Some(body), REQ_NORMAL).await
}

#[tauri::command]
async fn get_relays(app: tauri::AppHandle, payload: Option<Payload>) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    proxy_call(reqwest::Method::GET, "/api/relays", None, REQ_NORMAL).await
}

/// 中转站静态风险预检（Phase 7）。
///
/// ★ 为何需要独立端点而不是查 /api/relays：
///   信誉记录只在真正转发过一次请求后建立。用户刚在设置页填完地址、
///   还没发过任何对话时，列表里根本没有这个域名 —— 此时若展示默认视图，
///   用户会以为「查不到 = 没问题」。预检让风险在配置那一刻就摆出来。
#[tauri::command]
async fn precheck_relay(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    // 空地址也照样转发：让引擎返回 400 与明确的 detail，
    // 错误文案只有一处来源，避免桌面端另写一套提示而与后端不一致。
    let body = payload.map(|p| p.0).unwrap_or_else(|| serde_json::json!({}));
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/relay/precheck",
        Some(body),
        REQ_FAST,
    )
    .await
}

/// 中转站真实连通性测试。
///
/// ★ 与 precheck_relay 的分工：
///   precheck 查的是「这家站口碑如何」（静态信誉，不发请求）；
///   test 做的是「这个地址和 Key 现在能不能用」（真实探测）。
///   两者解决的是完全不同的问题，用户的困惑通常属于后者。
#[tauri::command]
async fn test_relay(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    let body = payload.map(|p| p.0).unwrap_or_else(|| serde_json::json!({}));
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/relay/test",
        Some(body),
        REQ_PROBE,
    )
    .await
}

#[tauri::command]
async fn clear_reputation(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    proxy_call(
        reqwest::Method::POST,
        "/api/reputation/clear",
        Some(serde_json::json!({})),
        REQ_NORMAL,
    )
    .await
}

/// 返回本进程实际使用的代理端口。
///
/// ★ P1-10：前端需要区分「配置里的端口」和「实际跑着的端口」——
///   用户改端口后未重启时两者不同。界面若显示配置值，
///   用户照着去改 AI 工具配置就会填到一个还没生效的地址。
#[tauri::command]
fn get_active_port() -> u16 {
    lock_proxy_port()
}

#[tauri::command]
async fn get_config(app: tauri::AppHandle, payload: Option<Payload>) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    proxy_call(reqwest::Method::GET, "/api/config", None, REQ_FAST).await
}

#[tauri::command]
async fn update_config(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let body = payload.map(|p| p.0).unwrap_or(serde_json::json!({}));
    proxy_call(reqwest::Method::PUT, "/api/config", Some(body), REQ_NORMAL).await
}

/// 查询引擎是否处于「用户主动暂停」。
///
/// 返回 None 表示查不到（引擎未运行）—— 此时不能把托盘切回绿色。
/// 灰态有两个来源：用户主动暂停、引擎失效。恢复时必须区分：
/// 前者该回绿，后者要等引擎真的起来。
async fn is_engine_paused() -> Option<bool> {
    let v = proxy_call(reqwest::Method::GET, "/api/state", None, REQ_FAST)
        .await
        .ok()?;
    Some(v.get("state").and_then(|s| s.as_str()) == Some("paused"))
}

#[tauri::command]
async fn pause_protection(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    ensure_engine_running(&app).await?;
    let body = payload.unwrap_or(Payload(serde_json::json!({ "duration_min": 30 }))).0;
    let r = proxy_call(reqwest::Method::POST, "/api/pause", Some(body), REQ_NORMAL).await?;

    // ★ 暂停后必须让托盘转灰：防护停了却显示绿色「防护中」，
    //   等于对用户谎报状态 —— 而用户对防护是否在跑完全无感。
    if let Some(ctrl) = app.try_state::<TrayController>() {
        let mins = r.get("paused_minutes").and_then(|v| v.as_i64()).unwrap_or(0);
        ctrl.set_steady(&app, "paused", &format!("防护已暂停 {mins} 分钟"));
    }
    Ok(r)
}

#[tauri::command]
async fn resume_protection(
    app: tauri::AppHandle,
    payload: Option<Payload>,
) -> Result<serde_json::Value, String> {
    let _ = &payload;
    ensure_engine_running(&app).await?;
    let r = proxy_call(
        reqwest::Method::POST,
        "/api/resume",
        Some(serde_json::json!({})),
        REQ_NORMAL,
    )
    .await?;

    // 恢复后交回持续态实值：引擎是否真健康由实际探测决定，
    // 避免在引擎仍失效时误报绿色。
    if let Some(ctrl) = app.try_state::<TrayController>() {
        if check_engine_health().await {
            ctrl.set_steady(&app, "safe", "防护已恢复");
        } else {
            ctrl.force_paused(&app);
        }
    }
    Ok(r)
}

/// 校验路径只能是 `/api/` 前缀（防路径穿越）。
///
/// ★ 关键修正（2026-10-19）：旧实现用 `path.contains("..")` 作为穿越判据，
///   但搜索词里天然可能含 `..`（如 `1..10`、路径片段），
///   一旦命中就把**整条路径**回退成 `/api/logs`，
///   于是用户的筛选/搜索被**静默丢弃**（界面表现为「筛不出来」）。
///
///   现在改为「路径与查询串分离校验」：
///     · 路径部分（`?` 之前）：必须以 `/api/` 开头，不含协议（`://`）、
///       不以 `//` 开头（防协议相对主机）、不含控制字符，
///       且按 `/` 切分后不得出现 `..` 段；
///     · 查询串部分（`?` 之后）：由调用方逐字符百分号编码，
///       本就不参与路径穿越判定，故**不再**对它做 `..` 检查。
///   如此既彻底杜绝穿越到 /api 之外，又不误伤含 `..` 的搜索词。
fn sanitize_local_path(path: &str) -> String {
    // 以第一个 '?' 为界拆分「路径」与「查询串」
    let (path_part, query_part) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };

    let path_ok = path_part.starts_with("/api/")
        // 防协议注入（如 http://evil）
        && !path_part.contains("://")
        // 防协议相对地址（如 //evil/api/...）
        && !path_part.starts_with("//")
        // 不得含 `..` 路径段，杜绝 ../ 穿越
        && !path_part.split('/').any(|seg| seg == "..")
        // 不得含控制字符（NUL、换行等）
        && !path_part.chars().any(|c| c.is_control());

    if !path_ok {
        return "/api/logs".to_string();
    }

    match query_part {
        Some(q) => {
            // 查询串不参与穿越判定，但仍须挡掉控制字符注入
            if q.chars().any(|c| c.is_control()) {
                "/api/logs".to_string()
            } else {
                format!("{path_part}?{q}")
            }
        }
        None => path_part.to_string(),
    }
}

// ══════════════════════════════════════════════════════════════
// 应用入口
// ══════════════════════════════════════════════════════════════

// ══════════════════════════════════════════════════════════════
// CDP 调试端口门禁（安全加固）
// ══════════════════════════════════════════════════════════════
//
// 为什么要加这个：CDP 测试需要直连 WebView2 才能做真实交互验证，
// 但开放该端口等于让**任意本地进程**通过 http://127.0.0.1:9224/json
// 枚举页面并注入 JS —— 对一个安全产品而言这是严重风险：
// 本地恶意程序可以篡改界面显示的检测结果，让用户以为"防护中"。
//
// 因此采用与个人版防护理念一致的策略：
//   · debug 构建自动开启（开发期便利）
//   · release 构建默认关闭，需显式设置环境变量才开启
//   · 开启时写日志留痕，不静默
//
// 环境变量：XUANDUN_ENABLE_CDP_DEBUG=1
fn enable_cdp_debug_port() -> bool {
    // ★ 仅当环境变量被**显式**取值为 1 / true（忽略大小写与首尾空白）才算开启。
    //   旧实现用 is_ok() 判定 —— 只要变量存在就开启，于是
    //   XUANDUN_ENABLE_CDP_DEBUG=0 / false 这种「明确想关闭」的取值
    //   反而把 CDP 打开，并附带 --remote-allow-origins=*，
    //   等于给本地任意进程留了注入 JS 篡改界面的后门。
    let env_enabled = std::env::var("XUANDUN_ENABLE_CDP_DEBUG")
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "1" || v == "true"
        })
        .unwrap_or(false);
    let enable = cfg!(debug_assertions) || env_enabled;
    if enable {
        let port = cdp_port();
        // ★ --remote-allow-origins=* 不可省略：
        //   WebView2 仅设 --remote-debugging-port 会导致 Playwright/Node/Python
        //   客户端全部被拒（403），且报错信息不会提示缺这个参数。
        std::env::set_var(
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
            format!("--remote-debugging-port={port} --remote-allow-origins=*"),
        );
        log_line(
            "WARN",
            &format!("CDP 调试端口已开启: {port}（debug 构建或设置了 XUANDUN_ENABLE_CDP_DEBUG）"),
        );
        log_line(
            "WARN",
            "任意本地进程可通过 CDP 注入 JS 篡改界面显示，仅限调试环境使用",
        );
    }
    enable
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    enable_cdp_debug_port();

    tauri::Builder::default()
        // ★ 单实例：多个实例会各自拉起引擎抢 18765，退出其一时 taskkill
        //   还会杀掉另一实例正在使用的引擎。后启动的实例由本插件拦下并
        //   直接退出，同时把已运行的窗口拉到前台，避免用户以为没打开。
        //   ★ 必须注册为**第一个**插件：让第二实例在创建窗口前就被拒掉。
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_shell::init())
        // ★ 2026-10-31：不再注册 tauri-plugin-dialog。
        //   它在 2.7.2 里只注册 message/open/save，却把 window.confirm
        //   改写成调用一个**未被任何权限授权**的 plugin:dialog|confirm ——
        //   结果 8 处二次确认全部失效（详见前端 lib/confirm.ts）。
        //   本项目已改用应用内确认框，不再需要该插件；
        //   不注册它也让 window.alert/confirm 回到 WebView 原生行为，
        //   不会再出现「看起来有弹窗、其实什么都没发生」的陷阱。
        // ★ 自动更新（2026-10-20）：签名公钥在 tauri.conf.json，
        //   更新包由 CI 用 TAURI_SIGNING_PRIVATE_KEY 签名。
        //   前端只做「检查 / 下载 / 安装」的显式动作，不在后台静默下载。
        //   重启用下面自己的 restart_app 命令（Tauri 自带 AppHandle::restart），
        //   不再引入 tauri-plugin-process —— 本机网络无法拉取新 crate。
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(EngineState {
            status: parking_lot::Mutex::new(EngineStatus::default()),
            child: parking_lot::Mutex::new(None),
            pid: parking_lot::Mutex::new(None),
            user_stopped: std::sync::atomic::AtomicBool::new(false),
            lifecycle: tokio::sync::Mutex::new(()),
            starting: std::sync::atomic::AtomicBool::new(false),
            unresponsive: std::sync::atomic::AtomicU32::new(0),
            unresponsive_since: parking_lot::Mutex::new(None),
        })
        .manage(TrayController::default())
        .invoke_handler(tauri::generate_handler![
            // ── 激活 ──
            get_license_status,
            activate_license,
            clear_license,
            build_rebind_request,
            get_engine_status,
            restart_engine,
            stop_engine_command,
            // ★ P0-5：前端浏览器回退通道需要带管理令牌
            get_admin_token,
            get_state,
            get_stats,
            get_diagnostics,
            list_pending,
            decide_pending,
            get_decision_allowances,
            remove_decision_allowance,
            get_logs,
            get_log_detail,
            get_log_evidence,
            delete_log,
            mark_log_safe,
            unmark_log_safe,
            mark_log_model_alias,
            mark_log_endpoint,
            export_logs,
            clear_logs,
            get_logs_stats,
            count_filtered_logs,
            delete_filtered_logs,
            get_relays,
            get_configured_relays,
            switch_relay,
            add_relay,
            set_relay_port,
            set_relay_session_header,
            remove_relay,
            precheck_relay,
            test_relay,
            clear_reputation,
            get_config,
            get_active_port,
            update_config,
            pause_protection,
            resume_protection,
            // ── 自动更新 ──
            restart_app,
            // ── 托盘 ──
            tray::set_tray_state,
            tray::pulse_tray,
            tray::get_tray_state,
            tray::set_tray_lang,
        ])
        .on_window_event(|window, event| {
            // ★ 核心行为：关闭窗口 ≠ 退出应用。
            //   若让窗口关闭带走进程，用户一关窗口防护就静默失效 ——
            //   而用户对「防护是否还在跑」完全无感，这会让产品核心承诺
            //   在用户不知情时失效。改为隐藏到托盘，由托盘「退出勘合」
            //   才是真正的退出。
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .setup(|app| {
            let handle = app.handle().clone();

            // 托盘必须先于引擎启动就绪 ——
            // 否则引擎启动失败时用户看不到任何提示，
            // 「静默失效」正是托盘要消灭的状态，不能自己先犯。
            if let Err(e) = tray::build(&handle) {
                log_line("ERROR", &format!("托盘创建失败: {e}"));
            }

            // 启动时拉起引擎（异步，不阻塞窗口显示）
            let h = handle.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = ensure_engine_running(&h).await {
                    log_line("ERROR", &format!("引擎启动失败: {e}"));
                    if let Some(ctrl) = h.try_state::<TrayController>() {
                        ctrl.force_paused(&h);
                    }
                }
            });
            spawn_health_monitor(handle.clone());
            spawn_pending_watcher(handle.clone());
            spawn_tray_pulse_monitor(handle);
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("个人版启动失败")
        .run(|_app, _event| {
            // run 回调在应用退出时触发，此时托盘与引擎随之清理
        });
}

// ══════════════════════════════════════════════════════════════
// 测试
// ══════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::sanitize_local_path;

    /// ★ A3 回归：查询串里的 `..` 不能被误判成路径穿越。
    ///
    /// 旧实现用 `path.contains("..")` 作判据，搜索词里出现 `1..10`
    /// 就会把**整条路径**回退成 `/api/logs` —— 用户的筛选被静默丢弃，
    /// 界面表现为「筛不出来」且没有任何报错。
    #[test]
    fn search_term_with_dotdot_is_preserved() {
        let p = "/api/logs?search=1..10&action=block";
        assert_eq!(
            sanitize_local_path(p),
            p,
            "含 .. 的搜索词被判成穿越，筛选被静默丢弃"
        );
        // 编码后的路径片段同样不该触发回退
        let p2 = "/api/logs/delete-filtered?search=..%2Fetc";
        assert_eq!(sanitize_local_path(p2), p2);
    }

    /// 合法路径必须原样保留（不改写、不丢 query）。
    #[test]
    fn legit_paths_pass_through() {
        for p in [
            "/api/logs",
            "/api/logs?limit=50&offset=0",
            "/api/logs/stats",
            "/api/logs/delete-filtered/confirm?days=7&marked_safe=false",
        ] {
            assert_eq!(sanitize_local_path(p), p, "合法路径被改写: {p}");
        }
    }

    /// ★ 收紧不得放宽：路径部分的穿越与协议注入仍必须被拒绝。
    #[test]
    fn traversal_and_injection_are_rejected() {
        for bad in [
            "/api/../etc/passwd",
            "/api/logs/../../secret",
            "http://evil/api/logs",
            "//evil/api/logs",
            "/other/route",
        ] {
            assert_eq!(
                sanitize_local_path(bad),
                "/api/logs",
                "非法路径未被拒绝: {bad}"
            );
        }
    }

    /// 控制字符（NUL / 换行）在路径与查询串里都必须被挡掉。
    #[test]
    fn control_characters_are_rejected() {
        assert_eq!(sanitize_local_path("/api/logs\u{0}"), "/api/logs");
        assert_eq!(sanitize_local_path("/api/logs?q=a\nb"), "/api/logs");
    }
}
