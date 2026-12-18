/* SPDX-License-Identifier: DaoTi-Research-1.0
   Copyright (c) 2026 独立研究者，知白

   设置页 — 设计原则：普通用户不需要理解技术细节。

   四大区块：
     A. 防护开关（3 个）
     B. 安全级别（宽松 / 均衡 / 严格）
     C. 代理配置（中转站地址 + API Key + 复制地址）
     D. 敏感信息脱敏（勾选哪些类型需要拦截）
*/

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Copy,
  Check,
  ExternalLink,
  AlertTriangle,
  ShieldX,
  Plus,
  X,
  RotateCcw,
  PlugZap,
  Loader2,
  CheckCircle2,
  Info,
  RefreshCw,
  Download,
} from 'lucide-react';
import {
  api,
  CATEGORY_LABELS,
  currentProxyPort,
  syncProxyPort,
  displayDomain,
  type PersonalConfig,
  type SecurityLevel,
  type RelayPrecheck,
  type RelayTestResult,
  type ConfiguredRelay,
  type EngineStatus,
} from '../services/api';
import { useToast } from '../components/Toast';
import DecisionAllowances from '../components/DecisionAllowances';
import { EngineOffline } from '../components/EngineOffline';
import { copyToClipboard, openExternal, isTauri, getAppVersion } from '../lib/tauriShim';
import { checkForUpdate, type UpdateCheck } from '../lib/updater';
import { parseUpdateNotes } from '../lib/updateNotes';
import { confirmDialog } from '../lib/confirm';
import { useI18n, t } from '../i18n';

// ══════════════════════════════════════════════════════════════
// 常量
// ══════════════════════════════════════════════════════════════

const SECURITY_LEVELS: Array<{
  value: SecurityLevel;
  title: string;
  desc: string;
}> = [
  // ★ 2026-12-04 全局调整：请求侧改为「默认打码，严格档才阻断」。
  //   这三句按 sanitizer._POLICY 逐档照实写；不要再写成「三档都拦」。
  {
    value: 'lenient',
    title: '宽松',
    desc: '密钥、身份证、银行卡打码后发出；手机号、邮箱原样发出去。中转站返回的危险内容只提示、不拦。',
  },
  {
    value: 'balanced',
    title: '均衡（推荐）',
    desc: '密钥、身份证、银行卡、手机号、邮箱都打码后发出。中转站返回的危险内容直接拦下，可疑的只提示。',
  },
  {
    value: 'strict',
    title: '严格',
    desc: '上面这些在发出前直接拦下；中转站返回的可疑内容同样拦。误报会明显变多。',
  },
];

const CATEGORY_ORDER = [
  'api_key',
  'aws_key',
  'private_key',
  'jwt',
  'idcard',
  'bankcard',
  'phone',
  'email',
  'custom',
];

/**
 * 把连通性测试返回的 HTTP 状态码翻译成用户看得懂的说法。
 *
 * ★ 光给一个「404」用户不知道意味着什么；补一句「接口不存在」
 *   他才知道该去核对地址，而不是怀疑自己的 Key 或网络。
 */
function describeRelayStatus(status: number): string {
  if (status === 401 || status === 403) return `${status}${t('（Key 被拒绝）')}`;
  if (status === 404) return `${status}${t('（接口不存在）')}`;
  if (status === 429) return `${status}${t('（请求太频繁）')}`;
  if (status >= 500) return `${status}${t('（对方服务器出错）')}`;
  return String(status);
}

/**
 * 取报错文本的首行作为「一句话原因」。
 *
 * ★ 引擎启动错误可能带着多行堆栈一起抛上来，直接铺开会把用户吓退，
 *   且他要的只是「为什么起不来」这一句。首行通常就是那句话，
 *   完整内容折叠起来给愿意核对/报障的人看即可。
 */
function firstLine(text: string): string {
  const line = text.split('\n')[0].trim();
  return line || text.trim();
}

/** 报错文本是否需要折叠（多行或过长时）——只显示首行、余下收进 details。 */
function isLongError(text: string): boolean {
  return text.includes('\n') || text.length > 100;
}

// ══════════════════════════════════════════════════════════════
// 页面
// ══════════════════════════════════════════════════════════════

export default function Settings() {
  const toast = useToast();
  const { t, lang, setLang } = useI18n();
  const [config, setConfig] = useState<PersonalConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [newKeyword, setNewKeyword] = useState('');
  const [portInput, setPortInput] = useState('');
  const [portError, setPortError] = useState<string | null>(null);
  // ★ Phase 7：预检风险提示。非 null 时接管保存按钮，必须显式选择才能继续。
  const [relayRisk, setRelayRisk] = useState<RelayPrecheck | null>(null);
  // ★ 预检期间的忙碌标志。预检是**一次真实网络请求**，早先它发生在
  //   saving 置位之前，按钮既未禁用也无文案变化 —— 用户以为没点到，
  //   连点就会触发多次预检。这里把它独立出来，与 saving 一起锁住按钮。
  const [prechecking, setPrechecking] = useState(false);
  // ★ API Key 草稿：服务端返回的是掩码，绝不能让它进入可提交的状态。
  //   旧实现把掩码留在 config.relay.api_key 里，用户点一次「保存中转站配置」
  //   就会把 ``xxxx****yyyy`` 写回磁盘，真实 Key 被替换 —— 之后所有请求
  //   401，而配置页看不出任何异常，用户只会以为中转站封了他。
  const [keyDraft, setKeyDraft] = useState('');
  // ★ 真实连通性测试结果（发过真请求，非静态信誉判断）
  const [relayTest, setRelayTest] = useState<RelayTestResult | null>(null);
  const [testing, setTesting] = useState(false);
  // ★ 「测试连接」请求序号。见 handleTestRelay 处的说明：
  //   探针最长 45s，在飞请求的结论必须能被后续操作作废，
  //   否则会把基于旧地址的结论呈现给用户。
  const testSeqRef = useRef(0);
  const mountedRef = useRef(true);
  // ★ v0.1.0：已配置的中转站列表 + 切换中的操作锁。
  //   切换状态独立于 saving —— 保存配置与切换目标是两件事，
  //   混用会让用户在保存失败后连切换也点不动。
  const [configured, setConfigured] = useState<ConfiguredRelay[]>([]);
  const [switching, setSwitching] = useState(false);
  // ★ v0.1.0：新增中转站的草稿。
  //   必须独立于顶部的 keyDraft —— 那是「当前启用项」的 Key，
  //   两者共用一个 state 会让用户给第二家填的 Key
  //   被当成当前项的 Key 保存出去。
  // ★ adding(表单是否展开) 与 addingBusy(请求在飞) 必须是**两个** state：
  //   共用一个会让用户刚点开表单、什么都没干，
  //   按钮就已经显示「添加中…」—— 而实际并没有任何请求在发。
  //   那是在对用户说谎，CDP 实测抓到过这个形态。
  const [adding, setAdding] = useState(false);
  const [addingBusy, setAddingBusy] = useState(false);
  const [newRelay, setNewRelay] = useState({
    name: '', base_url: '', api_key: '', port: '', session_id_header: '',
  });
  // ★ 2026-10-22：每家中转站的专属入口端口。
  //   portEditing 只允许同时编辑一行 —— 同时开多个输入框，
  //   用户会分不清自己改的是哪家、点保存时也容易按错行。
  const [portEditing, setPortEditing] = useState<{ id: string; value: string } | null>(null);
  const [portBusy, setPortBusy] = useState(false);
  // ★ 2026-12-19：会话 ID 请求头（逐家可选；空 = 自动/按域名预设）。
  const [sessionHeaderEditing, setSessionHeaderEditing] = useState<{ id: string; value: string } | null>(null);
  const [sessionHeaderBusy, setSessionHeaderBusy] = useState(false);

  // ★ 引擎运行状态 + 版本 + 重启中标志。
  //   engine 为 null 表示这一刻拿不到（浏览器预览模式没有本地引擎，
  //   或命令异常）—— 区块据此降级为不可用提示，而不是崩掉整个设置页。
  const [engine, setEngine] = useState<EngineStatus | null>(null);
  const [engineVersion, setEngineVersion] = useState<string | null>(null);
  // ★ P1-17：取状态失败必须与「还在读取」区分开。
  //   此前失败时 engine 恒为 null，界面永远停在「读取中…」——
  //   用户会一直等一个永远不会来的结果，而没有任何重试入口。
  const [engineError, setEngineError] = useState<string | null>(null);
  // ★ P1-30b：专属端口没起来的原因（{端口: 原因}）。保存成功但某一家没绑定，
  //   必须留在页面上，否则用户滑走 Toast 就再也看不到线索。
  const [portErrors, setPortErrors] = useState<Record<string, string> | null>(null);
  const [restarting, setRestarting] = useState(false);

  // ★ 软件更新（2026-10-20）：只在用户点击时联网；不做后台轮询。
  const [appVersion, setAppVersion] = useState('');
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [updateBusy, setUpdateBusy] = useState(false);
  const [updatePct, setUpdatePct] = useState(0);
  // ★ P1-18：安装成功后会立刻触发重启；重启还没走到时如果直接放开按钮，
  //   用户会看到「下载并安装」又出现，以为没装上而反复点。
  const [updateDone, setUpdateDone] = useState(false);

  // 页内导航的当前区块高亮：滚到哪一段，对应的 tab 就亮起来。
  // 没有它，7 个 tab 只是一排灰字，用户不知道自己在哪一段。
  const [activeSection, setActiveSection] = useState('sec-guard');
  useEffect(() => {
    if (!config) return;
    const ids = [
      'sec-guard',
      'sec-level',
      'sec-proxy',
      'sec-redact',
      'sec-engine',
      'sec-update',
      'sec-storage',
      'sec-decision-allowance',
    ];
    const els = ids
      .map((id) => document.getElementById(id))
      .filter((el): el is HTMLElement => Boolean(el));
    if (!els.length) return;
    const io = new IntersectionObserver(
      (entries) => {
        // 取最靠上的可见区块：同时有多段可见时，用户正在读的是上面那段
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]) setActiveSection(visible[0].target.id);
      },
      { rootMargin: '-72px 0px -55% 0px', threshold: 0 },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, [config]);

  // 已配置列表的加载刻意**不并入**上面的 load()：
  // 那是配置页的主数据，一旦它失败（引擎未起），
  // 切换列表也会跟着空掉，而两者本不该互相拖累。
  const loadConfigured = useCallback(async () => {
    try {
      const r = await api.getConfiguredRelays();
      if (mountedRef.current) setConfigured(r.relays ?? []);
    } catch {
      if (mountedRef.current) setConfigured([]);
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    try {
      const c = await api.getConfig();
      if (mountedRef.current) {
        setConfig(c);
        setLoadError(null);
        // ★ P1-30b：配置里声明了、实际没在监听的专属端口。
        //   重启后仍绑不上时，这里必须能看见 —— 否则「某一家连不上」
        //   在主端口一切正常的情况下完全没有痕迹。
        const errs = c.port_errors ?? {};
        setPortErrors(Object.keys(errs).length ? errs : null);
        // ★ P1-10：显示的必须是「实际运行中的端口」而非配置值。
        //   用户改过端口但还没重启时，两者不同 ——
        //   若用配置值引导用户去改 AI 工具，会让他填一个还没生效的地址。
        api
          .getActivePort()
          .then((p) => syncProxyPort(p))
          .catch(() => syncProxyPort(c?.server?.port));
      }
    } catch (e) {
      if (mountedRef.current) {
        setLoadError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    loadConfigured();
  }, [load, loadConfigured]);

  useEffect(() => {
    getAppVersion().then(setAppVersion).catch(() => undefined);
  }, []);

  // ── E. 引擎运行状态 ──
  /**
   * 拉取引擎运行状态。
   *
   * ★ fetchVersion：引擎版本要连本机引擎的诊断接口才拿得到，
   *   只在「进入页面 / 重启完成」时取一次；轮询只刷状态，
   *   免得每 12 秒多发一次诊断请求。
   */
  const loadEngine = useCallback(async (fetchVersion: boolean) => {
    let s: EngineStatus | null = null;
    let err: string | null = null;
    try {
      s = await api.getEngineStatus();
    } catch (e) {
      // 命令异常（非浏览器降级）时同样按「不可用」展示 ——
      // 不能因为引擎状态取不到就让整个设置页报错。
      s = null;
      err = e instanceof Error ? e.message : String(e);
    }
    if (!mountedRef.current) return;
    setEngine(s);
    setEngineError(err);
    if (!fetchVersion) return;
    if (s?.running) {
      try {
        const d = await api.getDiagnostics();
        if (mountedRef.current) setEngineVersion(d?.version ?? null);
      } catch {
        if (mountedRef.current) setEngineVersion(null);
      }
    } else if (mountedRef.current) {
      setEngineVersion(null);
    }
  }, []);

  // 进入设置页拉一次；之后每 12 秒轮询一次。
  // ★ 用递归 setTimeout 而非 setInterval：卸载时能确保清除掉「下一次」的
  //   定时器（参考 Layout.tsx StatusBar 的写法），页面切走后不再轮询。
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = () => {
      if (cancelled) return;
      void loadEngine(false);
      timer = setTimeout(tick, 12000);
    };
    void loadEngine(true);
    timer = setTimeout(tick, 12000);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [loadEngine]);

  /**
   * 重启引擎。
   *
   * ★ 必须二次确认：重启要先停进程、再拉起并等就绪（最长 60 秒），
   *   期间正在进行的对话会中断。改成「点了就走」的话，用户在对话途中
   *   手滑点到就会莫名断线，还以为是勘合坏了。
   */
  const handleRestartEngine = async () => {
    if (restarting) return;
    if (
      // ★ 原生 confirm 在 Tauri 2.7 上不可用（见 lib/confirm.ts），
      //   统一走应用内确认框；必须 await，否则还没等用户答复就重启了。
      !(await confirmDialog(
        `${t('确定重启一次吗？')}\n\n`
          + t('重启时正在进行的对话会短暂中断，几秒后就好。'),
      ))
    ) {
      return;
    }
    setRestarting(true);
    try {
      await api.restartEngine();
      // 重启完成后立刻刷新：状态与版本都可能已变。
      await loadEngine(true);
      if (mountedRef.current) toast.success(t('已重启'));
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // ★ 失败后同样刷新一次：Rust 侧会把失败原因写进 startup_error，
      //   刷新后区块里能长期看到它，而不是只剩一句转瞬即逝的 toast。
      await loadEngine(true);
      if (mountedRef.current) {
        toast.error(`${t('重启失败：')}${msg}${t('。可以试着重新打开勘合。')}`);
      }
    } finally {
      if (mountedRef.current) setRestarting(false);
    }
  };

  // ★ v0.1.0：把某一家设为「兜底」。
  //   ★ 2026-11-12：语义澄清。它改的是「请求里的 Key 谁都对不上时发给谁」，
  //   不是「从今往后只用这一家」—— 两家始终同时生效。
  //   声明刻意放在 load 之后 —— 它要 await load()，
  //   放在前面会撞 TS2448（used before declaration）。
  const switchTo = useCallback(
    async (id: string, name: string) => {
      if (switching) return;
      setSwitching(true);
      try {
        await api.switchRelay(id);
        // 必须整体重载：切换后 config.relay 指向的是另一家，
        // 只刷新列表会让上面的地址输入框还显示旧那家的值。
        await load();
        await loadConfigured();
        // ★★ 2026-10-29（P0-6）：切站必须清掉「这一家的草稿」。
        //   keyDraft 既用于输入框显示、也用于保存时提交的 api_key ——
        //   先给 A 填了 Key、再切到 B、然后点保存，就会把 A 的 Key
        //   写进 B；此后 B 全部 401，而界面看不出任何异常。
        //   测试结论同理：它是「上一家」的结论，留在屏幕上是误导。
        testSeqRef.current += 1;      // 作废在飞的测试
        if (mountedRef.current) {
          setKeyDraft('');
          setRelayTest(null);
        }
        if (mountedRef.current) {
          toast.success(`${t('已把')}「${name}」${t('设为兜底')}`);
        }
      } catch (e) {
        if (mountedRef.current) {
          toast.error(
            `${t('设置兜底失败：')}${e instanceof Error ? e.message : String(e)}`,
          );
        }
      } finally {
        if (mountedRef.current) setSwitching(false);
      }
    },
    [switching, toast, load, loadConfigured, t],
  );

  // ★ v0.1.0：新增一家到列表（不设为启用）。
  const addRelay = useCallback(async () => {
    if (addingBusy) return;
    const name = newRelay.name.trim();
    const baseUrl = newRelay.base_url.trim();
    const key = newRelay.api_key.trim();
    // 前端也拦一道：不是「后端会拒绝」，而是**别让用户白等一趟**。
    // 但后端那道守卫不能省 —— 前端校验可以被绕过，
    // 而掩码 Key 落盘的后果是静默且不可逆的。
    if (!baseUrl) {
      toast.error(t('请填写中转站地址'));
      return;
    }
    if (!key) {
      toast.error(t('请填写 API Key'));
      return;
    }
    // 端口选填：留空 = 不单独分配。填了就先在前端挡一道，
    // 别让用户为「范围写错」白等一趟（后端仍会再拦一次）。
    const portText = newRelay.port.trim();
    const port = portText ? Number(portText) : 0;
    if (portText && (!Number.isInteger(port) || port < 1024 || port > 65535)) {
      toast.error(t('端口要填 1024–65535 之间的数字，或者留空表示不单独分配'));
      return;
    }
    setAddingBusy(true);
    try {
      const r = await api.addRelay({
        name: name || t('未命名'), base_url: baseUrl, api_key: key, port,
        session_id_header: newRelay.session_id_header.trim(),
      });
      // ★ 刻意**不**调 load()：新增不改变当前启用项，
      //   顶部那堆输入框不该被清掉 —— 用户填到一半的地址还在。
      await loadConfigured();
      setNewRelay({ name: '', base_url: '', api_key: '', port: '', session_id_header: '' });
      setAdding(false);
      if (mountedRef.current) {
        toast.success(
          r.port
            ? `${t('已添加，现在共')} ${r.total} ${t('家；这家的入口是')} ${r.proxy_url}`
            : `${t('已添加，现在共')} ${r.total} ${t('家')}`,
        );
      }
    } catch (e) {
      if (mountedRef.current) {
        toast.error(
          `${t('添加失败：')}${e instanceof Error ? e.message : String(e)}`,
        );
      }
    } finally {
      if (mountedRef.current) setAddingBusy(false);
    }
  }, [addingBusy, newRelay, toast, loadConfigured, t]);

  /**
   * 保存某一家专属入口端口（空 = 取消分配）。
   *
   * ★ 端口是给 AI 工具填的「门牌号」：两家地址不同，
   *   工具才肯让你同时配两条（模型 ID 相同也不冲突）。
   */
  const saveRelayPort = useCallback(async (id: string, name: string) => {
    if (portBusy || !portEditing || portEditing.id !== id) return;
    const raw = portEditing.value.trim();
    const port = raw ? Number(raw) : 0;
    if (raw && (!Number.isInteger(port) || port < 1024 || port > 65535)) {
      toast.error(t('端口要填 1024–65535 之间的数字，或者留空表示不单独分配'));
      return;
    }
    setPortBusy(true);
    try {
      const r = await api.setRelayPort(id, port);
      setPortEditing(null);
      await loadConfigured();
      if (mountedRef.current) {
        toast.success(
          r.port
            ? `${t('「')}${name}${t('」的专属入口已就绪：')}${r.proxy_url}`
            : `${t('已取消「')}${name}${t('」的专属端口')}`,
        );
      }
    } catch (e) {
      if (mountedRef.current) {
        toast.error(
          `${t('端口没设上：')}${e instanceof Error ? e.message : String(e)}`,
        );
      }
    } finally {
      if (mountedRef.current) setPortBusy(false);
    }
  }, [portBusy, portEditing, toast, loadConfigured, t]);

  /** 保存某一家中转站的会话 ID 请求头（空 = 自动/按域名预设）。 */
  const saveRelaySessionHeader = useCallback(async (id: string, name: string) => {
    if (sessionHeaderBusy || !sessionHeaderEditing || sessionHeaderEditing.id !== id) return;
    const header = sessionHeaderEditing.value.trim();
    setSessionHeaderBusy(true);
    try {
      const r = await api.setRelaySessionHeader(id, header);
      setSessionHeaderEditing(null);
      // ★ 若改的是当前启用项，顶部表单与「测试连接」用的是 config 状态，
      //   只刷 configured 会让它们仍拿着旧值 —— 下次保存会把新值覆盖回去。
      const isActive = configured.some((x) => x.id === id && x.active);
      if (isActive) {
        setConfig((prev) => (
          prev
            ? {
              ...prev,
              relay: { ...prev.relay, session_id_header: r.session_id_header },
            }
            : prev
        ));
      }
      await loadConfigured();
      if (mountedRef.current) {
        toast.success(
          r.session_id_header_effective
            ? `${t('「')}${name}${t('」的会话请求头已设为')} ${r.session_id_header_effective}`
            : `${t('已清除「')}${name}${t('」的会话请求头设置')}`,
        );
      }
    } catch (e) {
      if (mountedRef.current) {
        toast.error(
          `${t('会话请求头没设上：')}${e instanceof Error ? e.message : String(e)}`,
        );
      }
    } finally {
      if (mountedRef.current) setSessionHeaderBusy(false);
    }
  }, [sessionHeaderBusy, sessionHeaderEditing, configured, toast, loadConfigured, t]);

  const copyRelayUrl = useCallback(async (url: string) => {
    const ok = await copyToClipboard(url);
    toast[ok ? 'success' : 'error'](ok ? t('入口地址已复制') : t('复制失败'));
  }, [toast, t]);

  /** 从列表移除一家。当前启用项不给按钮，后端也会拒。 */
  const dropRelay = useCallback(
    async (id: string, name: string) => {
      if (switching) return;
      // ★ 移除会当场删掉这一家的地址与 Key，且不可恢复 —— 必须先确认。
      //   此前一点即删：用户只是想换个默认目标，手滑点到「移除」就永久
      //   丢了一把 Key，而界面上再没有任何地方能找回它。
      if (
        // ★ 原生 confirm 不可用，走应用内确认框。
        !(await confirmDialog(
          `${t('确定移除「')}${name}${t('」吗？')}\n\n`
            + t('将删除该中转站的地址与 Key，此操作不可恢复。'),
        ))
      ) {
        return;
      }
      setSwitching(true);
      try {
        await api.removeRelay(id);
        await loadConfigured();
        if (mountedRef.current) toast.success(`${t('已移除「')}${name}${t('」')}`);
      } catch (e) {
        if (mountedRef.current) {
          toast.error(
            `${t('移除失败：')}${e instanceof Error ? e.message : String(e)}`,
          );
        }
      } finally {
        if (mountedRef.current) setSwitching(false);
      }
    },
    [switching, toast, loadConfigured, t],
  );

  // ── 通用保存 ──
  const save = useCallback(
    async (patch: Partial<PersonalConfig>, successMsg: string) => {
      if (saving || !config) return false;
      setSaving(true);
      try {
        const r = await api.updateConfig(patch);
        if (mountedRef.current) setConfig(r.config);
        // ★ P1-30b：多端口下「保存成功」不等于「都生效了」。
        //   各家中转站的专属端口是随配置一起回传的，某一家的端口被占用时
        //   后端会照常保存，只把失败原因放进 port_errors。
        //   此前这里直接弹「已保存」，用户按界面上的地址去配 AI 工具，
        //   连不上且毫无线索 —— 而 README 承诺的是「绑不上必须报错」。
        const errs = r.port_errors ?? {};
        const failed = Object.keys(errs);
        if (mountedRef.current) setPortErrors(failed.length ? errs : null);
        if (failed.length) {
          toast.error(
            `${t('配置已保存，但有')} ${failed.length} ${t('个专属端口没有起来：')}`
            + failed.map((p) => `${p}（${errs[p]}）`).join('；'),
          );
          return true;
        }
        toast.success(successMsg);
        return true;
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        toast.error(`${t('保存失败：')}${msg}`);
        // 失败时回滚到服务端真实状态
        await load();
        return false;
      } finally {
        if (mountedRef.current) setSaving(false);
      }
    },
    [config, saving, toast, load, t],
  );

  // ── A. 防护开关 ──
  const toggleGuard = async (key: keyof PersonalConfig['guard'], label: string) => {
    if (!config) return;
    const current = config.guard[key];
    if (typeof current !== 'boolean') return;
    // 乐观更新 + 失败回滚
    setConfig({ ...config, guard: { ...config.guard, [key]: !current } });
    const ok = await save(
      { guard: { ...config.guard, [key]: !current } as PersonalConfig['guard'] },
      `${label}${t(!current ? '已开启' : '已关闭')}`,
    );
    if (!ok) await load();
  };

  // ── B. 安全级别 ──
  const changeLevel = async (level: SecurityLevel) => {
    if (!config || config.guard.security_level === level) return;
    await save(
      { guard: { ...config.guard, security_level: level } },
      `${t('安全级别已切换为「')}${t(SECURITY_LEVELS.find((l) => l.value === level)?.title ?? '')}${t('」')}`,
    );
  };

  // ── C2. 代理端口（★ P1-10）──
  /**
   * 端口改动必须显式提示「需重启」。
   *
   * 原因：引擎的监听端口在进程启动时由 `--port` 参数确定，改配置不热生效。
   * 而桌面端（Rust 侧）在进程启动时锁定端口、本进程内不再重读
   * —— 这是刻意的：否则改配置后双方会各连各的端口，用户彻底失联
   * （连「改回旧端口」的自救操作都做不到）。
   * 所以正确路径是：保存配置 → 重启应用 → 新端口生效。
   */
  const savePort = async () => {
    if (!config) return;
    const raw = portInput.trim();
    if (!raw) {
      setPortError(t('请输入端口号'));
      return;
    }
    const port = Number(raw);
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      setPortError(t('端口需在 1024–65535 之间'));
      return;
    }
    if (port === config.server.port) {
      // ★ 输入框一清空、又没有任何提示，用户会以为「没点到」而反复重试。
      //   这里明确回一句「无需修改」，把「静默无反应」变成一次可确认的反馈。
      setPortError(null);
      setPortInput('');
      toast.info(t('端口未变，无需修改'));
      return;
    }
    const oldPort = config.server.port;
    const ok = await save(
      { server: { ...config.server, port } },
      `${t('端口已改为')} ${port}`,
    );
    if (ok) {
      setPortError(null);
      setPortInput('');
      // 必须告知「当前仍在用旧端口」——否则用户会直接去改 AI 工具配置，
      // 填了新地址却连不上，误以为勘合坏了。
      toast.info(
        `${t('当前仍运行在')} ${oldPort}${t('：请右键托盘图标选「退出勘合」再重新打开，')}`
        + t('新端口才会生效（点窗口右上角 × 只是隐藏到托盘，不算退出；')
        + t('点「重启」也不会改变端口）'),
      );
    }
  };

  /**
   * 修改日志保留策略。
   *
   * ★ 删除不可恢复，且默认策略是「永久保留」——
   *   只有用户显式选择天数时才执行清理，并在删除前明确告知范围。
   */
  const handleRetentionChange = async (days: number) => {
    if (!config) return;
    if (days === (config.storage?.log_retention_days ?? 0)) return;
    if (days > 0) {
      // ★ 原生 confirm 不可用，走应用内确认框。
      const ok = await confirmDialog(
        `${t('将只保留最近')} ${days} ${t('天的日志，更早的记录会立即删除且不可恢复。')}\n\n`
        + t('打码明细会随日志一起删除。确定继续吗？'),
      );
      if (!ok) return;
    }
    const saved = await save(
      { storage: { log_retention_days: days } },
      days > 0 ? `${t('已设置：只保留最近')} ${days} ${t('天的日志')}` : t('已设置：日志永久保留'),
    );
    if (saved && days > 0) {
      toast.info(t('超出保留期的记录已清理，且不可恢复'));
    }
  };

  // ── F. 软件更新 ──
  /** 检查更新：只读远端 latest.json，不下载、不上报任何标识。 */
  const handleCheckUpdate = async () => {
    if (updateBusy) return;
    setUpdateBusy(true);
    setUpdatePct(0);
    setUpdateDone(false);
    try {
      setUpdateCheck(await checkForUpdate());
    } finally {
      setUpdateBusy(false);
    }
  };

  /** 下载并安装；成功后会由 updater 封装重启应用。 */
  const handleInstallUpdate = async () => {
    if (updateBusy || updateDone || updateCheck?.kind !== 'available') return;
    setUpdateBusy(true);
    setUpdatePct(0);
    try {
      await updateCheck.install(setUpdatePct);
      // 成功路径也必须落到这里：重启命令是异步的，
      // 若它迟迟不返回，锁不释放就等于「永久停在 100%」。
      if (mountedRef.current) {
        setUpdateDone(true);
        toast.success(t('更新已安装，应用即将重启'));
      }
    } catch (e) {
      toast.error(`${t('更新失败：')}${e instanceof Error ? e.message : String(e)}`);
    } finally {
      if (mountedRef.current) setUpdateBusy(false);
    }
  };

  // ── C. 中转站配置 ──
  /**
   * 组装要提交的中转站配置。
   *
   * ★ api_key 一律取 keyDraft，绝不取 config.relay.api_key ——
   *   后者装的是服务端返回的掩码，提交它等于用 ``xxxx****yyyy``
   *   覆盖真实 Key。空串的语义是「保持原 Key 不变」（后端既有约定）。
   *
   * ★★ 2026-10-29（实测 P0，用户截图）：**绝不能整体展开 config.relay**。
   *   服务端返回的 relay 里还有一个列表字段（其余中转站的副本），
   *   每一项的 api_key 都是掩码。整体回传时后端会看到「掩码冒充真 Key」，
   *   于是整单 400 —— 用户看到的是「第 1 条中转站配置的 API Key
   *   看起来是脱敏后的串」，而且**只要配过一家就永远保存不了任何设置**。
   *   列表里的其它中转站由专门接口增删改（addRelay / switchRelay /
   *   setRelayPort / removeRelay），不经过这个保存请求。
   *   所以这里逐字段显式列出：多传一个字段都可能再次踩到同一个坑。
   */
  const relayPayload = () => {
    if (!config) return null;
    return {
      name: config.relay.name,
      base_url: config.relay.base_url,
      api_key: keyDraft,
      enabled: config.relay.enabled,
      port: config.relay.port ?? 0,
      session_id_header: config.relay.session_id_header ?? '',
    };
  };

  /**
   * 保存中转站配置后就地做一次风险预检（Phase 7）。
   *
   * ★ 为什么必须在这里提示，而不是等首页：
   *   此刻是用户决定「要不要把真实数据交给这家」的前一秒。
   *   放到首页等于让用户先投钱再看风险，提示就失去了意义。
   *
   * ★ 为什么用预检而不是查信誉列表：
   *   信誉记录只在真正转发过一次请求后建立。全新配置的域名在列表里
   *   根本不存在，直接展示会变成「查无此站」，看起来像没问题。
   */
  const saveRelay = async () => {
    if (!config) return;
    // ★ 预检在飞时不能再点：否则同一份地址会被预检多次。
    //   与 save() 里 saving 的判据保持一致，只是范围扩到预检阶段。
    if (saving || prechecking) return;
    const baseUrl = config.relay.base_url.trim();
    // 先预检再保存：地址非法或高危时直接拦下，
    // 避免「已保存成功」的提示盖过风险，用户顺势点完就走。
    if (baseUrl) {
      // ★ 预检一开始就置 busy：按钮禁用 + 文案「检测中…」。
      //   结束（成功或失败）后在 finally 里复位，不能有遗留的假忙碌态。
      setPrechecking(true);
      try {
        const pc = await api.precheckRelay(baseUrl);
        if (pc.level === 'malicious' || pc.level === 'risky') {
          setRelayRisk(pc);
          return; // finally 仍会复位 prechecking
        }
        setRelayRisk(null);
      } catch {
        // 预检失败不阻断保存：这是附加提示，不能挡住正常配置流程
        setRelayRisk(null);
      } finally {
        if (mountedRef.current) setPrechecking(false);
      }
    }

    const payload = relayPayload();
    if (!payload) return;
    // 保存会作废在飞的测试：配置一旦落盘，
    // 先前那份「基于旧配置」的结论就不再对应用户看到的东西了。
    testSeqRef.current += 1;
    setRelayTest(null);
    const ok = await save({ relay: payload }, t('中转站配置已保存并立即生效'));
    if (ok) {
      // 保存成功后 api_key 会被掩码，需重新拉取
      setKeyDraft('');
      await load();
      // ★ 新配的一家也要出现在切换列表里。
      //   漏了这一步的话，用户保存完看不到自己刚加的中转站，
      //   会以为保存失败了 —— 而提示明明说的是「已保存」。
      await loadConfigured();
    }
  };

  /**
   * 用户在风险提示里明确选择「仍然使用」。
   *
   * ★ 必须是显式二次操作：提示的价值在于让用户真的做一次判断，
   *   预填好的「继续」按钮会让人下意识点掉，等于没有提示。
   */
  const forceSaveRelay = async () => {
    if (!config) return;
    const payload = relayPayload();
    if (!payload) return;
    testSeqRef.current += 1;
    setRelayTest(null);
    const ok = await save(
      { relay: payload },
      t('中转站配置已保存并立即生效 — 请留意其数据留存行为'),
    );
    setRelayRisk(null);
    if (ok) {
      setKeyDraft('');
      await load();
    }
  };

  /**
   * 真实连通性测试。
   *
   * ★ 为什么不能只靠「保存」来发现地址错：
   *   地址填错的症状是 404，而勘合对上游错误是原样透传的 ——
   *   用户只会在真正发对话时看到一个 404，然后去怀疑中转站、
   *   怀疑 Key、怀疑网络。这里把「勘合实际请求的地址」摆出来，
   *   让用户在配置这一步就能核对。
   */
  const handleTestRelay = async () => {
    if (!config) return;
    const baseUrl = config.relay.base_url.trim();
    if (!baseUrl) {
      toast.error(t('请先填写中转站地址'));
      return;
    }
    // ★ 请求序号：探针最长可达 45s，期间用户可以改地址、改 Key。
    //   靠「onChange 里清空 relayTest」防陈旧是**不够**的 ——
    //   那是把「输入变了」与「结论作废」绑在一起，
    //   但在飞的请求返回时照样会 setRelayTest，把基于旧地址的结论重新画出来。
    //
    //   典型故障：测试 a.com（需 30s）→ 用户改成 b.com → 面板消失 →
    //   20s 后旧请求返回 → 面板显示「a.com 连接正常」。
    //   用户据此认为 b.com 可用，而 b.com 从未被探测过。
    const seq = ++testSeqRef.current;
    setTesting(true);
    setRelayTest(null);
    try {
      // 传 keyDraft 而非 config 里的掩码：用户没重填时是空串，
      // 引擎会回退到已保存的真实 Key。
      const r = await api.testRelay(
        baseUrl, keyDraft, config.relay.session_id_header ?? '',
      );
      // 序号不匹配说明用户已经改过输入或又点了一次：丢弃这次结论。
      if (!mountedRef.current || seq !== testSeqRef.current) return;
      setRelayTest(r);
      if (r.ok) toast.success(r.message);
      else toast.error(r.message);
    } catch (e) {
      if (mountedRef.current && seq === testSeqRef.current) {
        // ★ 失败/超时也必须给出**可见且持久**的结论，不能只弹一个转瞬即逝的
        //   Toast，更不能让按钮一直停在「测试中…」无限转圈。探测在 Rust 侧
        //   最长 45s（REQ_PROBE），一旦抛错就落进这里 —— 用一条合成的失败结果
        //   复用同一个结论面板，用户才有可复述的落点去排查（地址？网络？）。
        const detail = e instanceof Error ? e.message : String(e);
        setRelayTest({
          ok: false,
          kind: 'timeout',
          address: baseUrl,
          request_url: '',
          status: null,
          model_count: null,
          elapsed_ms: 0,
          message: `${t('测试未能完成：')}${detail}${t('。请检查中转站地址与网络后重试')}`,
          raw: '',
        });
        toast.error(t('测试未能完成，请查看下方结论'));
      }
    } finally {
      // ★★ 2026-10-29（第三轮审查 04-IR）：这里必须**无条件**复位。
      //   原来写的是 `seq === testSeqRef.current`，而「保存」与「切换」
      //   都会递增这个序号 —— 用户在测试中点一次保存，testing 就永远
      //   停在 true，地址框/Key 框/测试按钮全部永久禁用，只能重开页面。
      //   陈旧结论由上面的序号判断丢弃（那部分保留），锁的复位不该受它影响。
      if (mountedRef.current) setTesting(false);
    }
  };

  const handleCopyUrl = async () => {
    const ok = await copyToClipboard(proxyUrl);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
      toast.success(t('本机地址已复制'));
    } else {
      toast.error(t('复制失败'));
    }
  };

  // ── D. 敏感类型勾选 ──
  const toggleCategory = async (cat: string) => {
    if (!config) return;
    const next = { ...config.guard.enabled_categories, [cat]: !config.guard.enabled_categories[cat] };
    await save({ guard: { ...config.guard, enabled_categories: next } }, t('打码设置已更新'));
  };

  // ── 自定义关键词 ──
  const addKeyword = async () => {
    const kw = newKeyword.trim();
    if (!kw || !config) return;
    if (config.guard.custom_keywords.includes(kw)) {
      toast.error(t('该关键词已存在'));
      return;
    }
    setNewKeyword('');
    await save(
      { guard: { ...config.guard, custom_keywords: [...config.guard.custom_keywords, kw] } },
      `${t('已添加关键词「')}${kw}${t('」')}`,
    );
  };

  const removeKeyword = async (kw: string) => {
    if (!config) return;
    await save(
      { guard: { ...config.guard, custom_keywords: config.guard.custom_keywords.filter((k) => k !== kw) } },
      `${t('已移除关键词「')}${kw}${t('」')}`,
    );
  };

  const resetKeywords = async () => {
    if (!config || config.guard.custom_keywords.length === 0) return;
    // ★ 原生 confirm 不可用，走应用内确认框。
    if (!(await confirmDialog(t('确定清空全部自定义关键词吗？')))) return;
    await save({ guard: { ...config.guard, custom_keywords: [] } }, t('已清空自定义关键词'));
  };

  // ★ P1-10：这里必须显示「当前实际运行」的端口，而不是 config.server.port。
  //   改端口后配置已落盘但引擎未重启，两者会不一致 ——
  //   若显示配置值，用户照着填进 AI 工具就会连不上（填了个还没生效的地址）。
  const proxyUrl = `http://127.0.0.1:${currentProxyPort()}/v1`;

  // ★ 引擎状态的展示映射：绿=运行中 / 灰=已停止 / 红=启动失败。
  //   判据优先级刻意是「先看 startup_error」—— 一次失败的重启会让
  //   running 与 startup_error 同时为真，此时用户真正要知道的是「它失败了」，
  //   而不是被显示成「运行中」。
  const engineView: { label: string; badge: string } = !engine
    ? engineError
      // ★ P1-17：「读取失败」必须是独立状态，否则界面永远停在「读取中…」
      ? { label: t('读取失败'), badge: 'danger' }
      : { label: t('读取中…'), badge: 'neutral' }
    : engine.startup_error
      ? { label: t('启动失败'), badge: 'danger' }
      : engine.running
        ? { label: t('运行中'), badge: 'safe' }
        : { label: t('已停止'), badge: 'neutral' };

  // ══════════════════════════════════════════════════════════
  // 渲染
  // ══════════════════════════════════════════════════════════

  if (loading) {
    return (
      <div className="loading">
        <span className="spinner" />
        {t('加载设置...')}
      </div>
    );
  }

  if (loadError || !config) {
    // ★ P1-30：与首页共用同一份引导。此前这里只写「请确认勘合代理已启动
    //   （127.0.0.1:xxx）」+「重试」—— 用户照做不了，只能反复点重试。
    return (
      <div>
        <div className="page-header">
          <h1 className="page-title">{t('设置')}</h1>
        </div>
        <EngineOffline error={loadError} onRetried={() => load()} />
        <button className="btn secondary mt-8" onClick={() => load()}>
          {t('重试')}
        </button>
      </div>
    );
  }

  return (
    <div style={{ maxWidth: 720 }}>
      <div className="page-header">
        <h1 className="page-title">{t('设置')}</h1>
        <p className="page-subtitle">
          {t('所有检测都在本机完成；勘合自身不上传任何数据（对话仍会发给你配置的中转站）')}
        </p>
      </div>

      {/* 语言：跟随系统首次决定，之后可手动切换并记住 */}
      <div className="card" id="sec-language">
        <div className="card-title">{t('语言')}</div>
        <div className="field-hint">
          {t('界面语言会立即切换，并记住你的选择。')}
        </div>
        <div className="btn-row mt-8">
          <button
            className={`btn ${lang === 'zh' ? '' : 'secondary'}`}
            onClick={() => setLang('zh')}
          >
            中文
          </button>
          <button
            className={`btn ${lang === 'en' ? '' : 'secondary'}`}
            onClick={() => setLang('en')}
          >
            English
          </button>
        </div>
      </div>

      {/* ★ P1-30b：专属端口没起来时的常驻提示。
          多端口设计下最典型的静默失效是：主端口一切正常、首页数字照常更新，
          只有某一家的入口连不上。Toast 一闪而过看不出是哪个端口，
          所以必须留在页面上，并指明去哪改。 */}
      {portErrors && (
        <div className="alert danger" style={{ marginBottom: 16 }}>
          <AlertTriangle size={17} strokeWidth={1.5} className="alert-icon" />
          <div style={{ minWidth: 0, flex: 1 }}>
            <b>{t('有个专属入口没起来')}</b>
            <div className="mt-8">
              {t('设置已经保存，但下面这些地址现在连不上：')}
            </div>
            <div className="mt-8 mono" style={{ fontSize: 12 }}>
              {Object.entries(portErrors).map(([port, why]) => (
                <div key={port}>{port}：{why}</div>
              ))}
            </div>
            <div className="mt-8 faint" style={{ fontSize: 12 }}>
              {t('到下面「多中转站」给这家换一个端口就行，改完马上生效（不用重启应用）。')}
            </div>
            <button
              className="btn ghost sm mt-8"
              onClick={() => setPortErrors(null)}
            >
              {t('知道了')}
            </button>
          </div>
        </div>
      )}

      {/* ★ 页内导航（2026-10-20）。
          这一页有 8 个区块、总高约 1500px，而视口只有 720 ——
          想改端口或看引擎状态要盲滚很久，且不知道下面还有什么。
          锚点常驻在顶部，滚到哪都能一键跳。 */}
      <div className="settings-anchors">
        {[
          ['sec-guard', '防护开关'],
          ['sec-level', '安全级别'],
          ['sec-proxy', '中转站与地址'],
          ['sec-redact', '敏感信息'],
          ['sec-engine', '运行状态'],
          ['sec-update', '软件更新'],
          ['sec-storage', '日志与存储'],
          ['sec-decision-allowance', '放行记录'],
        ].map(([id, label]) => (
          <button
            key={id}
            className={`anchor-tab ${activeSection === id ? 'active' : ''}`}
            onClick={() =>
              document
                .getElementById(id)
                ?.scrollIntoView({ behavior: 'smooth', block: 'start' })
            }
          >
            {t(label)}
          </button>
        ))}
      </div>

      {/* ═══ A. 防护开关 ═══ */}
      <div className="card" id="sec-guard">
        <div className="card-title">{t('防护开关')}</div>

        <div className="switch-row">
          <div>
            <div className="switch-label">{t('检查中转站返回的内容')}</div>
            <div className="switch-desc">
              {t('看它有没有偷偷改过回答（比如塞进危险的操作、藏起你看不见的指令）')}
            </div>
          </div>
          <label className="switch">
            <input
              type="checkbox"
              checked={config.guard.enable_response_verify}
              disabled={saving}
              onChange={() => toggleGuard('enable_response_verify', t('检查中转站返回的内容'))}
            />
            <span className="switch-slider" />
          </label>
        </div>

        <div className="switch-row">
          <div>
            <div className="switch-label">{t('发送前打码')}</div>
            <div className="switch-desc">
              {t('发出去之前自动把 API 密钥、手机号等换成占位符，回答回来后自动还原成原文')}
            </div>
          </div>
          <label className="switch">
            <input
              type="checkbox"
              checked={config.guard.enable_request_sanitize}
              disabled={saving}
              onChange={() => toggleGuard('enable_request_sanitize', t('发送前打码'))}
            />
            <span className="switch-slider" />
          </label>
        </div>

        <div className="switch-row">
          <div>
            <div className="switch-label">{t('中转站可信度')}</div>
            <div className="switch-desc">{t('看这家中转站是否值得信任：它会不会留下你的对话、在不在已知的坏名单里')}</div>
          </div>
          <label className="switch">
            <input
              type="checkbox"
              checked={config.guard.enable_reputation}
              disabled={saving}
              onChange={() => toggleGuard('enable_reputation', t('中转站可信度'))}
            />
            <span className="switch-slider" />
          </label>
        </div>
      </div>

      {/* ═══ B. 安全级别 ═══ */}
      <div className="card" id="sec-level">
        <div className="card-title">{t('安全级别')}</div>
        <div className="radio-cards">
          {SECURITY_LEVELS.map((lv) => (
            <label
              key={lv.value}
              className={`radio-card ${config.guard.security_level === lv.value ? 'active' : ''}`}
            >
              <input
                type="radio"
                name="security_level"
                checked={config.guard.security_level === lv.value}
                disabled={saving}
                onChange={() => changeLevel(lv.value)}
              />
              <div>
                <div className="radio-title">{t(lv.title)}</div>
                <div className="radio-desc">{t(lv.desc)}</div>
              </div>
            </label>
          ))}
        </div>
      </div>

      {/* ═══ C. 中转站与地址 ═══ */}
      <div className="card" id="sec-proxy">
        <div className="card-title">{t('中转站与地址')}</div>

        <div className="field">
          <label className="field-label" htmlFor="relay-name">
            {t('中转站名称')}
          </label>
          <input
            id="relay-name"
            className="input"
            placeholder={t('例如：我的 OpenAI 中转')}
            value={config.relay.name}
            disabled={saving}
            onChange={(e) => setConfig({ ...config, relay: { ...config.relay, name: e.target.value } })}
          />
        </div>

        <div className="field">
          <label className="field-label" htmlFor="relay-url">
            {t('中转站地址')}
          </label>
          <input
            id="relay-url"
            className="input mono"
            placeholder="https://api.example.com"
            value={config.relay.base_url}
            disabled={saving || testing}
            onChange={(e) => {
              setConfig({ ...config, relay: { ...config.relay, base_url: e.target.value } });
              // 地址一改，上一次的测试结论就作废了。
              // ★ 同时递增序号作废**在飞**的请求：只清面板不够，
              //   旧请求返回时会把基于旧地址的结论重新画出来。
              testSeqRef.current += 1;
              setRelayTest(null);
            }}
          />
          <div className="field-hint">
            {t('粘贴中转站给你的地址即可 —— 带不带 /v1、是否连完整端点一起复制都行，')}
            {t('勘合会自动识别')}
          </div>
        </div>

        <div className="field">
          <label className="field-label" htmlFor="relay-key">
            {t('中转站 API Key')}
          </label>
          <input
            id="relay-key"
            className="input mono"
            type="password"
            placeholder={
              config.relay.api_key ? t('留空则保持当前 Key 不变') : t('粘贴中转站给你的 API Key')
            }
            value={keyDraft}
            disabled={saving || testing}
            onChange={(e) => {
              setKeyDraft(e.target.value);
              testSeqRef.current += 1;
              setRelayTest(null);
            }}
          />
          <div className="field-hint">
            {config.relay.api_key
              ? `${t('当前：')}${config.relay.api_key}${t('（留空则保持不变）')}`
              : t('尚未配置')}
          </div>
        </div>

        {/* ★ 2026-12-19：会话 ID 请求头（可选）。
            有的中转站（如 Command Code）要求每次请求带会话 ID 头，
            普通客户端（Trae 等）没法自己加，由勘合在转发时自动注入。 */}
        <div className="field">
          <label className="field-label" htmlFor="relay-session-header">
            {t('会话 ID 请求头（可选）')}
          </label>
          <input
            id="relay-session-header"
            className="input mono"
            placeholder="CommandCode-Session-Id"
            value={config.relay.session_id_header ?? ''}
            disabled={saving}
            onChange={(e) => setConfig({
              ...config,
              relay: { ...config.relay, session_id_header: e.target.value },
            })}
          />
          <div className="field-hint">
            {t('用于要求请求头携带会话 ID 的中转站。留空时：commandcode.ai 自动发送 CommandCode-Session-Id；其他中转站请按它的文档填写请求头名称（如 x-session-id）。')}
          </div>
        </div>

        {/* ★ 真实连通性测试。
            地址填错的症状是 404，用户在真正发对话之前无从发现自己
            填的是完整端点、少了一层或路径不对。这里把「勘合实际会请求的
            地址」摆出来，让配置这一步就能核对，而不是等用不了再猜。 */}
        <div className="field">
          <div className="btn-row" style={{ marginTop: 0, alignItems: 'center' }}>
            <button className="btn secondary" onClick={handleTestRelay} disabled={saving || testing}>
              {testing ? (
                <Loader2 size={14} strokeWidth={1.5} className="spin-icon" />
              ) : (
                <PlugZap size={14} strokeWidth={1.5} />
              )}
              {testing ? t('测试中…') : t('测试连接')}
            </button>
            <span className="faint" style={{ fontSize: 12 }}>
              {t('会向该中转站发出一次真实请求，确认地址和 Key 是否可用')}
            </span>
          </div>

          {relayTest && (
            <div
              className={`alert ${
                relayTest.ok ? 'safe' : relayTest.kind === 'auth' ? 'suspect' : 'danger'
              }`}
              style={{ marginTop: 12, marginBottom: 0 }}
            >
              {relayTest.ok ? (
                <Check size={17} strokeWidth={1.5} className="alert-icon" />
              ) : relayTest.kind === 'auth' ? (
                <AlertTriangle size={17} strokeWidth={1.5} className="alert-icon" />
              ) : (
                <ShieldX size={17} strokeWidth={1.5} className="alert-icon" />
              )}
              <div style={{ minWidth: 0, flex: 1 }}>
                <b>{relayTest.message}</b>
                <div className="mt-8 faint" style={{ fontSize: 12 }}>
                  {t('勘合请求的地址：')}<span className="mono">{relayTest.request_url}</span>
                </div>
                {/* ★ 状态码与耗时都翻译成人话：光一个「404」用户不知道意味着什么，
                    「1.2 秒」也比「1234 ms」更贴近体感。 */}
                <div className="mt-8 faint" style={{ fontSize: 12 }}>
                  {relayTest.status !== null
                    && `${t('对方返回')} ${describeRelayStatus(relayTest.status)} · `}
                  {`${t('用时')} ${(relayTest.elapsed_ms / 1000).toFixed(1)} ${t('秒')}`}
                </div>
                {/* ★ 上游原始响应体：只对排障有用，不该糊在脸上。
                    给个标题、默认折叠起来，愿意核对的人再展开。 */}
                {!relayTest.ok && relayTest.raw && (
                  <details className="mt-8">
                    <summary
                      className="faint"
                      style={{ fontSize: 12, cursor: 'pointer', listStyle: 'none' }}
                    >
                      {t('对方返回的内容（仅用于排查）')}
                    </summary>
                    <div
                      className="mono faint"
                      style={{ fontSize: 12, marginTop: 4, wordBreak: 'break-all' }}
                    >
                      {relayTest.raw}
                    </div>
                  </details>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Phase 7：中转站风险提示（预检命中时才出现） */}
        {relayRisk && (
          <div
            className={`alert ${relayRisk.level === 'malicious' ? 'danger' : 'suspect'}`}
            style={{ marginBottom: 16 }}
          >
            {relayRisk.level === 'malicious' ? (
              <ShieldX size={17} strokeWidth={1.5} className="alert-icon" />
            ) : (
              <AlertTriangle size={17} strokeWidth={1.5} className="alert-icon" />
            )}
            <div style={{ minWidth: 0, flex: 1 }}>
              <b>
                {relayRisk.level === 'malicious'
                  ? t('这家中转站已被列入高危名单')
                  : t('这家中转站存在较高风险')}
              </b>
              <div className="mt-8">
                {t('你的 AI 对话会经过')} <span className="mono">{displayDomain(relayRisk.domain)}</span> {t('转发，')}
                {t('对方能看到全部内容；是否留存、留存多久由对方决定，勘合无法代它保证。')}
              </div>
              {relayRisk.notes.length > 0 && (
                <div className="mt-8 faint" style={{ fontSize: 12 }}>
                  {t('判定依据：')}
                  {relayRisk.notes.map((n) => (
                    <div key={n}>· {n}</div>
                  ))}
                </div>
              )}
              <div className="btn-row mt-16" style={{ marginBottom: 0 }}>
                <button className="btn danger" onClick={forceSaveRelay} disabled={saving}>
                  {t('我了解风险，仍然使用')}
                </button>
                <button className="btn secondary" onClick={() => setRelayRisk(null)}>
                  {t('换个中转站')}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ★ 出现风险提示时**不显示**这个按钮（2026-10-20）。
            此前它是 `onClick={relayRisk ? forceSaveRelay : saveRelay}`：
            面板已经弹出「高危」，下面的按钮却还写着「保存中转站配置」，
            点下去等于**悄悄跳过警告**——两个入口做同一件事，
            而用户以为那只是普通保存。现在只留面板里的显式选择。 */}
        {!relayRisk && (
          <button
            className="btn mb-24"
            onClick={saveRelay}
            // ★ 预检期间也要禁用：否则用户连点会触发多次预检。
            disabled={saving || prechecking}
          >
            {saving ? t('保存中...') : prechecking ? t('检测中…') : t('保存中转站配置')}
          </button>
        )}

        {/* ═══ 多中转站 ═══ */}
        {/* ★ v0.1.0：多中转站切换
            ——
            为什么要显式切换而不是自动路由：
            带一个请求只发往一家，带宽不会被摊薄，
            多配几家不会变慢（只多一次哈希查找，微秒级）。
            反过来，自动故障转移必须靠探活，
            而探活是真实请求 —— 本机实测平均延迟 13 秒，
            拿它做后台探测等于持续制造慢请求。
            而且自动切换会让「这次扣了谁的钱」变得不可知，
            多中转站场景下最需要确定的恰恰就是这件事。 */}
        <div className="card relay-section">
          <div className="card-title">
            <span>{t('已配置的中转站')}</span>
            <span className="relay-count">{configured.length} {t('家')}</span>
          </div>

          {configured.length === 0 ? (
            <div className="relay-empty">
              <Info size={16} strokeWidth={1.5} />
              <span>{t('还没有配置中转站。在上方填入地址与 Key 后保存即可。')}</span>
            </div>
          ) : (
            <>
              <div className="relay-cards">
                {configured.map((r) => (
                  <div key={r.id} className={`relay-card ${r.active ? 'active' : ''}`}>
                    {/* ★★ 2026-11-12（用户反馈）：图标一律绿色对勾。
                        此前只有「当前使用中」那家是绿色对勾 + 绿边框，
                        另一家是灰色 Info 图标 + 灰边框 ——
                        用户的原话是「感觉我配置完两个中转站，一个可用、一个不可用」。
                        绿色在这里必须表示「可用」，而两家都可用，
                        所以不能只给一家上色。

                        ★ 审查补：颜色一致还不够，**判据也必须真实**。
                          若某家 Key 为空或被停用，它其实不可用，
                          这时不能再点亮绿色 —— 那是谎报。
                          见下方 relay-status 的 usable 分支。 */}
                    <span className={`relay-card-icon ${r.usable ? '' : 'unusable'}`}>
                      {r.usable ? (
                        <CheckCircle2 size={16} strokeWidth={1.8} />
                      ) : (
                        <AlertTriangle size={16} strokeWidth={1.6} />
                      )}
                    </span>

                    <div className="relay-card-main">
                      <div className="relay-card-head">
                        <span className="relay-card-name">{r.name}</span>
                        {/* 「可用」= 这家的地址与 Key 都已配好、未被停用，
                            随时能接请求。与「当前使用中」无关 —— 后者只是默认去向。 */}
                        {r.usable ? (
                          <span className="relay-status ok">
                            <span className="relay-status-dot" />
                            {t('可用')}
                          </span>
                        ) : (
                          <span className="relay-status bad">
                            <span className="relay-status-dot" />
                            {t('不可用')}
                          </span>
                        )}
                        {/* ★★ 2026-11-12（用户指出语义错误）：
                            原来写「当前使用中」，读起来像「只有这家在用」。
                            而两家一直在同时用 —— 这个徽标只表示
                            「Key 都对不上时兜底发给它」。
                            改成「兜底」二字，与按钮一致，不再暗示排他。 */}
                        {r.active && (
                          <span className="relay-badge" title={t('请求里的 Key 谁都对不上时，兜底发给这家')}>
                            {t('兜底')}
                          </span>
                        )}
                      </div>
                      <div className="relay-card-url mono">
                        {r.normalized_base || r.base_url}
                      </div>

                      {/* 专属入口端口：给 AI 工具填的「门牌号」。
                          两家地址不同，工具才肯让你同时配两条。 */}
                      <div className="relay-port-row">
                        {portEditing?.id === r.id ? (
                          <>
                            <input
                              className="input mono"
                              style={{ maxWidth: 120 }}
                              inputMode="numeric"
                              placeholder={t('如 18801')}
                              aria-label={`${r.name} ${t('的专属端口')}`}
                              value={portEditing.value}
                              disabled={portBusy}
                              onChange={(e) => setPortEditing({
                                id: r.id,
                                value: e.target.value.replace(/[^\d]/g, ''),
                              })}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') void saveRelayPort(r.id, r.name);
                                if (e.key === 'Escape') setPortEditing(null);
                              }}
                            />
                            <button
                              className="btn primary sm"
                              disabled={portBusy}
                              onClick={() => void saveRelayPort(r.id, r.name)}
                            >
                              {portBusy ? t('保存中…') : t('保存')}
                            </button>
                            <button
                              className="btn ghost sm"
                              disabled={portBusy}
                              onClick={() => setPortEditing(null)}
                            >
                              {t('取消')}
                            </button>
                            <span className="relay-port-hint">{t('留空 = 不单独分配')}</span>
                          </>
                        ) : (
                          <>
                            {r.port > 0 ? (
                              <>
                                <span className="relay-port-label">{t('专属入口')}</span>
                                <span className="relay-port-url mono">{r.proxy_url}</span>
                                <button
                                  className="btn ghost sm"
                                  onClick={() => void copyRelayUrl(r.proxy_url)}
                                >
                                  {t('复制地址')}
                                </button>
                                {/* 端口自己的状态。「没起来」只影响这个地址，
                                    这家仍可从主端口进入 —— 文案必须说清，
                                    否则用户会以为整家都废了。 */}
                                {r.listening ? (
                                  <span className="relay-port-ok">
                                    {t('端口正常')}
                                  </span>
                                ) : (
                                  <span className="relay-port-warn">
                                    {t('这个端口没起来（主端口仍可用），换一个再试')}
                                  </span>
                                )}
                              </>
                            ) : (
                              <span className="relay-port-hint">
                                {t('没单独分配端口（从主端口进来，按 Key 认出是哪家）')}
                              </span>
                            )}
                            <button
                              className="btn ghost sm"
                              onClick={() => setPortEditing({
                                id: r.id,
                                value: r.port ? String(r.port) : '',
                              })}
                            >
                              {r.port ? t('改端口') : t('分配端口')}
                            </button>
                          </>
                        )}
                      </div>

                      {/* ★ 2026-12-19：会话 ID 请求头（逐家可配；空 = 按域名自动）。 */}
                      <div className="relay-port-row">
                        {sessionHeaderEditing?.id === r.id ? (
                          <>
                            <input
                              className="input mono"
                              style={{ maxWidth: 220 }}
                              placeholder="CommandCode-Session-Id"
                              aria-label={`${r.name} ${t('的会话请求头')}`}
                              value={sessionHeaderEditing.value}
                              disabled={sessionHeaderBusy}
                              onChange={(e) => setSessionHeaderEditing({
                                id: r.id,
                                value: e.target.value,
                              })}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') void saveRelaySessionHeader(r.id, r.name);
                                if (e.key === 'Escape') setSessionHeaderEditing(null);
                              }}
                            />
                            <button
                              className="btn primary sm"
                              disabled={sessionHeaderBusy}
                              onClick={() => void saveRelaySessionHeader(r.id, r.name)}
                            >
                              {sessionHeaderBusy ? t('保存中…') : t('保存')}
                            </button>
                            <button
                              className="btn ghost sm"
                              disabled={sessionHeaderBusy}
                              onClick={() => setSessionHeaderEditing(null)}
                            >
                              {t('取消')}
                            </button>
                            <span className="relay-port-hint">{t('留空 = 自动/不设置')}</span>
                          </>
                        ) : (
                          <>
                            {r.session_id_header ? (
                              <>
                                <span className="relay-port-label">{t('会话请求头')}</span>
                                {r.session_id_header_effective ? (
                                  <span className="relay-port-url mono">
                                    {r.session_id_header_effective}
                                  </span>
                                ) : (
                                  <>
                                    <span className="relay-port-url mono">
                                      {r.session_id_header}
                                    </span>
                                    <span className="relay-port-warn">
                                      {t('请求头名无效，未发送')}
                                    </span>
                                  </>
                                )}
                              </>
                            ) : r.session_id_header_effective ? (
                              <>
                                <span className="relay-port-label">{t('会话请求头')}</span>
                                <span className="relay-port-url mono">{r.session_id_header_effective}</span>
                                <span className="relay-port-hint">{t('自动（按域名）')}</span>
                              </>
                            ) : (
                              <span className="relay-port-hint">
                                {t('未设置会话请求头（要求会话 ID 的中转站请设置）')}
                              </span>
                            )}
                            <button
                              className="btn ghost sm"
                              onClick={() => setSessionHeaderEditing({
                                id: r.id,
                                value: r.session_id_header || '',
                              })}
                            >
                              {r.session_id_header ? t('改会话头') : t('设置会话头')}
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {!r.active && (
                      /* ★★ 2026-11-12（用户指出语义错误）：
                         原来这里写「切到这家」，暗示「只有一家在用，要手动换」。
                         而真实机制是：请求带谁的 Key 就发给谁 —— 两家一直在同时用。
                         这个按钮只改「Key 都对不上时兜底发给谁」，
                         与「哪几家在生效」无关。按钮必须如实描述这一点。 */
                      <div className="relay-card-actions">
                        <button
                          className="btn ghost sm"
                          disabled={switching}
                          onClick={() => switchTo(r.id, r.name)}
                          title={t('只在请求里的 Key 谁都对不上时才用它；两家仍可同时使用')}
                        >
                          {t('设为兜底')}
                        </button>
                        <button
                          className="btn ghost sm"
                          disabled={switching}
                          aria-label={`${t('移除')} ${r.name}`}
                          onClick={() => dropRelay(r.id, r.name)}
                        >
                          {t('移除')}
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <div className="field-hint">
                {t('这些中转站可以同时使用，不需要切换：')}
                {t('请求带谁的 API Key，就发给谁。')}
                <br />
                {t('主端口一个地址服务全部各家（按 Key 分流）；每家还可各配一个专属端口，那个地址固定发给这一家、不看 Key。')}
                <br />
                {t('「兜底」只在请求里的 Key 谁的都对不上时才生效 —— 那是异常情况，平时不参与分流。')}
              </div>
            </>
          )}

          {/* ── 新增一家 ── */}
          <div className="mt-12">
            {adding ? (
              <div className="relay-add-form">
                <div className="field-label">{t('添加中转站')}</div>
                <input
                  className="input mb-8"
                  placeholder={t('显示名（可留空）')}
                  aria-label={t('新增中转站的显示名')}
                  value={newRelay.name}
                  onChange={(e) => setNewRelay(
                    { ...newRelay, name: e.target.value })}
                />
                <input
                  className="input mb-8"
                  placeholder={t('中转站地址，如 https://api.example.com')}
                  aria-label={t('新增中转站的地址')}
                  value={newRelay.base_url}
                  onChange={(e) => setNewRelay(
                    { ...newRelay, base_url: e.target.value })}
                />
                <input
                  className="input mb-8 mono"
                  type="password"
                  placeholder="API Key"
                  aria-label={t('新增中转站的 API Key')}
                  value={newRelay.api_key}
                  onChange={(e) => setNewRelay(
                    { ...newRelay, api_key: e.target.value })}
                />
                <input
                  className="input mb-8 mono"
                  placeholder={t('会话 ID 请求头（可选，如 CommandCode-Session-Id）')}
                  aria-label={t('新增中转站的会话 ID 请求头')}
                  value={newRelay.session_id_header}
                  onChange={(e) => setNewRelay(
                    { ...newRelay, session_id_header: e.target.value })}
                />
                <input
                  className="input mb-8 mono"
                  style={{ maxWidth: 180 }}
                  inputMode="numeric"
                  placeholder={t('专属端口（可留空，如 18801）')}
                  aria-label={t('新增中转站的专属端口')}
                  value={newRelay.port}
                  onChange={(e) => setNewRelay(
                    { ...newRelay, port: e.target.value.replace(/[^\d]/g, '') })}
                />
                <div className="flex items-center gap-8">
                  <button
                    className="btn primary sm"
                    disabled={addingBusy}
                    onClick={() => void addRelay()}
                  >
                    {addingBusy ? t('添加中…') : t('添加到列表')}
                  </button>
                  <button
                    className="btn ghost sm"
                    onClick={() => {
                      setAdding(false);
                      setNewRelay({ name: '', base_url: '', api_key: '', port: '', session_id_header: '' });
                    }}
                  >
                    {t('取消')}
                  </button>
                </div>
                <div className="field-hint">
                  {t('添加只是存起来备着，')}<b>{t('不会')}</b>{t('改动兜底设置，也不会影响已经在用的那些。')}
                  <br />
                  {t('想让它有个自己的入口地址，就给「专属端口」填一个没被占用的数字（如 18801），')}
                  {t('然后把')} <span className="mono">http://127.0.0.1:18801/v1</span>{' '}
                  {t('填进 AI 工具 —— 这个地址固定发给这一家，两家可以同时用（两家各一个端口即可）。')}
                </div>
              </div>
            ) : (
              /* ★ 此前是 .btn.ghost sm：透明背景 + --xd-text-dim 前景，
                 在深色卡片上与辅助文字几乎同色，用户报告「基本看不见」。
                 这里改成虚线边框的整行按钮，前景用主色，
                 既有明确边界又与旁边的说明文字明确区分。 */
              <button className="relay-add-btn" onClick={() => setAdding(true)}>
                <Plus size={15} strokeWidth={2} />
                {t('添加另一家中转站')}
              </button>
            )}
          </div>
        </div>

        <div className="field">
          <label className="field-label" htmlFor="proxy-port">
            {t('本机端口')}
          </label>
          <div className="flex items-center gap-8">
            <input
              id="proxy-port"
              className="input mono"
              style={{ maxWidth: 140 }}
              inputMode="numeric"
              placeholder={String(config.server.port)}
              value={portInput}
              disabled={saving}
              onChange={(e) => {
                setPortInput(e.target.value.replace(/[^\d]/g, ''));
                setPortError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') savePort();
              }}
            />
            <button className="btn secondary" onClick={savePort} disabled={saving || !portInput}>
              {t('更改端口')}
            </button>
          </div>
          <div className="field-hint" style={portError ? { color: 'var(--xd-danger)' } : undefined}>
            {portError ??
              `${t('勘合现在用的是')} ${currentProxyPort()}${t('。这个端口被别的软件占了，可以换成 1024–65535 之间的任意一个。')}`
              + t('端口只在应用启动时确定：改完要右键托盘图标选「退出勘合」再重新打开 ——')
              + t('点窗口右上角 × 只是隐藏到托盘，不算退出；点「重启」也不会改变它。')}
          </div>
        </div>

        <div className="field-label">{t('将你的 AI 工具 API 地址设置为')}</div>
        <div className="code-box">
          {proxyUrl}
          <button className="btn sm secondary" onClick={handleCopyUrl}>
            {copied ? <Check size={13} strokeWidth={1.5} /> : <Copy size={13} strokeWidth={1.5} />}
            {copied ? t('已复制') : t('复制地址')}
          </button>
        </div>
        <div className="field-hint">
          {t('凡是支持自定义 API 地址的工具都能接入（编辑器插件、桌面客户端、自建脚本等）。')}
          <button
            className="btn ghost sm"
            style={{ padding: '0 4px' }}
            onClick={() => openExternal('https://github.com/zhibaiYingChuan/XD/blob/main/personal/README.md')}
          >
            {t('查看配置教程')}
            <ExternalLink size={12} strokeWidth={1.5} />
          </button>
        </div>
      </div>

      {/* ═══ D. 敏感信息打码 ═══ */}
      <div className="card" id="sec-redact">
        <div className="card-title">{t('敏感信息打码')}</div>
        <div className="check-grid mb-16">
          {CATEGORY_ORDER.map((cat) => (
            <label key={cat} className="check-row">
              <input
                type="checkbox"
                checked={Boolean(config.guard.enabled_categories[cat])}
                disabled={saving}
                onChange={() => toggleCategory(cat)}
              />
              <span>{CATEGORY_LABELS[cat] ? t(CATEGORY_LABELS[cat]) : cat}</span>
            </label>
          ))}
        </div>

        {/* ★ 为什么这两个默认不勾（2026-10-20）：
            界面上只是一排复选框，用户很容易全勾上 ——
            而银行卡（16–19 位数字）与自定义词的误报率明显更高，
            全勾之后正常对话被拦，用户反过来会认为产品不可用。 */}
        <div className="field-hint" style={{ marginTop: 0 }}>
          {t('银行卡与自定义关键词默认不勾选：前者容易被 16–19 位数字误命中，')}
          {t('后者取决于你填的词是否够独特。需要时再勾上。')}
        </div>

        <div className="field-label mt-24">{t('自定义关键词')}</div>
        <div className="field-hint mb-8" style={{ marginTop: 0 }}>
          {t('均衡档：命中后打码再转发；严格档：直接拦截；宽松档：不处理，原样放行。')}
          {t('适合填公司内部代号、客户名这类你不想外发的词。')}
        </div>

        <div style={{ display: 'flex', gap: 8 }}>
          <input
            className="input"
            placeholder={t('输入关键词后回车添加')}
            value={newKeyword}
            disabled={saving}
            onChange={(e) => setNewKeyword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') addKeyword();
            }}
          />
          <button className="btn" onClick={addKeyword} disabled={saving || !newKeyword.trim()}>
            <Plus size={15} strokeWidth={1.5} />
            {t('添加')}
          </button>
        </div>

        {config.guard.custom_keywords.length > 0 ? (
          <div className="mt-16">
            <div className="flex items-center justify-between mb-8">
              <span className="faint" style={{ fontSize: 12 }}>
                {t('已添加')} {config.guard.custom_keywords.length} {t('个')}
              </span>
              <button className="btn ghost sm" onClick={resetKeywords} disabled={saving}>
                <RotateCcw size={13} strokeWidth={1.5} />
                {t('清空')}
              </button>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {config.guard.custom_keywords.map((kw) => (
                <span key={kw} className="badge info" style={{ paddingRight: 4 }}>
                  {kw}
                  <button
                    className="btn ghost"
                    style={{ padding: '0 2px' }}
                    onClick={() => removeKeyword(kw)}
                    disabled={saving}
                    aria-label={`${t('移除')} ${kw}`}
                  >
                    <X size={12} strokeWidth={1.5} />
                  </button>
                </span>
              ))}
            </div>
          </div>
        ) : (
          <div className="faint mt-16" style={{ fontSize: 12 }}>
            {t('尚未添加自定义关键词')}
          </div>
        )}
      </div>

      {/* ═══ E. 运行状态 ═══ */}
      {/* ★ 后端早已注册 get_engine_status / restart_engine，但此前界面
          没有任何入口能看到引擎状态、更无法重启 —— 引擎一崩，用户只能
          重开桌面端甚至重装。这块补上「看得见原因 + 能自助重启」两步。 */}
      <div className="card" id="sec-engine">
        <div className="card-title">
          <span>{t('运行状态')}</span>
          {isTauri() && (
            <span className={`badge ${engineView.badge}`}>{engineView.label}</span>
          )}
        </div>

        {!isTauri() ? (
          // 浏览器预览模式没有本地引擎进程，命令无从执行：
          // 只给一句说明，不渲染状态与重启按钮，避免出现按不动的死控件。
          <div className="field-hint" style={{ marginTop: 0 }}>
            {t('运行状态只在桌面版里能看 —— 浏览器预览模式没有本机服务在跑。')}
          </div>
        ) : (
          <>
            <div className="detail-row">
              <div className="detail-key">{t('服务状态')}</div>
              <div className="detail-val">
                {engineView.label}
                {engineVersion && (
                  <span className="faint" style={{ fontSize: 12 }}>
                    {' '}· {t('版本')} {engineVersion}
                  </span>
                )}
              </div>
            </div>

            {/* ★ P1-17：读不到状态时给出原因与重试入口，
                而不是让用户对着「读取中…」无限等待。 */}
            {engineError && (
              <div className="alert danger" style={{ marginTop: 12, marginBottom: 0 }}>
                <AlertTriangle size={17} strokeWidth={1.5} className="alert-icon" />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <b>{t('读不到运行状态')}</b>
                  <div className="mt-8">{firstLine(engineError)}</div>
                  <button
                    className="btn ghost sm mt-8"
                    onClick={() => void loadEngine(true)}
                  >
                    {t('重试')}
                  </button>
                </div>
              </div>
            )}

            {/* 启动失败原因：只给一句可读的话，长文本/堆栈折叠备查。 */}
            {engine?.startup_error && (
              <div className="alert danger" style={{ marginTop: 12, marginBottom: 0 }}>
                <AlertTriangle size={17} strokeWidth={1.5} className="alert-icon" />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <b>{t('服务启动失败')}</b>
                  <div className="mt-8">{firstLine(engine.startup_error)}</div>
                  {isLongError(engine.startup_error) && (
                    <details className="mt-8">
                      <summary
                        className="faint"
                        style={{ cursor: 'pointer', fontSize: 12, listStyle: 'none' }}
                      >
                        {t('查看完整错误')}
                      </summary>
                      <div
                        className="mono faint"
                        style={{ fontSize: 12, marginTop: 4, wordBreak: 'break-all' }}
                      >
                        {engine.startup_error}
                      </div>
                    </details>
                  )}
                </div>
              </div>
            )}

            <div className="btn-row mt-16" style={{ marginBottom: 0 }}>
              <button
                className="btn secondary"
                onClick={() => void handleRestartEngine()}
                disabled={restarting}
              >
                {restarting ? (
                  <Loader2 size={14} strokeWidth={1.5} className="spin-icon" />
                ) : (
                  <RefreshCw size={14} strokeWidth={1.5} />
                )}
                {restarting ? t('重启中…') : t('重启一次')}
              </button>
              <span className="faint" style={{ fontSize: 12 }}>
                {t('服务没响应或起不来时，可以在这里重启（不会改变端口）')}
              </span>
            </div>
          </>
        )}
      </div>

      {/* ═══ F. 软件更新 ═══ */}
      <div className="card" id="sec-update">
        <div className="card-title">{t('软件更新')}</div>
        <div className="field">
          <div className="field-label">{t('当前版本')}</div>
          <div className="mono">{appVersion || '—'}</div>
        </div>
        <div className="btn-row mt-8">
          <button
            className="btn secondary"
            onClick={() => void handleCheckUpdate()}
            disabled={updateBusy || !isTauri()}
          >
            <RefreshCw
              size={14}
              strokeWidth={1.5}
              className={updateBusy && updateCheck?.kind !== 'available' ? 'spin-icon' : undefined}
            />
            {updateBusy && updateCheck?.kind !== 'available' ? t('检查中…') : t('检查更新')}
          </button>
          {updateCheck?.kind === 'available' && (
            <button
              className="btn"
              onClick={() => void handleInstallUpdate()}
              disabled={updateBusy || updateDone}
            >
              <Download size={14} strokeWidth={1.5} />
              {updateDone
                ? t('已安装，等待重启…')
                : updateBusy
                  ? `${t('下载安装中')} ${updatePct}%`
                  : `${t('下载并安装')} v${updateCheck.version}`}
            </button>
          )}
          {/* ★ P1-9：直连 GitHub 失败时（国内网络常见）必须给一条可走的路。
              只显示一句 reqwest 原文等于把用户留在原地 —— 这里提供
              「打开下载页」，用系统浏览器打开，不经过 WebView 的网络策略。 */}
          {updateCheck?.kind === 'unavailable' && updateCheck.downloadUrl && (
            <button
              className="btn ghost"
              onClick={() => void openExternal(updateCheck.downloadUrl as string)}
            >
              <ExternalLink size={14} strokeWidth={1.5} />
              {t('打开下载页')}
            </button>
          )}
        </div>

        {updateCheck?.kind === 'latest' && (
          <div className="field-hint">
            {t('已是最新版本（v')}{updateCheck.current}）。
          </div>
        )}
        {updateCheck?.kind === 'unavailable' && (
          <div className="field-hint">{updateCheck.reason}</div>
        )}
        {updateCheck?.kind === 'available' && (
          <div className="field-hint">
            {t('发现新版本')} <b>v{updateCheck.version}</b>{t('（当前 v')}{updateCheck.current}）。
            {t('更新包会用内置公钥验签，验不过不会安装；安装完成后应用会自动重启。')}
            <div className="mt-8 faint" style={{ fontSize: 12 }}>
              {t('下载若连续 2 分钟没有进展，会停下来并提示重试（不会永久卡住）。')}
            </div>
            {(() => {
              // ★ 与启动弹窗同一套「人话化」解析：这里是用户主动来查的，
              //   更不该把 Markdown 原文（`## 标题`、`- **修复** ...`）丢给他。
              const notes = parseUpdateNotes(updateCheck.notes);
              if (notes.length === 0) return null;
              return (
                <ul className="modal-notes mt-8" style={{ marginBottom: 0 }}>
                  {notes.map((text, i) => (
                    <li key={i}>{text}</li>
                  ))}
                </ul>
              );
            })()}
          </div>
        )}
        {!isTauri() && (
          <div className="field-hint">{t('浏览器预览模式不支持自动更新。')}</div>
        )}
      </div>

      {/* ═══ G. 日志与存储 ═══ */}
      <div className="card" id="sec-storage">
        <div className="card-title">{t('日志与存储')}</div>
        <div className="field">
          <label className="field-label" htmlFor="log-retention">
            {t('日志保留')}
          </label>
          <select
            id="log-retention"
            className="select"
            value={config?.storage?.log_retention_days ?? 0}
            disabled={saving}
            onChange={(e) => void handleRetentionChange(Number(e.target.value))}
          >
            <option value={0}>{t('永久保留（默认）')}</option>
            <option value={30}>{t('最近 30 天')}</option>
            <option value={90}>{t('最近 90 天')}</option>
            <option value={180}>{t('最近 180 天')}</option>
            <option value={365}>{t('最近 365 天')}</option>
          </select>
          <div className="field-hint">
            {t('超出保留期的日志和打码明细会被删除，')}<b>{t('不可恢复')}</b>。
            {t('默认「永久保留」，不会主动删除任何记录。')}
          </div>
        </div>
      </div>

      {/* ═══ H. 高危拦截放行记录（可撤销） ═══ */}
      <DecisionAllowances />
    </div>
  );
}
