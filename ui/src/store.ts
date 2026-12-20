import { create } from 'zustand';
import { acceptState, missingSingbox } from './utils/routing';
import { api, subscribeEvents } from './api';
import { resolveLang, t, type ResolvedLang } from './i18n';
import type {
  AppRouteRule,
  AppState,
  CustomServerProbeResult,
  DownloadProgress,
  GameSettingsPatch,
  GameTestReport,
  SettingsPatch,
  TgProxySettingsPatch,
  TgProxyTestReport,
  UiPrefsPatch,
} from './types';

export type PageId =
  | 'home'
  | 'services'
  | 'strategies'
  | 'games'
  | 'zapret'
  | 'telegram'
  | 'vpn'
  | 'apps'
  | 'history'
  | 'settings';

const ACTIVE_PAGE_STORAGE_KEY = 'zhub.active_page';
const VALID_PAGES: ReadonlySet<PageId> = new Set<PageId>([
  'home',
  'services',
  'strategies',
  'games',
  'zapret',
  'telegram',
  'vpn',
  'apps',
  'history',
  'settings',
]);

let navCurrentIdx = 0;
let navMaxIdx = 0;
let navHistoryInitialized = false;

export function isValidPageId(value: unknown): value is PageId {
  return typeof value === 'string' && VALID_PAGES.has(value as PageId);
}

export function getPageFromHash(): PageId | null {
  if (typeof window === 'undefined') return null;
  const raw = window.location.hash.replace(/^#/, '').trim();
  return isValidPageId(raw) ? raw : null;
}

export function canGoBackPage(): boolean {
  return navCurrentIdx > 0;
}

export function canGoForwardPage(): boolean {
  return navCurrentIdx < navMaxIdx;
}

function saveActivePage(page: PageId): void {
  try {
    window.localStorage.setItem(ACTIVE_PAGE_STORAGE_KEY, page);
  } catch {
    // ignore storage errors
  }
}

function loadInitialActivePage(): PageId {
  try {
    const saved = window.localStorage.getItem(ACTIVE_PAGE_STORAGE_KEY) as PageId | null;
    if (saved && VALID_PAGES.has(saved)) {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return 'home';
}

export function initPageHistory(): PageId {
  if (typeof window === 'undefined') return loadInitialActivePage();

  const histState = window.history.state as { zhubPage?: unknown; idx?: unknown } | null;
  if (histState && isValidPageId(histState.zhubPage) && typeof histState.idx === 'number') {
    navCurrentIdx = histState.idx;
    navMaxIdx = Math.max(navMaxIdx, navCurrentIdx);
    navHistoryInitialized = true;
    saveActivePage(histState.zhubPage);
    if (useZhubStore.getState().activePage !== histState.zhubPage) {
      useZhubStore.setState({ activePage: histState.zhubPage });
    }
    return histState.zhubPage;
  }

  if (navHistoryInitialized) {
    return useZhubStore.getState().activePage;
  }

  const initial = getPageFromHash() ?? loadInitialActivePage();
  navCurrentIdx = 0;
  navMaxIdx = 0;
  navHistoryInitialized = true;
  try {
    window.history.replaceState({ zhubPage: initial, idx: 0 }, '', `#${initial}`);
  } catch {
    // ignore history errors
  }
  saveActivePage(initial);
  if (useZhubStore.getState().activePage !== initial) {
    useZhubStore.setState({ activePage: initial });
  }
  return initial;
}

function syncPausedClass(paused: boolean): void {
  if (typeof document !== 'undefined') {
    document.documentElement.classList.toggle('zhub-paused', paused);
  }
}

export interface ToastItem {
  id: number;
  text: string;
  kind: 'info' | 'ok' | 'error';
}

interface ZhubStore {
  state: AppState | null;
  loading: boolean;
  error: string | null;
  toast: ToastItem | null;
  activePage: PageId;
  homeTab: 'zapret' | 'vpn' | 'combined' | 'off' | null;
  combinedChoice: string;
  selectHomeTab: (tab: 'zapret' | 'vpn' | 'combined' | 'off') => void;
  selectCombinedProfile: (id: string) => void;
  windowPaused: boolean;
  downloadProgress: DownloadProgress | null;
  lang: ResolvedLang;
  gameTestReport: GameTestReport | null;
  testingGames: boolean;
  customServerResult: CustomServerProbeResult | null;
  probingCustomServer: boolean;
  tgProxyTestReport: TgProxyTestReport | null;
  testingTgProxy: boolean;
  scanSummaryDismissed: boolean;

  applyState: (next: AppState, sourceEvent?: boolean) => void;
  init: () => Promise<() => void>;
  setPage: (page: PageId) => void;
  syncPageFromHistory: (page: PageId, idx?: number) => void;
  setWindowPaused: (paused: boolean) => void;
  showToast: (text: string, kind?: ToastItem['kind']) => void;
  clearToast: () => void;
  dismissScanSummary: () => void;

  setMode: (mode: string) => Promise<void>;
  updateSettings: (patch: SettingsPatch) => Promise<void>;
  updateGameSettings: (patch: GameSettingsPatch) => Promise<void>;
  applyGameFix: (fixId: string, enabled: boolean, applyRecommended: boolean) => Promise<void>;
  updateFlowsealIpset: () => Promise<void>;
  testGameFixes: () => Promise<void>;
  probeCustomGameServer: (address: string) => Promise<CustomServerProbeResult | null>;
  addCustomGameIp: (address: string, mode: 'bypass' | 'exclude') => Promise<void>;
  removeCustomGameIp: (cidr: string, mode: 'bypass' | 'exclude') => Promise<void>;
  applyGameScenario: (scenario: 'all_games' | 'normal' | 'faceit_eu' | 'games_bypass' | 'low_ping') => Promise<void>;
  toggleTgProxy: (enabled: boolean) => Promise<void>;
  updateTgProxySettings: (patch: TgProxySettingsPatch) => Promise<void>;
  regenerateTgProxySecret: () => Promise<void>;
  testTgProxy: () => Promise<void>;
  updateUiPrefs: (patch: UiPrefsPatch) => Promise<void>;
  refreshSystemTheme: () => Promise<void>;
  reconnectDaemon: () => Promise<void>;
  runCheck: (services?: string[] | null, failedOnly?: boolean) => Promise<void>;
  runFailover: (strategyId?: string | null, force?: boolean, quick?: boolean) => Promise<void>;
  cancelScan: () => Promise<void>;
  undoStrategy: () => Promise<void>;
  importStrategy: (name: string, content: string, applyNow: boolean) => Promise<boolean>;
  exportStrategyLink: (strategyId: string) => Promise<string | null>;
  checkUpdates: () => Promise<void>;
  installOfficialZapret: () => Promise<void>;
  installingSingbox: boolean;
  installSingbox: () => Promise<void>;
  saveAppRules: (rules: AppRouteRule[], defaultRoute: string, combined?: boolean) => Promise<boolean>;
  connectCombined: (id: string) => Promise<boolean>;
  connectVpn: (id: string) => Promise<void>;
  pingVpn: (id: string) => Promise<void>;
  deleteVpn: (id: string) => Promise<void>;
  deleteVpnGroup: (groupKey: string) => Promise<void>;
}

function needsInstall(store: ZhubStore, mode: string, id?: string): boolean {
  if (!missingSingbox(store.state, mode, id)) return false;
  store.showToast(t(store.lang, 'combined.missing'), 'info');
  document.getElementById('singbox-install')?.scrollIntoView({ block: 'nearest' });
  return true;
}

let toastTimer: number | null = null;
let toastSeq = 0;

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  return String(err);
}

function applyThemeToDom(state: AppState): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  const pref = state.ui_prefs.theme_mode;
  const prefersDark =
    typeof window !== 'undefined'
      ? window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? true
      : true;

  const isLight =
    pref === 'light' ||
    (pref === 'auto' &&
      (state.detected_theme.mode === 'light' ||
        (state.detected_theme.mode !== 'dark' && !prefersDark)));

  root.classList.toggle('light', isLight);
  root.classList.toggle('dark', !isLight);

  const dt = state.detected_theme;
  if (dt.accent) root.style.setProperty('--accent', dt.accent);
  if (dt.accent_hover) root.style.setProperty('--accent-hover', dt.accent_hover);
  if (dt.accent_soft) root.style.setProperty('--accent-soft', dt.accent_soft);
  if (dt.accent_fg) root.style.setProperty('--accent-fg', dt.accent_fg);
}

export const useZhubStore = create<ZhubStore>((set, get) => ({
  state: null,
  loading: true,
  error: null,
  toast: null,
  homeTab: null,
  selectHomeTab: (homeTab) => set({ homeTab }),
  combinedChoice: '',
  selectCombinedProfile: (combinedChoice) => set({ combinedChoice }),
  activePage: getPageFromHash() ?? loadInitialActivePage(),
  windowPaused: typeof document !== 'undefined' ? document.hidden : false,
  downloadProgress: null,
  lang: 'ru',
  gameTestReport: null,
  testingGames: false,
  customServerResult: null,
  probingCustomServer: false,
  tgProxyTestReport: null,
  testingTgProxy: false,
  scanSummaryDismissed: false,

  applyState(next: AppState, sourceEvent = false) {
    const current = get().state;
    if (!acceptState(current, next, sourceEvent)) {
      return;
    }
    const lang = resolveLang(next.ui_prefs.language);
    if (typeof document !== 'undefined') document.documentElement.lang = lang;
    applyThemeToDom(next);
    const mode = next.mode;
    if (current?.mode === 'combined' && next.platform === 'linux' &&
        current.capabilities.daemon_connected && !next.capabilities.daemon_connected) {
      get().showToast(t(lang, 'combined.daemonLost'), 'error');
    } else if (current?.mode === 'combined' && mode === 'off' &&
        next.history[0]?.detail.startsWith('Combined mode stopped:')) {
      get().showToast(t(lang, 'combined.stopped'), 'error');
    } else if (current && resolveLang(current.ui_prefs.language) !== lang) {
      get().clearToast();
    }
    const switched = mode !== current?.mode && (mode === 'combined' || mode === 'zapret' || mode === 'vpn');
    set({
      state: next, lang, error: null,
      ...(switched ? { homeTab: mode } : {}),
      ...(mode === 'combined' && next.active_profile ? { combinedChoice: next.active_profile } : {}),
    });
  },

  async init() {
    set({ loading: true, error: null });
    let unsubEvents: () => void = () => {};
    let nativePaused = false;
    const recomputePaused = () => {
      const hidden = typeof document !== 'undefined' && document.hidden;
      get().setWindowPaused(nativePaused || hidden);
    };
    const onVisibilityChange = () => recomputePaused();
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange);
      recomputePaused();
    }

    try {
      unsubEvents = await subscribeEvents({
        onState: (s) => get().applyState(s, true),
        onWindowPaused: (paused) => {
          nativePaused = paused;
          recomputePaused();
        },
        onScan: (scan) => {
          const cur = get().state;
          if (!cur) return;
          const nextRatings = { ...cur.ratings };
          const nowTs = Math.floor(Date.now() / 1000);
          for (const entry of scan.entries) {
            if (
              (entry.status === 'passed' || entry.status === 'best' || entry.status === 'pruned') &&
              entry.total > 0
            ) {
              nextRatings[entry.strategy_id] = {
                ok: entry.ok,
                total: entry.total,
                score: entry.score,
                avg_ms: entry.avg_ms,
                tested_at: nowTs,
              };
            }
          }
          set({
            state: { ...cur, scan, ratings: nextRatings },
            ...(scan.running ? { scanSummaryDismissed: false } : {}),
          });
        },
        onDownload: (progress) => {
          set({ downloadProgress: progress });
          if (progress.stage === 'done' || progress.stage === 'error') {
            window.setTimeout(() => {
              const dp = get().downloadProgress;
              if (dp && dp.stage === progress.stage) {
                set({ downloadProgress: null });
              }
            }, 2200);
          }
        },
      });
      const initial = await api.getState();
      get().applyState(initial);
    } catch (err) {
      set({ error: extractErrorMessage(err) });
    } finally {
      set({ loading: false });
    }
    return () => {
      unsubEvents();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
      syncPausedClass(false);
    };
  },

  setPage(page: PageId) {
    if (page === get().activePage) return;
    navCurrentIdx += 1;
    navMaxIdx = navCurrentIdx;
    if (typeof window !== 'undefined') {
      try {
        window.history.pushState({ zhubPage: page, idx: navCurrentIdx }, '', `#${page}`);
      } catch {
        // ignore history errors
      }
    }
    saveActivePage(page);
    set({ activePage: page });
  },

  syncPageFromHistory(page: PageId, idx?: number) {
    if (typeof idx === 'number') {
      navCurrentIdx = idx;
      if (idx > navMaxIdx) navMaxIdx = idx;
    }
    saveActivePage(page);
    if (get().activePage !== page) {
      set({ activePage: page });
    }
  },

  setWindowPaused(paused: boolean) {
    syncPausedClass(paused);
    if (get().windowPaused !== paused) {
      set({ windowPaused: paused });
    }
  },

  showToast(text: string, kind: ToastItem['kind'] = 'info') {
    toastSeq += 1;
    const id = toastSeq;
    set({ toast: { id, text, kind } });
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
    }
    toastTimer = window.setTimeout(() => {
      if (get().toast?.id === id) {
        set({ toast: null });
      }
    }, 3600);
  },

  clearToast() {
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    set({ toast: null });
  },

  dismissScanSummary() {
    set({ scanSummaryDismissed: true });
  },

  async setMode(mode: string) {
    if (needsInstall(get(), mode)) return;
    try {
      const next = await api.setMode(mode);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.modeChanged', { mode: t(get().lang, 'mode.' + mode) }), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async updateSettings(patch: SettingsPatch) {
    try {
      const next = await api.updateSettings(patch);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async updateGameSettings(patch: GameSettingsPatch) {
    try {
      const next = await api.updateGameSettings(patch);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async applyGameFix(fixId: string, enabled: boolean, applyRecommended: boolean) {
    try {
      const next = await api.applyGameFix(fixId, enabled, applyRecommended);
      get().applyState(next);
      get().showToast(
        t(get().lang, enabled ? 'games.fixApplied' : 'games.fixDisabled'),
        enabled ? 'ok' : 'info',
      );
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async updateFlowsealIpset() {
    try {
      const next = await api.updateFlowsealIpset();
      get().applyState(next);
      get().showToast(t(get().lang, 'games.ipsetUpdated'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async testGameFixes() {
    set({ testingGames: true });
    try {
      const report = await api.testGameFixes();
      set({ gameTestReport: report });
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      set({ testingGames: false });
    }
  },

  async probeCustomGameServer(address: string) {
    set({ probingCustomServer: true });
    try {
      const result = await api.probeCustomGameServer(address);
      set({ customServerResult: result });
      return result;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return null;
    } finally {
      set({ probingCustomServer: false });
    }
  },

  async addCustomGameIp(address: string, mode: 'bypass' | 'exclude') {
    try {
      const next = await api.addCustomGameIp(address, mode);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async removeCustomGameIp(cidr: string, mode: 'bypass' | 'exclude') {
    try {
      const next = await api.removeCustomGameIp(cidr, mode);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async applyGameScenario(scenario: 'all_games' | 'normal' | 'faceit_eu' | 'games_bypass' | 'low_ping') {
    try {
      const next = await api.applyGameScenario(scenario);
      get().applyState(next);
      get().showToast(t(get().lang, 'games.fixApplied'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async toggleTgProxy(enabled: boolean) {
    try {
      const next = await api.toggleTgProxy(enabled);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async updateTgProxySettings(patch: TgProxySettingsPatch) {
    try {
      const next = await api.updateTgProxySettings(patch);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async regenerateTgProxySecret() {
    try {
      const next = await api.regenerateTgProxySecret();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async testTgProxy() {
    set({ testingTgProxy: true });
    try {
      const report = await api.testTgProxy();
      set({ tgProxyTestReport: report });
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      set({ testingTgProxy: false });
    }
  },

  async updateUiPrefs(patch: UiPrefsPatch) {
    try {
      const next = await api.updateUiPrefs(patch);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async refreshSystemTheme() {
    try {
      const next = await api.refreshSystemTheme();
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async reconnectDaemon() {
    try {
      const next = await api.reconnectDaemon();
      get().applyState(next, true);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async runCheck(services = null, failedOnly = false) {
    try {
      get().showToast(t(get().lang, 'toast.checkStarted'), 'info');
      const next = await api.runCheck(services, failedOnly);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async runFailover(strategyId = null, force = false, quick = true) {
    if (get().state?.mode === 'vpn' && (force || !strategyId)) {
      get().showToast(t(get().lang, 'combined.strategyHint'), 'info');
      return;
    }
    try {
      if (!strategyId) {
        const cur = get().state;
        if (cur) {
          set({
            scanSummaryDismissed: false,
            state: {
              ...cur,
              scan: {
                running: true,
                done: 0,
                total: 0,
                current: '',
                current_id: '',
                started_at: Math.floor(Date.now() / 1000),
                finished_at: null,
                phase: 'control',
                quick,
                best_strategy_id: null,
                best_strategy_name: null,
                best_ok: 0,
                best_total: 0,
                best_avg_ms: 0,
                entries: [],
              },
            },
          });
        }
        get().showToast(t(get().lang, 'toast.scanStarted'), 'info');
      }
      const next = await api.runFailover(strategyId, force, quick);
      get().applyState(next);
      if (!strategyId && !next.scan.running) {
        const lang = get().lang;
        if (next.scan.phase === 'aborted_control_down') {
          get().showToast(t(lang, 'scan.summaryAborted'), 'error');
        } else if (next.scan.best_strategy_name) {
          get().showToast(
            t(lang, 'scan.selectedToast', {
              name: next.scan.best_strategy_name,
              ok: next.scan.best_ok,
              total: next.scan.best_total,
              ms: next.scan.best_avg_ms,
            }),
            'ok',
          );
        } else if (next.scan.phase !== 'cancelled') {
          get().showToast(t(lang, 'scan.summaryNoBetter'), 'info');
        }
      }
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async cancelScan() {
    try {
      const next = await api.cancelScan();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.scanCancelled'), 'info');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async undoStrategy() {
    try {
      const next = await api.undoStrategy();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.strategyUndone'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async importStrategy(name: string, content: string, applyNow: boolean) {
    try {
      const next = await api.importStrategy(name, content, applyNow);
      get().applyState(next);
      get().showToast(t(get().lang, 'strategies.importSuccess'), 'ok');
      return true;
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return false;
    }
  },

  async exportStrategyLink(strategyId: string) {
    try {
      return await api.exportStrategyLink(strategyId);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
      return null;
    }
  },

  async checkUpdates() {
    try {
      const next = await api.checkUpdates();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.updatesChecked'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async installOfficialZapret() {
    try {
      const next = await api.installOfficialZapret();
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.zapretInstalled'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  installingSingbox: false,
  async installSingbox() {
    if (get().installingSingbox) return;
    set({ installingSingbox: true });
    try {
      const next = await api.installSingbox();
      get().applyState(next);
      if (!next.capabilities.singbox_found) throw new Error(t(get().lang, 'banner.singboxMissing'));
      get().showToast(t(get().lang, 'banner.singboxInstalled'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      set({ installingSingbox: false, downloadProgress: null });
    }
  },

  async saveAppRules(rules: AppRouteRule[], defaultRoute: string, combined = false) {
    try {
      const next = combined
        ? await api.saveCombinedRules(rules, defaultRoute)
        : await api.saveAppRules(rules, defaultRoute);
      get().applyState(next);
      get().showToast(t(get().lang, combined && next.combined_pending ? 'combined.saved' : 'toast.rulesSaved'), 'ok');
      return true;
    } catch (err) {
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error');
      return false;
    }
  },

  async connectCombined(id: string) {
    if (needsInstall(get(), 'combined', id)) return false;
    try {
      get().applyState(await api.connectCombined(id));
      get().showToast(t(get().lang, 'combined.on'), 'ok');
      return true;
    } catch (err) {
      // The daemon may have rolled back after starting the first component.
      try { get().applyState(await api.getState()); } catch { /* show the original error */ }
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg: extractErrorMessage(err) }), 'error');
      return false;
    }
  },

  async connectVpn(id: string) {
    if (needsInstall(get(), 'vpn', id)) return;
    try {
      const next = await api.connectVpn(id);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.vpnConnected'), 'ok');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async pingVpn(id: string) {
    try {
      const next = await api.pingVpn(id);
      get().applyState(next);
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async deleteVpn(id: string) {
    try {
      const next = await api.deleteVpn(id);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.vpnDeleted'), 'info');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },

  async deleteVpnGroup(groupKey: string) {
    try {
      const next = await api.deleteVpnGroup(groupKey);
      get().applyState(next);
      get().showToast(t(get().lang, 'toast.vpnDeleted'), 'info');
    } catch (err) {
      const msg = extractErrorMessage(err);
      get().showToast(t(get().lang, 'toast.errorPrefix', { msg }), 'error');
    }
  },
}));
