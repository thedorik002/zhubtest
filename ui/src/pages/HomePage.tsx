import { useEffect, useMemo, useState } from 'react';
import { acceptsCombined, type HomeMode } from '../utils/routing';
import {
  Activity,
  ArrowRight,
  SlidersHorizontal,
  ArrowUpRight,
  Compass,
  Globe,
  Plus,
  RefreshCw,
  RotateCcw,
  Send,
  Shield,
  X,
  Zap,
} from 'lucide-react';
import { openExternalUrl } from '../api';
import { TrafficBar } from '../components/TrafficBar';
import { PowerDial } from '../components/PowerDial';
import { ScanMonitor } from '../components/ScanMonitor';
import { VpnServerMenu } from '../components/VpnServerMenu';
import { Select, type SelectOption } from '../components/Select';
import { ZapretBanner } from '../components/ZapretBanner';
import {
  formatCountdown,
  formatHistoryDetail,
  formatHistoryEvent,
  formatInterval,
  formatRelativeTime,
  t,
  type ResolvedLang,
} from '../i18n';
import { useZhubStore } from '../store';
import type { ProbeResult } from '../types';
import { isRedirectProbe, summarizeServiceProbes, type ServiceHealthKind } from '../utils/probeHealth';

function autoCheckDisabledLabel(lang: ResolvedLang): string {
  switch (lang) {
    case 'ru':
      return 'Выключена';
    default:
      return 'Disabled';
  }
}

function allServicesLabel(lang: ResolvedLang): string {
  switch (lang) {
    case 'ru':
      return 'Все сервисы';
    default:
      return 'All services';
  }
}

function ispRedirectLabel(lang: ResolvedLang): string {
  switch (lang) {
    case 'ru':
      return 'Редирект ISP';
    default:
      return 'ISP redirect';
  }
}

function formatSentenceLabel(raw: string): string {
  const cleaned = raw.trim().replace(/[_-]+/g, ' ');
  if (!cleaned) return '';
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1).toLowerCase();
}

function CompactSwitch({
  checked,
  onChange,
  ariaLabel,
  disabled = false,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  ariaLabel: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      disabled={disabled}
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-[20px] w-[36px] shrink-0 items-center rounded-full border transition-colors duration-150 ${
        checked
          ? 'bg-[var(--accent)] border-transparent'
          : 'bg-[var(--bg-input)] border-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-[14px] w-[14px] rounded-full transition-transform duration-150 ${
          checked
            ? 'translate-x-[18px] bg-[var(--accent-fg)]'
            : 'translate-x-[2px] bg-[var(--text-tertiary)]'
        }`}
      />
    </button>
  );
}

const PREFERRED_MODE_KEY = 'zhub.preferred_mode';

function readPreferredMode(): HomeMode | null {
  try {
    const mode = window.localStorage.getItem(PREFERRED_MODE_KEY);
    return mode === 'combined' || mode === 'vpn' || mode === 'zapret' ? mode : null;
  } catch {
    return null;
  }
}

export function HomePage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const setPage = useZhubStore((s) => s.setPage);
  const setMode = useZhubStore((s) => s.setMode);
  const connectVpn = useZhubStore((s) => s.connectVpn);
  const showToast = useZhubStore((s) => s.showToast);
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const runCheck = useZhubStore((s) => s.runCheck);
  const runFailover = useZhubStore((s) => s.runFailover);
  const cancelScan = useZhubStore((s) => s.cancelScan);
  const undoStrategy = useZhubStore((s) => s.undoStrategy);
  const toggleTgProxy = useZhubStore((s) => s.toggleTgProxy);

  const chosenMode = useZhubStore((s) => s.homeTab);
  const setViewTab = useZhubStore((s) => s.selectHomeTab);
  const connectCombined = useZhubStore((s) => s.connectCombined);
  const selectedCombined = useZhubStore((s) => s.combinedChoice);
  const selectCombinedProfile = useZhubStore((s) => s.selectCombinedProfile);
  const [selectedVpnId, setSelectedVpnId] = useState<string>('');
  const [switchingMode, setSwitchingMode] = useState(false);
  const [togglingTg, setTogglingTg] = useState(false);
  const [checking, setChecking] = useState(false);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());

  // Tick every 15s so live auto-check countdown & relative timestamps never go stale
  // (hard-paused while window is minimized/hidden for 0% CPU).
  const windowPaused = useZhubStore((s) => s.windowPaused);
  useEffect(() => {
    if (windowPaused) return;
    setNowTick(Date.now());
    const id = window.setInterval(() => setNowTick(Date.now()), 15_000);
    return () => window.clearInterval(id);
  }, [windowPaused]);

  const serviceMatrix = useMemo(() => {
    if (!state) {
      return {
        ok: 0,
        total: 0,
        avgMs: 0,
        maxMs: 500,
        rows: [] as Array<{
          id: string;
          name: string;
          health: ServiceHealthKind;
          primary: ProbeResult | null;
          throughputKbps: number | null;
          udpOk: boolean | null;
        }>,
      };
    }

    const catalogById = new Map(state.catalog.map((c) => [c.id, c]));
    const monitoredIds = state.monitored_services.length
      ? state.monitored_services.filter((id) => catalogById.has(id))
      : state.catalog.map((c) => c.id);

    let ok = 0;
    let msSum = 0;
    let msCount = 0;

    const allRows = monitoredIds.map((id) => {
      const item = catalogById.get(id)!;
      const probes = state.results[id] ?? [];
      const summary = summarizeServiceProbes(probes);

      if (summary.health === 'ok') {
        ok += 1;
      }
      if (
        (summary.health === 'ok' || summary.health === 'degraded') &&
        summary.representative !== null
      ) {
        msSum += summary.representative.ms;
        msCount += 1;
      }

      return {
        id,
        name: item.name,
        health: summary.health,
        primary: summary.representative,
        throughputKbps: summary.throughputKbps,
        udpOk: summary.udpOk,
      };
    });

    const visibleRows = allRows.slice(0, 6);
    const reachableLatencies = visibleRows
      .filter((r) => r.health === 'ok' || r.health === 'degraded')
      .map((r) => r.primary?.ms ?? 0);
    const maxMs = Math.max(400, ...reachableLatencies);

    return {
      ok,
      total: allRows.length,
      avgMs: msCount > 0 ? Math.round(msSum / msCount) : 0,
      maxMs,
      rows: visibleRows,
    };
  }, [state]);

  const stabilitySummary = useMemo(() => {
    if (!state || state.stability_history.length < 2) return null;
    const sorted = [...state.stability_history].sort((a, b) => a.ts - b.ts);
    const cutoff = Math.floor(Date.now() / 1000) - 86_400;
    const recent24h = sorted.filter((s) => s.ts >= cutoff);
    const use24h = recent24h.length >= 2;
    const series = use24h ? recent24h : sorted;

    const pcts = series.map((s) =>
      s.total > 0 ? Math.max(0, Math.min(100, (s.ok / s.total) * 100)) : 0,
    );
    const avgPct = Math.round(pcts.reduce((acc, v) => acc + v, 0) / pcts.length);

    const sparkSlice = pcts.slice(-14);
    const w = 22;
    const h = 16;
    const padY = 2.5;
    const innerH = h - padY * 2;
    const sparkPoints = sparkSlice
      .map((pct, idx) => {
        const x = sparkSlice.length > 1 ? (idx / (sparkSlice.length - 1)) * (w - 2) + 1 : w / 2;
        const y = padY + (1 - pct / 100) * innerH;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

    return {
      avgPct,
      windowLabel: use24h ? t(lang, 'stability.window24h') : t(lang, 'stability.windowAll'),
      sparkPoints,
    };
  }, [state, lang]);

  if (!state) return null;

  const ru = lang === 'ru';
  const running =
    state.mode === 'combined' ||
    state.mode === 'vpn' ||
    (state.mode === 'zapret' && state.zapret_active);
  const last = state.last_mode === 'combined' || state.last_mode === 'vpn' ? state.last_mode : 'zapret';
  const viewTab = running ? state.mode : (chosenMode ?? readPreferredMode() ?? last);
  const isVpnContext = viewTab === 'vpn';
  const combined = viewTab === 'combined';
  const zap = combined || viewTab === 'zapret';
  const vpn = combined || isVpnContext;
  const compatible = state.profiles.filter((p) => acceptsCombined(p.kind));
  const openRules = () => setPage('apps');
  const engineLabel = state.zapret_engine === 'zapret2' ? 'Zapret 2' : 'Zapret 1';
  const isBusy = Boolean(state.busy) || switchingMode || state.scan.running;
  const activeStrategyObj = state.strategies.find((s) => s.id === state.active_strategy);
  const activeRating = state.ratings[state.active_strategy];
  const pick = (both: boolean) => {
    const list = both ? compatible : state.profiles;
    return (
      [state.active_profile, selectedVpnId, selectedCombined, state.combined_profile]
        .map((id) => list.find((p) => p.id === id))
        .find(Boolean) ?? list[0]
    );
  };
  const chosenVpnProfile = pick(combined);
  const vpnSelectOptions: SelectOption[] = (combined ? compatible : state.profiles).map((p) => ({
    value: p.id,
    label: p.name,
    description:
      p.ping?.ok && p.ping.ms !== null
        ? `${p.kind} · ${p.ping.ms} ${t(lang, 'common.ms')}`
        : `${p.kind}${p.server ? ` · ${p.server}` : ''}`,
  }));

  const start = async (target: HomeMode | 'off', id?: string) => {
    if (isBusy) return;
    if (target !== 'off' && target !== 'vpn' && !state.zapret_install.installed) {
      showToast(t(lang, 'home.targetMissing', { target: engineLabel }), 'error');
      setPage('settings');
      return;
    }
    if (
      target === 'combined' &&
      state.mode === 'vpn' &&
      state.profiles.some((p) => p.id === state.active_profile && !acceptsCombined(p.kind))
    ) {
      showToast(t(lang, 'combined.profileHelp'), 'info');
      return;
    }
    const server = id || pick(target === 'combined')?.id;
    if ((target === 'combined' || target === 'vpn') && !server) {
      showToast(
        t(lang, target === 'combined' ? 'combined.profileNeeded' : 'home.vpnAddProfileHint'),
        'info',
      );
      setPage('vpn');
      return;
    }
    if (
      target !== 'off' &&
      state.platform === 'linux' &&
      !state.capabilities.daemon_connected &&
      !state.capabilities.is_admin
    ) {
      showToast(t(lang, 'home.daemonRequired'), 'error');
      setPage('settings');
      return;
    }
    if (target !== 'off' && state.platform === 'windows' && !state.capabilities.is_admin) {
      showToast(t(lang, 'combined.admin'), 'error');
      return;
    }
    setSwitchingMode(true);
    try {
      if (target === 'combined') await connectCombined(server!);
      else if (target === 'vpn') await connectVpn(server!);
      else await setMode(target);
      const actual = useZhubStore.getState().state?.mode;
      if (actual === target && target !== 'off') {
        setViewTab(target);
        try {
          window.localStorage.setItem(PREFERRED_MODE_KEY, target);
        } catch {
          /* optional */
        }
      }
    } finally {
      setSwitchingMode(false);
    }
  };
  const toggle = (z: boolean, v: boolean) => {
    if (isBusy) return;
    const target = z && v ? 'combined' : z ? 'zapret' : v ? 'vpn' : 'off';
    if (running) {
      void start(target).then(() => {
        if (target === 'off' && useZhubStore.getState().state?.mode === 'off') setViewTab('off');
      });
      return;
    }
    setViewTab(target);
    if (target !== 'off') {
      try {
        window.localStorage.setItem(PREFERRED_MODE_KEY, target);
      } catch {
        /* optional */
      }
    }
  };
  const chooseServer = (id: string) => {
    setSelectedVpnId(id);
    selectCombinedProfile(id);
    if (running && vpn && id !== state.active_profile) void start(combined ? 'combined' : 'vpn', id);
  };

  const handleCheckNow = async () => {
    setChecking(true);
    try {
      await runCheck(null, false);
    } finally {
      setChecking(false);
    }
  };

  const handleCheckOne = async (id: string) => {
    if (checking || checkingId !== null || state.scan.running) return;
    setCheckingId(id);
    try {
      await runCheck([id], false);
    } finally {
      setCheckingId(null);
    }
  };

  const handleToggleTg = async (next: boolean) => {
    if (togglingTg) return;
    setTogglingTg(true);
    try {
      await toggleTgProxy(next);
    } finally {
      setTogglingTg(false);
    }
  };

  const dialLabel = state.scan.running
    ? t(lang, 'strategies.scanning')
    : running
      ? ru
        ? 'Включено'
        : 'Connected'
      : ru
        ? 'Выключено'
        : 'Disconnected';
  const dialSublabel = combined
    ? engineLabel + ' + VPN'
    : zap
      ? engineLabel
      : vpn
        ? 'VPN'
        : ru
          ? 'Выберите компонент'
          : 'Choose a component';
  const usesVpn =
    state.combined_default_route === 'vpn' || state.combined_rules.some((r) => r.route === 'vpn');
  const usesZapret =
    state.combined_default_route === 'zapret' || state.combined_rules.some((r) => r.route === 'zapret');
  const routeNote = state.combined_pending
    ? t(lang, 'combined.unsaved')
    : combined && !usesVpn
      ? ru
        ? 'Нет приложений для VPN'
        : 'No apps assigned to VPN'
      : combined && !usesZapret
        ? ru
          ? 'Нет приложений для Zapret'
          : 'No apps assigned to Zapret'
        : ru
          ? 'Правила приложений'
          : 'App routing';
  // Depend on nowTick so countdown & relative times stay live
  void nowTick;
  const countdownText = state.auto_check
    ? formatCountdown(lang, state.next_check_at)
    : autoCheckDisabledLabel(lang);
  const lastCheckText = formatRelativeTime(lang, state.checked_at);

  return (
    <div className="space-y-4">
      {/* Compact Header */}
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight">
          {t(lang, 'home.title')}
        </h1>

        <div className="flex flex-wrap items-center gap-3 text-[12.5px] text-[var(--text-secondary)]">
          <span className="inline-flex items-center gap-1.5">
            <span
              className="w-1.5 h-1.5 rounded-full shrink-0"
              style={{
                backgroundColor: state.zapret_active
                  ? 'var(--status-ok)'
                  : state.zapret_install.installed
                    ? 'var(--text-muted)'
                    : 'var(--status-warn)',
              }}
            />
            <span>{state.zapret_engine === 'zapret2' ? 'Zapret 2' : 'Zapret 1'}</span>
            <span className="font-mono text-[12px] text-[var(--text-tertiary)] tabular-nums">
              {state.zapret_install.installed
                ? state.zapret_install.installed_version || t(lang, 'common.ok')
                : t(lang, 'common.missing')}
            </span>
          </span>

          <span className="h-3 w-px bg-[var(--border-subtle)]" aria-hidden="true" />

          {state.platform === 'linux' ? (
            <button
              type="button"
              onClick={() => setPage('settings')}
              className="inline-flex items-center gap-1.5 rounded-[var(--tag-radius)] px-1.5 py-0.5 transition-colors hover:bg-[var(--bg-hover)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              <span
                className="w-1.5 h-1.5 rounded-full shrink-0"
                style={{
                  backgroundColor:
                    state.capabilities.daemon_connected || state.capabilities.is_admin
                      ? 'var(--status-ok)'
                      : 'var(--status-warn)',
                }}
              />
              <span
                style={{
                  color:
                    state.capabilities.daemon_connected || state.capabilities.is_admin
                      ? 'var(--text-secondary)'
                      : 'var(--status-warn)',
                }}
              >
                {state.capabilities.daemon_connected
                  ? t(lang, 'home.daemonConnected')
                  : state.capabilities.is_admin
                    ? t(lang, 'home.rootRights')
                    : t(lang, 'home.daemonRequired')}
              </span>
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5">
              <span
                className="w-1.5 h-1.5 rounded-full shrink-0"
                style={{
                  backgroundColor: state.capabilities.is_admin
                    ? 'var(--status-ok)'
                    : 'var(--text-muted)',
                }}
              />
              <span>{t(lang, 'home.adminRights')}</span>
              <span className="text-[var(--text-tertiary)]">
                {state.capabilities.is_admin ? t(lang, 'common.yes') : t(lang, 'common.no')}
              </span>
            </span>
          )}
        </div>
      </header>

      {/* Missing Zapret / Updates Banner */}
      <ZapretBanner />

      {/* Centered Large Power Control Deck */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="grid grid-cols-[minmax(226px,0.9fr)_minmax(252px,1.1fr)] items-center gap-6 max-w-[750px] mx-auto p-5">
          <PowerDial
            active={running}
            busy={isBusy}
            mode={viewTab}
            label={dialLabel}
            sublabel={dialSublabel}
            title={
              running
                ? t(lang, 'home.turnOff')
                : ru
                  ? 'Включить выбранные компоненты'
                  : 'Start selected components'
            }
            disabled={isBusy || (!zap && !vpn)}
            onToggle={() =>
              void start(running ? 'off' : combined ? 'combined' : zap ? 'zapret' : 'vpn')
            }
          />
          <div className="min-w-0">
            <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-input)] divide-y divide-[var(--border-subtle)]">
              {[
                {
                  label: engineLabel,
                  enabled: zap,
                  Icon: Zap,
                  change: (next: boolean) => toggle(next, vpn),
                },
                {
                  label: 'VPN',
                  enabled: vpn,
                  Icon: Shield,
                  change: (next: boolean) => toggle(zap, next),
                },
              ].map(({ label, enabled, Icon, change }) => (
                <div key={label} className="px-4 py-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2 text-[14px] font-medium">
                      <Icon
                        size={16}
                        className={enabled ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'}
                      />
                      {label}
                    </div>
                    <CompactSwitch
                      checked={enabled}
                      disabled={isBusy}
                      onChange={change}
                      ariaLabel={label}
                    />
                  </div>
                  {label === 'VPN' && enabled && (
                    <div className="mt-3">
                      {chosenVpnProfile ? (
                        <Select
                          value={chosenVpnProfile.id}
                          options={vpnSelectOptions}
                          renderMenu={choose => (
                            <VpnServerMenu profiles={combined ? compatible : state.profiles}
                              selected={chosenVpnProfile.id} choose={choose} />
                          )}
                          onChange={chooseServer}
                          disabled={isBusy}
                          ariaLabel={t(lang, 'home.selectVpnServer')}
                        />
                      ) : (
                        <button className="btn-secondary w-full" onClick={() => setPage('vpn')}>
                          <Plus size={14} />
                          {t(lang, 'home.addVpnServer')}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
            <button
              type="button"
              onClick={openRules}
              className="flex w-full items-center px-2 gap-2 py-3 text-[13px] text-[var(--text-secondary)] hover:text-[var(--accent)]"
              title={
                ru
                  ? 'Назначить приложениям Zapret, VPN или прямой выход'
                  : 'Choose Zapret, VPN or direct access per app'
              }
            >
              <SlidersHorizontal size={15} />
              <span
                className={
                  state.combined_pending || (combined && (!usesVpn || !usesZapret))
                    ? 'text-[var(--status-warn)]'
                    : ''
                }
              >
                {routeNote}
              </span>
              <ArrowRight size={14} className="ml-auto" />
            </button>
          </div>
        </div>
        {running && state.tunnel_started_at && (
          <TrafficBar
            key={state.tunnel_started_at}
            start={state.tunnel_started_at}
            ru={ru}
            combined={combined}
          />
        )}

        {/* Live Scan Monitor & Dismissible Summary */}
        <ScanMonitor embedded />

        {/* Integrated Instrument Footer Bar: Strategy · Auto-Check · Quick Actions */}
        <div className="border-t border-[var(--border-subtle)] px-4 py-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2.5">
          {/* Active Strategy / VPN Profile */}
          <div className="min-w-0 flex-1 basis-[240px]">
            <button
              type="button"
              onClick={() => setPage(isVpnContext ? 'vpn' : 'strategies')}
              className="-mx-2 px-2 py-1 rounded-[8px] hover:bg-[var(--bg-hover)] transition-colors text-left flex items-center gap-2 group max-w-full"
            >
              <div className="min-w-0">
                <div className="text-[11.5px] text-[var(--text-tertiary)] leading-tight whitespace-nowrap">
                  {isVpnContext ? t(lang, 'home.activeProfile') : t(lang, 'home.activeStrategy')}
                </div>
                <div className="text-[13.5px] font-medium text-[var(--text-primary)] truncate max-w-[260px] mt-0.5">
                  {isVpnContext
                    ? (chosenVpnProfile?.name ?? t(lang, 'common.none'))
                    : (activeStrategyObj?.name ?? state.active_strategy ?? t(lang, 'common.none'))}
                </div>
              </div>

              <div className="flex items-center gap-1 shrink-0">
                <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-secondary)] whitespace-nowrap">
                  {isVpnContext
                    ? chosenVpnProfile?.ping?.ok && chosenVpnProfile.ping.ms !== null
                      ? `${chosenVpnProfile.ping.ms} ${t(lang, 'common.ms')}`
                      : (chosenVpnProfile?.kind ?? '—')
                    : activeRating && activeRating.total > 0
                      ? activeRating.avg_ms > 0
                        ? `${activeRating.ok}/${activeRating.total} · ${activeRating.avg_ms} ${t(lang, 'common.ms')}`
                        : `${activeRating.ok}/${activeRating.total}`
                      : t(lang, 'strategies.notTested')}
                </span>
                <ArrowUpRight
                  className="w-[14px] h-[14px] text-[var(--text-muted)] group-hover:text-[var(--text-primary)] transition-colors shrink-0"
                  strokeWidth={1.6}
                />
              </div>
            </button>
          </div>

          <span
            className="hidden xl:block h-7 w-px bg-[var(--border-subtle)] shrink-0"
            aria-hidden="true"
          />

          {/* Inline Auto-Check Switch */}
          <div className="flex items-center gap-2.5 shrink-0">
            <CompactSwitch
              checked={state.auto_check}
              onChange={(next) => void updateSettings({ auto_check: next })}
              ariaLabel={t(lang, 'services.autoCheck')}
            />
            <div>
              <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-primary)] whitespace-nowrap">
                <span>{t(lang, 'services.autoCheck')}</span>
                {state.auto_check && (
                  <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)]">
                    · {formatInterval(lang, state.check_interval_minutes)}
                  </span>
                )}
              </div>
              <div className="text-[11.5px] font-mono tabular-nums text-[var(--text-secondary)] whitespace-nowrap">
                {countdownText}
              </div>
            </div>
          </div>

          <span
            className="hidden xl:block h-7 w-px bg-[var(--border-subtle)] shrink-0"
            aria-hidden="true"
          />

          {/* Quick Actions */}
          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            {!zap && !isVpnContext ? (
              <button
                type="button"
                className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px]"
                onClick={() => setPage('strategies')}
              >
                <Zap className="w-3.5 h-3.5" />
                {t(lang, 'nav.strategies')}
              </button>
            ) : isVpnContext ? (
              <button
                type="button"
                onClick={() => setPage('vpn')}
                className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px]"
              >
                <Shield className="w-[14px] h-[14px] text-[var(--text-secondary)]" strokeWidth={1.6} />
                <span>{t(lang, 'home.openVpnProfiles')}</span>
              </button>
            ) : !state.scan.running ? (
              <>
                <button
                  type="button"
                  onClick={() => runFailover(null, false, true)}
                  className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px]"
                >
                  <Zap className="w-[14px] h-[14px] text-[var(--text-secondary)]" strokeWidth={1.6} />
                  <span>{t(lang, 'home.quickScan')}</span>
                </button>
                <button
                  type="button"
                  onClick={() => runFailover(null, false, false)}
                  className="btn-ghost !min-h-[32px] !px-2.5 !text-[12.5px]"
                >
                  <Compass className="w-[14px] h-[14px]" strokeWidth={1.6} />
                  <span>{t(lang, 'home.fullScan')}</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={cancelScan}
                className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px]"
              >
                <X className="w-[14px] h-[14px] text-[var(--status-err)]" strokeWidth={1.6} />
                <span>{t(lang, 'home.stopScan')}</span>
              </button>
            )}

            {!isVpnContext && state.undo_available && (
              <button
                type="button"
                onClick={undoStrategy}
                className="btn-ghost !min-h-[32px] !px-2.5 !text-[12.5px]"
              >
                <RotateCcw className="w-[14px] h-[14px]" strokeWidth={1.6} />
                <span>{t(lang, 'common.undo')}</span>
              </button>
            )}
          </div>
        </div>
      </section>

      {/* TG WS Proxy Quick Toggle Strip */}
      <section
        data-snow-surface="true"
        className="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-3"
      >
        <button
          type="button"
          onClick={() => setPage('telegram')}
          className="flex items-center gap-3 min-w-0 text-left group rounded-[8px] -mx-1 px-1 py-0.5 hover:bg-[var(--bg-hover)] transition-colors"
        >
          <Send
            className={`w-4 h-4 shrink-0 ${
              state.tg_proxy.running ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
            }`}
            strokeWidth={1.6}
            aria-hidden="true"
          />
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                {t(lang, 'tg.homeStripTitle')}
              </span>
              <span
                className="w-1.5 h-1.5 rounded-full shrink-0"
                style={{
                  backgroundColor: state.tg_proxy.running ? 'var(--status-ok)' : 'var(--text-muted)',
                }}
                aria-hidden="true"
              />
            </div>
            <div className="text-[12px] font-mono tabular-nums text-[var(--text-tertiary)] truncate">
              {state.tg_proxy.running
                ? `${t(lang, 'tg.homeStripOn')} · ${state.tg_proxy.host}:${state.tg_proxy.port}`
                : t(lang, 'tg.homeStripOff')}
            </div>
          </div>
        </button>

        <div className="flex items-center gap-2.5 shrink-0">
          {state.tg_proxy.running && (
            <button
              type="button"
              onClick={() => void openExternalUrl(state.tg_proxy.tg_link)}
              className="btn-secondary !min-h-[30px] !px-2.5 !text-[12.5px]"
            >
              <span>{t(lang, 'tg.openInTelegram')}</span>
              <ArrowUpRight className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
            </button>
          )}

          <CompactSwitch
            checked={state.tg_proxy.running}
            onChange={(next) => void handleToggleTg(next)}
            ariaLabel={t(lang, 'tg.homeStripTitle')}
          />

          <button
            type="button"
            onClick={() => setPage('telegram')}
            aria-label={t(lang, 'tg.openPage')}
            title={t(lang, 'tg.openPage')}
            className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors"
          >
            <ArrowUpRight className="w-4 h-4" strokeWidth={1.6} />
          </button>
        </div>
      </section>

      {/* Lower Telemetry Grid: Monitored Services & Recent Events */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        <section
          data-snow-surface="true"
          className={`${state.history.length > 0 ? 'lg:col-span-7' : 'lg:col-span-12'} surface-card flex flex-col justify-between overflow-hidden`}
        >
          {/* Matrix Header */}
          <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
            <div className="flex items-center gap-2 shrink-0">
              <Globe
                className="w-[15px] h-[15px] text-[var(--text-tertiary)] shrink-0"
                strokeWidth={1.6}
              />
              <h2 className="text-[14px] font-medium text-[var(--text-primary)] whitespace-nowrap shrink-0">
                {t(lang, 'nav.services')}
              </h2>
              <span className="font-mono text-[12.5px] tabular-nums text-[var(--text-secondary)] whitespace-nowrap shrink-0">
                {serviceMatrix.ok}/{serviceMatrix.total}
                {serviceMatrix.avgMs > 0 ? ` · ${serviceMatrix.avgMs} ${t(lang, 'common.ms')}` : ''}
              </span>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {stabilitySummary && (
                <button
                  type="button"
                  onClick={() => setPage('history')}
                  title={t(lang, 'stability.title')}
                  aria-label={`${t(lang, 'stability.title')}: ${stabilitySummary.avgPct}% (${stabilitySummary.windowLabel})`}
                  className="inline-flex items-center gap-1.5 min-h-[30px] px-2 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[12px] font-mono tabular-nums text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors shrink-0"
                >
                  <svg
                    width={22}
                    height={16}
                    viewBox="0 0 22 16"
                    aria-hidden="true"
                    className="shrink-0"
                  >
                    <polyline
                      points={stabilitySummary.sparkPoints}
                      fill="none"
                      stroke="var(--accent)"
                      strokeWidth={1.5}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                  <span>
                    {stabilitySummary.avgPct}% · {stabilitySummary.windowLabel}
                  </span>
                </button>
              )}

              <button
                type="button"
                disabled={checking || state.scan.running}
                onClick={handleCheckNow}
                className="btn-secondary !min-h-[30px] !px-2.5 !text-[12.5px] shrink-0"
              >
                <RefreshCw
                  className={`w-[14px] h-[14px] ${checking ? 'animate-spin text-[var(--accent)]' : 'text-[var(--text-secondary)]'}`}
                  strokeWidth={1.6}
                />
                <span>{t(lang, 'home.quickCheck')}</span>
              </button>
            </div>
          </div>

          {/* Monitored Services Hairline List */}
          <div className="flex-1 divide-y divide-[var(--border-subtle)]">
            {serviceMatrix.rows.map((row) => {
              const p = row.primary;
              const redirect = isRedirectProbe(p);
              const isRowChecking = checkingId === row.id;
              const latency = p?.ms ?? null;
              const barPct =
                row.health === 'fail'
                  ? 100
                  : latency !== null && latency > 0
                    ? Math.max(8, Math.min(100, Math.round((latency / serviceMatrix.maxMs) * 100)))
                    : 0;
              const barColor =
                row.health === 'fail'
                  ? 'var(--status-err)'
                  : row.health === 'degraded' || (latency !== null && latency >= 450)
                    ? 'var(--status-warn)'
                    : 'var(--status-ok)';

              return (
                <button
                  key={row.id}
                  type="button"
                  disabled={checking || isRowChecking || state.scan.running}
                  onClick={() => handleCheckOne(row.id)}
                  aria-label={`${t(lang, 'common.refresh')} ${row.name}`}
                  className="w-full px-4 py-2.5 flex items-center gap-3 text-left hover:bg-[var(--bg-hover)] transition-colors disabled:opacity-70"
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{
                      backgroundColor:
                        row.health === 'ok'
                          ? 'var(--status-ok)'
                          : row.health === 'degraded'
                            ? 'var(--status-warn)'
                            : row.health === 'fail'
                              ? 'var(--status-err)'
                              : 'var(--text-muted)',
                    }}
                  />

                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                      {row.name}
                    </span>

                    {redirect ? (
                      <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--status-warn-soft)] text-[var(--status-warn)] text-[11px] font-medium shrink-0">
                        {ispRedirectLabel(lang)}
                      </span>
                    ) : row.health === 'fail' ? (
                      <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--status-err-soft)] text-[var(--status-err)] text-[11px] font-medium shrink-0">
                        {formatSentenceLabel(p?.failure_stage || 'error')}
                      </span>
                    ) : row.health === 'degraded' ? (
                      <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--status-warn-soft)] text-[var(--status-warn)] text-[11px] font-medium shrink-0">
                        {t(lang, 'services.probeSlow')}
                      </span>
                    ) : (
                      <>
                        {row.throughputKbps !== null && (
                          <span className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)] shrink-0">
                            CDN {row.throughputKbps} KB/s
                          </span>
                        )}
                        {row.udpOk !== null && (
                          <span
                            className="font-mono text-[11px] shrink-0"
                            style={{
                              color: row.udpOk ? 'var(--text-tertiary)' : 'var(--status-warn)',
                            }}
                          >
                            UDP {row.udpOk ? 'ok' : 'fail'}
                          </span>
                        )}
                      </>
                    )}
                  </div>

                  {/* Thin horizontal latency bar */}
                  <div
                    className="hidden sm:block w-[84px] h-[4px] rounded-full bg-[var(--bg-input)] overflow-hidden shrink-0"
                    aria-hidden="true"
                  >
                    {barPct > 0 && (
                      <div
                        className="h-full rounded-full transition-[width] duration-300"
                        style={{
                          width: `${barPct}%`,
                          backgroundColor: barColor,
                        }}
                      />
                    )}
                  </div>

                  <span
                    className="w-[68px] text-right font-mono text-[12.5px] tabular-nums shrink-0"
                    style={{
                      color:
                        row.health === 'fail'
                          ? 'var(--status-err)'
                          : row.health === 'degraded'
                            ? 'var(--status-warn)'
                            : latency !== null
                              ? 'var(--text-primary)'
                              : 'var(--text-muted)',
                    }}
                  >
                    {isRowChecking ? (
                      <RefreshCw
                        className="w-3.5 h-3.5 inline animate-spin text-[var(--accent)]"
                        strokeWidth={1.6}
                      />
                    ) : latency !== null ? (
                      `${latency} ${t(lang, 'common.ms')}`
                    ) : (
                      '—'
                    )}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Matrix Footer Link */}
          <div className="px-4 py-2.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-2 text-[12px]">
            <span className="text-[var(--text-tertiary)] tabular-nums truncate">
              {t(lang, 'home.lastCheck')}: {lastCheckText}
            </span>
            <button
              type="button"
              onClick={() => setPage('services')}
              className="inline-flex items-center gap-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors shrink-0"
            >
              <span>{allServicesLabel(lang)}</span>
              <ArrowUpRight className="w-[14px] h-[14px]" strokeWidth={1.6} />
            </button>
          </div>
        </section>

        {/* Recent Activity Column (when history exists) */}
        {state.history.length > 0 && (
          <section
            data-snow-surface="true"
            className="lg:col-span-5 surface-card flex flex-col justify-between overflow-hidden"
          >
            <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Activity className="w-[15px] h-[15px] text-[var(--text-tertiary)]" strokeWidth={1.6} />
                <h2 className="text-[14px] font-medium text-[var(--text-primary)]">
                  {t(lang, 'home.recentEvents')}
                </h2>
              </div>

              <button
                type="button"
                onClick={() => setPage('history')}
                className="inline-flex items-center gap-1 text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
              >
                <span>{t(lang, 'nav.history')}</span>
                <ArrowUpRight className="w-[14px] h-[14px]" strokeWidth={1.6} />
              </button>
            </div>

            <div className="flex-1 divide-y divide-[var(--border-subtle)]">
              {state.history.slice(0, 5).map((entry, idx) => (
                <div
                  key={`${entry.ts}-${idx}`}
                  className="px-4 py-2.5 flex items-start gap-2.5 text-[12.5px]"
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0 mt-1.5"
                    style={{
                      backgroundColor: entry.ok ? 'var(--status-ok)' : 'var(--status-err)',
                    }}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-medium text-[var(--text-secondary)]">
                        {formatHistoryEvent(lang, entry.event)}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)] shrink-0">
                        {formatRelativeTime(lang, entry.ts)}
                      </span>
                    </div>
                    <div className="text-[12.5px] text-[var(--text-primary)] truncate mt-0.5">
                      {formatHistoryDetail(lang, entry.event, entry.detail)}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
