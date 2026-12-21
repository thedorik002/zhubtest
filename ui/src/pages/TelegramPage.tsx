import { Hint } from '../components/Hint';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Loader2,
  Monitor,
  Power,
  RefreshCw,
  Send,
  Sliders,
  Smartphone,
} from 'lucide-react';
import { openExternalUrl } from '../api';
import { formatRelativeTime, t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';

function telegramGuideCopy(lang: ResolvedLang) {
  switch (lang) {
    case 'ru':
      return {
        steps: [
          {
            title: 'Запустите прокси',
            desc: 'Нажмите кнопку включения выше. Прокси сразу поднимется на этом ПК.',
          },
          {
            title: 'Откройте ссылку',
            desc: 'Нажмите «Открыть в Telegram». Приложение само покажет окно добавления прокси.',
          },
          {
            title: 'Включите прокси',
            desc: 'Подтвердите добавление в Telegram. После этого сообщения и медиа начнут грузиться.',
          },
        ],
        accessTitle: 'Кто может подключаться',
        accessLan: 'ПК и телефон по Wi-Fi (0.0.0.0)',
        accessLocal: 'Только этот ПК (127.0.0.1)',
        howLanWorks: (ip: string | null) =>
          ip
            ? `На этом ПК используйте 127.0.0.1, на телефоне в той же сети — ${ip}. Не передавайте ссылку с секретом другим людям.`
            : 'Слушает одновременно этот ПК (127.0.0.1) и локальную сеть (0.0.0.0), чтобы можно было подключиться с телефона по Wi-Fi. Без секретного ключа никто посторонний не подключится.',
        howLocalWorks:
          'Принимает подключения только с этого компьютера (127.0.0.1). Телефон по Wi-Fi подключиться не сможет. Удобно для публичных сетей вроде кафе или отеля.',
        phoneCardTitle: 'Для телефона в том же Wi-Fi',
        phoneCardHint: 'Откройте ссылку из «Избранного» в Telegram на iPhone или Android. На iPhone разрешите доступ к локальной сети. Для ручной настройки MTProto нужны адрес, порт и секрет.',
        pcServerLabel: 'Сервер',
        pcLinkLabel: 'Ссылка для этого ПК (127.0.0.1)',
        phoneLinkLabel: 'Ссылка для телефона (Wi-Fi)',
        showSecret: 'Показать секрет',
        hideSecret: 'Скрыть секрет',
      };
    default:
      return {
        steps: [
          {
            title: 'Start the proxy',
            desc: 'Turn on the proxy above. It starts right away on this PC.',
          },
          {
            title: 'Open the link',
            desc: 'Click “Open in Telegram” and the app will prompt you to add the proxy.',
          },
          {
            title: 'Turn it on',
            desc: 'Confirm inside Telegram and your connection starts working immediately.',
          },
        ],
        accessTitle: 'Who can connect',
        accessLan: 'PC + phone on Wi-Fi (0.0.0.0)',
        accessLocal: 'This PC only (127.0.0.1)',
        howLanWorks: (ip: string | null) =>
          ip
            ? `Listens on both this PC (127.0.0.1) and your home Wi-Fi (${ip}), so your PC and phone work right away. Nobody can connect without your 32-char secret. Switch to 127.0.0.1 on public Wi-Fi.`
            : 'Listens on both this PC (127.0.0.1) and your local network (0.0.0.0) so your phone on the same Wi-Fi can connect.',
        howLocalWorks:
          'Accepts connections from this PC only (127.0.0.1). Best on untrusted or public Wi-Fi.',
        phoneCardTitle: 'For a phone on the same Wi-Fi',
        phoneCardHint: 'Open the link from Telegram Saved Messages on iPhone or Android. Allow Local Network access on iPhone. Manual MTProto setup requires the address, port and secret.',
        pcServerLabel: 'Server',
        pcLinkLabel: 'Link for this PC (127.0.0.1)',
        phoneLinkLabel: 'Phone link (Wi-Fi)',
        showSecret: 'Show secret',
        hideSecret: 'Hide secret',
      };
  }
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0
    ? `${Math.round(val)} ${units[idx]}`
    : `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}

async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch {
      return false;
    }
  }
}

function ToggleSwitch({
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
      aria-checked={checked}
      aria-label={ariaLabel}
      aria-disabled={disabled}
      disabled={disabled}
      onClick={() => {
        if (!disabled) onChange(!checked);
      }}
      className={`relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
        disabled ? 'opacity-50 cursor-not-allowed' : ''
      } ${
        checked
          ? 'border-[var(--accent)] bg-[var(--accent)]'
          : 'border-[var(--border-strong)] bg-[var(--bg-input)]'
      }`}
    >
      <span
        className={`inline-block h-[16px] w-[16px] rounded-full transition-transform duration-[140ms] ease-[var(--ease-out)] ${
          checked
            ? 'translate-x-[18px] bg-[var(--accent-fg)]'
            : 'translate-x-[2px] bg-[var(--text-secondary)]'
        }`}
      />
    </button>
  );
}

export function TelegramPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const tgProxyTestReport = useZhubStore((s) => s.tgProxyTestReport);
  const testingTgProxy = useZhubStore((s) => s.testingTgProxy);
  const toggleTgProxy = useZhubStore((s) => s.toggleTgProxy);
  const updateTgProxySettings = useZhubStore((s) => s.updateTgProxySettings);
  const regenerateTgProxySecret = useZhubStore((s) => s.regenerateTgProxySecret);
  const testTgProxy = useZhubStore((s) => s.testTgProxy);
  const showToast = useZhubStore((s) => s.showToast);

  const tg = state?.tg_proxy;

  const [toggling, setToggling] = useState(false);
  const [switchingBind, setSwitchingBind] = useState(false);
  const [saving, setSaving] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [showSecret, setShowSecret] = useState(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const guideCopy = useMemo(() => telegramGuideCopy(lang), [lang]);

  // Draft fields for advanced settings
  const [portDraft, setPortDraft] = useState<string>(String(tg?.settings.port ?? 1443));
  const [cfFallbackDraft, setCfFallbackDraft] = useState<boolean>(
    tg?.settings.fallback_cfproxy ?? true,
  );
  const [cfDomainsDraft, setCfDomainsDraft] = useState<string>(
    (tg?.settings.custom_cf_domains ?? []).join(', '),
  );

  useEffect(() => {
    if (!tg) return;
    setPortDraft(String(tg.settings.port));
    setCfFallbackDraft(tg.settings.fallback_cfproxy);
    setCfDomainsDraft(tg.settings.custom_cf_domains.join(', '));
  }, [
    tg?.settings.port,
    tg?.settings.fallback_cfproxy,
    tg?.settings.custom_cf_domains.join(','),
  ]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  if (!state || !tg) return null;

  const running = tg.running;
  const isLanMode = tg.host === '0.0.0.0' || tg.host === '::';
  const connectHost = isLanMode ? '127.0.0.1' : tg.host;
  const lanIp = tg.lan_ip ?? null;
  const lanProxyLink = tg.lan_tme_link || tg.lan_tg_link || null;
  const ddSecret = tg.secret.length === 34 && tg.secret.startsWith('dd') ? tg.secret : `dd${tg.secret}`;

  const parsedPort = Number(portDraft.trim());
  const portValid = Number.isInteger(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535;
  const normalizedDomains = cfDomainsDraft
    .split(/[\s,;]+/)
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);

  const isDirty =
    parsedPort !== tg.settings.port ||
    cfFallbackDraft !== tg.settings.fallback_cfproxy ||
    normalizedDomains.join(',') !== tg.settings.custom_cf_domains.join(',');

  const handleSwitchBindHost = async (nextHost: '0.0.0.0' | '127.0.0.1') => {
    if (switchingBind || tg.settings.host === nextHost) return;
    setSwitchingBind(true);
    try {
      await updateTgProxySettings({ host: nextHost });
    } finally {
      setSwitchingBind(false);
    }
  };

  const handleCopy = async (key: string, value: string) => {
    const ok = await copyToClipboard(value);
    if (!ok) return;
    setCopiedKey(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedKey(null), 1800);
    showToast(t(lang, 'tg.copied'), 'ok');
  };

  const handleToggle = async () => {
    if (toggling) return;
    setToggling(true);
    try {
      await toggleTgProxy(!running);
    } finally {
      setToggling(false);
    }
  };

  const handleRegenerate = async () => {
    if (regenerating) return;
    setRegenerating(true);
    try {
      await regenerateTgProxySecret();
    } finally {
      setRegenerating(false);
    }
  };

  const handleSaveAdvanced = async () => {
    if (saving || !portValid || !isDirty) return;
    setSaving(true);
    try {
      await updateTgProxySettings({
        port: parsedPort,
        fallback_cfproxy: cfFallbackDraft,
        custom_cf_domains: normalizedDomains,
      });
    } finally {
      setSaving(false);
    }
  };

  const proxyLink = tg.tme_link || tg.tg_link;
  const maskedSecret = `dd${'•'.repeat(Math.max(8, ddSecret.length - 2))}`;
  const displayedSecret = showSecret ? ddSecret : maskedSecret;
  const maskLinkSecret = (link: string) =>
    showSecret
      ? link
      : link.includes(ddSecret)
        ? link.replace(ddSecret, maskedSecret)
        : tg.secret && link.includes(tg.secret)
          ? link.replace(tg.secret, '•'.repeat(tg.secret.length))
          : link;
  const displayedProxyLink = maskLinkSecret(proxyLink);
  const displayedLanLink = lanProxyLink ? maskLinkSecret(lanProxyLink) : null;

  const report = tgProxyTestReport;

  return (
    <div className="space-y-4">
      {/* Page Header */}
      <header className="space-y-1">
        <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight">
          {t(lang, 'tg.title')}
        </h1>
        <p className="text-[13px] text-[var(--text-secondary)]">
          {t(lang, 'tg.subtitle')}
        </p>
      </header>

      {/* Main Control & Telemetry Surface */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        {/* Status Header */}
        <div className="px-5 py-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <Send
              className={`w-4 h-4 shrink-0 ${
                running ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
              }`}
              strokeWidth={1.6}
              aria-hidden="true"
            />
            <span
              className="w-2 h-2 rounded-full shrink-0"
              style={{
                backgroundColor: running ? 'var(--status-ok)' : 'var(--text-muted)',
              }}
              aria-hidden="true"
            />
            <span className="text-[14.5px] font-medium text-[var(--text-primary)] truncate">
              {running ? t(lang, 'tg.statusRunning') : t(lang, 'tg.statusStopped')}
            </span>
          </div>

          <span className="tag-mono shrink-0">
            MTProto WS · {tg.host}:{tg.port}
          </span>
        </div>

        {/* Error strip when last_error exists */}
        {tg.last_error && (
          <div className="border-t border-[var(--border-subtle)] bg-[var(--status-err-soft)] px-5 py-2.5 flex items-start gap-2 text-[12.5px] text-[var(--status-err)]">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.6} aria-hidden="true" />
            <span className="font-mono break-words">{tg.last_error}</span>
          </div>
        )}

        {/* Primary Action Bar */}
        <div className="border-t border-[var(--border-subtle)] px-5 py-3.5 flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={toggling}
            onClick={() => void handleToggle()}
            className={running ? 'btn-secondary' : 'btn-primary'}
          >
            {toggling ? (
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
            ) : (
              <Power
                className={`w-4 h-4 ${running ? 'text-[var(--status-err)]' : ''}`}
                strokeWidth={1.6}
                aria-hidden="true"
              />
            )}
            <span>{running ? t(lang, 'tg.disable') : t(lang, 'tg.enable')}</span>
          </button>

          <button
            type="button"
            onClick={() => void openExternalUrl(tg.tg_link)}
            className={running ? 'btn-primary' : 'btn-secondary'}
          >
            <ExternalLink className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
            <span>{t(lang, 'tg.openInTelegram')}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleCopy('main-link', tg.tg_link)}
            className="btn-secondary"
          >
            {copiedKey === 'main-link' ? (
              <Check className="w-4 h-4 text-[var(--status-ok)]" strokeWidth={1.6} aria-hidden="true" />
            ) : (
              <Copy className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} aria-hidden="true" />
            )}
            <span>{copiedKey === 'main-link' ? t(lang, 'tg.copied') : t(lang, 'tg.copyLink')}</span>
          </button>

          <button
            type="button"
            disabled={testingTgProxy}
            onClick={() => void testTgProxy()}
            className="btn-secondary"
          >
            {testingTgProxy ? (
              <Loader2
                className="w-4 h-4 animate-spin text-[var(--accent)]"
                strokeWidth={1.6}
                aria-hidden="true"
              />
            ) : (
              <Activity className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} aria-hidden="true" />
            )}
            <span>{testingTgProxy ? t(lang, 'tg.testing') : t(lang, 'tg.testConnection')}</span>
          </button>
        </div>

        {/* Top Access Mode Selector (PC + Wi-Fi Phone vs PC only) */}
        <div className="border-t border-[var(--border-subtle)] px-5 py-3.5 bg-[var(--bg-canvas)]/35 space-y-2.5">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="flex items-center gap-2 min-w-0">
              {isLanMode ? (
                <Smartphone className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Monitor className="w-4 h-4 text-[var(--text-tertiary)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span className="text-[13px] font-medium text-[var(--text-primary)]">
                {guideCopy.accessTitle}
              </span>
              <Hint text={isLanMode ? guideCopy.howLanWorks(lanIp) : guideCopy.howLocalWorks}/>
              {switchingBind && (
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--accent)] shrink-0" strokeWidth={1.6} />
              )}
            </div>

            <div
              role="radiogroup"
              aria-label={guideCopy.accessTitle}
              className="inline-flex flex-wrap p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 shrink-0 max-w-full"
            >
              {(
                [
                  { id: '0.0.0.0' as const, label: guideCopy.accessLan },
                  { id: '127.0.0.1' as const, label: guideCopy.accessLocal },
                ] as const
              ).map((opt) => {
                const selected = (opt.id === '0.0.0.0') === isLanMode;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    disabled={switchingBind}
                    onClick={() => void handleSwitchBindHost(opt.id)}
                    className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
                      selected
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          {isLanMode && <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
            {lang === 'ru' ? 'В публичной сети выберите «Только этот ПК».' : 'Use “This PC only” on public networks.'}
          </p>}
        </div>

        {/* Compact 4-Metric Telemetry Row */}
        <div className="border-t border-[var(--border-subtle)] grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[var(--border-subtle)]">
          <div className="px-5 py-3">
            <div className="text-[12px] text-[var(--text-tertiary)]">
              {t(lang, 'tg.statsActive')}
            </div>
            <div className="mt-1 font-mono text-[15px] font-medium tabular-nums text-[var(--text-primary)]">
              {tg.active_connections}
            </div>
          </div>

          <div className="px-5 py-3">
            <div className="text-[12px] text-[var(--text-tertiary)]">
              {t(lang, 'tg.statsTotal')}
            </div>
            <div className="mt-1 font-mono text-[15px] font-medium tabular-nums text-[var(--text-primary)]">
              {tg.total_connections}
            </div>
          </div>

          <div className="px-5 py-3">
            <div className="text-[12px] text-[var(--text-tertiary)]">
              {t(lang, 'tg.statsTraffic')}
            </div>
            <div className="mt-1 font-mono text-[13.5px] font-medium tabular-nums text-[var(--text-primary)]">
              ↑ {formatBytes(tg.bytes_up)} · ↓ {formatBytes(tg.bytes_down)}
            </div>
          </div>

          <div className="px-5 py-3">
            <div className="text-[12px] text-[var(--text-tertiary)]">
              {t(lang, 'tg.statsRoutes')}
            </div>
            <div className="mt-1 font-mono text-[13px] font-medium tabular-nums text-[var(--text-primary)] truncate">
              WS {tg.ws_connections} / CF {tg.cf_connections} / TCP {tg.tcp_connections}
            </div>
          </div>
        </div>

        {/* Live Test Results Strip */}
        {report && (
          <div className="border-t border-[var(--border-subtle)] px-5 py-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-medium text-[var(--text-secondary)]">
                {t(lang, 'tg.testTitle')}
              </span>
              {report.tested_at > 0 && (
                <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)]">
                  {formatRelativeTime(lang, report.tested_at)}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {/* DC2 WS */}
              <span
                title={report.dc2_detail || undefined}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums"
              >
                <span
                  className="w-1.5 h-1.5 rounded-full shrink-0"
                  style={{
                    backgroundColor: report.dc2_ws_ok ? 'var(--status-ok)' : 'var(--status-err)',
                  }}
                  aria-hidden="true"
                />
                <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testDc2')}</span>
                <span className="text-[var(--text-primary)]">
                  {report.dc2_ws_ok
                    ? report.dc2_ms !== null
                      ? `${report.dc2_ms} ${t(lang, 'common.ms')}`
                      : t(lang, 'tg.testOk')
                    : t(lang, 'tg.testFail')}
                </span>
              </span>

              {/* DC4 WS */}
              <span
                title={report.dc4_detail || undefined}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums"
              >
                <span
                  className="w-1.5 h-1.5 rounded-full shrink-0"
                  style={{
                    backgroundColor: report.dc4_ws_ok ? 'var(--status-ok)' : 'var(--status-err)',
                  }}
                  aria-hidden="true"
                />
                <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testDc4')}</span>
                <span className="text-[var(--text-primary)]">
                  {report.dc4_ws_ok
                    ? report.dc4_ms !== null
                      ? `${report.dc4_ms} ${t(lang, 'common.ms')}`
                      : t(lang, 'tg.testOk')
                    : t(lang, 'tg.testFail')}
                </span>
              </span>

              {/* CF Fallback */}
              <span
                title={report.cf_domain ?? undefined}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums"
              >
                <span
                  className="w-1.5 h-1.5 rounded-full shrink-0"
                  style={{
                    backgroundColor: report.cf_ok ? 'var(--status-ok)' : 'var(--status-warn)',
                  }}
                  aria-hidden="true"
                />
                <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testCf')}</span>
                <span className="text-[var(--text-primary)]">
                  {report.cf_ok
                    ? report.cf_ms !== null
                      ? `${report.cf_ms} ${t(lang, 'common.ms')}`
                      : t(lang, 'tg.testOk')
                    : t(lang, 'tg.testFail')}
                </span>
              </span>

              {/* Local Listener */}
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums">
                <span
                  className="w-1.5 h-1.5 rounded-full shrink-0"
                  style={{
                    backgroundColor: report.local_listening
                      ? 'var(--status-ok)'
                      : 'var(--status-err)',
                  }}
                  aria-hidden="true"
                />
                <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testLocal')}</span>
                <span className="text-[var(--text-primary)]">
                  {report.local_listening ? t(lang, 'tg.testOk') : t(lang, 'tg.testFail')}
                </span>
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Quick 3-Step Setup & Manual Copy Card */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-4 space-y-3">
          <h2 className="text-[14.5px] font-medium text-[var(--text-primary)]">
            {t(lang, 'tg.guideTitle')}
          </h2>

          <ol className="grid grid-cols-1 md:grid-cols-3 gap-3 items-stretch">
            {guideCopy.steps.map((step, index) => (
              <li
                key={index}
                className="rounded-[10px] border border-[var(--border-subtle)] bg-[var(--bg-input)]/55 p-3.5 flex flex-col gap-1.5"
              >
                <div className="flex items-center gap-2">
                  <span className="w-5 h-5 rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-card)] dark:bg-[var(--bg-elevated)] font-mono text-[11px] font-medium tabular-nums text-[var(--text-primary)] flex items-center justify-center shrink-0">
                    {index + 1}
                  </span>
                  <span className="text-[13px] font-medium text-[var(--text-primary)] leading-snug">
                    {step.title}
                  </span>
                </div>
                <p className="text-[12.5px] text-[var(--text-secondary)] leading-relaxed">
                  {step.desc}
                </p>
              </li>
            ))}
          </ol>
        </div>

        {/* Asymmetric Click-to-Copy Manual Fields */}
        <div className="border-t border-[var(--border-subtle)] px-5 py-4 space-y-2.5">
          <div className="text-[13px] font-medium text-[var(--text-primary)]">
            {t(lang, 'tg.manualTitle')}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
            {/* Server (col-span-3) */}
            <button
              type="button"
              onClick={() => void handleCopy('server', connectHost)}
              aria-label={`${guideCopy.pcServerLabel}: ${connectHost}`}
              title={connectHost}
              className="md:col-span-3 group text-left px-3 py-2.5 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] transition-[background-color,border-color] duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] flex flex-col justify-between gap-1 min-w-0"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11.5px] text-[var(--text-tertiary)] leading-normal">
                  {guideCopy.pcServerLabel}
                </span>
                {copiedKey === 'server' ? (
                  <Check
                    className="w-3.5 h-3.5 text-[var(--status-ok)] shrink-0"
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="w-3.5 h-3.5 text-[var(--text-muted)] group-hover:text-[var(--text-secondary)] transition-colors duration-[140ms] shrink-0"
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                )}
              </div>
              <div className="font-mono text-[12.5px] tabular-nums text-[var(--text-primary)] whitespace-nowrap">
                {connectHost}
              </div>
            </button>

            {/* Port (col-span-2) */}
            <button
              type="button"
              onClick={() => void handleCopy('port', String(tg.port))}
              aria-label={`${t(lang, 'tg.fieldPort')}: ${tg.port}`}
              title={String(tg.port)}
              className="md:col-span-2 group text-left px-3 py-2.5 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] transition-[background-color,border-color] duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] flex flex-col justify-between gap-1 min-w-0"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11.5px] text-[var(--text-tertiary)] leading-normal">
                  {t(lang, 'tg.fieldPort')}
                </span>
                {copiedKey === 'port' ? (
                  <Check
                    className="w-3.5 h-3.5 text-[var(--status-ok)] shrink-0"
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="w-3.5 h-3.5 text-[var(--text-muted)] group-hover:text-[var(--text-secondary)] transition-colors duration-[140ms] shrink-0"
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                )}
              </div>
              <div className="font-mono text-[12.5px] tabular-nums text-[var(--text-primary)] whitespace-nowrap">
                {tg.port}
              </div>
            </button>

            {/* Secret (col-span-7) — full 34-char secret with click-to-copy + eye toggle */}
            <div className="md:col-span-7 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] transition-[background-color,border-color] duration-[140ms] ease-[var(--ease-out)] flex items-stretch overflow-hidden min-w-0">
              <button
                type="button"
                onClick={() => void handleCopy('secret', ddSecret)}
                aria-label={
                  showSecret
                    ? `${t(lang, 'tg.fieldSecret')}: ${ddSecret}`
                    : `${t(lang, 'tg.fieldSecret')}: ${t(lang, 'common.copy')}`
                }
                title={showSecret ? ddSecret : t(lang, 'common.copy')}
                className="group flex-1 min-w-0 text-left px-3 py-2.5 hover:bg-[var(--bg-hover)] transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[inset_0_0_0_2px_var(--accent)] flex flex-col justify-between gap-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11.5px] text-[var(--text-tertiary)] leading-normal">
                    {t(lang, 'tg.fieldSecret')}
                  </span>
                  {copiedKey === 'secret' ? (
                    <Check
                      className="w-3.5 h-3.5 text-[var(--status-ok)] shrink-0"
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                  ) : (
                    <Copy
                      className="w-3.5 h-3.5 text-[var(--text-muted)] group-hover:text-[var(--text-secondary)] transition-colors duration-[140ms] shrink-0"
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                  )}
                </div>
                <div className="font-mono text-[12.5px] tabular-nums text-[var(--text-primary)] break-all leading-relaxed">
                  {displayedSecret}
                </div>
              </button>

              <button
                type="button"
                onClick={() => setShowSecret((prev) => !prev)}
                aria-pressed={!showSecret}
                aria-label={showSecret ? guideCopy.hideSecret : guideCopy.showSecret}
                title={showSecret ? guideCopy.hideSecret : guideCopy.showSecret}
                className="w-10 shrink-0 border-l border-[var(--border-subtle)] flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[inset_0_0_0_2px_var(--accent)]"
              >
                {showSecret ? (
                  <EyeOff className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
                ) : (
                  <Eye className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
                )}
              </button>
            </div>

            {/* Proxy Link (col-span-12) — full-width horizontal strip without truncation */}
            <div className="md:col-span-12 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] transition-[background-color,border-color] duration-[140ms] ease-[var(--ease-out)] px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 min-w-0">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="text-[11.5px] text-[var(--text-tertiary)]">
                  {guideCopy.pcLinkLabel}
                </div>
                <div className="font-mono text-[12.5px] tabular-nums text-[var(--text-primary)] break-all leading-snug select-all">
                  {displayedProxyLink}
                </div>
              </div>

              <button
                type="button"
                onClick={() => void handleCopy('link', proxyLink)}
                className="btn-secondary !min-h-[32px] !px-3 !text-[12px] shrink-0"
              >
                {copiedKey === 'link' ? (
                  <Check
                    className="w-3.5 h-3.5 text-[var(--status-ok)]"
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="w-3.5 h-3.5 text-[var(--text-secondary)]"
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                )}
                <span>{copiedKey === 'link' ? t(lang, 'tg.copied') : t(lang, 'common.copy')}</span>
              </button>
            </div>

            {/* Ready Wi-Fi Phone Link when 0.0.0.0 mode is active */}
            {isLanMode && lanIp && lanProxyLink && displayedLanLink && (
              <div className="md:col-span-12 rounded-[var(--control-radius)] border border-[var(--accent)]/30 bg-[var(--accent-soft)]/14 px-3.5 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 min-w-0">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-[12px]">
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--text-primary)]">
                      <Smartphone className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" strokeWidth={1.6} />
                      <span>{guideCopy.phoneCardTitle}</span>
                    </span>
                    <span className="tag-mono !text-[11px]">
                      {lanIp}:{tg.port}
                    </span>
                  </div>
                  <div className="font-mono text-[12.5px] tabular-nums text-[var(--text-primary)] break-all leading-snug select-all">
                    {displayedLanLink}
                  </div>
                  <p className="text-[11.5px] text-[var(--text-tertiary)]">
                    {guideCopy.phoneCardHint}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => void handleCopy('lan-link', lanProxyLink)}
                  className="btn-secondary !min-h-[32px] !px-3 !text-[12px] shrink-0"
                >
                  {copiedKey === 'lan-link' ? (
                    <Check
                      className="w-3.5 h-3.5 text-[var(--status-ok)]"
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                  ) : (
                    <Copy
                      className="w-3.5 h-3.5 text-[var(--text-secondary)]"
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                  )}
                  <span>{copiedKey === 'lan-link' ? t(lang, 'tg.copied') : t(lang, 'common.copy')}</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Collapsible Advanced Settings Card */}
      <section className="surface-card overflow-hidden">
        <button
          type="button"
          onClick={() => setAdvancedOpen((prev) => !prev)}
          aria-expanded={advancedOpen}
          className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[var(--bg-hover)] transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <Sliders
              className="w-4 h-4 text-[var(--text-tertiary)] shrink-0 mt-0.5"
              strokeWidth={1.6}
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="text-[14px] font-medium text-[var(--text-primary)]">
                {t(lang, 'tg.advancedTitle')}
              </div>
              <div className="text-[12.5px] text-[var(--text-secondary)] mt-0.5">
                {t(lang, 'tg.advancedDesc')}
              </div>
            </div>
          </div>
          {advancedOpen ? (
            <ChevronUp className="w-4 h-4 text-[var(--text-tertiary)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
          ) : (
            <ChevronDown className="w-4 h-4 text-[var(--text-tertiary)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
          )}
        </button>

        {advancedOpen && (
          <div className="border-t border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]">
            {/* Port */}
            <div className="px-5 py-4 max-w-[260px] space-y-1.5">
              <label
                htmlFor="tg-proxy-port"
                className="block text-[13px] font-medium text-[var(--text-primary)]"
              >
                {t(lang, 'tg.port')}
              </label>
              <input
                id="tg-proxy-port"
                type="number"
                min={1024}
                max={65535}
                spellCheck={false}
                value={portDraft}
                onChange={(e) => setPortDraft(e.target.value)}
                className={`input-field font-mono tabular-nums ${
                  !portValid ? '!border-[var(--status-err)]' : ''
                }`}
              />
            </div>

            {/* Secret Display & Regenerate */}
            <div className="px-5 py-4 flex flex-wrap items-end justify-between gap-3">
              <div className="flex-1 min-w-[220px] space-y-1.5">
                <label
                  htmlFor="tg-proxy-secret"
                  className="block text-[13px] font-medium text-[var(--text-primary)]"
                >
                  {t(lang, 'tg.secret')}
                </label>
                <input
                  id="tg-proxy-secret"
                  type="text"
                  readOnly
                  spellCheck={false}
                  value={ddSecret}
                  onFocus={(e) => e.currentTarget.select()}
                  className="input-field font-mono text-[12.5px] text-[var(--text-secondary)]"
                />
              </div>

              <button
                type="button"
                disabled={regenerating}
                onClick={() => void handleRegenerate()}
                className="btn-secondary shrink-0"
              >
                <RefreshCw
                  className={`w-4 h-4 ${regenerating ? 'animate-spin text-[var(--accent)]' : 'text-[var(--text-secondary)]'}`}
                  strokeWidth={1.6}
                  aria-hidden="true"
                />
                <span>{t(lang, 'tg.regenerateSecret')}</span>
              </button>
            </div>

            {/* Cloudflare Fallback Toggle */}
            <div className="px-5 py-4 flex items-center justify-between gap-4">
              <div className="min-w-0 space-y-0.5">
                <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
                  {t(lang, 'tg.cfFallback')}
                </div>
                <p className="text-[12.5px] text-[var(--text-secondary)]">
                  {t(lang, 'tg.cfFallbackDesc')}
                </p>
              </div>

              <ToggleSwitch
                checked={cfFallbackDraft}
                onChange={setCfFallbackDraft}
                ariaLabel={t(lang, 'tg.cfFallback')}
              />
            </div>

            {/* Custom CF Domains */}
            <div className="px-5 py-4 space-y-1.5">
              <label
                htmlFor="tg-cf-domains"
                className="block text-[13px] font-medium text-[var(--text-primary)]"
              >
                {t(lang, 'tg.customCfDomains')}
              </label>
              <input
                id="tg-cf-domains"
                type="text"
                spellCheck={false}
                value={cfDomainsDraft}
                onChange={(e) => setCfDomainsDraft(e.target.value)}
                placeholder={t(lang, 'tg.customCfDomainsPlaceholder')}
                className="input-field font-mono text-[13px]"
              />
            </div>

            {/* Save Row */}
            <div className="px-5 py-3.5 flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={!isDirty || !portValid || saving}
                onClick={() => void handleSaveAdvanced()}
                className="btn-primary"
              >
                {saving && (
                  <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
                )}
                <span>{t(lang, 'tg.saveSettings')}</span>
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
