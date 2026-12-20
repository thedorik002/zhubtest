import { useState } from 'react';
import { AlertTriangle, ArrowUpRight, Check, Copy, Download, Loader2, RefreshCw } from 'lucide-react';
import { openExternalUrl } from '../api';
import { t } from '../i18n';
import { useZhubStore } from '../store';

interface DownloadProgressBarProps {
  label: string;
  detail?: string;
  percent: number;
  standalone?: boolean;
}

function DownloadProgressBar({
  label,
  detail,
  percent,
  standalone = false,
}: DownloadProgressBarProps) {
  return (
    <div className={standalone ? '' : 'mt-3 pt-3 border-t border-[var(--border-subtle)]'}>
      <div className="flex items-center justify-between gap-3 text-[12.5px] mb-1.5">
        <span className="flex items-center gap-2 text-[var(--text-secondary)] min-w-0">
          {standalone && (
            <Loader2
              className="w-3.5 h-3.5 animate-spin text-[var(--accent)] shrink-0"
              strokeWidth={1.6}
              aria-hidden="true"
            />
          )}
          <span className="truncate">
            {label}
            {detail ? ` · ${detail}` : ''}
          </span>
        </span>
        <span className="font-mono text-[12px] tabular-nums text-[var(--text-primary)] shrink-0">
          {percent}%
        </span>
      </div>
      <div
        role="progressbar"
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-1.5 w-full rounded-[var(--tag-radius)] bg-[var(--bg-input)] border border-[var(--border-subtle)] overflow-hidden"
      >
        <div
          className="h-full rounded-[var(--tag-radius)] bg-[var(--accent)] transition-[width] duration-200 ease-[var(--ease-out)]"
          style={{ width: `${percent}%` }}
        />
      </div>
    </div>
  );
}

const DAEMON_ENABLE_CMD = 'sudo systemctl enable --now zhub-daemon.socket';

export function ZapretBanner() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const downloadProgress = useZhubStore((s) => s.downloadProgress);
  const installSingbox = useZhubStore((s) => s.installSingbox);
  const installingSingbox = useZhubStore((s) => s.installingSingbox);
  const installOfficialZapret = useZhubStore((s) => s.installOfficialZapret);
  const reconnectDaemon = useZhubStore((s) => s.reconnectDaemon);
  const [installing, setInstalling] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  if (!state) return null;

  const isLinux = state.platform === 'linux';
  const daemonMissing =
    isLinux && !state.capabilities.is_admin && !state.capabilities.daemon_connected;
  const isV2 = state.zapret_engine === 'zapret2';
  const singboxMissing = !state.capabilities.singbox_found;
  const singboxBusy = installingSingbox || state.busy === 'install_singbox';
  const missing = !state.zapret_install.installed;
  const zapretUpdate =
    !missing &&
    (isV2 ? state.updates.zapret2_update_available : state.updates.zapret_update_available);
  const zhubUpdate = state.updates.zhub_update_available;

  if (!daemonMissing && !singboxMissing && !missing && !zapretUpdate && !zhubUpdate && !downloadProgress) {
    return null;
  }

  const handleInstall = async () => {
    setInstalling(true);
    try {
      await installOfficialZapret();
    } finally {
      setInstalling(false);
    }
  };

  const handleReconnect = async () => {
    setReconnecting(true);
    try {
      await reconnectDaemon();
    } finally {
      setReconnecting(false);
    }
  };

  const handleCopyCmd = () => {
    void navigator.clipboard?.writeText(DAEMON_ENABLE_CMD);
    setCopiedCmd(true);
    window.setTimeout(() => setCopiedCmd(false), 1800);
  };

  const progressStageKey = downloadProgress
    ? `banner.downloadStage.${downloadProgress.stage}`
    : '';
  const progressLabel = downloadProgress
    ? t(lang, progressStageKey) !== progressStageKey
      ? t(lang, progressStageKey)
      : downloadProgress.message
    : '';
  const progressDetail =
    downloadProgress?.message && downloadProgress.message !== progressLabel
      ? downloadProgress.message
      : undefined;
  const percent = downloadProgress
    ? Math.max(0, Math.min(100, Math.round(downloadProgress.percent)))
    : 0;

  return (
    <div className="space-y-2.5 mb-5">
      {/* (0) Linux daemon not connected */}
      {daemonMissing && (
        <div
          data-snow-surface="true"
          className="rounded-[var(--card-radius)] border px-4 py-3.5"
          style={{
            borderColor: 'rgba(229, 169, 60, 0.3)',
            backgroundColor: 'var(--status-warn-soft)',
          }}
        >
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3.5">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle
                className="w-4 h-4 shrink-0 mt-0.5"
                style={{ color: 'var(--status-warn)' }}
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0 space-y-1.5">
                <div className="text-[13.5px] font-semibold text-[var(--text-primary)] leading-snug">
                  {t(lang, 'banner.daemonTitle')}
                </div>
                <p className="text-[13px] text-[var(--text-secondary)] leading-relaxed">
                  {t(lang, 'banner.daemonDesc')}
                </p>
                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <code className="tag-mono select-all">{DAEMON_ENABLE_CMD}</code>
                  <button
                    type="button"
                    onClick={handleCopyCmd}
                    className="btn-ghost !min-h-[26px] !px-2 !text-[11.5px]"
                    title={t(lang, copiedCmd ? 'common.copied' : 'common.copy')}
                  >
                    {copiedCmd ? (
                      <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.8} />
                    ) : (
                      <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                    )}
                    <span>{t(lang, copiedCmd ? 'common.copied' : 'common.copy')}</span>
                  </button>
                </div>
                <p className="text-[11.5px] text-[var(--text-tertiary)]">
                  {t(lang, 'banner.daemonCmdHint')}
                </p>
              </div>
            </div>

            <button
              type="button"
              disabled={reconnecting}
              onClick={handleReconnect}
              className="btn-secondary shrink-0 self-start focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              {reconnecting ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <RefreshCw className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{t(lang, 'banner.daemonAction')}</span>
            </button>
          </div>
        </div>
      )}

      {singboxMissing && (
        <div
          id="singbox-install"
          role="status"
          data-snow-surface="true"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3.5 rounded-[var(--card-radius)] border border-[var(--status-warn)]/30 bg-[var(--status-warn-soft)] px-4 py-3.5"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[var(--status-warn)]" strokeWidth={1.6} aria-hidden="true" />
            <div className="min-w-0">
              <div className="text-[13.5px] font-semibold text-[var(--text-primary)] leading-snug">
                {t(lang, 'banner.singboxMissing')}
              </div>
              <p className="text-[13px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                {t(lang, 'banner.singboxDescription')}
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={singboxBusy || installing || Boolean(state.busy) || Boolean(state.tunnel_started_at)}
            onClick={() => void installSingbox()}
            className="btn-secondary shrink-0 self-start sm:self-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
          >
            {singboxBusy ? (
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
            ) : (
              <Download className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
            )}
            {t(lang, singboxBusy ? 'banner.singboxInstalling' : 'banner.singboxInstall')}
          </button>
        </div>
      )}

      {/* (a) Missing Zapret components */}
      {missing && (
        <div
          data-snow-surface="true"
          className="rounded-[var(--card-radius)] border px-4 py-3.5"
          style={{
            borderColor: 'rgba(229, 169, 60, 0.3)',
            backgroundColor: 'var(--status-warn-soft)',
          }}
        >
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3.5">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle
                className="w-4 h-4 shrink-0 mt-0.5"
                style={{ color: 'var(--status-warn)' }}
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0">
                <div className="text-[13.5px] font-semibold text-[var(--text-primary)] leading-snug">
                  {t(lang, isV2 ? 'banner.zapret2MissingTitle' : 'banner.zapret1MissingTitle')}
                </div>
                <p className="text-[13px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                  {t(lang, isV2 ? 'banner.zapret2MissingDesc' : 'banner.zapret1MissingDesc')}
                  {isLinux ? ` (${isV2 ? 'nfqws2' : 'nfqws'})` : ''}
                </p>
                {state.zapret_install.missing_files.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-2">
                    {state.zapret_install.missing_files.map((file) => (
                      <span key={file} className="tag-mono">
                        {file}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <button
              type="button"
              disabled={installing || singboxBusy || Boolean(downloadProgress)}
              onClick={handleInstall}
              className="btn-primary shrink-0 self-start focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              {installing || (downloadProgress && !singboxBusy) ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Download className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{t(lang, isV2 ? 'banner.installV2Now' : 'banner.installV1Now')}</span>
            </button>
          </div>

          {downloadProgress && !singboxBusy && (
            <DownloadProgressBar
              label={progressLabel}
              detail={progressDetail}
              percent={percent}
            />
          )}
        </div>
      )}

      {/* (b) Zapret update available */}
      {zapretUpdate && (
        <div
          data-snow-surface="true"
          className="surface-card px-4 py-3"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start sm:items-center gap-2.5 min-w-0">
              <Download
                className="w-4 h-4 shrink-0 mt-0.5 sm:mt-0 text-[var(--accent)]"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0 flex flex-col sm:flex-row sm:items-baseline sm:gap-2">
                <span className="text-[13.5px] font-semibold text-[var(--text-primary)] shrink-0">
                  {t(lang, isV2 ? 'banner.zapret2UpdateTitle' : 'banner.zapret1UpdateTitle')}
                </span>
                <span className="text-[13px] text-[var(--text-secondary)] tabular-nums truncate">
                  {t(lang, 'banner.zapretUpdateDesc', {
                    installed: isV2
                      ? state.updates.zapret2_installed ??
                        state.zapret_install.v2_version ??
                        state.zapret_install.installed_version ??
                        '—'
                      : state.updates.zapret_installed ??
                        state.zapret_install.v1_version ??
                        state.zapret_install.installed_version ??
                        '—',
                    latest: isV2
                      ? state.updates.zapret2_latest ?? '—'
                      : state.updates.zapret_latest ?? '—',
                  })}
                </span>
              </div>
            </div>

            <button
              type="button"
              disabled={installing || singboxBusy || Boolean(downloadProgress)}
              onClick={handleInstall}
              className="btn-secondary shrink-0 self-start sm:self-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              {installing || (downloadProgress && !singboxBusy) ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Download className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{t(lang, isV2 ? 'banner.updateV2Now' : 'banner.updateV1Now')}</span>
            </button>
          </div>

          {downloadProgress && !singboxBusy && !missing && (
            <DownloadProgressBar
              label={progressLabel}
              detail={progressDetail}
              percent={percent}
            />
          )}
        </div>
      )}

      {/* (c) Standalone download progress when neither missing nor update banner is active */}
      {downloadProgress && (singboxBusy || (!missing && !zapretUpdate)) && (
        <div data-snow-surface="true" className="surface-card px-4 py-3">
          <DownloadProgressBar
            label={progressLabel}
            detail={progressDetail}
            percent={percent}
            standalone
          />
        </div>
      )}

      {/* (d) zhub update available */}
      {zhubUpdate && (
        <div
          data-snow-surface="true"
          className="surface-card px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <ArrowUpRight
              className="w-4 h-4 shrink-0 text-[var(--accent)]"
              strokeWidth={1.6}
              aria-hidden="true"
            />
            <div className="text-[13px] text-[var(--text-secondary)] truncate tabular-nums">
              <span className="font-semibold text-[var(--text-primary)]">
                {t(lang, 'banner.zhubUpdateTitle', {
                  latest: state.updates.zhub_latest ?? '',
                })}
              </span>{' '}
              —{' '}
              {t(lang, 'banner.zhubUpdateDesc', {
                current: state.updates.zhub_current,
              })}
            </div>
          </div>

          <button
            type="button"
            onClick={() => openExternalUrl(state.updates.zhub_release_url)}
            className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px] shrink-0 self-start sm:self-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
          >
            <span>{t(lang, 'settings.openRelease')}</span>
            <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}
