import { useEffect, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { Download, ExternalLink, Loader2, RefreshCw, Shield } from 'lucide-react';
import { openExternalUrl } from '../api';
import { useZhubStore } from '../store';
import { Hint } from './Hint';

type Version = { found: boolean; current?: string; latest?: string; update: boolean };
type Versions = Record<string, Version>;

export function VpnComponents() {
  const state = useZhubStore((s) => s.state);
  const ru = useZhubStore((s) => s.lang) === 'ru';
  const toast = useZhubStore((s) => s.showToast);
  const installingSingbox = useZhubStore((s) => s.installingSingbox);
  const installSingbox = useZhubStore((s) => s.installSingbox);
  const [versions, setVersions] = useState<Versions>({});
  const progress = useZhubStore((s) => s.downloadProgress);
  const [busy, setBusy] = useState('');
  const [checked, setChecked] = useState(false);
  const generation = useRef(0);
  const linux = state?.platform === 'linux';
  const items = [
    {
      id: 'singbox',
      name: 'sing-box',
      repo: 'SagerNet/sing-box',
      present: state?.capabilities.singbox_found,
      note: ru
        ? 'Для подписок, WireGuard и маршрутизации приложений. Загрузка с GitHub с проверкой SHA-256.'
        : 'Subscriptions, WireGuard and app routing. Verified GitHub download.',
    },
    {
      id: 'amneziawg',
      name: 'AmneziaWG',
      repo: linux ? 'amnezia-vpn/amneziawg-tools' : 'amnezia-vpn/amneziawg-windows-client',
      present: state?.capabilities.amneziawg_found,
      note: linux
        ? ru
          ? 'Для профилей AmneziaWG. Установка в терминале через paru или yay из AUR.'
          : 'AmneziaWG profiles. Install from AUR with paru or yay.'
        : ru
          ? 'Для профилей AmneziaWG. Откроется установщик из GitHub после проверки SHA-256.'
          : 'AmneziaWG profiles. Opens the verified GitHub installer.',
    },
    {
      id: 'openvpn',
      name: 'OpenVPN',
      repo: 'OpenVPN/openvpn',
      present: state?.capabilities.openvpn_found,
      note: linux
        ? ru
          ? 'Для файлов .ovpn. Установка через pacman в терминале.'
          : '.ovpn files. Install with pacman in a terminal.'
        : ru
          ? 'Для файлов .ovpn. Установка официального клиента через WinGet. Версия пакета может отличаться от релиза GitHub.'
          : '.ovpn files. Install with WinGet. Package version may differ from GitHub.',
    },
  ];
  async function check(online: boolean) {
    const current = ++generation.current;
    try {
      const result = isTauri() ? await invoke<Versions>('vpn_component_versions', { online }) : {};
      if (current === generation.current) {
        setVersions(result);
        setChecked(online);
      }
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  useEffect(() => {
    void check(false);
    return () => {
      generation.current++;
    };
  }, []);
  async function act(id: string) {
    if (busy) return;
    setBusy(id);
    try {
      if (id === 'check') {
        await check(true);
        return;
      }
      if (id === 'singbox') await installSingbox();
      else if (isTauri()) {
        await invoke('install_vpn_component', { id });
        if (linux)
          toast(
            ru
              ? 'Завершите установку в терминале и проверьте версии.'
              : 'Finish in the terminal, then check versions.',
            'info',
          );
      }
      await check(true);
    } catch (e) {
      toast(String(e), 'error');
    } finally {
      setBusy('');
    }
  }
  return (
    <section data-snow-surface="true" className="surface-card divide-y divide-[var(--border-subtle)]">
      <div className="flex items-center justify-between gap-3 px-5 py-3">
        <h2 className="flex items-center gap-2 text-[14px] font-medium">
          <Shield size={16} />
          {ru ? 'Компоненты VPN' : 'VPN components'}
        </h2>
        <button
          className="btn-secondary !text-[12.5px]"
          disabled={!!busy}
          onClick={() => void act('check')}
        >
          <RefreshCw size={14} className={busy === 'check' ? 'animate-spin' : ''} />
          {ru ? 'Проверить версии' : 'Check versions'}
        </button>
      </div>
      {busy === 'singbox' && progress && (
        <progress className="w-full h-1" max={100} value={progress.percent} />
      )}
      {items.map(({ id, name, repo, note, present }) => {
        const info = versions[id];
        const found = info?.found ?? present;
        const active =
          (state?.tunnel_started_at && id === 'singbox') ||
          (state?.active_profile &&
            state?.profiles.some((p) => p.id === state.active_profile && p.kind === id));
        const label = active
          ? ru
            ? 'Используется'
            : 'In use'
          : info?.update
            ? ru
              ? 'Обновить'
              : 'Update'
            : found
              ? ru
                ? 'Переустановить'
                : 'Reinstall'
              : ru
                ? 'Установить'
                : 'Install';
        return (
          <div key={id} className="flex items-center justify-between gap-2 px-5 py-3">
            <div className="min-w-0 flex items-center gap-x-2 gap-y-1 flex-wrap">
              <span
                className={
                  'h-2 w-2 rounded-full ' + (found ? 'bg-[var(--status-ok)]' : 'bg-[var(--text-muted)]')
                }
              />
              <span className="text-[14px] font-medium leading-relaxed">{name}</span>
              <Hint text={note} />
              <span className="tag-mono" title={ru ? 'Установленная версия' : 'Installed version'}>
                {info?.current ||
                  (found ? (ru ? 'Установлен' : 'Installed') : ru ? 'Не установлен' : 'Missing')}
              </span>
              {checked && (
                <span
                  className={
                    'text-[12px] ' +
                    (info?.update ? 'text-[var(--accent)]' : 'text-[var(--text-secondary)]')
                  }
                >
                  {info?.latest
                    ? 'GitHub · ' + info.latest
                    : ru
                      ? 'Версия недоступна'
                      : 'Version unavailable'}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1 shrink-0">
              {(!found || info?.update || (id === 'singbox' && !info?.current && !active)) && (
                <button
                  className="btn-secondary !text-[12.5px]"
                  title={active ? (ru ? 'Сначала отключите соединение' : 'Disconnect first') : note}
                  disabled={!!busy || !!active || installingSingbox}
                  onClick={() => void act(id)}
                >
                  {busy === id ? (
                    <Loader2 size={14} className="animate-spin" />
                  ) : (
                    <Download size={14} />
                  )}
                  {label}
                </button>
              )}
              <button
                className="btn-ghost !px-2"
                aria-label={'GitHub · ' + name}
                title={'GitHub · ' + repo}
                onClick={() => void openExternalUrl('https://github.com/' + repo + '/releases/latest')}
              >
                <ExternalLink size={14} />
              </button>
            </div>
          </div>
        );
      })}
    </section>
  );
}
