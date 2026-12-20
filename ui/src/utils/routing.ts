import type { AppRouteRule, AppState } from '../types';

export type HomeMode = 'zapret' | 'vpn' | 'combined';

export function acceptsCombined(kind: string): boolean {
  return !['openvpn', 'amneziawg'].includes(kind.toLowerCase());
}

export function missingSingbox(state: AppState | null, mode: string, id?: string): boolean {
  if (!state || state.capabilities.singbox_found) return false;
  if (mode === 'combined') return true;
  if (mode === 'zapret') {
    return state.combined_default_route === 'direct' || state.combined_rules.some((r) => r.route === 'direct');
  }
  return mode === 'vpn' && state.profiles.some((p) => p.id === id && acceptsCombined(p.kind));
}

export function processKey(value: string, linux: boolean, combined = false): string {
  const clean = value.trim();
  if (linux) return combined || clean.startsWith('/') ? clean : clean.replace(/\.exe$/i, '');
  return clean.replaceAll('/', '\\').toLowerCase();
}

export function validProcess(raw: string, linux: boolean): boolean {
  const name = raw.trim();
  if (!name || name === '.' || name === '..' || new TextEncoder().encode(name).length > 512 ||
    /[?*"\p{Cc}]/u.test(name) || /[\\/]$/.test(name)) return false;
  if (!/[\\/:]/.test(name)) return true;
  return linux ? name.startsWith('/') : /^(?:[a-z]:[\\/]|\\\\)/i.test(name);
}

export function splitRules(rules: AppRouteRule[], fallback: string) {
  const exceptions = rules.filter((r) => r.route !== fallback);
  return { exceptions, other: fallback === 'vpn' ? 'Zapret' : 'VPN', main: fallback === 'vpn' ? 'VPN' : 'Zapret' };
}

// The system daemon and the desktop manager have independent revision counters.
// A delayed reply from an old manager must not revive its connection status.
export function acceptState(current: AppState | null, next: AppState, sourceEvent = false): boolean {
  if (!current) return true;
  if (next.platform === 'linux' && current.capabilities.daemon_connected !== next.capabilities.daemon_connected) {
    return sourceEvent;
  }
  return next.revision >= current.revision;
}
