import { test } from 'node:test';
import assert from 'node:assert/strict';
import { missingSingbox, acceptsCombined, processKey, splitRules, validProcess, acceptState } from '../src/utils/routing.ts';

test('combined mode requires a built-in sing-box profile', () => {
  for (const kind of ['openvpn', 'AmneziaWG']) assert.equal(acceptsCombined(kind), false);
  for (const kind of ['vless', 'trojan', 'wireguard']) assert.equal(acceptsCombined(kind), true);
});

test('both defaults send only exceptions to the other route', () => {
  const rules = [{ process: 'editor', route: 'zapret' }, { process: 'chat', route: 'vpn' }];
  assert.deepEqual(splitRules(rules, 'zapret'), { exceptions: [rules[1]], main: 'Zapret', other: 'VPN' });
  assert.deepEqual(splitRules(rules, 'vpn'), { exceptions: [rules[0]], main: 'VPN', other: 'Zapret' });
});

test('process key preserves case on Linux and treats Windows paths case-insensitively', () => {
  assert.notEqual(processKey('app.exe', true, true), processKey('app', true, true));
  assert.equal(processKey('app.exe', true, false), processKey('app', true, false));
  assert.notEqual(processKey('Chat', true), processKey('chat', true));
  assert.equal(processKey(' C:/Games/Steam.EXE ', false), processKey('c:\\games\\steam.exe', false));
  assert.notEqual(processKey('C:/Games/Steam.exe', false), processKey('Steam.exe', false));
});

test('manual process input accepts absolute paths and rejects globs and incompatible paths', () => {
  for (const linux of [true, false]) {
    for (const s of ['', ' ', '.', '..', 'a*', 'a?', 'app/', 'some/chat', 'a\nb', 'abc'.repeat(171)]) {
      assert.equal(validProcess(s, linux), false, s);
    }
    assert.equal(validProcess('firefox', linux), true);
    assert.equal(validProcess('/opt/Очень длинное имя/Пример', linux), linux);
    assert.equal(validProcess('C:\\Program Files\\Chat.exe', linux), !linux);
    assert.equal(validProcess('C:/Games/Game.exe', linux), !linux);
  }
});

test('revision order is scoped to the current manager, only trusted events change source', () => {
  const linux = (revision, daemon_connected) => ({ platform: 'linux', revision, capabilities: { daemon_connected } });
  assert.equal(acceptState(linux(50, true), linux(2, false), true), true);
  assert.equal(acceptState(linux(20, false), linux(1, true), true), true);
  assert.equal(acceptState(linux(3, false), linux(51, true), false), false);
  assert.equal(acceptState(linux(21, true), linux(20, true), true), false);
  assert.equal(acceptState(linux(3, true), linux(4, true), false), true);
});

test('a missing sing-box blocks only the modes that need it', () => {
  const state = {
    capabilities: { singbox_found: false },
    profiles: ['openvpn', 'amneziawg', 'wireguard'].map(kind => ({ id: kind, kind })),
    combined_rules: [], combined_default_route: 'zapret',
  };
  for (const id of ['openvpn', 'amneziawg']) assert.equal(missingSingbox(state, 'vpn', id), false);
  assert.equal(missingSingbox(state, 'vpn', 'wireguard'), true);
  assert.equal(missingSingbox(state, 'combined'), true);
  assert.equal(missingSingbox(state, 'zapret'), false);
  state.combined_rules.push({ route: 'direct' });
  assert.equal(missingSingbox(state, 'zapret'), true);
  assert.equal(missingSingbox(state, 'off'), false);
  state.capabilities.singbox_found = true;
  assert.equal(missingSingbox(state, 'combined'), false);
});
