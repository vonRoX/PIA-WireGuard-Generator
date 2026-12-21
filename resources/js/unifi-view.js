/**
 * The UniFi screen: find the console, connect it with a key, press one button.
 *
 * Like app.js, this only moves values between the DOM and ./core. What each
 * step does, and what it is allowed to do, is in core/unifi-link.js.
 */

import { ErrorCode, toAppError } from './core/errors.js';
import { findRegionById } from './core/serverlist.js';
import { $, makeOption, setBusy, showAlert, showError, hide } from './dom.js';

/** How long to watch a tunnel come back up after an update: 15 looks, 3 seconds apart. */
const STATUS_CHECKS = 15;
const STATUS_INTERVAL_MS = 3000;

/**
 * @param {object} deps
 * @param {import('./core/unifi-link.js').UnifiLink} deps.link
 * @param {import('./core/session.js').Session} deps.session
 * @param {import('./core/wireguard.js').CryptoProvider} deps.crypto
 * @param {() => import('./core/serverlist.js').Region[]} deps.getRegions
 * @param {() => void} deps.show
 * @param {() => void} deps.leave
 * @param {(message: string) => Promise<void>} deps.onSignedOut
 */
export function createUnifiView({ link, session, crypto, getRegions, show, leave, onSignedOut }) {
  const el = {
    subtitle: $('unifi-subtitle'),
    back: $('unifi-back'),
    find: $('unifi-find'),
    address: $('unifi-address'),
    findBtn: $('unifi-find-btn'),
    connect: $('unifi-connect'),
    found: $('unifi-found'),
    fingerprint: $('unifi-fingerprint'),
    key: $('unifi-key'),
    connectBtn: $('unifi-connect-btn'),
    other: $('unifi-other'),
    ready: $('unifi-ready'),
    loading: $('unifi-loading'),
    tunnels: $('unifi-tunnels'),
    updateBtn: $('unifi-update-btn'),
    updateHint: $('unifi-update-hint'),
    disconnect: $('unifi-disconnect'),
    alert: $('unifi-alert'),
  };

  /** The console that answered, waiting for the user to say it is theirs. */
  let found = null;

  /** @type {Array<import('./core/unifi-link.js').Tunnel & {statusEl: HTMLElement, noteEl: HTMLElement, select: HTMLSelectElement}>} */
  let rows = [];

  /** Bumped whenever the list is replaced or left, so a slow answer cannot write into a newer one. */
  let generation = 0;

  /** An update in progress carries on if the screen is left, and is still there on return. */
  let updating = false;

  function step(name) {
    el.find.hidden = name !== 'find';
    el.connect.hidden = name !== 'connect';
    el.ready.hidden = name !== 'ready';
    hide(el.alert);
    el.subtitle.textContent = name === 'ready'
      ? `Connected to ${link.saved.host}`
      : 'Give the tunnels on your UniFi gateway new keys without copying files.';
  }

  async function open() {
    show();
    if (updating) return;
    if (link.connected) {
      step('ready');
      await loadTunnels();
    } else {
      step('find');
      el.address.focus();
    }
  }

  // --- Connecting ----------------------------------------------------------

  el.find.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBusy(el.findBtn, true);
    hide(el.alert);
    try {
      found = await link.find(el.address.value);
      el.found.textContent = `Found a console called “${found.name}” at ${found.host}`;
      el.fingerprint.textContent = found.fingerprint;
      step('connect');
      el.key.focus();
    } catch (err) {
      showError(el.alert, toAppError(err, 'Could not look for UniFi at that address.'));
    } finally {
      setBusy(el.findBtn, false);
    }
  });

  el.connect.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBusy(el.connectBtn, true);
    hide(el.alert);
    try {
      await link.connect(found, el.key.value);
      el.key.value = '';
      step('ready');
      await loadTunnels();
    } catch (err) {
      showError(el.alert, toAppError(err, 'Could not connect to UniFi.'));
    } finally {
      setBusy(el.connectBtn, false);
    }
  });

  el.other.addEventListener('click', () => {
    el.key.value = '';
    step('find');
    el.address.focus();
  });

  el.disconnect.addEventListener('click', async () => {
    generation += 1;
    await link.disconnect();
    renderTunnels([]);
    step('find');
    showAlert(el.alert, 'info',
      'Disconnected, and the key was removed from this computer. If you no longer need it, delete it in UniFi too.');
  });

  el.back.addEventListener('click', () => {
    if (!updating) generation += 1;
    el.key.value = '';
    leave();
  });

  // --- Tunnels -------------------------------------------------------------

  async function loadTunnels() {
    const mine = ++generation;
    renderTunnels([]);
    el.loading.hidden = false;
    try {
      const tunnels = await link.tunnels(getRegions());
      if (mine !== generation) return;
      renderTunnels(tunnels);
      if (tunnels.length === 0) {
        showAlert(el.alert, 'info',
          'There are no WireGuard tunnels in UniFi yet. Make a .conf file here first, then add it once in UniFi under ' +
          'Settings → VPN → VPN Client. After that, this screen keeps it up to date.');
      }
    } catch (err) {
      if (mine === generation) showError(el.alert, toAppError(err, 'Could not read your tunnels.'));
    } finally {
      if (mine === generation) el.loading.hidden = true;
    }
  }

  function renderTunnels(tunnels) {
    rows = tunnels.map(makeRow);
    el.tunnels.replaceChildren(...rows.map((row) => row.item));
    syncButton();
  }

  function makeRow(tunnel) {
    const item = document.createElement('li');
    item.className = 'tunnel';

    const head = document.createElement('div');
    head.className = 'tunnel__head';
    const label = document.createElement('label');
    label.className = 'tunnel__name';
    label.textContent = tunnel.name;
    label.htmlFor = `unifi-region-${tunnel.id}`;
    const statusEl = document.createElement('span');
    statusEl.className = 'tunnel__status';
    statusEl.setAttribute('role', 'status');
    head.append(label, statusEl);

    const select = document.createElement('select');
    select.id = label.htmlFor;
    select.append(makeOption('', 'Leave this tunnel alone'));
    for (const region of getRegions()) select.append(makeOption(region.id, region.name));
    select.value = tunnel.problem ? '' : tunnel.regionId;
    select.disabled = Boolean(tunnel.problem);

    const noteEl = document.createElement('p');
    noteEl.className = 'tunnel__note';
    item.append(head, select, noteEl);

    const row = { ...tunnel, item, select, statusEl, noteEl };
    setStatus(row, tunnel.status);
    note(row, tunnel.problem);

    select.addEventListener('change', async () => {
      row.regionId = select.value;
      note(row, '');
      syncButton();
      try {
        await link.chooseRegion(row.id, select.value);
      } catch {
        // Like every other preference: not worth interrupting anyone over.
      }
    });
    return row;
  }

  function chosen() {
    return rows.filter((row) => !row.problem && findRegionById(getRegions(), row.select.value));
  }

  function syncButton() {
    const count = chosen().length;
    el.updateBtn.disabled = count === 0;
    el.updateBtn.hidden = rows.length === 0;
    el.updateHint.textContent = count > 0
      ? 'Each tunnel gets a new key and drops for a moment while UniFi applies it.'
      : 'Choose a region for at least one tunnel. Leave tunnels from other VPN providers alone.';
    el.updateHint.hidden = rows.length === 0;
  }

  function note(row, text) {
    row.noteEl.textContent = text;
    row.noteEl.hidden = !text;
  }

  function setStatus(row, status) {
    const known = {
      CONNECTED: ['Connected', 'good'],
      CONNECTING: ['Not connected', 'bad'],
      DISCONNECTED: ['Not connected', 'bad'],
    }[status];
    const [text, tone] = known || [status ? status.toLowerCase().replace(/_/g, ' ') : '', ''];
    row.statusEl.textContent = text;
    row.statusEl.dataset.tone = tone;
  }

  function setProgress(row, text, tone = '') {
    row.statusEl.textContent = text;
    row.statusEl.dataset.tone = tone;
  }

  // --- The button ----------------------------------------------------------

  el.updateBtn.addEventListener('click', async () => {
    const mine = ++generation;
    const work = chosen();
    lock(true);
    hide(el.alert);

    const updated = [];
    let signedOut = null;
    try {
      // One after another: a key is worth nothing until its own tunnel is using it.
      for (const row of work) {
        setProgress(row, 'Updating…');
        note(row, '');
        try {
          const regions = getRegions();
          await link.refresh({
            id: row.id, region: findRegionById(regions, row.select.value), regions, session, crypto,
          });
          setProgress(row, 'Updated, reconnecting…');
          updated.push(row);
        } catch (err) {
          const error = toAppError(err, 'This tunnel could not be updated.');
          setProgress(row, 'Not updated', 'bad');
          note(row, error.message);
          if (error.code === ErrorCode.AUTH) {
            signedOut = error;
            break;
          }
        }
      }

      if (signedOut) {
        await onSignedOut(signedOut.message);
        return;
      }
      await watch(updated, () => mine === generation);
      if (mine === generation) report(work, updated);
    } finally {
      lock(false);
    }
  });

  function lock(locked) {
    updating = locked;
    setBusy(el.updateBtn, locked);
    el.disconnect.disabled = locked;
    for (const row of rows) row.select.disabled = locked || Boolean(row.problem);
    if (!locked) syncButton();
  }

  /** Follow the updated tunnels until each one is up, or it has taken too long. */
  async function watch(updated, current) {
    const waiting = new Set(updated);
    for (let look = 0; look < STATUS_CHECKS && waiting.size > 0 && current(); look += 1) {
      const status = await link.status().catch(() => new Map());
      for (const row of waiting) {
        if (status.get(row.id) !== 'CONNECTED') continue;
        setProgress(row, 'Connected', 'good');
        row.up = true;
        waiting.delete(row);
      }
      if (waiting.size > 0) await new Promise((resolve) => { setTimeout(resolve, STATUS_INTERVAL_MS); });
    }
    for (const row of waiting) {
      row.up = false;
      setProgress(row, 'Updated, not connected yet', 'bad');
    }
  }

  function report(work, updated) {
    if (updated.length < work.length) {
      showAlert(el.alert, 'error', updated.length === 0
        ? 'No tunnel was updated. The reason is shown next to each one.'
        : `${updated.length} of ${work.length} tunnels were updated. The reason is shown next to the others.`);
    } else if (updated.every((row) => row.up)) {
      showAlert(el.alert, 'success', work.length === 1 ? 'Your tunnel is updated and connected.' : 'All tunnels are updated and connected.');
    } else {
      showAlert(el.alert, 'warn', 'UniFi has the new keys, but not every tunnel is connected yet. Give it a minute, then look in UniFi.');
    }
  }

  return { open };
}
