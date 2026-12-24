/**
 * Sender entry screen (Sender ТЗ §6): create a room or join by a
 * hand-typed code. `?code=` prefill from QR / shared links joins (or
 * prefills) automatically.
 */
import { normalizeRoomCode } from '@t2em/protocol';
import { getRecentRooms } from './localstore.js';

/** Local literal regex — CodeQL barrier (cannot rely on imported isRoomCode). */
const ROOM_CODE_RE = /^[0-9A-HJKMNP-TV-Z]{6}$/;

function byId<T extends HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}

export function initEntry(): void {
  const createBtn = byId<HTMLButtonElement>('sender-create');
  const joinBtn = byId<HTMLButtonElement>('sender-join');
  const codeInput = byId<HTMLInputElement>('sender-code');
  const errorEl = byId('sender-entry-error');

  const showJoinError = (text: string): void => {
    if (errorEl) {
      errorEl.textContent = text;
      errorEl.hidden = false;
    }
  };

  const goJoin = (): void => {
    const code = normalizeRoomCode(codeInput?.value ?? '');
    if (!code || !ROOM_CODE_RE.test(code)) {
      showJoinError('The code is 6 characters: digits and letters A-Z (no I, L, O, U).');
      return;
    }
    location.assign(`/sender/${code}`);
  };

  if (createBtn) {
    createBtn.addEventListener('click', () => {
      createBtn.disabled = true;
      fetch('/sender/api/create', { method: 'POST' })
        .then(async (res) => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const body = (await res.json()) as { url: string };
          const u = new URL(body.url, location.origin);
          const m = /^\/sender\/([0-9A-HJKMNP-TV-Z]{6})$/.exec(u.pathname);
          if (!m) throw new Error('bad url');
          location.assign(`/sender/${m[1]}`);
        })
        .catch(() => {
          createBtn.disabled = false;
          showJoinError('Could not create the room. Try again in a minute.');
        });
    });
  }

  if (joinBtn && codeInput) {
    joinBtn.addEventListener('click', goJoin);
    codeInput.addEventListener('input', () => {
      if (codeInput.value) codeInput.value = codeInput.value.toUpperCase();
      if (errorEl) errorEl.hidden = true;
    });
    codeInput.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') goJoin();
    });
    // Shared link / QR prefill: ?code=7F2K9M
    const prefill = normalizeRoomCode(new URLSearchParams(location.search).get('code') ?? '');
    if (prefill && ROOM_CODE_RE.test(prefill)) {
      codeInput.value = prefill;
      location.assign(`/sender/${prefill}`);
    }
  }

  // Recent rooms ("Jump back in"): chips of rooms this device joined.
  // The section stays hidden until there is at least one chip.
  const recentList = document.getElementById('recent-rooms-list');
  if (recentList) {
    void getRecentRooms().then((rooms) => {
      if (rooms.length === 0) return;
      const section = recentList.closest('section');
      if (section) section.hidden = false;
      for (const room of rooms) {
        if (!ROOM_CODE_RE.test(room.code)) continue;
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'btn btn-chip';
        if (!room.alive) chip.classList.add('btn-chip-dead');
        chip.textContent = room.code;
        chip.title = room.alive
          ? `Re-open room ${room.code}`
          : `Room ${room.code} has expired — create a new room; the chip stays for reference`;
        chip.addEventListener('click', () => {
          location.assign(`/sender/${room.code}`);
        });
        recentList.appendChild(chip);
      }
    });
  }
}
