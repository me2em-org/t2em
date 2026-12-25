/**
 * Sender room screen (Sender ТЗ §6): live clipboard feed, composer,
 * member presence, SAS display, reconnect handling. CSP discipline:
 * content is rendered via textContent ONLY — never innerHTML.
 *
 * Late-joiner history catch-up (Sender ТЗ §5): history entries whose
 * wrap does not include me render as "waiting for key" placeholders;
 * every present member re-wraps the last SENDER_REWRAP_DEPTH entries
 * for the newcomer, and each arriving rewrap decrypts one entry.
 */
import { SENDER_REWRAP_DEPTH, normalizeRoomCode, type SenderEnvelope, type SenderMember } from '@t2em/protocol';
import { loadIdentity, saveIdentityName, type DeviceIdentity } from './identity.js';
import { addRecentRoom, archiveGetAll, archivePut, markRecentRoomDead } from './localstore.js';
import { RoomCrypto } from './roomcrypto.js';
import { RoomClient, type RoomHandlers } from './wsclient.js';

/** Local literal regex — CodeQL barrier (cannot rely on imported isRoomCode). */
const ROOM_CODE_RE = /^[0-9A-HJKMNP-TV-Z]{6}$/;

interface FeedEntry {
  seq: number;
  senderId: string;
  ts: number;
  /** Absent for entries hydrated from the local archive. */
  envelope?: SenderEnvelope;
  /** Rewraps received for this entry: DEK under pairwise(me, from). */
  rewraps: Array<{ from: string; iv: string; ct: string }>;
  text: string | null;
  own: boolean;
  el: HTMLElement;
}

function byId<T extends HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}

function el(tag: string, className?: string): HTMLElement {
  const node = document.createElement(tag);
  if (className) node.className = className;
  return node;
}

function hueOf(id: string): number {
  let hash = 0;
  for (let i = 0; i < id.length; i++) hash = (hash * 31 + id.charCodeAt(i)) | 0;
  return ((hash % 360) + 360) % 360;
}

function timeOf(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to the execCommand path
  }
  const ta = document.createElement('textarea') as HTMLTextAreaElement;
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  try {
    document.execCommand('copy');
    return true;
  } catch {
    return false;
  } finally {
    document.body.removeChild(ta);
  }
}

export function initRoom(code: string): void {
  const safeCode = ROOM_CODE_RE.test(code) ? code : normalizeRoomCode(code);
  if (!safeCode || !ROOM_CODE_RE.test(safeCode)) {
    location.assign('/sender');
    return;
  }

  const feedEl = byId('sender-feed');
  const membersEl = byId('sender-members');
  const statusEl = byId('sender-status');
  const sasEl = byId('sender-sas');
  const composerEl = byId<HTMLTextAreaElement>('sender-composer');
  const sendBtn = byId<HTMLButtonElement>('sender-send');
  const nameBtn = byId<HTMLButtonElement>('sender-name');
  const copyLinkBtn = byId<HTMLButtonElement>('sender-copy-link');
  const leaveBtn = byId<HTMLButtonElement>('sender-leave');
  const expiredEl = byId('sender-expired');
  const roomErrorEl = byId('sender-room-error');

  const members = new Map<string, SenderMember>();
  const entries = new Map<number, FeedEntry>();
  /** Rewrap frames that raced ahead of the history replay (kept warm). */
  const pendingRewraps = new Map<number, Array<{ from: string; iv: string; ct: string }>>();
  let identity: DeviceIdentity | null = null;
  let crypto: RoomCrypto | null = null;
  let client: RoomClient | null = null;
  let ownName = '';

  const nameOf = (deviceId: string): string => members.get(deviceId)?.name ?? deviceId.slice(0, 8);

  const setStatus = (cls: string, label: string): void => {
    if (!statusEl) return;
    statusEl.className = `status-dot ${cls}`;
    statusEl.title = label;
  };

  const showError = (text: string): void => {
    if (roomErrorEl) {
      roomErrorEl.textContent = text;
      roomErrorEl.hidden = false;
    }
  };

  const renderMembers = (): void => {
    if (!membersEl) return;
    membersEl.textContent = '';
    for (const m of members.values()) {
      const chip = el('span', 'chip');
      chip.style.borderColor = `hsl(${hueOf(m.deviceId)} 45% 55%)`;
      chip.textContent = m.deviceId === identity?.deviceId ? `${m.name} (you)` : m.name;
      membersEl.appendChild(chip);
    }
    const count = el('span', 'chip chip-muted');
    count.textContent = `${members.size}/8`;
    membersEl.appendChild(count);
    if (nameBtn) {
      nameBtn.textContent = ownName;
    }
  };

  const renderEntry = (entry: FeedEntry): void => {
    const card = entry.el;
    card.textContent = '';
    card.className = `feed-card${entry.own ? ' feed-card-own' : ''}`;
    const head = el('div', 'feed-head');
    const who = el('span', 'feed-author');
    who.textContent = entry.own ? 'You' : nameOf(entry.senderId);
    who.style.color = `hsl(${hueOf(entry.senderId)} 45% 55%)`;
    const when = el('span', 'feed-time');
    when.textContent = timeOf(entry.ts);
    head.appendChild(who);
    head.appendChild(when);
    const body = el('div', 'feed-text');
    if (entry.text === null) {
      card.classList.add('feed-card-locked');
      body.textContent = 'Waiting for the decryption key…';
      body.classList.add('note');
    } else {
      body.textContent = entry.text;
      card.title = 'Click to copy';
    }
    card.appendChild(head);
    card.appendChild(body);
  };

  const appendEntry = (entry: FeedEntry): void => {
    if (!feedEl) return;
    renderEntry(entry);
    feedEl.appendChild(entry.el);
    feedEl.scrollTop = feedEl.scrollHeight;
  };

  const addSystemLine = (text: string): void => {
    if (!feedEl) return;
    const line = el('div', 'feed-system');
    line.textContent = text;
    feedEl.appendChild(line);
    feedEl.scrollTop = feedEl.scrollHeight;
  };

  const handleEntry = (seq: number, senderId: string, ts: number, envelope: SenderEnvelope): void => {
    if (entries.has(seq)) return;
    const entry: FeedEntry = {
      seq,
      senderId,
      ts,
      envelope,
      rewraps: pendingRewraps.get(seq) ?? [], // arrival-race rewraps
      text: null,
      own: senderId === identity?.deviceId,
      el: el('div'),
    };
    pendingRewraps.delete(seq);
    entries.set(seq, entry);
    void decryptEntry(entry);
    appendEntry(entry);
  };

  /** Try every decryption path: own wrap, then each received rewrap. */
  const decryptEntry = async (entry: FeedEntry): Promise<void> => {
    if (!crypto || !entry.envelope) return;
    try {
      const direct = await crypto.openEnvelope(entry.envelope);
      if (direct !== null) {
        entry.text = direct;
        renderEntry(entry);
        void archivePut({ code: safeCode, seq: entry.seq, senderId: entry.senderId, ts: entry.ts, text: direct });
        return;
      }
      for (const rw of entry.rewraps) {
        const opened = await crypto.openRewrapped(entry.envelope, rw.from, rw.iv, rw.ct);
        if (opened !== null) {
          entry.text = opened;
          renderEntry(entry);
          void archivePut({ code: safeCode, seq: entry.seq, senderId: entry.senderId, ts: entry.ts, text: opened });
          return;
        }
      }
      renderEntry(entry); // still locked — placeholder stays
    } catch {
      renderEntry(entry);
    }
  };

  const rewrapForNewcomer = (newcomer: SenderMember): void => {
    if (!crypto || !client) return;
    const all = [...entries.values()].sort((a, b) => a.seq - b.seq);
    // Archive-only entries carry no envelope — they cannot be rewrapped.
    const recent = all.filter((e): e is FeedEntry & { envelope: SenderEnvelope } => e.text !== null && e.envelope !== undefined).slice(-SENDER_REWRAP_DEPTH);
    void (async () => {
      for (const entry of recent) {
        try {
          const { iv, ct } = (await crypto.rewrapFor(entry.envelope, newcomer)).seqWire;
          client.sendRewrap(entry.seq, newcomer.deviceId, iv, ct);
        } catch {
          // entry unreadable locally — skip it
        }
      }
    })();
  };

  // Stage-2 revival: when the room is wiped, ANY member device whose
  // retry hits the relay brings the same code back (membership is
  // signature-backed). Retry gently instead of leaving the user stuck
  // on the expired banner.
  let expiredRetryTimer: ReturnType<typeof setTimeout> | null = null;
  const clearExpiredRetry = (): void => {
    if (expiredRetryTimer !== null) {
      clearTimeout(expiredRetryTimer);
      expiredRetryTimer = null;
    }
  };
  const scheduleExpiredRetry = (): void => {
    if (expiredRetryTimer !== null) return;
    expiredRetryTimer = setTimeout(() => {
      expiredRetryTimer = null;
      client?.start();
    }, 60_000);
  };

  // Locked-entry rescue: rewrap frames can be lost (arrival race,
  // offline gaps), so after every welcome the client asks present
  // members to re-wrap whatever is still locked. Members holding the
  // plaintext + envelope answer with `rewrap` frames.
  let rewrapScanTimer: ReturnType<typeof setTimeout> | null = null;
  const scheduleRewrapScan = (): void => {
    if (rewrapScanTimer !== null) return;
    rewrapScanTimer = setTimeout(() => {
      rewrapScanTimer = null;
      const locked = [...entries.values()]
        .filter((e) => e.text === null)
        .map((e) => e.seq)
        .sort((a, b) => a - b)
        .slice(0, 50);
      if (locked.length > 0) client?.sendRewrapReq(locked);
    }, 2500);
  };

  const handlers: RoomHandlers = {
    onWelcome: (msg) => {
      members.clear();
      for (const m of msg.members) members.set(m.deviceId, m);
      void crypto?.ensurePeers(msg.members);
      if (sasEl) sasEl.textContent = `Room check: ${msg.sas}`;
      renderMembers();
      setStatus('status-online', 'Connected');
      void addRecentRoom(safeCode);
      clearExpiredRetry();
      if (expiredEl) expiredEl.hidden = true; // room revived (or was never dead)
      scheduleRewrapScan();
    },
    onHistory: (msg) => {
      for (const item of msg.items) {
        handleEntry(item.seq, item.senderId, item.ts, item.envelope);
        client?.setLastSeq(item.seq);
      }
    },
    onMemberJoined: (msg) => {
      members.set(msg.member.deviceId, msg.member);
      void crypto?.ensurePeer(msg.member.pubkey).then(() => renderMembers());
      renderMembers();
      addSystemLine(`${msg.member.name} joined`);
      rewrapForNewcomer(msg.member);
    },
    onMemberLeft: (msg) => {
      const gone = members.get(msg.deviceId);
      members.delete(msg.deviceId);
      renderMembers();
      if (gone) addSystemLine(`${gone.name} left`);
    },
    onPaste: (msg) => {
      handleEntry(msg.seq, msg.envelope.senderId, Date.now(), msg.envelope);
    },
    onRewrap: (msg) => {
      const entry = entries.get(msg.seq);
      if (!entry) {
        // The rewrap can arrive before the history replay creates the
        // entry — buffering keeps late-joiner catch-up deterministic.
        const buf = pendingRewraps.get(msg.seq) ?? [];
        if (buf.length < 32) buf.push({ from: msg.from, iv: msg.iv, ct: msg.ct });
        pendingRewraps.set(msg.seq, buf);
        return;
      }
      if (entry.text !== null) return;
      entry.rewraps.push({ from: msg.from, iv: msg.iv, ct: msg.ct });
      void decryptEntry(entry);
    },
    onRewrapReq: (msg) => {
      // Another member asks for keys to locked seqs — answer for every
      // entry I can actually read (direct wrap or archive+envelope).
      if (!crypto || msg.from === identity?.deviceId) return;
      const target = members.get(msg.from);
      if (!target) return;
      for (const seq of msg.seqs) {
        const entry = entries.get(seq);
        if (!entry || entry.text === null || entry.envelope === undefined) continue;
        void (async () => {
          try {
            const { seqWire } = await crypto!.rewrapFor(entry.envelope!, target);
            client?.sendRewrap(seq, target.deviceId, seqWire.iv, seqWire.ct);
          } catch {
            // unreadable locally — skip silently
          }
        })();
      }
    },
    onError: (code, message) => {
      if (code === 'ROOM_EXPIRED') {
        client?.stop();
        void markRecentRoomDead(safeCode);
        setStatus('status-dead', 'Room expired');
        if (expiredEl) expiredEl.hidden = false;
        scheduleExpiredRetry();
        return;
      }
      showError(`${code}: ${message}`);
    },
    onStatus: (status) => {
      if (status === 'online') setStatus('status-online', 'Connected');
      else if (status === 'connecting') setStatus('status-connecting', 'Connecting…');
      else setStatus('status-reconnecting', 'Reconnecting…');
    },
  };

  const send = (): void => {
    const text = composerEl?.value ?? '';
    if (!text.trim() || !crypto || !client || !client.connected) return;
    const peers = [...members.values()];
    void crypto
      .buildEnvelope(text, peers)
      .then((envelope) => client!.sendPaste(envelope))
      .then(() => {
        if (composerEl) composerEl.value = '';
      })
      .catch(() => showError('Could not encrypt/send the entry.'));
  };

  /** Render archived entries (local persistence) before connecting. */
  const hydrateFromArchive = async (): Promise<void> => {
    if (!feedEl) return;
    const archived = await archiveGetAll(safeCode);
    for (const msg of archived) {
      if (entries.has(msg.seq)) continue;
      const entry: FeedEntry = {
        seq: msg.seq,
        senderId: msg.senderId,
        ts: msg.ts,
        rewraps: [],
        text: msg.text,
        own: msg.senderId === identity?.deviceId,
        el: el('div'),
      };
      entries.set(msg.seq, entry);
      appendEntry(entry);
      client?.setLastSeq(msg.seq);
    }
  };

  void loadIdentity().then(async (id) => {
    identity = id;
    ownName = id.name;
    crypto = new RoomCrypto(id.handle, id.deviceId, safeCode);
    client = new RoomClient(safeCode, id, handlers);
    renderMembers();
    await hydrateFromArchive(); // local history first — server replay fills the gaps
    client.start();
  });

  sendBtn?.addEventListener('click', send);
  composerEl?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) send();
  });

  // Live-clipboard duty (instant-paste 1:1): paste anywhere in the
  // room sends instantly; the composer stays free for editing.
  document.addEventListener('paste', (ev) => {
    const target = ev.target as HTMLElement | null;
    if (target === composerEl) return; // editing freely
    const text = ev.clipboardData?.getData('text/plain');
    if (!text || !crypto || !client || !client.connected) return;
    ev.preventDefault();
    void crypto
      .buildEnvelope(text, [...members.values()])
      .then((envelope) => client!.sendPaste(envelope))
      .catch(() => showError('Could not send the pasted content.'));
  });

  // Click a card → copy its plaintext.
  feedEl?.addEventListener('click', (ev) => {
    const card = (ev.target as HTMLElement).closest('.feed-card') as HTMLElement | null;
    if (!card) return;
    const entry = [...entries.values()].find((e) => e.el === card);
    if (!entry || entry.text === null) return;
    void copyText(entry.text).then((ok) => {
      if (!ok) return;
      const old = card.title;
      card.title = 'Copied';
      setTimeout(() => {
        card.title = old;
      }, 1200);
    });
  });

  copyLinkBtn?.addEventListener('click', () => {
    void copyText(`${location.origin}/sender/${safeCode}`);
  });

  nameBtn?.addEventListener('click', () => {
    const next = window.prompt('Device name shown to other members:', ownName);
    if (next === null) return;
    ownName = next.trim().slice(0, 32) || ownName;
    identity!.name = ownName;
    void saveIdentityName(ownName).then(() => {
      renderMembers();
    });
  });

  leaveBtn?.addEventListener('click', () => {
    client?.stop();
    location.assign('/sender');
  });
}
