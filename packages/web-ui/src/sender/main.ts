/**
 * Sender bundle entry point: one IIFE serves both sender pages —
 * dispatch comes from `data-page` on `<body>` (rendered server-side
 * in pages.ts). CSP forbids inline scripts, so this file ships as the
 * same-origin asset `/sender.js`.
 */
import { initEntry } from './entryui.js';
import { initRoom } from './roomui.js';

const page = document.body.dataset.page;

if (page === 'sender-entry') {
  initEntry();
} else if (page === 'sender-room') {
  initRoom(document.body.dataset.code ?? '');
}
