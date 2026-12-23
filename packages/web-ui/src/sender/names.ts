/**
 * Device display-name generator for Sender rooms (Sender ТЗ §6):
 * deterministic-ish word pair, stored locally and editable by the
 * user. No PII — the name is display metadata only.
 */
const ADJECTIVES = [
  'Swift', 'Calm', 'Bright', 'Nimble', 'Quiet',
  'Bold', 'Fuzzy', 'Lucky', 'Brave', 'Frost',
  'Amber', 'Jolly', 'Noble', 'Swift', 'Rapid',
];

const ANIMALS = [
  'Otter', 'Fox', 'Hawk', 'Panda', 'Lynx',
  'Moose', 'Raven', 'Tiger', 'Koala', 'Wolf',
  'Heron', 'Badger', 'Falcon', 'Ibex', 'Orca',
];

function pick(list: readonly string[]): string {
  return list[Math.floor(Math.random() * list.length)] ?? list[0];
}

/** A fresh display name, e.g. "Swift Otter". */
export function generateDeviceName(): string {
  return `${pick(ADJECTIVES)} ${pick(ANIMALS)}`;
}
