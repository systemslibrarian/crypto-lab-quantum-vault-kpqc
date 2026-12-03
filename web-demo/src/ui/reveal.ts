// Decoration used for unsuccessful opens.

import { sleep } from '../crypto/utils';

const SCRAMBLE_CHARS =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&';

// Display rapidly cycling gibberish before settling on the ACCESS DENIED message.
// wrongBytes come from pipeline.ts, where every failure path fills them with
// crypto.getRandomValues — NOT with the wrong Shamir reconstruction. Deriving the
// animation from share material would leak it on screen, so openBox deliberately
// does not (see the "never derive from share material" note in pipeline.ts).
// These are display bytes only; the real below-threshold Lagrange output is kept
// separate as visual.reconstructedKey for the key-strip animation.
export async function showGibberish(
  container: HTMLElement,
  wrongBytes: Uint8Array,
): Promise<void> {
  const maxLen = Math.min(wrongBytes.length, 32);

  for (let cycle = 0; cycle < 4; cycle++) {
    const display = new Uint8Array(maxLen);
    for (let i = 0; i < maxLen; i++) {
      display[i] = (wrongBytes[i] ^ (cycle * 37 + i)) & 0xff;
    }
    container.textContent = Array.from(display)
      .map(b => SCRAMBLE_CHARS[b % SCRAMBLE_CHARS.length])
      .join('');
    await sleep(120);
  }
}
