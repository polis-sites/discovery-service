/** Polis Discovery Service - reading IP addresses. No imports, so any module can use it while loading. */

/** Parses an IPv4 or IPv6 address to [value, family], or null if it is not one. */
export function parseIP(raw: string): [bigint, 4 | 6] | null {
  const s = raw.trim();
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (v4) {
    const octets = v4.slice(1).map(Number);
    if (octets.some((o) => o > 255)) return null;
    return [octets.reduce((acc, o) => (acc << 8n) | BigInt(o), 0n), 4];
  }
  if (!s.includes(':') || !/^[0-9a-fA-F:]+$/.test(s)) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  if (groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  return [groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n), 6];
}
