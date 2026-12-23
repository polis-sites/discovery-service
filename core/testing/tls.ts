/** A certificate for one name, signed by its own new key and trusted by nothing: it lets a test run a local https server. */

function der(tag: number, ...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const body = parts.reduce((n, p) => n + p.length, 0);
  const length = body < 128 ? [body] : body < 256 ? [0x81, body] : [0x82, body >> 8, body & 0xff];
  const out = new Uint8Array(1 + length.length + body);
  out.set([tag, ...length]);
  let at = 1 + length.length;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

const bytes = (...b: number[]) => new Uint8Array(b);
const text = (s: string) => new TextEncoder().encode(s);
const SEQUENCE = 0x30;

function pem(label: string, body: Uint8Array): string {
  const lines = btoa(String.fromCharCode(...body)).match(/.{1,64}/g)!.join('\n');
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

export async function selfSigned(name: string): Promise<{ cert: string; key: string }> {
  const rsa = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: bytes(1, 0, 1), hash: 'SHA-256' };
  const pair = await crypto.subtle.generateKey(rsa, true, ['sign', 'verify']);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));

  // sha256WithRSAEncryption, commonName, subjectAltName
  const algorithm = der(SEQUENCE, der(0x06, bytes(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b)), der(0x05));
  const subject = der(SEQUENCE, der(0x31, der(SEQUENCE, der(0x06, bytes(0x55, 0x04, 0x03)), der(0x0c, text(name)))));
  const altName = der(SEQUENCE, der(0x06, bytes(0x55, 0x1d, 0x11)), der(0x04, der(SEQUENCE, der(0x82, text(name)))));
  const certificate = der(
    SEQUENCE,
    der(0xa0, der(0x02, bytes(2))), // version 3
    der(0x02, bytes(1)), // serial
    algorithm,
    subject, // issuer: itself
    der(SEQUENCE, der(0x18, text('20200101000000Z')), der(0x18, text('21200101000000Z'))),
    subject,
    publicKey,
    der(0xa3, der(SEQUENCE, altName)),
  );
  const signature = new Uint8Array(await crypto.subtle.sign(rsa.name, pair.privateKey, certificate));
  return {
    cert: pem('CERTIFICATE', der(SEQUENCE, certificate, algorithm, der(0x03, bytes(0), signature))),
    key: pem('PRIVATE ' + 'KEY', new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))),
  };
}
