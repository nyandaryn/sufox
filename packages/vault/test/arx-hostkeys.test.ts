import { describe, expect, test } from 'bun:test';
import { parseHostKeyText } from '../src/arx.ts';

const KEY = 'AAAAC3NzaC1lZDI1NTE5AAAAIBih2zk7Ryp8x6gJCv9anSBaBajg0J/mJ/ur0FZT0hNC';
const FP = 'SHA256:JYCqOQn4j2Z3AyQJz2AW7J2WXX4PDSVlse/jkIBFY98';

describe('host keys written in an Arx item', () => {
  test('a .pub line, a known_hosts line and a bare fingerprint', () => {
    expect(parseHostKeyText(`ssh-ed25519 ${KEY} root@webdemo`)).toEqual({ keys: [{ type: 'ssh-ed25519', key: KEY }], fingerprints: [] });
    expect(parseHostKeyText(`webdemo.example,10.0.0.5 ssh-ed25519 ${KEY}`).keys).toEqual([{ type: 'ssh-ed25519', key: KEY }]);
    expect(parseHostKeyText(`256 ${FP} root@webdemo (ED25519)`)).toEqual({ keys: [], fingerprints: [FP] });
    expect(parseHostKeyText(`${FP}=`).fingerprints).toEqual([FP]);
  });

  test('several lines, duplicates once, comments and junk ignored', () => {
    const text = `# webdemo\nssh-ed25519 ${KEY}\n\nssh-ed25519 ${KEY} again\n${FP}\nnot a key\nssh-rsa notbase64!`;
    expect(parseHostKeyText(text)).toEqual({ keys: [{ type: 'ssh-ed25519', key: KEY }], fingerprints: [FP] });
    expect(parseHostKeyText('MD5:aa:bb:cc')).toEqual({ keys: [], fingerprints: [] });
  });
});
