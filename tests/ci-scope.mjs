import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export function select(paths) {
  // Full-history candidate checks and the cross-product regression always run.
  const targets = new Set(['contracts']);
  for (const file of paths) {
    if (file.startsWith('platform/vpn/')) targets.add('vpn');
    else if (file.startsWith('platform/hexshield/')) targets.add('shield');
    else if (file.startsWith('platform/hexdns/')) targets.add('dns');
    else if (file.startsWith('tools/observer/')) targets.add('observer');
    else if (file.startsWith('docs/') && !file.endsWith('.mjs')) continue;
    else return ['contracts', 'vpn', 'shield', 'dns', 'observer'];
    if (file === 'platform/hexshield/internal/config/loader.js') targets.add('observer');
  }
  return [...targets];
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  console.log(JSON.stringify(select(readFileSync(0, 'utf8').split('\0').filter(Boolean))));
}
