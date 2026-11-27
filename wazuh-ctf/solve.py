#!/usr/bin/env python3
import json, re, base64

t = re.sub(r'\s+', ' ', open('raw.txt', encoding='utf-8').read())

dec, i, alerts = json.JSONDecoder(), 0, []
while (j := t.find('{"timestamp"', i)) >= 0:
    o, i = dec.raw_decode(t, j)
    alerts.append(o)
print(f"[+] {len(alerts)} alertes lues")

chain = sorted((a for a in alerts if a.get('chain_id') == 'ATTACK-ALPHA'),
               key=lambda a: a['timestamp'].replace(' ', ''))
print(f"[+] {len(chain)} alertes f chain ATTACK-ALPHA")

frag = []
for a in chain:
    rid, d = a['rule']['id'], a.get('data', {})
    if rid == '100210': frag.append(re.search(r'\.cache_(\w+)', d['command']).group(1))
    if rid == '100200': frag.append(re.search(r'--stage (\w+)', d['command']).group(1))
    if rid == '100220': frag.append(re.search(r'--beacon (\w+)', d['command']).group(1))
    if rid == '100230': frag.append(d['beacon'])
    if rid == '550' and 'syscheck' in a:
        frag.append(re.search(r'\.systemd-(\w+)', a['syscheck']['path']).group(1))
print("[+] fragments:", frag)

b64 = ''.join(frag)
print("[+] FLAG:", base64.b64decode(b64 + '=' * (-len(b64) % 4)).decode())
