---
title: "Layer Eight (z0d1ak CTF 2026)"
source: "https://0xsec.gitbook.io/0xsec/ctf-writeups/layer-eight-z0d1ak-ctf-2026"
author: "0xSec"
section: "ctf-writeups"
---
# Layer Eight (z0d1ak CTF 2026)

After extracting the given challenge file, we got a **app-image.tar** file and upon strings, it uncovered several interesting artifacts such as `sha256` blobs data and application configuration.

<figure><img src="assets/gitbook/188-image.png" alt=""><figcaption></figcaption></figure>

Then after extracting the **.tar** file we got a directory containing blobs from which 2 of them are JSON files and rest are compressed data. So extracted it using

```bash
for blob in blobs/sha256/*; do
    tar -xzf "$blob" -C temp 2>/dev/null || true
done
```

which gave a filesystem of the application, and from initial finding we know that it contained a directory **.secrets** in **app/** which contains a **deploy\_key,** and according to **postinstall** script it removes **deploy\_key** and a script **provenance.py.**

```python
#provenance.py
#!/usr/bin/env python3
import base64, hashlib, os
from Crypto.Cipher import AES
key_bytes = open('/app/.secrets/deploy_key','rb').read()
step = os.environ['NIMBUS_STEP_DIGEST']
k = hashlib.sha256(key_bytes + bytes.fromhex(step.split(':',1)[1])).digest()
aad = ('nimbusnotes:1.4.2|' + step).encode()
# envelope v1: version || nonce[12] || ciphertext || tag[16]
# the registry adapter shards base64(envelope) across provenance labels
```

This scripts reads the deploy\_key and **NIMBUS\_STEP\_DIGEST** from environment which is ***sha256:25df7c6f6beec6e2eef55ec64cfa91125098d4adc1cf327f5897bfc6642383d8,*** and as it says its being enveloped in a particular format and split among base64 encoded provenance labels, which can be recovered from initial findings.

```json
"Labels": {
  "com.nimbusnotes.provenance.layout": "c,a,b",
  "com.nimbusnotes.provenance.part-a": "Np5Malut0vzxwcB92sZ7P7k3GQdNUnAK",
  "com.nimbusnotes.provenance.part-b": "Xbf31BRPNt5uf1N72q0FMT289YjpvMfU",
  "com.nimbusnotes.provenance.part-c": "AU5pbWJ1c05vdGVzIUHvlVy+57oVcVqo",
}
```

Now we have all things required to decrypt the envelope, here is the script used to decrypt it:

```python
import base64, hashlib
from Crypto.Cipher import AES

step = "sha256:25df7c6f6beec6e2eef55ec64cfa91125098d4adc1cf327f5897bfc6642383d8"
b64_payload = "AU5pbWJ1c05vdGVzIUHvlVy+57oVcVqoNp5Malut0vzxwcB92sZ7P7k3GQdNUnAKXbf31BRPNt5uf1N72q0FMT289YjpvMfU" 

with open('deploy_key', 'rb') as f:
    key_bytes = f.read()

step_hash = bytes.fromhex(step.split(':', 1)[1])
k = hashlib.sha256(key_bytes + step_hash).digest()
aad = ('nimbusnotes:1.4.2|' + step).encode()

data = base64.b64decode(b64_payload)

# Envelope: version(1) || nonce[12] || ciphertext(variable) || tag[16]
version = data[0:1]
nonce = data[1:13]
tag = data[-16:]
ciphertext = data[13:-16]

cipher = AES.new(k, AES.MODE_GCM, nonce=nonce)
cipher.update(aad)

try:
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    print(f"[+] Flag: {plaintext.decode()}")
except Exception as e:
    print(f"\n[-]Failed: {e}")
```

here is the flag **`zdk{WHLTe0u7_lAYERS_Stll1_Rememb3R_S3CRe7s}`**