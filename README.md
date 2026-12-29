# PII Mask & Unmask

A web page that replaces student and staff names, IDs, and emails in a spreadsheet with placeholder labels (such as `First-1` or `ID-4`) before you use the data with an AI tool. When the AI gives something back, the page puts the real values back in.

Everything happens inside the browser tab. Nothing is uploaded or saved by the page.

The masked file is **pseudonymized**, not anonymous: anyone with the key can turn the labels back into real values, and small details may still identify someone. Follow your district's rules on student data.

Free to use, change, and share under the [MIT License](LICENSE). It comes with no warranty.

**Contents**
1. [Files](#1-files)
2. [Where to host it](#2-where-to-host-it)
3. [SheetJS version](#3-sheetjs-version)
4. [How to check that no data is sent](#4-how-to-check-that-no-data-is-sent)
5. [Manual checks before rollout](#5-manual-checks-before-rollout)
6. [What "reversible" means](#6-what-reversible-means)
7. [What each key format protects](#7-what-each-key-format-protects)
8. [Key file formats](#8-key-file-formats)
9. [Known limitations](#9-known-limitations)
10. [Credits and licenses](#10-credits-and-licenses)

## 1. Files

The tool is four files. Keep them together in one folder, with these exact names:

| File | What it is |
|---|---|
| `index.html` | The page |
| `app.js` | The tool's code |
| `styles.css` | How the page looks |
| `xlsx.full.min.js` | SheetJS, the library that reads and writes Excel files |

There is nothing to install. The other files are not needed to run the tool: this README, `spec.md`, `LICENSE` (this tool's license), and `SheetJS-LICENSE.txt` (the license for SheetJS). If you share or host a copy of the tool, include this README and both license files with it.

## 2. Where to host it

**Use a location the district controls.** Whoever can change the hosted files can change what the page does, including making it send data somewhere. Good choices:
- a district web server, over **https**
- a GitHub Pages site owned by a district account

**Give it its own web address if you can**, not one shared with unrelated pages. Pages on the same address share browser storage, so another page's saved data can make the "No storage used" self-test fail even though this tool stores nothing.

**Use https.** Browsers turn off encryption on plain http pages, so passphrase protection won't work there.

**Pin the version and control updates:**
1. Put one tested version in place, and write down its date and who approved it.
2. Limit who can change the files. On GitHub, protect the branch and require a second person to approve changes.
3. For an update, test the new files in a separate location first: run the self-test and the manual checks in section 5.
4. Replace all of the changed files together. Keep the previous version so you can go back.
5. Never put keys, rosters, or masked files in the hosting folder.

**Running it offline.** Put all four files in one folder on the computer and open `index.html` in Chrome or Edge. No internet connection is needed. On some managed Chromebooks, policy blocks opening local files; use a hosted copy there.

## 3. SheetJS version

- **Version:** SheetJS Community Edition **0.20.3**, file `xlsx.full.min.js`
- **Source:** the official SheetJS CDN, https://cdn.sheetjs.com/ (file: `https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.full.min.js`)
- **License:** Apache License 2.0 (see `SheetJS-LICENSE.txt` and section 10)
- **SHA-256 of the copy this tool was tested with:** `cc015130aa8521e7f088f88898eba949ccdcbfb38df0bd129b44b7273c3a6f41`

Don't get it from npm or cdnjs; the copies there are outdated. Don't edit the file. If you change to another version, run the self-test and manual checks again and update this section.

To see the SHA-256 of your copy on Windows, open PowerShell in the folder and run `Get-FileHash xlsx.full.min.js`. Capital letters don't matter.

## 4. How to check that no data is sent

Use the built-in sample data for this, not real data.

1. Open the page in Chrome.
2. Press **F12** (on a Chromebook, **Ctrl+Shift+I**) and choose the **Network** tab.
3. Check **Preserve log**, then reload the page. You should see only the page's own files: `index.html`, `styles.css`, `xlsx.full.min.js`, and `app.js`. A hosted page may also show `favicon.ico`, the browser looking for a tab icon.
4. Click the **clear** button (a circle with a line through it) to empty the list.
5. Mask the sample data, download the files, and unmask them.
6. **Expected:** nothing in the list goes to a web address. Entries that start with `blob:` are files the page made on your computer for you to download; they are not uploads.

Another test: load the page, turn off Wi-Fi, and do the whole job. It works the same.

The page also carries a Content-Security-Policy with `connect-src 'none'`, which tells the browser to block the page's code from opening connections. You can see it near the top of `index.html`. Browser extensions are outside the page's control, so use a browser profile with only extensions your district trusts.

## 5. Manual checks before rollout

The self-test covers the tool's rules. These checks cover the real browsers and devices. Do them in **each** of these:
- [ ] **Chrome on a Chromebook** (a typical staff model, signed in to a managed staff account)
- [ ] **Chrome on Windows**
- [ ] **Edge**

Use only the sample data. In each one:

1. **Self-test.** Open the page from the place staff will use it. At the bottom, open **Self-test** and click **Run self-test**. *Working:* "All 76 checks passed", with none skipped. It can take a minute or more on a Chromebook. Note the "Longest pause" in the Performance line.
2. **Mask.** Click **Load sample data**, check "I checked the type of every column", and click **Mask the file**. *Working:* 3 blockers for the "Parent Contact" column, and downloads are off.
3. **Fix and download.** Click **Mask it everywhere** on each blocker, check "I have reviewed the warnings above", and download the masked file and a key protected with a passphrase. *Working:* both files are in Downloads, and the names end in `_MASKED.xlsx` and `.pmkey.json`.
4. **Open the masked file** in Google Sheets or Excel. *Working:* labels instead of names, IDs, and emails; dates and percentages look normal; no comment on the first row.
5. **Copy AI instructions**, then paste into a blank document. *Working:* the full text appears.
6. **Unmask.** On the **Unmask** tab, drop the masked file and the key together, type the passphrase, click **Apply checked**, and download. *Working:* the restored file shows the real names and IDs such as `004512`.
7. **View key.** Open the key, search for "jose", then switch tabs and come back. *Working:* José appears in the search; after switching, the key is gone.
8. **Keyboard only.** Press **Tab** through Mask steps 1 and 2. *Working:* a dark orange outline always shows where you are, and Enter or Space works the buttons.
9. **Network check** from section 4.

## 6. What "reversible" means

- Each placeholder label is restored to the real value it stands for: the right name, ID, or email.
- Spellings that were merged during masking (such as "joe " and "JOE") come back as one standard spelling ("Joe"), not in their exact original form.
- Cells the tool did not mask stay as they were, with one exception. In a restored **.csv** file, a text cell that starts with `=`, `+`, `@`, a tab, or a carriage return, or with `-` when it isn't a plain number, gets a single quote (`'`) at the start so it can't run as a formula. A restored **.xlsx** file doesn't need this, because its text is written as plain text cells.
- The tool can't rebuild your original file from AI output. The AI may have reordered, summarized, or rewritten the content. Keep the original in approved school storage.

## 7. What each key format protects

The key holds the real names, IDs, and emails behind the labels. **Treat both formats as sensitive.** Never give either one to an AI tool, and never store it next to the masked file.

| | Unencrypted (`_UNENCRYPTED.pmkey.json`) | Encrypted (`.pmkey.json`) |
|---|---|---|
| Who can read the mappings | Anyone who gets the file | Only someone with the passphrase |
| Are changes to the file detected? | No. Deliberate edits, such as swapping two names, can't be detected | Yes. Changes to the entries or the identifying fields make unlocking fail |
| What can go wrong | The file is found, shared, or synced somewhere | The passphrase is forgotten (it can't be recovered) or is easy to guess |
| Convenience | No passphrase to remember | Passphrase needed every time |

- An encrypted key is only as strong as its passphrase. Four or more random words is a good one.
- An encrypted key can't detect a replacement made by someone who knows the passphrase.
- **Downloading a protected key later does not protect or remove unprotected copies saved earlier.** Delete those copies from wherever they were saved or shared.

## 8. Key file formats

This section has everything needed to read or decrypt a key without this tool.

Both formats are UTF-8 text files holding one JSON object. The passphrase is never stored in either one.

### Fields in both formats

| Field | Value |
|---|---|
| `format` | Always `"pii-mask-unmask-key"` |
| `version` | The number `1` |
| `protection` | `"none"` for an unencrypted key, or `"passphrase"` for an encrypted key. No other value is valid |
| `projectLabel` | The project label (text) |
| `created` | When the key was first made: UTC, in the form `YYYY-MM-DDTHH:MM:SS.sssZ`. Kept when a reused key is saved again |
| `updated` | When this copy was saved, in the same form |

### Unencrypted keys (`"protection": "none"`)

One more field, `entries`: a list with one item for each label. An unencrypted key never has `iterations`, `salt`, `iv`, or `ciphertext`.

| Entry field | Value |
|---|---|
| `type` | `"first"`, `"last"`, `"id"`, `"email"`, or `"other"` |
| `label` | The placeholder: `First-1`, `Last-1`, `ID-1`, `Email-1@masked.example` (the part after `@` can be changed when masking), or `Other-1` |
| `original` | The real value the label restores to |
| `variants` | A list of every spelling seen for this value |

Example, with made-up values:

```json
{
  "format": "pii-mask-unmask-key",
  "version": 1,
  "protection": "none",
  "projectLabel": "masked-2026-12-28",
  "created": "2026-12-28T15:04:05.678Z",
  "updated": "2026-12-28T15:04:05.678Z",
  "entries": [
    { "type": "first", "label": "First-1", "original": "Joe", "variants": ["Joe", "joe", "JOE"] },
    { "type": "id", "label": "ID-1", "original": "004512", "variants": ["004512"] }
  ]
}
```

### Encrypted keys (`"protection": "passphrase"`)

Four more fields. An encrypted key never has `entries`. The three text values are standard base64 with `=` padding.

| Field | Value | Size once decoded |
|---|---|---|
| `iterations` | The number `600000`. The tool rejects any other value | |
| `salt` | Random, new on every save | Exactly 16 bytes |
| `iv` | Random, new on every save | Exactly 12 bytes |
| `ciphertext` | The encrypted entries, followed by the 16-byte authentication tag | At least 16 bytes |

**How it is encrypted:**
1. **Passphrase to bytes.** UTF-8, exactly as typed. Spaces are not trimmed, capitals are not changed, and there is no Unicode normalization. So "é" typed as one character and "é" typed as "e" plus an accent mark are different passphrases.
2. **Bytes to encryption key.** PBKDF2 with HMAC-SHA-256, the decoded `salt`, and 600,000 iterations, giving a 256-bit key.
3. **Encryption.** AES-256-GCM with the decoded `iv` and a 128-bit (16-byte) authentication tag.
4. **What is encrypted.** The UTF-8 bytes of `JSON.stringify(entries)`, where `entries` is the same list as in an unencrypted key.
5. **Authenticated fields.** Eight fields are readable in the file but bound to the encrypted data, so changing any of them makes decryption fail. They are the additional authenticated data (AAD): the UTF-8 bytes of `JSON.stringify` of this list, in exactly this order:

   ```
   [format, version, protection, projectLabel, created, updated, iterations, salt]
   ```

   Each value is used exactly as stored. `version` and `iterations` are numbers, and `salt` is the base64 text, not the decoded bytes. `JSON.stringify` adds no spaces between items and leaves accented letters as they are. For example:

   ```
   ["pii-mask-unmask-key",1,"passphrase","masked-2026-12-28","2026-12-28T15:04:05.678Z","2026-12-28T15:04:05.678Z",600000,"AAECAwQFBgcICQoLDA0ODw=="]
   ```

   The `iv` is not in this list. It is a direct input to AES-GCM, so changing it also makes decryption fail.

### Decrypting a key without this tool

For IT staff. This Python script uses only the description above. It needs Python 3 and the `cryptography` package. **It prints the real values**, so run it only on a trusted computer.

```python
import base64, getpass, hashlib, json, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

with open(sys.argv[1], encoding="utf-8") as f:
    k = json.load(f)
fields = ["format", "version", "protection", "projectLabel", "created", "updated", "iterations", "salt"]
aad = json.dumps([k[x] for x in fields], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
passphrase = getpass.getpass("Passphrase: ").encode("utf-8")
key = hashlib.pbkdf2_hmac("sha256", passphrase, base64.b64decode(k["salt"]), 600000, 32)
plain = AESGCM(key).decrypt(base64.b64decode(k["iv"]), base64.b64decode(k["ciphertext"]), aad)
for e in json.loads(plain):
    print(e["type"], e["label"], e["original"], sep="\t")
```

Save it as `read_key.py`, then run `python read_key.py your-key.pmkey.json`. An `InvalidTag` error means the passphrase is wrong or the file was changed.

## 9. Known limitations

- **It protects only what it is told about.** A column left as "Keep as-is" is copied as it is.
- **The leak check finds likely PII but cannot guarantee none remains.** Read through the masked file before you share it.
- **Small groups can still be re-identified.** A unique score, a rare trait, or a school name can point to one student even without a name.
- **Labels the AI changes too much won't unmask.** Small changes like "First 1" or "First_1" are offered for review. Anything further from the original label is left as it is.
- **Lost keys and forgotten passphrases cannot be recovered.** Without the key, the masked data can't be unmasked.
- **An unencrypted key can be read by anyone who gets it**, and deliberate edits to it can't be detected.
- **Leading zeros already lost in the source file can't be recovered.** If the file shows 123 where the real ID is 00123, the tool sees 123.
- **A text formula with an empty saved result is treated as a blank cell.**
- **With very large .xlsx files, the page can pause for a few seconds while the file is read or saved.** The page shows "Reading file..." or "Writing file..." first. Wait for it to finish.

## 10. Credits and licenses

### This tool

PII Mask & Unmask is released under the **MIT License**. The full text and copyright notice are in [`LICENSE`](LICENSE). In short: you can use, change, and share it, including commercially, as long as you keep the copyright and license notice. It is provided "as is", with no warranty.

The parts listed below come from other projects and keep their own licenses.

### Redactor

The email-address pattern, the Social Security number rule, and the planted-data testing approach are adapted from **Redactor** (https://github.com/its30NA/redactor).

```
MIT License

Copyright (c) 2026 Sina Kashani

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Shush

The idea of warning about phone numbers, street addresses, birthdates and IDs after a cue word, and names after a title inside sentences comes from **Shush** (https://github.com/adityaarsharma/shush). The patterns are this tool's own.

```
MIT License

Copyright (c) 2026 Aditya Sharma and Shush contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### SheetJS

Excel files are read and written with **SheetJS Community Edition** (https://sheetjs.com/), used unchanged. It is not covered by this tool's MIT License. It has its own license, the Apache License 2.0; the full text is in [`SheetJS-LICENSE.txt`](SheetJS-LICENSE.txt).

```
SheetJS Community Edition -- https://sheetjs.com/

Copyright (C) 2012-present   SheetJS LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```
