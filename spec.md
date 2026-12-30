# PII Mask & Unmask — Build Spec

Build a small static web app called "PII Mask & Unmask." It lets K-12 teachers and admins replace student/staff PII in spreadsheets with consistent placeholder labels (reversible pseudonymization) before using the data with AI tools, then reverse the swap on files or text the AI gives back. Users are non-technical and mostly on Chromebooks. Never describe the output as "anonymous" or "FERPA-compliant"; call it "pseudonymized."

Design principles:
- Be automatic when a match is certain; ask a human when it isn't.
- When masking, lean toward catching too much (a missed name leaks to the AI). When unmasking, lean toward precision.
- Fail safely: when the tool hits an unsupported file feature, a malformed key, an ambiguous mapping, or anything it can't handle confidently, stop that operation and explain the problem in plain language. Never silently drop data or guess.

## Files
- `index.html` — markup only.
- `app.js` — all JavaScript, loaded as a classic script (`<script src="app.js">`), NOT an ES module, so the app works when opened from a local folder.
- `styles.css` — all styles.
- `xlsx.full.min.js` — SheetJS, one pinned version downloaded from the official SheetJS CDN (cdn.sheetjs.com; not npm or cdnjs, which are outdated). Record the version in the README.
- No inline scripts, no inline event handler attributes (no `onclick="..."`), no inline `style` attributes. Attach all events with `addEventListener` in app.js.

## Non-negotiable privacy and security rules
- Everything runs in the browser. No server, no backend, no fetch/XHR/WebSocket calls, no analytics, no error reporting, no cookies, no localStorage, sessionStorage or IndexedDB of any data.
- No external resources of any kind beyond the four files above.
- Content-Security-Policy meta tag: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none'`.
- On load, check two capabilities separately, because they can be missing for different reasons:
  - **Secure randomness** (`crypto.getRandomValues`). Shuffled label numbers, salts, and IVs must come from it. Never substitute `Math.random` or any other generator. If it is unavailable, disable masking and all key saving, and show: "This browser can't generate the secure random numbers this tool needs, so masking is turned off. Try an up-to-date version of Chrome or Edge." Unmasking and viewing a key without a passphrase do not need it and stay available.
  - **Encryption** (`window.isSecureContext` and `crypto.subtle`). If either is missing, or an encryption operation fails because the browser does not support it, treat passphrase protection as unavailable: disable creating, loading, and unlocking keys protected with a passphrase, and show: "Passphrase protection is unavailable in this browser or page context. You can still mask and unmask using keys that are not protected by a passphrase." Workflows that don't use passphrase protection continue as long as their other requirements (including secure randomness, where needed) are met.
- Render all spreadsheet cells, pasted text, and key contents as plain text (`textContent` / `createTextNode`). Never use `innerHTML` or similar for user data.
- Do not include any feature that sends data to an AI or any other service.
- Banner: "Files are processed only on this device. Nothing is uploaded. Files you download are saved on your computer." (step 10)
- "Start over" and page close: discard all references to file data, previews, loaded key data (unencrypted or decrypted), passphrases, file inputs, and revoke download URLs. Do not claim secure memory erasure.
- Keep the page responsive for files up to 50,000 rows (process in chunks, with a progress indicator). The one exception is the moment the spreadsheet library reads or writes an .xlsx file, which it does in a single step. Show "Reading file..." or "Writing file..." before it starts.

## What "reversible" means here
- The tool promises semantic restoration: each placeholder label restores to the canonical original value it stands for (the right name, ID, or email).
- Spelling variants that were merged during masking (e.g. "joe ", "JOE") restore to the canonical spelling, not their exact original form.
- Cells the tool did not mask are left exactly as they were, with one exception: in a restored spreadsheet, formula protection (Mode 2, step 7) adds a single quote (`'`) to the start of any text cell that begins with `=`, `+`, `@`, a tab, or a carriage return, or with `-` when the cell is not a plain number.
- The tool never promises to reconstruct an original file from AI output; the AI may have reordered, summarized, or rewritten content. State this in the UI's help text and the README.

## Placeholder labels
- First names → `First-1`, `First-2`, ...
- Last names → `Last-1`, `Last-2`, ...
- IDs (any kind) → `ID-1`, `ID-2`, ...
- Emails → `Email-1@masked.example`, `Email-2@masked.example`, ... (domain editable)
- Extra words tagged "Other" → `Other-1`, `Other-2`, ...
- Each type has its own counter. Numbers are plain integers with no padding.
- Assign numbers to new values in a random (shuffled) order, not row order, so labels don't reveal alphabetical or roster position. When reusing a key, continue numbering from the highest existing number for each type.
- While the same file is loaded, a value keeps its label every time the file is masked again (leak fixes, un-merging, changed column types). New values get numbers after the highest number used so far for that type. A number is never given to a different value, even if its value is no longer masked. The one exception is choosing a key to reuse after masking: that key's labels come first, and the page says to delete any masked file or key already downloaded for this file. (step 8)
- Before masking, scan every cell that will be in the masked file (the header row and the data rows, in columns that are not removed) for text that already looks like a label (`First-`, `Last-`, `ID-`, `Email-`, `Other-` followed by digits, any capitalization). If found, show where and block masking until the user resolves it, since it would make unmasking ambiguous.

## Matching rules (one shared implementation)
Masking, unmasking, and the leak check must all use ONE shared matching function, so the rules can't drift apart:
- Literal matching (escape everything; no user text is ever treated as a regex).
- Single pass: replaced text is never re-scanned.
- Longest match first (full names before single words; whole email labels before anything inside them).
- Unicode-aware word boundaries: accented letters count as letters; apostrophes inside names (O'Brien) and hyphens are handled; possessives ("Joe's", "First-1's") match.
- Label boundaries: a label match must not be preceded by a letter or digit and must not be followed by a digit. So `First-1` never matches inside `First-12` or `MyFirst-1`.

## Reading and writing files
- Only .csv and .xlsx are accepted. Older or other spreadsheet formats (.xls, .xlsb, .ods, .numbers) are rejected with: "This tool reads .xlsx and .csv files. Open the file in Excel or Google Sheets, save it as .xlsx or .csv, and try again." Files ending in .tsv, .txt, or .xltx get the same message. Any other file type gets: "This tool reads .xlsx and .csv files. The file you chose isn't one of these."
- CSV: read every cell as raw text with no number or date conversion (so "00123" stays "00123"). Write back as text. Output is UTF-8 with a byte-order mark. If the input contains garbled characters (U+FFFD), warn that the file may not be UTF-8 and suggest re-saving it as UTF-8.
- CSV (step 8): stop and name the row when: text other than spaces follows a closing quotation mark; a cell starts with spaces and then a quotation mark that is not closed before the next comma; or, in Mask, a row has non-blank cells beyond the last header column. The message suggests opening the file in Excel or Google Sheets, checking that row, and saving it as CSV UTF-8. Quotation marks inside an unquoted cell (such as 6'2") are kept as they are. In Unmask, a row with cells beyond the first row's columns is a warning, not a stop.
- XLSX: read with cell types, dates, and number formats. Build the output as a brand-new workbook containing one sheet named "Data" with only the approved values, and no workbook properties set. Retained cells keep their underlying value, type, and number format (numbers keep full precision, dates stay dates). Masked cells are written as text. Never write any cell as a formula. No comments/notes, hyperlinks, named ranges, other sheets, or file metadata are carried over.
- XLSX: wherever the tool reads a cell as text (column previews, header detection, masking, free-text scanning, and the leak check), it uses the cell's displayed text as Excel shows it. For example, an ID stored as the number 123 with the format 00000 is read as "00123"; that becomes the original in the key, and it restores as the text "00123". Cells kept as-is are still written with their underlying value, type, and number format.
- XLSX: if a column to be masked holds a number that Excel shows in scientific notation (such as 1.23457E+11), stop masking and list those cells, because different values could look the same.
- XLSX: dates from a workbook that uses the 1904 date system are converted so they show the same dates.
- XLSX: the only file information in the output is what the library writes automatically (the program name and the sheet name).
- Formulas in the input: use the saved (cached) result. If a formula has no cached result, or the cell holds an error value (from a formula or typed in), list those cells and block export until the user removes the column or re-saves the file in Excel/Sheets. Never silently write a blank. In Unmask, a sheet with such cells is not loaded; the message lists the cells.
- Reject .xlsm and other macro-enabled files with a clear message. Corrupted or unreadable files get a clear error, never a crash or blank screen.
- The tool cannot recover leading zeros already lost in the source file; say so in the README.

## Mode 1: MASK

The normal path is four steps. Advanced options (sheet choice when there's only one sheet, header row override, key reuse, extra words, detailed match review) sit in collapsed "More options" sections so they don't crowd the basic workflow.

1. **Upload file.** For multi-sheet .xlsx (including hidden sheets), list all sheets and let the user pick ONE. The list starts on the first visible sheet. Clearly state that other sheets are not included in the output. Auto-detect the header row; the user can change it under "More options." Rows above the header (titles, teacher or school names, report dates) are dropped, and the UI says so.
2. **Confirm sensitive columns.** Preview headers and first 5 rows. User picks a type for each column (auto-suggested from header names, user must confirm):
   - Keep as-is
   - First name
   - Last name
   - Full name
   - ID number (any kind)
   - Email
   - Free text (scan for PII)
   - Remove column entirely (tooltip: removed columns can't be restored)

   Under "More options":
   - Project label (default "masked-<today's date>"), with a hint not to include student names.
   - Reuse an existing key: upload a key file to reuse its labels and add new ones. The tool detects whether the key is protected with a passphrase; only a protected key asks for its passphrase (see Key storage and optional encryption). If the project label is still the default, use the reused key's project label. Masking stops until a chosen key is unlocked or no longer reused. A key whose entries can't be matched to one value each is not reused.
   - "Extra words to mask" box: one entry per line, tagged First name, Last name, or Other. For nicknames, parent names, teacher names, or the school name. Each line starts with `First:`, `Last:`, or `Other:` (tags ignore capitalization; a line with no tag is Other). A line that starts with any other tag (such as "Teacher:") stops masking with a clear message naming the line.
3. **Review possible leaks** (see Review screen below).
4. **Download files** (see Key storage and optional encryption, and Downloads below).

### Structured column rules (name, ID, email types)
- Trim spaces and ignore capitalization when deciding if two values are the same, so "Joe", "joe " and "JOE" share one label. Do NOT merge accent variants (José and Jose get separate labels).
- The key stores, per entry: type, canonical original (the most common spelling seen), all spelling variants seen, and the label.
- Blank cells stay blank. "Keep as-is" columns are copied unchanged.
- Full names: map each word separately and keep the original format.
  - "Joe Smith" → "First-1 Last-1"
  - "Smith, Joe" → "Last-1, First-1"
  - For "Last, First" format, words before the comma use last-name labels and words after use first-name labels.
  - For "First Last" format, the first word uses a first-name label and every other word uses last-name labels.
  - A hyphenated first name gets a single first-name label: "Mary-Kate Lee" → "First-1 Last-1", and "Lee, Mary-Kate" → "Last-1, First-1". Other hyphenated parts (such as a hyphenated last name) are separate words: "Smith-Jones" → "Last-1-Last-2". Keep suffixes (Jr., Sr., II, III) and punctuation. Do not try to guess middle names versus surnames.

### Free text columns
Processed after structured columns, so all known people are in the key.
- Find occurrences of every original in the key, plus extra words, using the shared matching function.
- Full-name matches take priority. If a single word matches both a first-name and a last-name original, use the first-name label and mark it "Needs a look."
- High confidence (auto-checked): Title Case or ALL CAPS matches of known names; exact IDs; emails (ignore case).
- Needs a look, checked by default: lowercase or odd-case name matches ("check on joe"), and accent variants ("Jose" when the key has "José").
- Needs a look, unchecked by default: matches of names that are also common English words, when lowercase or at the start of a sentence ("Will you...", "they will"). Keep a built-in list of ~300 common-word names for this.

### Review screen
Required before download. Shows the Replacement Review component (below) for free-text matches, plus:
- **Summary:** columns masked and their types, unique values replaced per type, rows processed, rows dropped above the header.
- **Merged spellings:** any key entry with more than one spelling variant, for the user to confirm. If the user says a merge is wrong, each spelling in that group gets its own label (and its own key entry). The user can re-merge the group. For a reused key, existing entries keep their label and original. Un-merging gives the other spellings new labels. Spellings the reused key already lists separately stay separate.
- **Leak check**, run on the final output using the shared matching function, evaluated per match (a label in a cell does not exempt the rest of that cell). Findings come in two categories.

  **Blockers — download is disabled until every one is resolved. No checkbox can override these:**
  - Any original value from the key still present in the output.
  - Any email address that isn't a label email. An email address is text matching `local@domain.tld`: a local part of 1–64 letters, digits, or `. _ % + -`; domain parts of letters, digits, and hyphens; and a final part of 2–24 letters. (This pattern is adapted from the open-source Redactor project; see README.)
  - Any US Social Security number written with dashes or spaces (`123-45-6789` or `123 45 6789`, the same separator both times) that is not part of a longer word or number, unless it is impossible: starting with 000, 666, or 900–999; with 00 in the middle; or ending in 0000. A 9-digit number without separators is not treated as an SSN; it falls under the digit-string warning. (This rule is adapted from Redactor; see README.)
  - Free-text places the user left unchecked in the Replacement Review are treated as reviewed and are not blockers.
  - In columns kept as-is, a match that would be "Needs a look, unchecked by default" in free text (a name that is also an everyday word, lowercase or at the start of a sentence) is a warning, not a blocker.
  - A name inside an unknown email address is not masked separately; the whole address is the blocker.

  Each blocker shows the column, row, and context, with one-click fixes:
  - "Mask it everywhere" (adds it to the key as the matching type, or lets the user pick a type). A Social Security number is added as an ID. It also replaces the value in columns kept as-is and in the header row.
  - "Remove this column."
  - "Go back to column types."

  **Warnings — grouped by column, with counts and up to 3 examples each:**
  - Digit strings of 5+ characters inside text cells.
  - Numeric columns that look like IDs (mostly unique whole numbers of the same length, 5+ digits).
  - Capitalized words matching a built-in detection list of at least 1,000 common first names and 1,000 common surnames reflecting a diverse US school population. "May", "June", "April", and "August" used as months (next to a number, or after words such as "in", "by", or "since") are not name warnings.
  - Unselected columns whose headers or contents look like names, emails, IDs, phone numbers, birthdates, addresses, or parent/guardian info.
  - Phone numbers inside text cells: US-style 10-digit numbers with separators, such as `(415) 555-2671`, `415-555-2671`, or `415.555.2671`, optionally starting with `+1`, that are not part of a longer word or number.
  - Street addresses inside text cells: a house number, then capitalized words, then a street word (Street, St, Avenue, Ave, Road, Rd, Lane, Ln, Drive, Dr, and similar).
  - Birthdates after a cue word: a date (numbers, or a month name with a day) right after "DOB", "date of birth", "birthdate", "birthday", or "born" (optionally followed by ":", "is", "was", "on", or "in").
  - Short ID numbers after a cue word: 3 or more digits right after "ID", "ID#", "student number", "PIN", or "lunch number".
  - Names after a title: one or two capitalized words right after Mr., Mrs., Ms., Mx., Dr., or Coach that are not already labels.
  - Headers (step 8): the header of every column in the masked file is also checked for the text warnings (phone numbers, addresses, birthdates, short IDs, titled names, digit strings, and common names). A header warning offers "Mask it everywhere" and "Remove this column". Ordinary headers such as "Student Name" produce nothing.
  - Formula-like CSV text (step 9): in a CSV file, unmasked text that starts like a formula (same rule as Mode 2, step 7). The text is not changed. The warning suggests using .xlsx, where text is never run as a formula.

  Each place in a cell is reported only once, under the first matching kind in this order: phone, address, birthdate, short ID, title name, digit string, common name. (The idea of looking for phone numbers, addresses, cue-word birthdates and IDs, and titled names inside sentences comes from the open-source Shush project; see README.)

  Each warning links back to the column-type step or the "Extra words to mask" box.
- Reminder that small groups, unique traits, and school names can still help identify someone, and that the leak check finds likely PII but cannot guarantee none remains.
- Required checkbox: "I have reviewed the warnings above." Downloads stay disabled until it is checked AND there are no blockers.
- Free-text checkbox changes must be applied ("Apply checked") before downloading; downloads stay disabled while changes are unapplied.
- Any leak fix or applied change clears the "I have reviewed the warnings above" checkbox, so the user reviews the new result.

### Key storage and optional encryption
The key can be saved in one of two formats: **unencrypted** (readable JSON) or **encrypted** (protected with a passphrase). How the key is stored changes nothing else: masking, the leak check, and restoration behave identically with either format.

The key lists each unique value with its label (two students named Joe share one first-name entry), not necessarily every student, but it still reveals the real names, IDs, and emails behind the labels. Treat both formats as sensitive.

**Choosing protection (Mask step 4)**
- A checkbox, **"Protect this key with a passphrase"**, appears with the key download.
  - For a new project it starts **unchecked**.
  - When reusing a key, it starts in that key's existing mode: checked for an encrypted key, unchecked for an unencrypted key. The tool never removes encryption from a reused key on its own; only the user unchecking the box does that.
- **When unchecked:**
  - No passphrase is requested.
  - The key downloads as readable JSON containing the mappings (see Key file formats).
  - Beside the download button, show the unencrypted red warning from Downloads.
- **When checked:**
  - For a new key, or a reused unencrypted key: show passphrase and confirmation fields. The passphrase must be at least 12 characters, counted as Unicode code points (so most accented letters and emoji count as one character), and the two entries must match exactly (see Passphrase handling). Hint: "Four or more random words is a good passphrase." Explain: "You will need this passphrase to use the key. A forgotten passphrase cannot be recovered."
  - If the passphrase starts or ends with a space (or other whitespace), show a hint without blocking: "Your passphrase starts or ends with a space. Spaces count, so you'll need to type it exactly the same way every time."
  - For a reused encrypted key: no new fields appear. The passphrase the user entered to unlock the key is used again. Changing a key's passphrase is not supported in this version.
- **Switching a reused encrypted key to unencrypted:** when the user unchecks the box for a reused encrypted key, show this inline warning beside the download button (no extra confirmation dialog): "This key was protected with a passphrase. If you download it without protection, anyone with the new file can read the real names, IDs, and emails. Your earlier protected key file is not changed."
- **Earlier unprotected copies:** if an unencrypted key was downloaded during this masking session and the user then downloads an encrypted key, show: "Downloading a protected key does not protect or remove the unprotected key you downloaded earlier. Delete that earlier copy from your Downloads folder and from anywhere you copied or shared it." The tool cannot revoke, delete, or track copies already saved, and must not imply that it can.
- **When passphrase protection is unavailable** (see Non-negotiable rules): the checkbox is disabled, with the unavailability message shown next to it. Encrypted keys can't be unlocked, so they can't be reused. If a reused encrypted key is loaded, the box stays checked and the key can't be downloaded.

**Encryption (encrypted keys only)**
- **Passphrase handling:** the passphrase is turned into bytes with `TextEncoder` (UTF-8), exactly as entered. Do not trim whitespace, change capitalization, or apply Unicode normalization, here or anywhere else the passphrase is used. The confirmation field is compared exactly. This way any version of this tool, or a separate recovery tool, derives the same key from the same typed passphrase.
- Web Crypto API: AES-GCM with a 256-bit key and the standard 128-bit authentication tag; the key is derived from the passphrase with PBKDF2-SHA256 at 600,000 iterations.
- Generate a fresh random 16-byte salt and 12-byte IV on EVERY save, including updates to a reused key. Show "Working..." during key derivation.
- **Authenticated metadata:** the key's identifying fields are bound to the encrypted entries as AES-GCM additional authenticated data (AAD), so any change to them makes decryption fail. The AAD is the UTF-8 bytes of `JSON.stringify` of this array, in exactly this order:
  `[format, version, protection, projectLabel, created, updated, iterations, salt]`
  (each value exactly as stored in the key file; `salt` as its base64 string). The IV is not in the AAD; it is a direct input to AES-GCM, so changing it also makes decryption fail.
- The plaintext that is encrypted is the UTF-8 bytes of `JSON.stringify` of the entries array (same entry shape as the unencrypted format).
- A wrong passphrase and a changed or damaged encrypted key cannot be told apart. Both show: "This key couldn't be unlocked. Either the passphrase is wrong, or the key file has been changed or damaged." The operation stops.

**Key file formats**

Both formats are a JSON object with these fields:
- `format`: `"pii-mask-unmask-key"`
- `version`: `1`
- `protection`: exactly `"none"` (unencrypted) or `"passphrase"` (encrypted)
- `projectLabel`: string
- `created`, `updated`: ISO 8601 date-times in UTC, in the form `YYYY-MM-DDTHH:MM:SS.sssZ` (as produced by `Date.prototype.toISOString`). `created` is kept when a reused key is saved again; `updated` is set to the time of each save.

Unencrypted keys (`"protection": "none"`) also have:
- `entries`: array of `{ type, label, original, variants }`, readable.
- They must NOT contain `iterations`, `salt`, `iv`, or `ciphertext`.

Encrypted keys (`"protection": "passphrase"`) also have:
- `iterations`: `600000`
- `salt`, `iv`, `ciphertext`: standard base64 strings (`ciphertext` includes the authentication tag, as Web Crypto produces it).
- They must NOT contain `entries`.

Neither format ever stores the passphrase.

**Key validation on every load (unmask, reuse, view)**, in this order. Any failure → clear error, operation stops:
1. The file is JSON with the correct format name and a supported version.
2. **Prototype TEST keys:** a key with the correct format name and version but no `protection` field came from the early test build. Reject it with: "This key came from an early test version of this tool, which used a format that is no longer supported. It can't be used. Mask the original file again to make a new key."
3. `protection` is exactly `"none"` or `"passphrase"`, and the file has exactly the fields that mode requires: no missing fields, no fields from the other mode, and no other fields (see Key file formats). A key with any other field is rejected as damaged or changed, and the message names the extra field and says why: a key saved by this tool contains only the fields its format requires, so an extra field means the file was edited or made by another program, and the tool can't tell what the extra field was meant to do. `projectLabel` is a string. `created` and `updated` are valid UTC date-times in the form given in Key file formats (both formats). A mismatch means the key is damaged or changed; the tool never guesses the mode from the contents.
4. For an encrypted key, check the encryption parameters **before asking for the passphrase or running key derivation**, so an altered file can't make the page do excessive work:
   - `iterations` is the number `600000` exactly (for version 1). Any other value is rejected; the file's iteration count is never trusted.
   - `salt`, `iv`, and `ciphertext` are strictly valid standard base64 (standard alphabet, correct `=` padding, no whitespace or other characters, and unused padding bits set to zero).
   - The decoded salt is exactly 16 bytes, the decoded IV is exactly 12 bytes, and the decoded ciphertext is at least 16 bytes (the authentication tag).

   Failures in steps 1–4 get specific "damaged or changed key" messages that say what is wrong in plain language.
5. For an encrypted key: if passphrase protection is unavailable, stop with the unavailability message. Otherwise ask for the passphrase and decrypt, including the AAD check. If the browser reports that an encryption operation is not supported, treat passphrase protection as unavailable and show that message. Any other failure to derive the key or decrypt shows the combined "couldn't be unlocked" message. **Never fall back to reading an encrypted key as unencrypted, and never try the other mode.**
6. Entry validation, on the readable entries of an unencrypted key or the decrypted entries of an encrypted key: every entry has a valid type, a label matching that type's pattern, and a non-empty original; no duplicate labels; no original mapped to two labels within a type (originals are compared exactly, because un-merged spellings such as "Joe" and "JOE" are separate entries).

What validation can and can't show:
- For an unencrypted key, validation only checks that the file is well-formed. It cannot detect that someone deliberately edited the mappings (for example, changed which real name a label restores to). Anyone who can edit the file can do that without the tool noticing.
- For an encrypted key, any change to the entries, the authenticated metadata, or the IV is detected, because decryption fails. This cannot detect a key re-made by someone who knows the passphrase.

### Downloads
Named from the project label (never from the original filename):
- `<label>_MASKED.csv` or `.xlsx`
- The key:
  - Unencrypted: `<label>_UNENCRYPTED.pmkey.json`
  - Encrypted: `<label>.pmkey.json`

**Key first (step 9).** The key section comes before the masked file. The masked file's download button stays disabled until the key for the current result has been downloaded. Any change to the result requires downloading the key again. The tool can't tell where the browser saved the key, and says so. Text: "Download the key first. Without it, the data can't be unmasked." After the key downloads: "Check that the key is in your Downloads folder, then move it to private school storage."

**Matching code (step 9).** Four random letters and digits from secure randomness, made once per file loaded, without look-alikes such as 0/O and 1/I. It is added to the end of the project label, so both downloads show it: `fall-roster_code-K7QF_MASKED.xlsx` and `fall-roster_code-K7QF.pmkey.json`.
- It is stored as the end of the key's `projectLabel`. The key format does not change, and keys without a code keep working.
- Unmask shows the key's code, or says "This key has no matching code".
- When a key is reused, the new file gets its own new code in place of the old one. The newest key still unmasks the earlier files even though their codes differ; the Unmask page and the README say this.
- The code is not written inside the masked file and does not block unmasking. It is a visual check for people.

**Kept columns (step 9).** Step 4 lists every column going out unmasked, with its name, and says how many there are. "No blockers found" adds: "This doesn't prove the file has no personal information." The page also asks the user to open the masked file and look through it before sharing it.

Red warning beside the key download:
- Unencrypted: "This key is not encrypted. Anyone with this file can read the real names, IDs, and emails. NEVER upload it to an AI. Keep it in private school storage, separate from the masked file. If you lose the key, the data cannot be unmasked."
- Encrypted: "This key can reveal the real data. NEVER upload it to an AI. Store it separately from the masked file, in a private location. If you lose the key or forget the passphrase, the data cannot be unmasked."

A "Copy AI instructions" button copies this text for the teacher to paste into the AI along with the file:

> This file uses placeholder labels instead of real names and IDs (for example First-1, Last-1, ID-1, Email-1@masked.example). Keep every placeholder exactly as written, including the hyphen and number. Keep the ID column in any table you return. Do not invent new placeholders or change their numbers.

## Mode 2: UNMASK
1. The user can drop the key and the file together, or one at a time; detect which is the key. A file is the key if its contents are a key file (JSON with this tool's format name), whatever its name. The tool detects the key's protection mode automatically: an unencrypted key is validated and loaded without asking for a passphrase; an encrypted key asks for its passphrase, then is decrypted and validated. Clear errors for a key that can't be unlocked (wrong passphrase, or changed or damaged), a key that fails validation, a prototype TEST key, and an encrypted key when passphrase protection is unavailable. Show the project label and date to confirm the right key.
2. Input is EITHER a .csv/.xlsx (any columns, order, headers, sheet) OR pasted text (AI-written paragraphs, emails, reports). For a multi-sheet .xlsx, the user picks one sheet, as in Mask. The restored file is a new workbook with one sheet named "Data", built the same way as the masked file (no properties, comments, hyperlinks, or formulas). Restored values are text cells; other cells keep their value, type, and number format.
3. Count how many labels from the key appear. If none, warn: "This key may not match this file."
4. Find labels everywhere (all cells, or the pasted text) using the shared matching function, and classify them:
   - **High confidence (auto-applied):** exact label form, any capitalization, that exists in the key.
   - **Needs a look:** near-variants such as "First 1", "First_1", "First1". Pre-check them when Title Case or ALL CAPS; leave them unchecked otherwise. Only near-variants of labels that exist in the key are listed. A near-variant of a label that is not in the key (e.g. "First 87" when the key has no First-87) is treated as ordinary text: it is not listed anywhere and is left unchanged.
   - **Not in key:** labels that match the pattern but aren't in the key (e.g. First-87 when the key stops at First-40). List them as "Not in your key — left unchanged (the AI may have invented these)."
   - No other fuzzy matching.
5. Show the Replacement Review component (below), with high-confidence groups collapsed and "Needs a look" and "Not in key" first.
6. Restore each label to its canonical original.
7. **Formula-injection protection for restored output** (AI output is untrusted):
   - CSV: any text cell that starts with `=`, `+`, `@`, a tab, or a carriage return, or with `-` when the cell is not a plain number, is prefixed with a single quote (`'`).
   - XLSX: all text is written as plain text cells, never formulas.
   - Tell the user how many cells were neutralized.
8. Download the unmasked file (`<label>_RESTORED.csv/.xlsx`), or show unmasked text with a Copy button. Warning: "The restored data contains real PII. Do not upload it to AI tools."
9. Summary: replacements per type, items reviewed, labels not in key, cells neutralized, and labels from the key never found (informational).

## Shared component: Replacement Review
- Group proposed replacements by value, with a checkbox per group and an expandable list of occurrences. Each occurrence shows about 40 characters of context with the match highlighted and its own checkbox.
- In Unmask, each label is its own group, for example "First-1 → Joe (14 times)". Labels that sit next to each other (such as "First-1 Last-1") are not combined into one full-name group.
- Sections: "Needs a look" (expanded, first) and "Confident" (collapsed, pre-checked).
- Buttons: "Apply checked," "Check all," "Uncheck all."
- Rendered as plain text only.

## Mode 3: VIEW KEY
Load a key; its protection mode is detected automatically. An unencrypted key is validated and shown without a passphrase; an encrypted key must be unlocked with its passphrase first. Show a searchable table: type, label, original (with spelling variants). Search ignores capitalization and accents. No download or export of the loaded key. When the user leaves the tab, clear the table and all loaded mapping data; returning requires choosing the key again (and, for an encrypted key, entering the passphrase again).

## UI
- Tabs: "Mask," "Unmask," "View key." Numbered steps, plain-language instructions, no jargon. Advanced options collapsed by default.
- Collapsible "Before using AI" checklist:
  - The original file stays in approved school storage.
  - Only the _MASKED file goes to AI.
  - Paste the "AI instructions" along with the file.
  - The key stays private, never next to the masked file. A key without a passphrase can be read by anyone who gets it.
  - Restored files never go to AI.
- Large click targets, high contrast, keyboard accessible, works at 1366x768 and on small screens.
- Clear errors: wrong file type, empty or corrupted file, wrong passphrase or changed key, invalid key, key from the early test version, passphrase protection unavailable, secure randomness unavailable, label-like text found in input, formulas without results.

## Testing
A self-test harness is built in step 1 and grows with each step. Each build step ends with all tests so far passing. Skipped tests do not count as passing.

### Sample data
A "Load sample data" button generates an entirely synthetic 40-row roster as .xlsx. No real people. Include these tricky cases:
- A title row above the headers.
- Duplicate first names, and the same person on several rows.
- IDs with leading zeros, a date column, and a percentage column whose underlying value has more decimals than displayed.
- A score column containing a 5-digit number.
- "Last, First" names, a middle name, a hyphenated last name, a hyphenated first name, a "Jr.", and accented names (José, Zoë).
- Mixed case and trailing spaces, blank cells, and a student named "Will".
- Emails, a formula cell with a cached result, and a cell comment.
- A Comments column mentioning students by first name, full name, possessive, lowercase ("check on joe"), and nickname, plus "They will finish the project at Lincoln Elementary."
- A planted leak in an unselected column: a fake-but-realistic parent email and a student's ID in the same cell as a label. The cell reads "Call the García family at <parent email> about <student ID>", so the label appears in that cell after the user fixes "García" with "Mask it everywhere".

### Planted-data test sets
Adapted from the test corpus of the open-source Redactor project (see README). Besides the sample data, the self-test has built-in synthetic test sets, made up like the sample data (no real people):
- **Positive sets:** small tables where every planted item is marked with what the tool must do with it: masked automatically, listed under "Needs a look" (checked or unchecked), a blocker of a named kind, or a warning of a named kind. Column-level warnings (ID-like column, unselected column that looks like PII) are listed per column.
- **Clean sets:** realistic tables and notes with no PII, including look-alikes: impossible SSNs, decimals, version numbers, dates and months, ordinary words that are also names, school words, number ranges and runs of years that resemble phone numbers, birthday words without a date, cue words without a number, and titles not followed by a name.

The check passes only when every planted item gets exactly the expected result, nothing unmarked in a positive set is reported, and the clean sets produce no free-text matches, blockers, or warnings. The self-test shows the counts, for example "36 of 36 planted items found as expected in 3 sets; 0 false alarms in 5 clean sets." The sets grow with later build steps: new detection features add planted items and clean look-alikes.

### "Run self-test" checks
Each check shows PASS, FAIL, or SKIPPED. A skipped check shows why (for example, "Passphrase protection is unavailable in this browser or page context"). The summary counts passed, failed, and skipped separately and never says "all checks passed" while any check was skipped. Encryption checks are skipped, not passed, when passphrase protection is unavailable. The self-tests can separately simulate passphrase protection being unavailable and secure randomness being unavailable, so both behaviors can be tested in a supported browser. The "page is in a secure context" check fails (it is not skipped) when the page lacks secure randomness or encryption.

Each check becomes required at the build step that builds the feature it tests. Checks marked **(step 6)** depend on step 6 features (View key, key reuse, drop-both-files unmasking) and become required in step 6.

- Cells the tool did not mask are byte-for-byte identical after mask then unmask, except that cells changed by formula protection must equal the original with a single quote (`'`) added in front. Masked cells restore to their canonical originals. Removed columns and formula-to-value conversion are excluded from comparison.
- Random round trip: 1,000 randomly generated values (names with accents, apostrophes, hyphens, mixed case, and IDs with leading zeros) mask and restore to their canonical originals.
- Same value → same label; different values never share a label; label numbers are not simply assigned in row order.
- A hyphenated first name gets one label; un-merging a merged spelling gives each spelling its own label.
- "will" and "Lincoln Elementary" are unchanged after masking. Lowercase "joe" appears in "Needs a look" and is masked when approved.
- The planted email and ID are BLOCKERS, even though their cell also contains a label, and download stays disabled until they are fixed. The legitimate 5-digit score is a warning only.
- **Planted-data test sets** (step 4): every planted item gets exactly its expected result, and the clean sets produce no findings (see Planted-data test sets).
- **Social Security numbers** (step 4): valid SSNs with dashes or spaces are blockers; impossible ones (000, 666, 900–999, 00 in the middle, 0000 at the end) and look-alikes are not; a 9-digit number without separators is a digit-string warning; "Mask it everywhere" masks an SSN as an ID.
- **Email addresses** (step 4): any email address that is not a label email is a blocker, in any column, even next to a label; label emails are not.
- **Contact details** (step 4): in free-text and kept columns, phone numbers, street addresses, birthdates and short IDs after a cue word, and names after a title are warnings; a titled name already masked to a label is not; their look-alikes in the clean sets produce nothing.
- With at least 12 first names: First-1 never matches inside First-12; "First-1's" restores correctly.
- Unmask on sample AI text: "First 3" lands in "Needs a look"; an invented "First-999" is listed as not in key and left unchanged.
- Restored CSV: cells starting with "=HYPERLINK(", "+", "@", and "-text" are neutralized; "-5" and "-3.2" are not.
- An input cell already containing "Last-3" blocks masking with a clear message.
- Dates stay dates; the percentage keeps full precision; blank cells stay blank; leading zeros in original IDs restore exactly.
- **Both key formats, Mask/Unmask round trip:** for the unencrypted format and the encrypted format, mask the sample data → save the key → load the key → unmask gives identical restored output.
- **Both key formats, View key and reuse (step 6):** for each format, View key shows the same entries, and reusing the key keeps existing labels and continues numbering for new values.
- **Several files with one key:** for each key format, mask three files in a row, reusing the newest key each time, with new values in files 2 and 3. Values already in the key keep their labels. The last key restores all three files and a merged file exactly. An older key lists the newer labels as not in the key.
- **Defaults and fields:** a new project's "Protect this key with a passphrase" checkbox starts unchecked, no passphrase fields are shown, and the key file name ends in `_UNENCRYPTED.pmkey.json`. Checking the box shows the passphrase fields; unchecking hides them. An unencrypted key loads in Unmask without asking for a passphrase (and in View key, step 6).
- **Encryption:** encryption round-trips; a wrong passphrase fails cleanly; two saves of the same key use different IVs and salts; an encrypted key file name is `<label>.pmkey.json`.
- **Passphrase handling:** the passphrase is used exactly as typed: a passphrase with a trailing space does not unlock a key made without it, and the same accented letter typed as one code point versus two does not unlock the other's key. 11 characters are rejected and 12 accepted, counted as code points (12 emoji are accepted). A passphrase that starts or ends with a space shows the hint but is allowed.
- **Authenticated metadata:** changing any authenticated field (project label, created, updated, salt), the IV, or the ciphertext of an encrypted key makes loading fail with a clear message.
- **Encryption parameters checked before key derivation:** an `iterations` value other than 600000 (including a huge one), invalid base64, a salt that isn't 16 bytes, an IV that isn't 12 bytes, a ciphertext shorter than 16 bytes, and a malformed date (in either format) are each rejected with a specific message, before any passphrase is asked for or key derivation runs.
- **No unencrypted fallback:** an encrypted key that fails to decrypt is never read as unencrypted, including when an `entries` field has been added to it or its `protection` value has been changed to `"none"`; both are rejected.
- **Invalid keys in either format:** each entry-validation failure (unknown type, label that doesn't fit its type, empty original, duplicate label, same original under two labels) is rejected both in an unencrypted key and inside a correctly encrypted key. Unknown `protection` values and mode/field mismatches are rejected. A prototype TEST key is rejected with the specific prototype message.
- **Reuse modes (step 6):** a reused encrypted key starts with protection checked and saves as an encrypted key that unlocks with the same passphrase (with a new salt and IV). Unchecking it shows the inline downgrade warning, and only then does it save unencrypted. A reused unencrypted key starts unchecked.
- **Earlier copies:** after an unencrypted key download, downloading an encrypted key shows the message about deleting the earlier unprotected copy.
- **Encryption unavailable (simulated):** the protection checkbox is disabled with the unavailability message; loading an encrypted key stops with that message; masking, saving, and unmasking with an unencrypted key still work.
- **Secure randomness unavailable (simulated, separately from encryption):** masking and all key saving are disabled with the secure-randomness message; unmasking with an unencrypted key still works. `Math.random` is never used as a substitute.
- **Labels stay put (step 8):** after a leak fix, an un-merge, and a column type change, every value keeps its label; an older masked file restores exactly with the newer key; no number is ever given to a different value.
- **Malformed CSV (step 8):** each malformed example stops with the row named; harmless quotation marks are kept exactly; Unmask only warns about extra cells.
- **Column headers (step 8):** known names in headers are blockers; other names, titled names, phone numbers, and long numbers are warnings that can be fixed with one click; ordinary headers produce nothing.
- **Key first (step 9):** the masked file can't be downloaded before the key, including after a leak fix.
- **Matching code (step 9):** the same code is in both file names; it is new when a key is reused; keys without a code still work.
- **Kept columns and formula warning (step 9):** every kept column is listed; formula-like CSV text gives a warning and is not changed.
- A corrupted .xlsx (truncated bytes) produces a clear error, not a crash.
- Performance: a generated 50,000-row, 10-column file with long comment cells masks and unmasks without freezing the page (apart from the .xlsx library step), and reports how long it took and the longest pause.
- No storage used: localStorage, sessionStorage, and IndexedDB are empty after a full mask and unmask.

## README.md
Cover:
- **Hosting.** Prefer a location the district controls (a district web server over https, or a district-owned GitHub Pages site), with a pinned version and a clear process for updates, since whoever can change the hosted files could change what the page does. It can also run offline with all four files in one folder.
- The pinned SheetJS version and source.
- How to verify in Chrome DevTools (Network tab) that no data is sent.
- Manual checks before rollout: Chrome on a Chromebook, Chrome on Windows, and Edge.
- **Both key file formats**, with every field, the `protection` values, the encryption parameters and their required sizes, how the passphrase is turned into bytes (UTF-8, exactly as typed, no trimming or normalization), and exactly which fields are authenticated and how the AAD is built, so keys stay readable and decryptable without this tool.
- **What each key format protects:**
  - Unencrypted: anyone who gets the file can read the mappings, and deliberate edits to it can't be detected. Convenient: no passphrase to forget.
  - Encrypted: the mappings can't be read without the passphrase, and changes to the entries or identifying fields are detected. Only as strong as the passphrase; a forgotten passphrase can't be recovered.
  - Downloading a protected key later does not protect or remove unprotected copies saved earlier; delete those copies from wherever they were saved or shared.
- **Masking several files with the same key:** reuse the newest key for each file; new values are added to the key, so download the key again after every file; unmask the combined result with the newest key.
- What "reversible" means (semantic restoration, as defined above).
- **Added in step 10:** the Content-Security-Policy as a server header for hosted copies; what the Network check can't prove; that one key across files lets someone link the same student between them, so unrelated projects should use separate keys; matching codes; and the release list (index.html, app.js, styles.css, xlsx.full.min.js, and README.md, leaving out .git, reports, keys, and data files).
- **Known limitations:**
  - It protects only what it is told about.
  - The leak check finds likely PII but cannot guarantee none remains.
  - Small-group re-identification is still possible.
  - Labels the AI alters beyond the near-variants won't unmask.
  - Lost keys or passphrases cannot be recovered.
  - An unencrypted key can be read by anyone who gets it, and deliberate edits to it can't be detected.
  - Leading zeros already lost in a source file can't be recovered.
  - A text formula with an empty saved result is treated as a blank cell.
  - With very large .xlsx files, the page can pause for a few seconds while the file is read or saved.
- **Credits:** the email-address pattern, the Social Security number rule, and the planted-data testing approach are adapted from Redactor (https://github.com/its30NA/redactor), MIT License, Copyright (c) 2026 Sina Kashani. Include Redactor's MIT license notice in the README.
- The idea of warning about phone numbers, street addresses, cue-word birthdates and IDs, and titled names inside sentences comes from Shush (https://github.com/adityaarsharma/shush), MIT License, Copyright (c) 2026 Aditya Sharma and Shush contributors. The patterns are this tool's own; credit Shush and include its MIT license notice in the README.

## Build order
Make sure each step works, and its tests pass, before moving on.
1. Self-test harness, plus CSV structured-column masking with header-row choice and a temporary TEST-format key download (replaced in step 3).
2. Unmask for files and pasted text, with label matching, near-variants, "not in key" reporting, and formula-injection protection.
3. Production key formats and shared validation, with optional passphrase encryption. Replace the temporary TEST-key format with the supported unencrypted and encrypted formats. Step 3 is complete only when these checks pass in a supported browser (skipped encryption checks do not count): both key formats with the Mask/Unmask round trip, key validation in both formats (including the prototype TEST-key message), authenticated metadata, encryption parameters checked before key derivation, passphrase handling, no unencrypted fallback, defaults and fields, earlier unprotected copies, encryption unavailable, secure randomness unavailable, and the encryption checks. View key and reuse checks become required in step 6.
4. Free-text masking with the Replacement Review component, extra words box, and leak check with blockers and warnings (including the email and Social Security number blockers), plus the planted-data test sets.
5. XLSX support with values, types, formats, and formula handling. The "Load sample data" button switches from CSV to .xlsx, with real dates, a percentage with extra decimals, a formula cell with a cached result, and a cell comment, so the step 5 checks can run on it.
6. Key reuse with continued numbering and protection-mode handling, the label-like-text check, the View key tab, the Copy AI instructions button, and drop-both-files unmasking. The checks marked (step 6) become required here.
7. Sample data completion, the full self-test list, performance test, README, and polish.
8. Labels that stay put when a file is masked again, malformed CSV checks, and leak-check warnings for column headers. The checks marked (step 8) become required here.
9. Key-first downloads, matching codes, the kept-column list, and the CSV formula warning. The checks marked (step 9) become required here.
10. Banner wording, README additions, and the release list.
