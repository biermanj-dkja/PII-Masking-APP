/* PII Mask & Unmask — app.js
 * Classic script (not an ES module) so the app works when opened from a local folder.
 * Everything runs in this browser tab. No network calls, no storage.
 * User data is only ever put on the page with textContent / createTextNode.
 */
(function () {
  'use strict';

  // ============================================================
  // 1. Constants
  // ============================================================

  const KEY_FORMAT_NAME = 'pii-mask-unmask-key';
  const KEY_FORMAT_VERSION = 1;

  // ---------- Key protection (build step 3) ----------
  const PROTECTION_NONE = 'none';
  const PROTECTION_PASSPHRASE = 'passphrase';
  // The fields each key format must have: exactly these, nothing more and nothing less.
  const KEY_COMMON_FIELDS = ['format', 'version', 'protection', 'projectLabel', 'created', 'updated'];
  const KEY_FIELDS_NONE = KEY_COMMON_FIELDS.concat(['entries']);
  const KEY_FIELDS_PASSPHRASE = KEY_COMMON_FIELDS.concat(['iterations', 'salt', 'iv', 'ciphertext']);
  const KEY_ONLY_IN_NONE = ['entries'];
  const KEY_ONLY_IN_PASSPHRASE = ['iterations', 'salt', 'iv', 'ciphertext'];

  // Encryption settings (Web Crypto: PBKDF2-SHA256 -> AES-GCM 256-bit, 128-bit tag).
  const KDF_ITERATIONS = 600000;
  const SALT_BYTES = 16;
  const IV_BYTES = 12;
  const TAG_BYTES = 16;
  const MIN_PASSPHRASE_CODE_POINTS = 12;

  // UTC date-time exactly as Date.prototype.toISOString writes it.
  const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
  // Standard base64 with correct "=" padding and nothing else (no spaces, no line breaks).
  const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

  // Messages whose wording comes from spec.md.
  const MSG_RANDOM_UNAVAILABLE = 'This browser can\'t generate the secure random numbers this tool needs, so masking is turned off. Try an up-to-date version of Chrome or Edge.';
  const MSG_ENCRYPTION_UNAVAILABLE = 'Passphrase protection is unavailable in this browser or page context. You can still mask and unmask using keys that are not protected by a passphrase.';
  const MSG_UNLOCK_FAILED = 'This key couldn\'t be unlocked. Either the passphrase is wrong, or the key file has been changed or damaged.';
  const MSG_PROTOTYPE_KEY = 'This key came from an early test version of this tool, which used a format that is no longer supported. It can\'t be used. Mask the original file again to make a new key.';
  const MSG_KEY_UNENCRYPTED_WARNING = 'This key is not encrypted. Anyone with this file can read the real names, IDs, and emails. NEVER upload it to an AI. Keep it in private school storage, separate from the masked file. If you lose the key, the data cannot be unmasked.';
  const MSG_KEY_ENCRYPTED_WARNING = 'This key can reveal the real data. NEVER upload it to an AI. Store it separately from the masked file, in a private location. If you lose the key or forget the passphrase, the data cannot be unmasked.';
  const MSG_EARLIER_UNPROTECTED_COPY = 'Downloading a protected key does not protect or remove the unprotected key you downloaded earlier. Delete that earlier copy from your Downloads folder and from anywhere you copied or shared it.';
  const MSG_PASSPHRASE_SPACE_HINT = 'Your passphrase starts or ends with a space. Spaces count, so you\'ll need to type it exactly the same way every time.';
  const CSV_FIX_HINT = 'Open the file in Excel or Google Sheets, check that row, save it again as "CSV UTF-8", and choose it again.';
  const EXTRA_CELL_ROWS_SHOWN = 5;
  const MSG_KEY_FIRST = 'The masked file is off until you download its key above. If you change anything in steps 1 to 3, download the key again.';
  const MSG_KEY_SAVED = 'Check that the key is in your Downloads folder, then move it to private school storage. This page can\'t tell where your browser saved it.';
  const MSG_LABELS_KEPT = 'Labels already given out stay the same. If you already downloaded files, download both again so they include this change.';
  const MSG_PASSPHRASE_TOO_SHORT = 'The passphrase must be at least 12 characters long.';
  const MSG_PASSPHRASE_MISMATCH = 'The two passphrases don\'t match. Type the same passphrase in both boxes, exactly the same way.';
  const MSG_REUSE_DOWNGRADE = 'This key was protected with a passphrase. If you download it without protection, anyone with the new file can read the real names, IDs, and emails. Your earlier protected key file is not changed.';

  // Text for the "Copy AI instructions" button (spec "Downloads"), exactly as spec.md gives it.
  const AI_INSTRUCTIONS = 'This file uses placeholder labels instead of real names and IDs (for example First-1, Last-1, ID-1, Email-1@masked.example). Keep every placeholder exactly as written, including the hyphen and number. Keep the ID column in any table you return. Do not invent new placeholders or change their numbers.';

  // Text in the masking input that already looks like a label (spec "Placeholder labels"):
  // First-, Last-, ID-, Email-, or Other- followed by digits, in any capitalization, and not
  // right after a letter or digit (the same boundary rule as label matching).
  const LABEL_LIKE_RE = /(?<![\p{L}\p{M}\p{N}])(?:first|last|id|email|other)-[0-9]+/giu;
  const LABEL_LIKE_SHOWN = 10;       // places listed by name when label-like text is found
  const KEY_SNIFF_BYTES = 1024;      // Unmask drop: bytes looked at to tell a key from other files
  const VIEW_PAGE_SIZE = 200;        // View key: rows drawn at a time

  // Label types stored in the key.
  const LABEL_TYPES = ['first', 'last', 'id', 'email', 'other'];
  const LABEL_PREFIX = { first: 'First', last: 'Last', id: 'ID', email: 'Email', other: 'Other' };
  const LABEL_TYPE_NAMES = { first: 'First names', last: 'Last names', id: 'IDs', email: 'Emails', other: 'Other words' };
  const LABEL_TYPE_SINGULAR = { first: 'First name', last: 'Last name', id: 'ID', email: 'Email', other: 'Other' };

  // Column types the user can pick.
  const COLUMN_TYPES = [
    { value: 'keep', text: 'Keep as-is' },
    { value: 'first', text: 'First name' },
    { value: 'last', text: 'Last name' },
    { value: 'full', text: 'Full name' },
    { value: 'id', text: 'ID number (any kind)' },
    { value: 'email', text: 'Email' },
    { value: 'free', text: 'Free text (scan for PII)' },
    { value: 'remove', text: 'Remove column entirely' }
  ];
  const COLUMN_TYPE_TEXT = {};
  COLUMN_TYPES.forEach(function (t) { COLUMN_TYPE_TEXT[t.value] = t.text; });

  // Column types whose whole cell is one value in the key.
  const SINGLE_VALUE_TYPES = new Set(['first', 'last', 'id', 'email']);

  const DEFAULT_EMAIL_DOMAIN = 'masked.example';
  const CHUNK_ROWS = 2000;          // rows processed before letting the page breathe
  const HEADER_SCAN_ROWS = 20;      // header auto-detect looks at this many rows
  const PREVIEW_ROWS = 5;

  // Name suffixes kept unchanged inside full names (compared without the period, any case).
  const NAME_SUFFIXES = new Set(['jr', 'sr', 'ii', 'iii']);
  // A "word" in a name: letters/marks/digits, with apostrophes allowed inside (O'Brien).
  const NAME_WORD_RE = /[\p{L}\p{M}\p{N}]+(?:['’][\p{L}\p{M}\p{N}]+)*/gu;
  // Two words joined by exactly one hyphen form a hyphenated name.
  const HYPHEN_ONLY_RE = /^[-‐]$/;

  const EMAIL_DOMAIN_RE = /^(?=.{3,100}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

  const GARBLED_WARNING = 'Some characters in this file look garbled (shown as �). The file may not be saved as UTF-8, so accented letters may be wrong. In Excel or Google Sheets, save it again as "CSV UTF-8" and choose the new file.';

  // ---------- Excel (.xlsx) files (build step 5) ----------
  // Wording of MSG_OTHER_SPREADSHEET comes from spec.md ("Reading and writing files").
  const MSG_OTHER_SPREADSHEET = 'This tool reads .xlsx and .csv files. Open the file in Excel or Google Sheets, save it as .xlsx or .csv, and try again.';
  const MSG_MACRO_FILE = 'Macro-enabled Excel files (like .xlsm) are not accepted, because they can contain hidden programs. Open the file in Excel or Google Sheets, save a copy as .xlsx (Excel Workbook) or .csv, and choose that copy.';
  const MSG_XLSX_DAMAGED = 'This Excel file couldn\'t be read. It may be damaged or only partly downloaded. Open it in Excel or Google Sheets, save it again as .xlsx, and try again.';
  const MSG_XLSX_OLD_OR_LOCKED = 'This file isn\'t a normal .xlsx file. It may be an older Excel format (.xls) or protected with a password. Open it in Excel or Google Sheets, remove any password, save it as .xlsx or .csv, and try again.';
  const MSG_XLSX_LIBRARY_MISSING = 'The Excel reader (the file xlsx.full.min.js) is missing, so .xlsx files can\'t be opened. Put xlsx.full.min.js in the same folder as index.html and reload the page, or use a .csv file.';
  const MSG_XLSX_WRITE_FAILED = 'The Excel file couldn\'t be created, so nothing was downloaded. A cell may hold more text than Excel allows (32,767 characters).';
  const XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
  const XLSX_OUTPUT_SHEET = 'Data';
  const XLSX_DATE1904_OFFSET = 1462;   // days between the 1900 and 1904 date systems
  const FORMULA_PROBLEMS_SHOWN = 10;  // cells listed by name in a formula problem message

  // ---------- Free text, extra words, leak check (build step 4) ----------
  const MSG_REVIEW_REMINDER = 'Small groups, unique traits, and school names can still help identify someone. The leak check finds likely PII but cannot guarantee none remains.';
  const EXTRA_WORD_MAX_LENGTH = 100;
  const LEAK_EXAMPLES = 3;            // examples shown per warning
  const BLOCKER_EXAMPLES = 3;         // places shown per blocker group
  const ID_LIKE_MIN_DIGITS = 5;

  // ---------- Unmask ----------
  // A restored cell starting with "-" is left alone only when it is a plain number like -5 or -3.2.
  const PLAIN_NUMBER_RE = /^-?(?:\d+\.?\d*|\.\d+)$/;
  const CONTEXT_CHARS = 20;         // characters shown on each side of a match in the review
  const REVIEW_PAGE_SIZE = 200;     // review rows drawn at a time ("Show more" draws the next batch)

  // ============================================================
  // 2. Small utilities
  // ============================================================

  /** An error whose message is written for the user, in plain language. */
  function UserError(message) {
    this.name = 'UserError';
    this.message = message;
  }
  UserError.prototype = Object.create(Error.prototype);
  UserError.prototype.constructor = UserError;

  function nextTick() {
    return new Promise(function (resolve) { setTimeout(resolve, 0); });
  }

  /** Waits until the browser has drawn the page once more (so a "Writing file..." message shows). */
  function untilPainted() {
    return new Promise(function (resolve) {
      let done = false;
      function finish() {
        if (done) return;
        done = true;
        setTimeout(resolve, 0);
      }
      requestAnimationFrame(finish);
      setTimeout(finish, 100); // in case the tab is not being drawn (for example, in the background)
    });
  }

  function isBlank(v) {
    return v == null || String(v).trim() === '';
  }

  /** The spelling we store: Unicode-normalized, trimmed, inner spaces collapsed. */
  function displayForm(v) {
    return String(v).normalize('NFC').trim().replace(/\s+/g, ' ');
  }

  /** The comparison form: same as displayForm but ignoring capitalization. */
  function normalizeValue(v) {
    return displayForm(v).toLowerCase();
  }

  function todayISO() {
    const d = new Date();
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    return d.getFullYear() + '-' + mm + '-' + dd;
  }

  function defaultProjectLabel() {
    return 'masked-' + todayISO();
  }

  /** Turns a project label into a safe file name part. Returns '' if nothing usable is left. */
  function sanitizeForFilename(label) {
    // The matching code is never cut off, however long the label is.
    const code = fileCodeOf(label);
    if (code) return sanitizeForFilename(withoutFileCode(label)) + '_code-' + code;
    return String(label)
      .normalize('NFC')
      .trim()
      .replace(/[^\p{L}\p{N}._-]+/gu, '-')
      .replace(/-{2,}/g, '-')
      .replace(/^[-._]+|[-._]+$/g, '')
      .slice(0, 60);
  }

  // ---------- Matching code (build step 9) ----------
  // Four random characters at the end of the project label, so a masked file and its key show
  // the same code in their names. Letters and digits that look alike are left out, and so are
  // vowels, so a code never spells a word.
  const FILE_CODE_CHARS = '34679CDFGHJKMNPQRTVWXY';
  const FILE_CODE_RE = /_code-([A-Z0-9]{4})$/;

  function makeFileCode() {
    let s = '';
    for (let i = 0; i < 4; i++) s += FILE_CODE_CHARS.charAt(randomInt(FILE_CODE_CHARS.length));
    return s;
  }

  /** The matching code at the end of a project label, or '' (keys made before step 9 have none). */
  function fileCodeOf(label) {
    const m = FILE_CODE_RE.exec(String(label));
    return m ? m[1] : '';
  }

  function withoutFileCode(label) {
    return String(label).replace(FILE_CODE_RE, '');
  }

  function maskedFileName(projectLabel, ext) {
    return sanitizeForFilename(projectLabel) + '_MASKED.' + ext;
  }

  /** Key file names (spec "Downloads"). */
  function unencryptedKeyFileName(projectLabel) {
    return sanitizeForFilename(projectLabel) + '_UNENCRYPTED.pmkey.json';
  }

  function encryptedKeyFileName(projectLabel) {
    return sanitizeForFilename(projectLabel) + '.pmkey.json';
  }

  function keyFileName(projectLabel, protection) {
    return protection === PROTECTION_PASSPHRASE ? encryptedKeyFileName(projectLabel) : unencryptedKeyFileName(projectLabel);
  }

  function restoredFileName(projectLabel, ext) {
    return (sanitizeForFilename(projectLabel) || 'unmasked') + '_RESTORED.' + ext;
  }

  /**
   * Which kind of spreadsheet a chosen file is, from its name (spec "Reading and writing files"):
   * { kind: 'csv' | 'xlsx' } or { kind: '', problem: <plain-language message> }.
   * Only .csv and .xlsx are accepted. Macro-enabled files get their own message.
   */
  function spreadsheetKind(name) {
    const lower = String(name || '').toLowerCase().trim();
    if (/\.(xlsm|xltm|xlam|xla|xlm|xlt)$/.test(lower)) return { kind: '', problem: MSG_MACRO_FILE };
    if (/\.xlsx$/.test(lower)) return { kind: 'xlsx', problem: '' };
    if (/\.csv$/.test(lower)) return { kind: 'csv', problem: '' };
    if (/\.(xls|xlsb|xltx|ods|fods|numbers|xlw|xml|sxc|dif|slk|sylk|wk[1-4s]|wb[1-3]|qpw|et|dbf|prn|tsv|txt)$/.test(lower)) {
      return { kind: '', problem: MSG_OTHER_SPREADSHEET };
    }
    return { kind: '', problem: 'This tool reads .xlsx and .csv files. The file you chose isn\'t one of these.' };
  }

  /** Returns a plain-language problem with a chosen file's name, or '' if it is a .csv or .xlsx file. */
  function fileNameProblem(name) {
    return spreadsheetKind(name).problem;
  }

  function columnLetter(index) {
    let n = index + 1;
    let s = '';
    while (n > 0) {
      const r = (n - 1) % 26;
      s = String.fromCharCode(65 + r) + s;
      n = Math.floor((n - 1) / 26);
    }
    return s;
  }

  function plural(n, one, many) {
    return n + ' ' + (n === 1 ? one : many);
  }

  // ---------- Browser capabilities ----------
  // Checked separately, because they can be missing for different reasons (spec
  // "Non-negotiable privacy and security rules"). The self-test can simulate either one
  // being missing. The real values are kept in `detected` so they can be put back.
  const caps = {
    random: false,      // crypto.getRandomValues: needed for masking and saving keys
    encryption: false,  // isSecureContext + crypto.subtle: needed for passphrase protection
    detected: { random: false, encryption: false }
  };

  function requireSecureRandom() {
    if (!caps.random) throw new UserError(MSG_RANDOM_UNAVAILABLE);
  }

  function requireEncryption() {
    if (!caps.encryption) throw new UserError(MSG_ENCRYPTION_UNAVAILABLE);
  }

  // ---------- Secure randomness ----------
  // Only crypto.getRandomValues is used. If it is unavailable, these functions refuse to
  // work; nothing ever falls back to Math.random.

  /** n bytes from the browser's secure random number generator. */
  function randomBytes(n) {
    requireSecureRandom();
    const out = new Uint8Array(n);
    crypto.getRandomValues(out);
    return out;
  }

  /** Uniform random integer in [0, n). */
  function randomInt(n) {
    requireSecureRandom();
    if (n <= 1) return 0;
    const limit = Math.floor(0x100000000 / n) * n;
    const buf = new Uint32Array(1);
    let x;
    do {
      crypto.getRandomValues(buf);
      x = buf[0];
    } while (x >= limit);
    return x % n;
  }

  /** Fisher–Yates shuffle in place. */
  function shuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  // ============================================================
  // 3. Labels
  // ============================================================

  function makeLabel(type, number, emailDomain) {
    if (type === 'email') return 'Email-' + number + '@' + emailDomain;
    return LABEL_PREFIX[type] + '-' + number;
  }

  /** Returns the label number, or NaN if the label doesn't fit its type's pattern. */
  function labelNumber(type, label) {
    const re = type === 'email'
      ? /^Email-([1-9][0-9]*)@[a-z0-9.-]+$/i
      : new RegExp('^' + LABEL_PREFIX[type] + '-([1-9][0-9]*)$');
    const m = re.exec(label);
    return m ? parseInt(m[1], 10) : NaN;
  }

  // ============================================================
  // 4. CSV reading and writing
  // ============================================================

  /**
   * Decodes CSV file bytes as UTF-8 (a byte-order mark, if present, is removed).
   * Returns { text, garbled } where garbled means U+FFFD replacement characters were found.
   */
  function decodeCsvBytes(buffer) {
    const bytes = new Uint8Array(buffer);
    if (bytes.length === 0) throw new UserError('This file is empty.');
    if ((bytes[0] === 0xFF && bytes[1] === 0xFE) || (bytes[0] === 0xFE && bytes[1] === 0xFF)) {
      throw new UserError('This file is saved as "UTF-16" (sometimes called "Unicode Text"). Please save it again as "CSV UTF-8" and choose the new file.');
    }
    if (bytes[0] === 0x50 && bytes[1] === 0x4B && bytes[2] === 0x03 && bytes[3] === 0x04) {
      throw new UserError('This file is really an Excel workbook, even though its name ends in .csv. Open it in Excel or Google Sheets and save or download it as "CSV UTF-8".');
    }
    const text = new TextDecoder('utf-8').decode(bytes);
    if (text.indexOf('\u0000') !== -1) {
      throw new UserError('This doesn\'t look like a CSV text file. It may be damaged or a different kind of file.');
    }
    if (text.trim() === '') throw new UserError('This file is empty.');
    return { text: text, garbled: text.indexOf('�') !== -1 };
  }

  /**
   * Parses up to maxRows CSV records starting at character position pos.
   * Every cell stays raw text (no number or date conversion).
   * Quotation marks inside an unquoted cell (such as 6'2") are kept as they are, but quotation
   * marks that leave it unclear where a cell ends stop the read (build step 8): text after a
   * closing quotation mark, or a cell that starts with spaces and an opening one that isn't closed.
   * rowsBefore is how many records came before this chunk, so messages can name the row.
   * Returns { rows, pos, done }. Throws UserError if a quoted cell is never closed.
   */
  function parseCsvChunk(text, pos, maxRows, rowsBefore) {
    const rows = [];
    function damaged(what) {
      return new UserError('This CSV file looks damaged near row ' + ((rowsBefore || 0) + rows.length + 1) + ': ' + what + ' ' + CSV_FIX_HINT);
    }
    const len = text.length;
    const delimRe = /[,\r\n]/g;
    while (pos < len && rows.length < maxRows) {
      const row = [];
      let rowDone = false;
      while (!rowDone) {
        let field;
        if (text.charCodeAt(pos) === 34) { // opening quote
          let start = pos + 1;
          field = '';
          for (;;) {
            const q = text.indexOf('"', start);
            if (q === -1) {
              throw damaged('a quotation mark (") is opened but never closed.');
            }
            field += text.slice(start, q);
            if (text.charCodeAt(q + 1) === 34) { // escaped quote ""
              field += '"';
              start = q + 2;
              continue;
            }
            pos = q + 1;
            break;
          }
          // Only spaces may follow the closing quote (they are kept).
          delimRe.lastIndex = pos;
          const m = delimRe.exec(text);
          const end = m ? m.index : len;
          if (end > pos) {
            const extra = text.slice(pos, end);
            if (/\S/.test(extra)) throw damaged('there is text right after a closing quotation mark ("), so the tool can\'t tell where the cell ends.');
            field += extra;
          }
          pos = end;
        } else {
          delimRe.lastIndex = pos;
          const m = delimRe.exec(text);
          const end = m ? m.index : len;
          field = text.slice(pos, end);
          if (hasUnclosedSpacedQuote(field)) {
            throw damaged('a cell starts with a space and then a quotation mark ("), so the tool can\'t tell where the cell ends.');
          }
          pos = end;
        }
        row.push(field);
        if (pos >= len) {
          rowDone = true;
        } else {
          const c = text.charCodeAt(pos);
          if (c === 44) { // comma
            pos++;
            if (pos >= len) { row.push(''); rowDone = true; }
          } else { // line break
            pos += (c === 13 && text.charCodeAt(pos + 1) === 10) ? 2 : 1;
            rowDone = true;
          }
        }
      }
      rows.push(row);
    }
    return { rows: rows, pos: pos, done: pos >= len };
  }

  /**
   * True for an unquoted cell that starts with spaces and then a quotation mark that isn't closed
   * in the same cell, like the first half of: Ana, "Lopez, Ruiz". A doubled "" is not a closing mark.
   */
  function hasUnclosedSpacedQuote(field) {
    const m = /^\s+"/.exec(field);
    return !!m && field.slice(m[0].length).replace(/""/g, '').indexOf('"') === -1;
  }

  /**
   * CSV rows with something in a cell beyond the last column of the row at baseIndex (build step 8).
   * Such rows don't line up, so a name can sit under the wrong heading.
   * Returns { total, rows: [row numbers in the file, at most limit], width }.
   */
  function rowsWithExtraCells(allRows, baseIndex, limit) {
    const width = allRows[baseIndex].length;
    const out = { total: 0, rows: [], width: width };
    for (let r = baseIndex + 1; r < allRows.length; r++) {
      const row = allRows[r];
      for (let c = width; c < row.length; c++) {
        if (isBlank(row[c])) continue;
        out.total++;
        if (out.rows.length < limit) out.rows.push(r + 1);
        break;
      }
    }
    return out;
  }

  /** "row 3" or "rows 3, 8, and 4 more". */
  function extraCellRowsText(found) {
    const more = found.total - found.rows.length;
    return (found.total === 1 ? 'row ' : 'rows ') + found.rows.join(', ') + (more > 0 ? ', and ' + more + ' more' : '');
  }

  /** The message that stops masking when CSV rows don't line up with the headers, or ''. */
  function extraCellsProblem(m) {
    if (!m || m.format !== 'csv' || !m.allRows || !m.table) return '';
    const found = rowsWithExtraCells(m.allRows, m.headerIndex, EXTRA_CELL_ROWS_SHOWN);
    if (!found.total) return '';
    return 'Some rows in this CSV file have more cells than the header row (row ' + (m.headerIndex + 1) + ', with ' + plural(found.width, 'cell', 'cells') +
      '), so a name could be in the wrong column: ' + extraCellRowsText(found) + '. Masking is stopped. If row ' + (m.headerIndex + 1) +
      ' isn\'t the header row, change it under "More options" in step 1. Otherwise: ' + CSV_FIX_HINT;
  }

  /** Parses a whole CSV text in chunks, reporting progress (0..1). */
  async function parseCsvAsync(text, onProgress) {
    let pos = 0;
    let all = [];
    for (;;) {
      const r = parseCsvChunk(text, pos, CHUNK_ROWS, all.length);
      for (let i = 0; i < r.rows.length; i++) all.push(r.rows[i]);
      pos = r.pos;
      if (onProgress) onProgress(text.length ? pos / text.length : 1);
      if (r.done) break;
      await nextTick();
    }
    return all;
  }

  function csvEscape(v) {
    const s = v == null ? '' : String(v);
    if (/[",\r\n]/.test(s) || /^\s|\s$/.test(s)) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  /** Writes rows as CSV text (CRLF line endings, no byte-order mark). */
  function writeCsvText(rows) {
    const lines = new Array(rows.length);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const cells = new Array(r.length);
      for (let j = 0; j < r.length; j++) cells[j] = csvEscape(r[j]);
      lines[i] = cells.join(',');
    }
    return lines.join('\r\n') + '\r\n';
  }

  /** CSV download blob: UTF-8 with a byte-order mark (so Excel reads accents correctly). */
  function makeCsvBlob(rows) {
    return new Blob(['﻿', writeCsvText(rows)], { type: 'text/csv;charset=utf-8' });
  }

  // ============================================================
  // 4a. Excel (.xlsx) reading and writing (build step 5)
  // ============================================================
  // Reading: every cell is read as the text Excel shows (its "displayed text"), and that text
  // is what the rest of the tool works with: previews, header detection, masking, free-text
  // scanning, and the leak check. Alongside it, each cell's underlying value, type, and number
  // format are kept, so cells the tool doesn't change can be written back exactly.
  // Writing: always a brand-new workbook with one sheet named "Data". Only value, type, and
  // number format are ever copied, so comments, hyperlinks, formulas, styles, named ranges,
  // other sheets, and workbook properties can't be carried over.

  /** The SheetJS library (xlsx.full.min.js), or a clear error if it isn't loaded. */
  function xlsxLib() {
    const X = window.XLSX;
    if (!X || typeof X.read !== 'function' || typeof X.write !== 'function') throw new UserError(MSG_XLSX_LIBRARY_MISSING);
    return X;
  }

  /**
   * The names of the files inside a .zip container (an .xlsx file is a .zip), read from its
   * table of contents at the end of the file. Returns null if the table of contents is missing
   * or doesn't fit the file, which is what a damaged or cut-off file looks like.
   */
  function zipEntryNames(bytes) {
    const n = bytes.length;
    if (n < 22) return null;
    const u16 = function (p) { return bytes[p] | (bytes[p + 1] << 8); };
    const u32 = function (p) { return (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) | (bytes[p + 3] << 24)) >>> 0; };
    // The end record is in the last 22 + 65,535 bytes (it can be followed by a comment).
    let eocd = -1;
    for (let p = n - 22; p >= Math.max(0, n - 22 - 65535); p--) {
      if (bytes[p] === 0x50 && bytes[p + 1] === 0x4B && bytes[p + 2] === 0x05 && bytes[p + 3] === 0x06) { eocd = p; break; }
    }
    if (eocd < 0) return null;
    const count = u16(eocd + 10);
    const size = u32(eocd + 12);
    const offset = u32(eocd + 16);
    if (offset + size > eocd) return null;
    const names = [];
    const decoder = new TextDecoder('utf-8');
    let p = offset;
    for (let i = 0; i < count; i++) {
      if (p + 46 > eocd || u32(p) !== 0x02014B50) return null;
      const nameLen = u16(p + 28);
      const extraLen = u16(p + 30);
      const commentLen = u16(p + 32);
      const localOffset = u32(p + 42);
      if (p + 46 + nameLen > eocd || localOffset + 30 > offset) return null;
      if (u32(localOffset) !== 0x04034B50) return null; // the file it points to must really be there
      names.push(decoder.decode(bytes.subarray(p + 46, p + 46 + nameLen)));
      p += 46 + nameLen + extraLen + commentLen;
    }
    return names;
  }

  /**
   * Checks that file bytes are a normal .xlsx workbook before anything tries to read it.
   * Throws a plain-language UserError for damaged files, older or password-protected files,
   * other spreadsheet formats, and macro-enabled workbooks (even when renamed to .xlsx).
   */
  function checkXlsxContainer(bytes) {
    if (bytes.length === 0) throw new UserError('This file is empty.');
    if (bytes.length >= 4 && bytes[0] === 0xD0 && bytes[1] === 0xCF && bytes[2] === 0x11 && bytes[3] === 0xE0) {
      throw new UserError(MSG_XLSX_OLD_OR_LOCKED);
    }
    if (!(bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4B && bytes[2] === 0x03 && bytes[3] === 0x04)) {
      throw new UserError(MSG_XLSX_DAMAGED);
    }
    const names = zipEntryNames(bytes);
    if (!names) throw new UserError(MSG_XLSX_DAMAGED);
    const lower = new Set(names.map(function (s) { return s.toLowerCase().replace(/^\/+/, ''); }));
    const any = function (re) { return names.some(function (s) { return re.test(s); }); };
    if (any(/(^|\/)vbaProject\.bin$/i) || any(/(^|\/)vbaData\.xml$/i) || any(/^xl\/macrosheets\//i)) throw new UserError(MSG_MACRO_FILE);
    if (lower.has('xl/workbook.bin')) throw new UserError(MSG_OTHER_SPREADSHEET); // .xlsb renamed to .xlsx
    if (lower.has('mimetype') || lower.has('content.xml') || lower.has('index.xml')) throw new UserError(MSG_OTHER_SPREADSHEET); // .ods, .numbers
    if (!lower.has('[content_types].xml') || !lower.has('xl/workbook.xml')) throw new UserError(MSG_XLSX_DAMAGED);
  }

  /** Reads .xlsx bytes into a SheetJS workbook, or throws a plain-language UserError. */
  /**
   * The spreadsheet library reads and writes a whole .xlsx file in one step, and the page can't
   * respond during it (spec: the one allowed exception to staying responsive). While the
   * self-test's performance check runs, each such step is noted here, with the progress text the
   * page showed when it started, so the check can tell these pauses apart from the tool's own.
   */
  function libraryStepStart(kind) {
    const hook = state.perfHook;
    if (!hook) return null;
    const step = { kind: kind, start: performance.now(), end: 0, shown: visibleWorkingText() };
    hook.steps.push(step);
    return step;
  }

  function libraryStepEnd(step) {
    if (step) step.end = performance.now();
  }

  /** The "Reading file..." / "Writing file..." texts the page shows right now. */
  function visibleWorkingText() {
    const out = [];
    [['mask-read-progress', 'mask-read-progress-text'], ['unmask-scan-progress', 'unmask-scan-progress-text'],
      [null, 'mask-write-status'], [null, 'unmask-write-status']].forEach(function (p) {
      if (p[0] && $(p[0]).hidden) return;
      const t = $(p[1]).textContent;
      if (t) out.push(t);
    });
    return out.join(' | ');
  }

  function readXlsxWorkbook(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    checkXlsxContainer(bytes);
    const X = xlsxLib();
    let wb;
    const step = libraryStepStart('read');
    try {
      wb = X.read(bytes, {
        type: 'array',
        dense: true,        // rows as arrays: faster and smaller for big sheets
        cellFormula: true,  // so formulas without a saved result can be found
        cellNF: true,       // number formats
        cellText: true,     // displayed text
        cellDates: false,   // dates stay Excel date numbers with their date format
        sheetStubs: true,   // keeps formula cells that have no saved result
        cellHTML: false,
        bookVBA: true
      });
    } catch (e) {
      throw new UserError(MSG_XLSX_DAMAGED);
    } finally {
      libraryStepEnd(step);
    }
    if (!wb || !Array.isArray(wb.SheetNames) || wb.SheetNames.length === 0 || !wb.Sheets) throw new UserError(MSG_XLSX_DAMAGED);
    if (wb.vbaraw) throw new UserError(MSG_MACRO_FILE);
    return wb;
  }

  /** Every sheet in a workbook, including hidden ones: [{ name, hidden }] (hidden: 0 visible, 1 hidden, 2 very hidden). */
  function workbookSheets(wb) {
    const info = (wb.Workbook && Array.isArray(wb.Workbook.Sheets)) ? wb.Workbook.Sheets : [];
    return wb.SheetNames.map(function (name, i) {
      const h = info[i] && info[i].Hidden ? Number(info[i].Hidden) : 0;
      return { name: String(name), hidden: h === 1 || h === 2 ? h : 0 };
    });
  }

  /** The sheet picked to start with: the first visible one. */
  function defaultSheetIndex(sheets) {
    for (let i = 0; i < sheets.length; i++) if (!sheets[i].hidden) return i;
    return 0;
  }

  function sheetOptionText(s) {
    return s.name + (s.hidden === 2 ? ' (very hidden)' : (s.hidden ? ' (hidden)' : ''));
  }

  function workbookUses1904(wb) {
    return !!(wb && wb.Workbook && wb.Workbook.WBProps && wb.Workbook.WBProps.date1904);
  }

  /** "B7" style cell name, from 0-based row and column. */
  function cellName(r, c) {
    return columnLetter(c) + (r + 1);
  }

  /**
   * One cell of a sheet as { text, cell, problem }:
   *  text     the displayed text, as Excel shows it ('' for a blank cell)
   *  cell     what may be written back for a cell kept unchanged: { t, v, z } only, or null
   *  problem  'no-result' (a formula with no saved result) or 'error' (an error value), or ''
   * Dates in a workbook that uses the 1904 date system are moved to the 1900 system, which
   * the new workbook uses, so they still show the same date.
   */
  function readXlsxCell(src, date1904) {
    if (!src) return { text: '', cell: null, problem: '' };
    if (src.t === 'z') {
      if (src.f) return { text: '', cell: null, problem: 'no-result' };
      return { text: '', cell: null, problem: '' };
    }
    if (src.t === 'e') {
      return { text: src.w != null ? String(src.w) : '#ERROR', cell: null, problem: 'error' };
    }
    let text;
    if (src.w != null) text = String(src.w);
    else if (src.v == null) text = '';
    else if (src.t === 'b') text = src.v ? 'TRUE' : 'FALSE';
    else text = String(src.v);
    let cell = null;
    if (src.t === 's') {
      cell = { t: 's', v: src.v == null ? '' : String(src.v) };
    } else if (src.t === 'n' && typeof src.v === 'number' && isFinite(src.v)) {
      cell = { t: 'n', v: src.v };
      if (typeof src.z === 'string' && src.z !== '' && src.z !== 'General') {
        cell.z = src.z;
        if (date1904 && window.XLSX && window.XLSX.SSF && window.XLSX.SSF.is_date(src.z)) cell.v = src.v + XLSX_DATE1904_OFFSET;
      }
    } else if (src.t === 'b') {
      cell = { t: 'b', v: !!src.v };
    } else if (text !== '') {
      cell = { t: 's', v: text }; // any other kind of value is kept as the text Excel shows
    }
    if (cell && cell.t === 's' && cell.v === '' && text === '') cell = null;
    return { text: text, cell: cell, problem: '' };
  }

  /**
   * Reads one sheet into a grid that starts at cell A1, so row and column numbers match Excel.
   * Returns { rows, cells, problems }: rows[r][c] is the displayed text, cells[r][c] the value to
   * write back if the cell is kept unchanged (or null), and problems lists formula cells with no
   * saved result or with an error: [{ r, c, kind, text }].
   */
  async function sheetToGrid(wb, sheetIndex, onProgress) {
    const report = onProgress || function () {};
    const name = wb.SheetNames[sheetIndex];
    const ws = wb.Sheets[name];
    const date1904 = workbookUses1904(wb);
    let data = ws && ws['!data'];
    if (ws && !data && ws['!ref']) {
      // Not read in rows-as-arrays form: build the rows from cell names.
      const X = xlsxLib();
      const range = X.utils.decode_range(ws['!ref']);
      data = [];
      for (let r = 0; r <= range.e.r; r++) {
        const row = [];
        for (let c = 0; c <= range.e.c; c++) { const cell = ws[X.utils.encode_cell({ r: r, c: c })]; if (cell) row[c] = cell; }
        data.push(row);
      }
    }
    data = data || [];
    // The real extent: the last row and column holding anything (formatting alone doesn't count).
    let lastRow = -1;
    let lastCol = -1;
    for (let r = 0; r < data.length; r++) {
      const row = data[r];
      if (!row) continue;
      for (let c = row.length - 1; c >= 0; c--) {
        const src = row[c];
        if (src && (src.t !== 'z' || src.f)) {
          if (r > lastRow) lastRow = r;
          if (c > lastCol) lastCol = c;
          break;
        }
      }
    }
    const width = lastCol + 1;
    const rows = new Array(lastRow + 1);
    const cells = new Array(lastRow + 1);
    const problems = [];
    for (let start = 0; start <= lastRow; start += CHUNK_ROWS) {
      const end = Math.min(lastRow + 1, start + CHUNK_ROWS);
      for (let r = start; r < end; r++) {
        const src = data[r] || [];
        const textRow = new Array(width);
        const cellRow = new Array(width);
        for (let c = 0; c < width; c++) {
          const x = readXlsxCell(src[c], date1904);
          textRow[c] = x.text;
          cellRow[c] = x.cell;
          if (x.problem) problems.push({ r: r, c: c, kind: x.problem, text: x.text });
        }
        rows[r] = textRow;
        cells[r] = cellRow;
      }
      report(lastRow >= 0 ? end / (lastRow + 1) : 1);
      await nextTick();
    }
    return { rows: rows, cells: cells, problems: problems };
  }

  /** One line about a formula problem cell, e.g. 'Cell D7 (column "Total"): the formula has no saved result.' */
  function formulaProblemLine(p, columnName) {
    const where = 'Cell ' + cellName(p.r, p.c) + (columnName ? ' (column "' + columnName + '")' : '');
    return where + ': ' + (p.kind === 'no-result'
      ? 'the formula has no saved result.'
      : 'shows an error (' + (p.text || '#ERROR') + ').');
  }

  /**
   * A General-format number that Excel shows in scientific notation (like 1.23457E+11) has lost
   * digits in its displayed text, so two different values could look the same.
   */
  function isShortenedNumberText(cell, text) {
    return !!cell && cell.t === 'n' && /^-?\d+(?:\.\d+)?E[+-]?\d+$/i.test(text);
  }

  /**
   * Builds an .xlsx download: a new workbook with one sheet named "Data" and nothing else.
   * rows[r][c] is the text for each cell. originalCell(r, c, text), if given, returns the
   * original { t, v, z } for a cell that is unchanged (written with its value, type, and number
   * format), or null; every other non-empty cell is written as a plain text cell. No cell is
   * ever written as a formula.
   */
  function makeXlsxBlob(rows, originalCell) {
    const X = xlsxLib();
    const data = new Array(rows.length);
    let lastCol = -1;
    for (let r = 0; r < rows.length; r++) {
      const row = rows[r] || [];
      const out = [];
      for (let c = 0; c < row.length; c++) {
        const text = row[c] == null ? '' : String(row[c]);
        const orig = originalCell ? originalCell(r, c, text) : null;
        let cell = null;
        if (orig) {
          if (orig.t === 'n') {
            cell = { t: 'n', v: orig.v };
            if (orig.z) cell.z = orig.z;
          } else if (orig.t === 'b') {
            cell = { t: 'b', v: !!orig.v };
          } else if (orig.t === 's') {
            cell = { t: 's', v: String(orig.v) };
          } else {
            throw new Error('Internal error: unexpected cell type while writing the Excel file.');
          }
        } else if (text !== '') {
          cell = { t: 's', v: text };
        }
        if (cell) {
          out[c] = cell;
          if (c > lastCol) lastCol = c;
        }
      }
      data[r] = out;
    }
    const ws = { '!data': data };
    ws['!ref'] = X.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: Math.max(0, rows.length - 1), c: Math.max(0, lastCol) } });
    const wb = X.utils.book_new();
    X.utils.book_append_sheet(wb, ws, XLSX_OUTPUT_SHEET);
    let out;
    const step = libraryStepStart('write');
    try {
      // bookSST: text is stored as shared strings (plain text cells, never formula results).
      out = X.write(wb, { type: 'array', bookType: 'xlsx', bookSST: true, compression: true });
    } catch (e) {
      throw new UserError(MSG_XLSX_WRITE_FAILED);
    } finally {
      libraryStepEnd(step);
    }
    return new Blob([out], { type: XLSX_MIME });
  }

  // ============================================================
  // 5. Table shape: header detection and column suggestions
  // ============================================================

  function countNonEmpty(row) {
    let n = 0;
    for (let i = 0; i < row.length; i++) if (!isBlank(row[i])) n++;
    return n;
  }

  /** Guesses which row holds the column names (0-based). */
  function detectHeaderRow(allRows, onlyRowsThisLong) {
    const limit = Math.min(allRows.length, HEADER_SCAN_ROWS);
    const counts = [];
    let max = 0;
    for (let i = 0; i < limit; i++) {
      const c = countNonEmpty(allRows[i]);
      counts.push(c);
      if (c > max) max = c;
    }
    if (max === 0) return 0;
    const need = Math.max(1, Math.ceil(max * 0.8));
    for (let i = 0; i < limit; i++) {
      if (onlyRowsThisLong ? (allRows[i].length !== onlyRowsThisLong || counts[i] < onlyRowsThisLong * 0.8) : counts[i] < need) continue;
      const cells = allRows[i].filter(function (v) { return !isBlank(v); });
      const textLike = cells.filter(function (v) { return !/^[\s\d.,$%/:+-]+$/.test(v); }).length;
      if (textLike >= cells.length / 2) return i;
    }
    return onlyRowsThisLong ? -1 : 0;
  }

  /**
   * The header row of a CSV file. A malformed row with too many cells can look like the fullest
   * row, and then the real headers and the rows above it would be dropped. So a guess that is
   * longer than most rows gives way to an earlier row of the usual length (build step 8).
   */
  function detectCsvHeaderRow(allRows) {
    const guess = detectHeaderRow(allRows);
    const lengths = new Map();
    allRows.slice(0, HEADER_SCAN_ROWS).forEach(function (r) { lengths.set(r.length, (lengths.get(r.length) || 0) + 1); });
    let usual = 0;
    lengths.forEach(function (n, len) { if (len > 1 && (!usual || n > lengths.get(usual))) usual = len; });
    if (!usual || allRows[guess].length <= usual) return guess;
    const earlier = detectHeaderRow(allRows, usual);
    return earlier !== -1 && earlier < guess ? earlier : guess;
  }

  /**
   * Builds the working table from all parsed rows and the chosen header row.
   * For an .xlsx file, allCells (same shape as allRows) holds each cell's value, type, and
   * number format; the table keeps the matching headerCells and cells for writing the output.
   */
  function buildTable(allRows, headerIndex, allCells) {
    let width = 0;
    for (let i = headerIndex; i < allRows.length; i++) {
      if (allRows[i].length > width) width = allRows[i].length;
    }
    const headerRaw = allRows[headerIndex] || [];
    const headers = [];
    for (let c = 0; c < width; c++) headers.push(headerRaw[c] == null ? '' : headerRaw[c]);
    const table = {
      headers: headers,
      rows: allRows.slice(headerIndex + 1),
      width: width,
      droppedAbove: headerIndex,
      droppedRows: allRows.slice(0, headerIndex)
    };
    if (allCells) {
      table.headerCells = allCells[headerIndex] || [];
      table.cells = allCells.slice(headerIndex + 1);
    }
    return table;
  }

  function columnDisplayName(headers, c) {
    const h = displayForm(headers[c] || '');
    return h === '' ? '(no header)' : h;
  }

  /** Suggests a column type from its header text. The user must still confirm. */
  function suggestColumnType(header) {
    const h = String(header || '').toLowerCase().normalize('NFC').replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
    if (!h) return 'keep';
    if (/\b(school|class|course|district|building|file|project|team|group|program|period|section|room|grade|subject)\b/.test(h) &&
        !/\b(student|first|last|full)\b/.test(h)) {
      return 'keep';
    }
    if (/\be ?mail\b/.test(h)) return 'email';
    if (/\b(comments?|notes?|narratives?|observations?|feedback|remarks?|reflections?|anecdotal|concerns?)\b/.test(h)) return 'free';
    if (/^(first|fname|given|forename)$/.test(h) || /\b(first|given|fore|preferred) ?names?\b/.test(h)) return 'first';
    if (/^(last|lname|surname|family)$/.test(h) || /\b(last|family|sur) ?names?\b/.test(h) || /\bsurname\b/.test(h)) return 'last';
    if (/\bphone\b/.test(h)) return 'keep';
    if (/\b(id|ids|lasid|sasid|ssid|nsid|ssn|oen)\b/.test(h) || /\b(student|staff|employee) ?(number|no|num)\b/.test(h)) return 'id';
    if (/\bnames?\b/.test(h) || /^(student|teacher|staff|employee|parent|guardian)$/.test(h)) return 'full';
    return 'keep';
  }

  // ============================================================
  // 6. Full-name splitting
  // ============================================================

  /**
   * Splits a full-name cell into segments: { text, type } where type is
   * 'first', 'last', or null (kept as-is: spaces, punctuation, suffixes).
   * - "Last, First" (a comma with a name after it): words before the comma are last names,
   *   names after it are first names.
   * - "First Last": the first name gets a first-name label; every other word gets a last-name label.
   * - A hyphenated first name ("Mary-Kate") is one first name with one label.
   *   Hyphenated last-name parts ("Smith-Jones") are separate words.
   * - Suffixes Jr., Sr., II, III are kept unchanged.
   */
  function splitFullName(value) {
    const words = [];
    NAME_WORD_RE.lastIndex = 0;
    let m;
    while ((m = NAME_WORD_RE.exec(value)) !== null) {
      words.push({ text: m[0], start: m.index, end: m.index + m[0].length });
    }
    if (words.length === 0) return [{ text: value, type: null }];

    // Group words joined by a single hyphen.
    const groups = [];
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      const g = groups[groups.length - 1];
      if (g && HYPHEN_ONLY_RE.test(value.slice(g.end, w.start))) {
        g.words.push(w);
        g.end = w.end;
      } else {
        groups.push({ words: [w], start: w.start, end: w.end, type: null, suffix: false });
      }
    }
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i];
      g.suffix = groups.length > 1 && g.words.length === 1 && NAME_SUFFIXES.has(g.words[0].text.toLowerCase());
    }

    const comma = value.indexOf(',');
    const lastFirst = comma !== -1 &&
      groups.some(function (g) { return !g.suffix && g.start < comma; }) &&
      groups.some(function (g) { return !g.suffix && g.start > comma; });

    let firstAssigned = false;
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i];
      if (g.suffix) continue;
      if (lastFirst) {
        g.type = g.start < comma ? 'last' : 'first';
      } else if (!firstAssigned) {
        g.type = 'first';
        firstAssigned = true;
      } else {
        g.type = 'last';
      }
    }

    const segs = [];
    let pos = 0;
    function push(start, end, type) {
      if (end > start) segs.push({ text: value.slice(start, end), type: type });
    }
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i];
      if (g.type === 'first') {
        push(pos, g.start, null);
        push(g.start, g.end, 'first');
        pos = g.end;
      } else if (g.type === 'last') {
        for (let k = 0; k < g.words.length; k++) {
          const w = g.words[k];
          push(pos, w.start, null);
          push(w.start, w.end, 'last');
          pos = w.end;
        }
      }
    }
    push(pos, value.length, null);
    return segs;
  }

  // ============================================================
  // 7. Key building and structured masking
  // ============================================================

  function splitGroupId(type, norm) {
    return type + '\u0000' + norm;
  }

  /**
   * Collects the values seen during masking and gives each one a label.
   * Spellings that differ only by capitalization or spaces share one record,
   * unless the user un-merged that group (splitGroups), in which case each exact
   * spelling gets its own record.
   */
  function KeyBuilder(emailDomain, splitGroups, reuseEntries) {
    this.emailDomain = emailDomain;
    // A copy, so groups that a reused key already keeps apart can be added without changing the user's choices.
    this.splitGroups = new Set(splitGroups || []);
    this.lockedGroups = new Set(); // groups a reused key already lists as separate values; they can't be merged
    this.records = {};
    this.seq = 0;
    for (let i = 0; i < LABEL_TYPES.length; i++) this.records[LABEL_TYPES[i]] = new Map();
    if (reuseEntries && reuseEntries.length) this.seed(reuseEntries);
  }

  /**
   * Key reuse (spec "Placeholder labels" and Mode 1 "Reuse an existing key"): every entry of the
   * reused key becomes a record that keeps its label and its original, so earlier masked files
   * still restore the same way. A value in this file that matches one of them (ignoring
   * capitalization and spaces, as usual) gets that label; new values get new labels, numbered on
   * from the highest existing number for each type. Spellings a reused key already lists as
   * separate entries (such as "Joe" and "JOE") stay separate.
   */
  KeyBuilder.prototype.seed = function (entries) {
    const self = this;
    const perGroup = new Map();
    entries.forEach(function (e) {
      const id = splitGroupId(e.type, displayForm(e.original).toLowerCase());
      perGroup.set(id, (perGroup.get(id) || 0) + 1);
    });
    perGroup.forEach(function (n, id) {
      if (n > 1) {
        self.lockedGroups.add(id);
        self.splitGroups.add(id);
      }
    });
    const seenForms = new Map();
    entries.forEach(function (e) {
      const form = displayForm(e.original);
      const k = self.recordKey(e.type, form);
      const formId = e.type + '\u0000' + k;
      if (seenForms.has(formId)) {
        throw new UserError('This key can\'t be reused, because two of its entries (' + seenForms.get(formId) + ' and ' + e.label +
          ') stand for the same value written with different spaces. The key may have been edited. Use the key as it was downloaded, or mask without reusing it.');
      }
      seenForms.set(formId, e.label);
      self.records[e.type].set(k, {
        type: e.type,
        norm: form.toLowerCase(),
        counts: new Map(),
        order: self.seq++,
        label: e.label,
        reused: { original: e.original, variants: (e.variants || [e.original]).slice() }
      });
    });
  };

  KeyBuilder.prototype.recordKey = function (type, form) {
    const norm = form.toLowerCase();
    if (this.splitGroups.has(splitGroupId(type, norm))) return norm + '\u0001' + form;
    return norm;
  };

  KeyBuilder.prototype.see = function (type, raw) {
    const form = displayForm(raw);
    if (form === '') return;
    const k = this.recordKey(type, form);
    let rec = this.records[type].get(k);
    if (!rec) {
      rec = { type: type, norm: form.toLowerCase(), counts: new Map(), order: this.seq++, label: null };
      this.records[type].set(k, rec);
    }
    rec.counts.set(form, (rec.counts.get(form) || 0) + 1);
  };

  /** Adds a value only if the key doesn't have it yet (so it never changes an existing value's spellings). */
  KeyBuilder.prototype.ensure = function (type, raw) {
    const form = displayForm(raw);
    if (form === '') return;
    if (!this.records[type].has(this.recordKey(type, form))) this.see(type, raw);
  };

  KeyBuilder.prototype.maxNumber = function (type) {
    let max = 0;
    this.records[type].forEach(function (rec) {
      if (rec.label) {
        const n = labelNumber(type, rec.label);
        if (n > max) max = n;
      }
    });
    return max;
  };

  /**
   * The label numbers given out so far for the loaded file (build step 8), so a value keeps its
   * label when the file is masked again. Without this, a masked file downloaded before a leak fix
   * and a key downloaded after it would restore the wrong names. It is kept only in this tab's memory.
   *   numbers: "type, value" -> number     max: the highest number used so far for each type
   *   originals: "type, number" -> the original that label stands for. It never changes, even if
   *              another spelling becomes more common later. Only a reused key's label can replace it.
   */
  function freshLabelMemory() {
    return { numbers: new Map(), originals: new Map(), max: {} };
  }

  /**
   * Gives every new value a label. A value that already had one while this file was loaded gets
   * the same number again. Other numbers are new: after the highest number used so far, and
   * handed out in shuffled order, not row order. A number never goes to a different value, and
   * its label keeps the original it first stood for.
   */
  KeyBuilder.prototype.assignLabels = function (memory) {
    const mem = memory || freshLabelMemory();
    const self = this;
    LABEL_TYPES.forEach(function (type) {
      const used = new Set();
      self.records[type].forEach(function (rec) { if (rec.label) used.add(labelNumber(type, rec.label)); });
      const fresh = [];
      // The number remembered under a name, but only if its label still stands for this value.
      // (It may not, if a reused key took the number over. An un-merged value must match exactly.)
      function remembered(name, rec, k) {
        const n = mem.numbers.get(type + '\u0000' + name);
        if (n === undefined) return undefined;
        const form = displayForm(mem.originals.get(type + '\u0000' + n));
        return k === (k === rec.norm ? form.toLowerCase() : form.toLowerCase() + '\u0001' + form) ? n : undefined;
      }
      self.records[type].forEach(function (rec, k) {
        if (rec.label) return;
        let n = remembered(k, rec, k);
        // Just un-merged: the spelling the shared label stood for keeps that label.
        if (n === undefined && k !== rec.norm) n = remembered(rec.norm, rec, k);
        if (n === undefined || used.has(n)) {
          fresh.push(rec);
          return;
        }
        used.add(n);
        rec.label = makeLabel(type, n, self.emailDomain);
      });
      shuffle(fresh);
      let next = Math.max(self.maxNumber(type), mem.max[type] || 0) + 1;
      fresh.forEach(function (rec) { rec.label = makeLabel(type, next++, self.emailDomain); });
      mem.max[type] = next - 1;
      self.records[type].forEach(function (rec, k) {
        if (rec.reused && rec.counts.size === 0) return; // only in the reused key, not in this file
        const n = labelNumber(type, rec.label);
        const id = type + '\u0000' + n;
        mem.numbers.set(type + '\u0000' + k, n);
        if (rec.reused || !mem.originals.has(id)) mem.originals.set(id, canonicalOf(rec));
        else rec.original = mem.originals.get(id);
      });
    });
  };

  KeyBuilder.prototype.labelFor = function (type, raw) {
    const form = displayForm(raw);
    const rec = this.records[type].get(this.recordKey(type, form));
    if (!rec || !rec.label) throw new Error('Internal error: a value was not found in the key while masking.');
    return rec.label;
  };

  function canonicalOf(rec) {
    if (rec.reused) return rec.reused.original; // a reused key's original never changes
    if (rec.original) return rec.original; // set when this file was masked before: it never changes either
    let best = null;
    let bestCount = -1;
    rec.counts.forEach(function (count, form) { // Map keeps first-seen order, so ties go to the first spelling seen
      if (count > bestCount) { best = form; bestCount = count; }
    });
    return best;
  }

  /**
   * Every spelling of a record with how often this file has it: [{ form, count, label, fromKey }].
   * For a reused key's entry, the spellings it already lists come first (count 0 if this file
   * doesn't have them), then any new spellings from this file. For a label given out in an
   * earlier masking of this file, its original comes first (count 0 if no longer masked).
   */
  function spellingsOf(rec) {
    const out = [];
    const have = new Set();
    if (rec.reused) {
      rec.reused.variants.forEach(function (v) {
        if (have.has(v)) return;
        have.add(v);
        out.push({ form: v, count: rec.counts.get(v) || 0, label: rec.label, fromKey: true });
      });
    } else if (rec.original) {
      have.add(rec.original);
      out.push({ form: rec.original, count: rec.counts.get(rec.original) || 0, label: rec.label, fromKey: false });
    }
    rec.counts.forEach(function (count, form) {
      if (have.has(form)) return;
      have.add(form);
      out.push({ form: form, count: count, label: rec.label, fromKey: false });
    });
    return out;
  }

  /** How many entries this masking used, per type: new values plus reused entries this file has. */
  KeyBuilder.prototype.usedPerType = function () {
    const out = {};
    const self = this;
    LABEL_TYPES.forEach(function (t) {
      out[t] = 0;
      self.records[t].forEach(function (rec) { if (!rec.reused || rec.counts.size > 0) out[t]++; });
    });
    return out;
  };

  /** Key entries: { type, label, original (canonical spelling), variants }. Sorted by type, then number. */
  KeyBuilder.prototype.entries = function () {
    const out = [];
    for (let i = 0; i < LABEL_TYPES.length; i++) {
      const type = LABEL_TYPES[i];
      const list = [];
      this.records[type].forEach(function (rec) {
        list.push({
          type: type,
          label: rec.label,
          original: canonicalOf(rec),
          variants: spellingsOf(rec).map(function (sp) { return sp.form; })
        });
      });
      // Each label's number is read once before sorting (fast with 100,000 entries).
      const numbered = list.map(function (e) { return { e: e, n: labelNumber(type, e.label) }; });
      numbered.sort(function (a, b) { return a.n - b.n; });
      for (let j = 0; j < numbered.length; j++) out.push(numbered[j].e);
    }
    return out;
  };

  /**
   * Groups to show on the review screen: values seen with more than one spelling.
   * merged: true  -> the spellings share one label (user can un-merge)
   * merged: false -> the user un-merged them; each spelling has its own label
   */
  KeyBuilder.prototype.mergeGroups = function () {
    const groups = [];
    const self = this;
    for (let i = 0; i < LABEL_TYPES.length; i++) {
      const type = LABEL_TYPES[i];
      const splitByNorm = new Map();
      this.records[type].forEach(function (rec) {
        if (self.splitGroups.has(splitGroupId(type, rec.norm))) {
          if (!splitByNorm.has(rec.norm)) splitByNorm.set(rec.norm, []);
          splitByNorm.get(rec.norm).push(rec);
          return;
        }
        // Entries of a reused key that this file doesn't use are not shown.
        if (rec.reused && rec.counts.size === 0) return;
        const spellings = spellingsOf(rec);
        if (spellings.length > 1) {
          groups.push({ id: splitGroupId(type, rec.norm), type: type, merged: true, canonical: canonicalOf(rec), spellings: spellings, order: rec.order, reused: !!rec.reused, locked: false });
        }
      });
      splitByNorm.forEach(function (recs, norm) {
        if (!recs.some(function (rec) { return rec.counts.size > 0; })) return;
        recs.sort(function (a, b) { return a.order - b.order; });
        const spellings = recs.map(function (rec) {
          const form = rec.counts.size ? rec.counts.keys().next().value : displayForm(rec.reused.original);
          return { form: form, count: rec.counts.get(form) || 0, label: rec.label, fromKey: !!rec.reused };
        });
        const id = splitGroupId(type, norm);
        groups.push({
          id: id, type: type, merged: false, canonical: null, spellings: spellings, order: recs[0].order,
          reused: recs.some(function (rec) { return !!rec.reused; }), locked: self.lockedGroups.has(id)
        });
      });
    }
    groups.sort(function (a, b) {
      const t = LABEL_TYPES.indexOf(a.type) - LABEL_TYPES.indexOf(b.type);
      return t !== 0 ? t : a.order - b.order;
    });
    return groups;
  };

  /**
   * Masks a table (spec "Mode 1: MASK").
   * columnTypes[c] is one of: keep, first, last, full, id, email, free, remove.
   * options: { emailDomain, splitGroups,
   *            reuseEntries: [entries]   a reused key's checked entries (labels and originals kept),
   *            extraWords: [{ type, text }]   from the "Extra words to mask" box,
   *            everywhere: [{ type, text }]   values the user chose to "Mask it everywhere",
   *            reviewChoices: Map(place id -> checked)   free-text checkboxes the user changed,
   *            isCsv: true for a .csv file (adds the formula warning),
   *            labelMemory: freshLabelMemory()   labels given out so far for this file (updated here) }
   * 1. Structured columns: every value is collected first (so label numbers can be shuffled), then replaced.
   * 2. Free-text columns are scanned afterwards, so every known person is in the key. Each
   *    match starts checked or unchecked as the spec says; checked ones are applied.
   * 3. "Mask it everywhere" values are also replaced in columns kept as-is and in the header row.
   * 4. The leak check runs on the final output.
   * Processes rows in chunks; onProgress gets 0..1.
   */
  async function maskStructured(table, columnTypes, options, onProgress) {
    requireSecureRandom(); // label numbers are shuffled with secure randomness only
    const emailDomain = options.emailDomain || DEFAULT_EMAIL_DOMAIN;
    const reuseEntries = options.reuseEntries || null;
    const builder = new KeyBuilder(emailDomain, options.splitGroups, reuseEntries);
    const extraWords = options.extraWords || [];
    const everywhere = options.everywhere || [];
    const reviewChoices = options.reviewChoices || new Map();
    const rows = table.rows;
    const total = rows.length;
    const width = table.width;
    const report = onProgress || function () {};

    // Full names seen in the file, so free text finds "Joe Smith" as one match first.
    const phrases = new Map(); // phrase text -> [{ type, value } or null for each word piece]
    function addPhrase(parts) {
      let text = '';
      const pieces = [];
      for (let i = 0; i < parts.length; i++) {
        const n = atomsOf(parts[i].text).length;
        for (let j = 0; j < n; j++) pieces.push(parts[i].type ? { type: parts[i].type, value: parts[i].text } : null);
        text += parts[i].text;
      }
      const atoms = atomsOf(text);
      if (atoms.length < 2 || atoms.length !== pieces.length) return;
      const trimmed = text.slice(atoms[0].start, atoms[atoms.length - 1].end);
      if (!phrases.has(trimmed)) phrases.set(trimmed, pieces);
    }
    function addFullNamePhrases(segs) {
      addPhrase(segs);
      // "Smith, Joe" is also written "Joe Smith" in free text.
      const typed = segs.map(function (s, i) { return s.type ? i : -1; }).filter(function (i) { return i >= 0; });
      if (typed.length < 2 || segs[typed[0]].type !== 'last') return;
      const firstIdx = typed.filter(function (i) { return segs[i].type === 'first'; });
      const lastIdx = typed.filter(function (i) { return segs[i].type === 'last'; });
      if (!firstIdx.length || !lastIdx.length) return;
      const firstPart = segs.slice(firstIdx[0], firstIdx[firstIdx.length - 1] + 1);
      const lastPart = segs.slice(lastIdx[0], lastIdx[lastIdx.length - 1] + 1);
      addPhrase(firstPart.concat([{ text: ' ', type: null }], lastPart));
    }
    const firstCols = [];
    const lastCols = [];
    for (let c = 0; c < width; c++) {
      if (columnTypes[c] === 'first') firstCols.push(c);
      else if (columnTypes[c] === 'last') lastCols.push(c);
    }

    // Pass 1: collect values.
    for (let start = 0; start < total; start += CHUNK_ROWS) {
      const end = Math.min(total, start + CHUNK_ROWS);
      for (let r = start; r < end; r++) {
        const row = rows[r];
        for (let c = 0; c < width; c++) {
          const t = columnTypes[c];
          if (t === 'keep' || t === 'remove' || t === 'free') continue;
          const v = row[c];
          if (isBlank(v)) continue;
          if (SINGLE_VALUE_TYPES.has(t)) {
            builder.see(t, v);
          } else if (t === 'full') {
            const segs = splitFullName(v);
            for (let s = 0; s < segs.length; s++) if (segs[s].type) builder.see(segs[s].type, segs[s].text);
            addFullNamePhrases(segs);
          }
        }
        for (let i = 0; i < firstCols.length; i++) {
          for (let j = 0; j < lastCols.length; j++) {
            const fv = row[firstCols[i]];
            const lv = row[lastCols[j]];
            if (isBlank(fv) || isBlank(lv)) continue;
            const f = displayForm(fv);
            const l = displayForm(lv);
            addPhrase([{ text: f, type: 'first' }, { text: ' ', type: null }, { text: l, type: 'last' }]);
            addPhrase([{ text: l, type: 'last' }, { text: ', ', type: null }, { text: f, type: 'first' }]);
          }
        }
      }
      report(total ? (end / total) * 0.3 : 0.3);
      await nextTick();
    }
    // Extra words and "Mask it everywhere" values join the key (existing values are left as they are).
    extraWords.forEach(function (x) { builder.ensure(x.type, x.text); });
    everywhere.forEach(function (x) { builder.ensure(x.type, x.text); });

    builder.assignLabels(options.labelMemory);

    // Pass 2: build the output for structured columns. Free-text cells are filled in later.
    const keptCols = [];
    for (let c = 0; c < width; c++) if (columnTypes[c] !== 'remove') keptCols.push(c);
    const outHeader = keptCols.map(function (c) { return table.headers[c]; });
    const outTypes = keptCols.map(function (c) { return columnTypes[c]; });
    const outRows = new Array(total);
    let cellsMasked = 0;

    for (let start = 0; start < total; start += CHUNK_ROWS) {
      const end = Math.min(total, start + CHUNK_ROWS);
      for (let r = start; r < end; r++) {
        const row = rows[r];
        const out = new Array(keptCols.length);
        for (let k = 0; k < keptCols.length; k++) {
          const c = keptCols[k];
          const t = columnTypes[c];
          const v = row[c] == null ? '' : row[c];
          if (t === 'keep' || t === 'free' || isBlank(v)) {
            out[k] = v;
          } else if (SINGLE_VALUE_TYPES.has(t)) {
            out[k] = builder.labelFor(t, v);
            cellsMasked++;
          } else if (t === 'full') {
            const segs = splitFullName(v);
            let s = '';
            for (let i = 0; i < segs.length; i++) {
              s += segs[i].type ? builder.labelFor(segs[i].type, segs[i].text) : segs[i].text;
            }
            out[k] = s;
            cellsMasked++;
          } else {
            out[k] = v;
          }
        }
        outRows[r] = out;
      }
      report(total ? 0.3 + (end / total) * 0.2 : 0.5);
      await nextTick();
    }

    const entries = builder.entries();
    const entryByLabel = new Map();
    entries.forEach(function (e) { entryByLabel.set(e.label, e); });
    function entryFor(type, value) {
      return entryByLabel.get(builder.labelFor(type, value)) || null;
    }

    await nextTick();

    // The values to look for in free text: every spelling in the key, plus the full names seen.
    // Added in chunks, so a key with many thousands of entries doesn't pause the page.
    const dict = new ValueDictionary();
    for (let start = 0; start < entries.length; start += CHUNK_ROWS) {
      const end = Math.min(entries.length, start + CHUNK_ROWS);
      for (let i = start; i < end; i++) dict.addEntry(entries[i]);
      await nextTick();
    }
    phrases.forEach(function (pieces, text) {
      dict.add(text, pieces.map(function (p) { return p ? entryFor(p.type, p.value) : null; }));
    });

    // Free-text columns.
    const freeOcc = [];
    const freeCells = [];
    const freeCols = [];
    for (let k = 0; k < keptCols.length; k++) if (outTypes[k] === 'free') freeCols.push(k);
    if (freeCols.length) {
      for (let start = 0; start < total; start += CHUNK_ROWS) {
        const end = Math.min(total, start + CHUNK_ROWS);
        for (let r = start; r < end; r++) {
          for (let i = 0; i < freeCols.length; i++) {
            const k = freeCols[i];
            const c = keptCols[k];
            const v = rows[r][c];
            if (isBlank(v)) continue;
            const text = String(v);
            const found = findMatches(text, null, dict);
            const from = freeOcc.length;
            for (let j = 0; j < found.length; j++) {
              const m = found[j];
              if (m.kind !== 'value') continue;
              const cls = classifyValueMatch(text, m);
              const id = r + '|' + c + '|' + m.start + '|' + m.end;
              const o = {
                id: id, row: r, col: c, outCol: k, start: m.start, end: m.end, text: m.text,
                replacement: cls.replacement, entry: cls.entry, confidence: cls.confidence,
                reason: cls.reason, defaultChecked: cls.checked, checked: cls.checked
              };
              if (reviewChoices.has(id)) o.checked = reviewChoices.get(id);
              freeOcc.push(o);
            }
            if (freeOcc.length > from) freeCells.push({ row: r, col: c, outCol: k, input: text, from: from, to: freeOcc.length });
          }
        }
        report(0.5 + (total ? end / total : 1) * 0.2);
        await nextTick();
      }
    }

    // "Mask it everywhere": also replace these values in columns kept as-is and in the header row.
    let everywhereReplaced = 0;
    if (everywhere.length) {
      const everyDict = new ValueDictionary();
      everywhere.forEach(function (x) {
        const e = entryFor(x.type, x.text);
        if (e) everyDict.addEntry(e);
      });
      const applyEverywhere = function (v, inHeader) {
        const text = String(v);
        const found = findMatches(text, null, everyDict);
        let s = '';
        let pos = 0;
        let n = 0;
        found.forEach(function (m) {
          if (m.kind !== 'value') return;
          const cls = classifyValueMatch(text, m);
          if (!cls.checked && !inHeader) return; // left for the leak check to report
          s += text.slice(pos, m.start) + cls.replacement;
          pos = m.end;
          n++;
        });
        if (n === 0) return v;
        everywhereReplaced += n;
        return s + text.slice(pos);
      };
      for (let k = 0; k < outHeader.length; k++) if (!isBlank(outHeader[k])) outHeader[k] = applyEverywhere(outHeader[k], true);
      for (let r = 0; r < total; r++) {
        for (let k = 0; k < outTypes.length; k++) {
          if (outTypes[k] === 'keep' && !isBlank(outRows[r][k])) outRows[r][k] = applyEverywhere(outRows[r][k]);
        }
      }
    }

    const uniquePerType = builder.usedPerType();
    const reusedCount = reuseEntries ? reuseEntries.length : 0;

    const maskedColumns = [];
    const removedColumns = [];
    for (let c = 0; c < width; c++) {
      if (columnTypes[c] === 'remove') removedColumns.push(c);
      else if (columnTypes[c] !== 'keep') maskedColumns.push({ column: c, type: columnTypes[c] });
    }

    const result = {
      outHeader: outHeader,
      outRows: outRows,
      outTypes: outTypes,
      outInputCols: keptCols,
      entries: entries,
      mergeGroups: builder.mergeGroups(),
      emailDomain: emailDomain,
      isCsv: !!options.isCsv,
      dict: dict,
      keyIndex: buildKeyIndex(entries),
      free: { occ: freeOcc, cells: freeCells, columns: freeCols },
      exempt: new Map(),
      leak: null,
      droppedAbove: table.droppedAbove,
      stats: {
        rowsProcessed: total,
        droppedAbove: table.droppedAbove,
        maskedColumns: maskedColumns,
        removedColumns: removedColumns,
        uniquePerType: uniquePerType,
        cellsMasked: cellsMasked,
        freeReplaced: 0,
        freeLeft: 0,
        everywhereReplaced: everywhereReplaced,
        extraWords: extraWords.length,
        reusedEntries: reusedCount,
        newEntries: entries.length - reusedCount
      }
    };
    applyFreeTextChoices(result);
    result.leak = await runLeakCheck(leakContext(result), function (f) { report(0.7 + f * 0.3); });
    return result;
  }

  /**
   * Writes the free-text cells of the output from the current checkboxes: checked places get
   * their labels; unchecked places stay as they are and are remembered (in output positions)
   * so the leak check knows the user reviewed them.
   */
  function applyFreeTextChoices(result) {
    const exempt = new Map();
    let replaced = 0;
    let left = 0;
    result.free.cells.forEach(function (cell) {
      const text = cell.input;
      let s = '';
      let pos = 0;
      const spans = [];
      for (let i = cell.from; i < cell.to; i++) {
        const o = result.free.occ[i];
        s += text.slice(pos, o.start);
        if (o.checked) {
          s += o.replacement;
          replaced++;
        } else {
          const st = s.length;
          s += o.text;
          spans.push([st, s.length]);
          left++;
        }
        pos = o.end;
      }
      s += text.slice(pos);
      result.outRows[cell.row][cell.outCol] = s;
      if (spans.length) exempt.set(cell.row + '|' + cell.outCol, spans);
    });
    result.exempt = exempt;
    result.stats.freeReplaced = replaced;
    result.stats.freeLeft = left;
  }

  function leakContext(result) {
    return {
      outHeader: result.outHeader,
      outRows: result.outRows,
      outTypes: result.outTypes,
      outInputCols: result.outInputCols,
      droppedAbove: result.droppedAbove,
      dict: result.dict,
      keyIndex: result.keyIndex,
      exempt: result.exempt,
      emailDomain: result.emailDomain,
      isCsv: result.isCsv,
      currentYear: new Date().getFullYear()
    };
  }

  /** After "Apply checked": rewrite the free-text cells and run the leak check again. */
  async function reapplyFreeText(result, onProgress) {
    applyFreeTextChoices(result);
    result.leak = await runLeakCheck(leakContext(result), onProgress);
    return result;
  }

  /**
   * The label-like-text check (spec "Placeholder labels"): before masking, looks for text that
   * already looks like a label (First-, Last-, ID-, Email-, Other- followed by digits, any
   * capitalization). It looks at every cell that would go into the masked file: the header row
   * and every data row, in each column that is not removed. (Rows above the header and removed
   * columns are not in the masked file, so they can't make unmasking ambiguous.)
   * Returns { total, places: [{ r (-1 = header row), c, text, start, end }] } with at most
   * `limit` places listed. Processes rows in chunks.
   */
  async function findLabelLikeText(table, columnTypes, limit, onProgress) {
    const report = onProgress || function () {};
    const places = [];
    let total = 0;
    const cols = [];
    for (let c = 0; c < table.width; c++) if (columnTypes[c] !== 'remove') cols.push(c);
    function scan(v, r, c) {
      if (isBlank(v)) return;
      const text = String(v);
      LABEL_LIKE_RE.lastIndex = 0;
      let m;
      while ((m = LABEL_LIKE_RE.exec(text)) !== null) {
        total++;
        if (places.length < limit) places.push({ r: r, c: c, text: text, start: m.index, end: m.index + m[0].length });
      }
    }
    cols.forEach(function (c) { scan(table.headers[c], -1, c); });
    const rows = table.rows;
    for (let start = 0; start < rows.length; start += CHUNK_ROWS) {
      const end = Math.min(rows.length, start + CHUNK_ROWS);
      for (let r = start; r < end; r++) {
        for (let i = 0; i < cols.length; i++) scan(rows[r][cols[i]], r, cols[i]);
      }
      report(rows.length ? end / rows.length : 1);
      await nextTick();
    }
    return { total: total, places: places };
  }

  // ============================================================
  // 7a. Unmask core: reading the key, the shared matching function, restoring
  // ============================================================

  const KEY_DAMAGED = 'This key file is damaged or has been changed, so it can\'t be used. ';

  /** True if the label fits its type's pattern (for emails, the part after @ must be a valid domain). */
  function isValidLabel(type, label) {
    if (typeof label !== 'string' || !(labelNumber(type, label) > 0)) return false;
    if (type === 'email') return EMAIL_DOMAIN_RE.test(label.slice(label.indexOf('@') + 1));
    return true;
  }

  /**
   * Key validation (spec "Key validation"): every entry has a valid type, a label matching
   * that type's pattern, and a non-empty original; no label is used twice; no original is
   * listed under two labels within a type (compared exactly, because un-merged spellings
   * such as "Joe" and "JOE" are separate entries). Returns clean copies. Throws UserError.
   */
  function validateKeyEntries(list) {
    const out = [];
    const labels = new Set();
    const originals = new Map();
    for (let i = 0; i < list.length; i++) {
      const e = list[i];
      const where = ' (Entry ' + (i + 1) + '.)';
      if (!e || typeof e !== 'object' || LABEL_TYPES.indexOf(e.type) === -1) {
        throw new UserError(KEY_DAMAGED + 'An entry has an unknown type.' + where);
      }
      if (!isValidLabel(e.type, e.label)) {
        throw new UserError(KEY_DAMAGED + 'An entry has a label that doesn\'t fit its type.' + where);
      }
      if (typeof e.original !== 'string' || e.original.trim() === '') {
        throw new UserError(KEY_DAMAGED + 'An entry has no original value.' + where);
      }
      if (e.variants !== undefined && (!Array.isArray(e.variants) || e.variants.some(function (v) { return typeof v !== 'string'; }))) {
        throw new UserError(KEY_DAMAGED + 'An entry has an unreadable list of spellings.' + where);
      }
      const lowerLabel = e.label.toLowerCase();
      if (labels.has(lowerLabel)) {
        throw new UserError(KEY_DAMAGED + 'Two entries use the same label (' + e.label + ').');
      }
      labels.add(lowerLabel);
      const origKey = e.type + '\u0000' + e.original;
      if (originals.has(origKey)) {
        throw new UserError(KEY_DAMAGED + 'The same value is listed under two labels (' + originals.get(origKey) + ' and ' + e.label + ').');
      }
      originals.set(origKey, e.label);
      out.push({
        type: e.type,
        label: e.label,
        original: e.original,
        variants: Array.isArray(e.variants) ? e.variants.slice() : [e.original]
      });
    }
    return out;
  }

  /** Lookup table for matching: lowercase label -> key entry. */
  function buildKeyIndex(entries) {
    const index = new Map();
    entries.forEach(function (e) { index.set(e.label.toLowerCase(), e); });
    return index;
  }

  // ============================================================
  // 7b. Key files: two formats, validation on every load, optional passphrase encryption
  // ============================================================
  //
  // Unencrypted key ("protection": "none"):
  //   { format, version, protection, projectLabel, created, updated, entries }
  // Encrypted key ("protection": "passphrase"):
  //   { format, version, protection, projectLabel, created, updated, iterations, salt, iv, ciphertext }
  //   - key: PBKDF2-SHA256, 600,000 iterations, 16-byte random salt, from the passphrase's
  //     UTF-8 bytes exactly as typed (no trimming, no case change, no Unicode normalization)
  //   - cipher: AES-GCM, 256-bit key, 12-byte random IV, 128-bit tag (included in ciphertext)
  //   - plaintext: UTF-8 bytes of JSON.stringify(entries)
  //   - additional authenticated data: UTF-8 bytes of JSON.stringify of
  //     [format, version, protection, projectLabel, created, updated, iterations, salt]
  //   - salt, iv, ciphertext: standard base64
  // Neither format stores the passphrase.

  function hasOwn(obj, name) {
    return Object.prototype.hasOwnProperty.call(obj, name);
  }

  function keyDamaged(detail) {
    return new UserError(KEY_DAMAGED + detail);
  }

  /** Bytes -> standard base64 text. */
  function base64FromBytes(bytes) {
    let s = '';
    const CHUNK = 0x8000;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
    }
    return btoa(s);
  }

  /**
   * Standard base64 text -> bytes, or null if the text is not strictly valid: only the
   * standard alphabet, correct "=" padding, no spaces, line breaks, or other characters,
   * and written the one exact way this tool writes it.
   */
  function bytesFromStrictBase64(text) {
    if (typeof text !== 'string' || !STRICT_BASE64_RE.test(text)) return null;
    let bin;
    try {
      bin = atob(text);
    } catch (e) {
      return null;
    }
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (base64FromBytes(out) !== text) return null;
    return out;
  }

  /** True for a UTC date-time written exactly as Date.prototype.toISOString writes it. */
  function isIsoUtc(v) {
    if (typeof v !== 'string' || !ISO_UTC_RE.test(v)) return false;
    const d = new Date(v);
    return !isNaN(d.getTime()) && d.toISOString() === v;
  }

  /** Copies of the entries in the shape key files store: { type, label, original, variants }. */
  function keyEntriesForFile(entries) {
    return entries.map(function (e) {
      return {
        type: e.type,
        label: e.label,
        original: e.original,
        variants: Array.isArray(e.variants) ? e.variants.slice() : e.variants
      };
    });
  }

  /** The additional authenticated data (AAD) for an encrypted key, built exactly as spec.md says. */
  function keyAadBytes(k) {
    return new TextEncoder().encode(JSON.stringify(
      [k.format, k.version, k.protection, k.projectLabel, k.created, k.updated, k.iterations, k.salt]
    ));
  }

  // Counts key derivations. The self-test uses it to prove that a damaged key is rejected
  // before any key derivation runs.
  const cryptoStats = { derivations: 0 };

  function isNotSupportedError(e) {
    return !!e && e.name === 'NotSupportedError';
  }

  /** The browser refused an encryption operation as unsupported: turn passphrase protection off. */
  function markEncryptionUnsupported() {
    caps.encryption = false;
    caps.detected.encryption = false;
    refreshCapabilityUi();
  }

  /**
   * Derives the AES-GCM key from the passphrase. The passphrase becomes bytes with
   * TextEncoder (UTF-8) exactly as typed. The iteration count is always this tool's own
   * 600,000; a number read from a key file is never used.
   */
  async function deriveAesKey(passphrase, saltBytes) {
    requireEncryption();
    if (typeof passphrase !== 'string') throw new Error('Internal error: the passphrase is not text.');
    cryptoStats.derivations++;
    try {
      const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
      return await crypto.subtle.deriveKey(
        { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations: KDF_ITERATIONS },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    } catch (e) {
      if (isNotSupportedError(e)) {
        markEncryptionUnsupported();
        throw new UserError(MSG_ENCRYPTION_UNAVAILABLE);
      }
      throw e;
    }
  }

  /** Builds a complete encrypted key object. A fresh random salt and IV are made every time. */
  async function buildEncryptedKeyObject(meta, fileEntries, passphrase) {
    requireSecureRandom();
    requireEncryption();
    const salt = randomBytes(SALT_BYTES);
    const iv = randomBytes(IV_BYTES);
    const obj = {
      format: KEY_FORMAT_NAME,
      version: KEY_FORMAT_VERSION,
      protection: PROTECTION_PASSPHRASE,
      projectLabel: meta.projectLabel,
      created: meta.created,
      updated: meta.updated,
      iterations: KDF_ITERATIONS,
      salt: base64FromBytes(salt),
      iv: base64FromBytes(iv),
      ciphertext: ''
    };
    const key = await deriveAesKey(passphrase, salt);
    let ct;
    try {
      ct = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv, additionalData: keyAadBytes(obj), tagLength: TAG_BYTES * 8 },
        key,
        new TextEncoder().encode(JSON.stringify(fileEntries))
      );
    } catch (e) {
      if (isNotSupportedError(e)) {
        markEncryptionUnsupported();
        throw new UserError(MSG_ENCRYPTION_UNAVAILABLE);
      }
      throw e;
    }
    obj.ciphertext = base64FromBytes(new Uint8Array(ct));
    return obj;
  }

  /**
   * Builds the text of a key file.
   * options: { projectLabel, created (optional, kept if given), entries,
   *            protection: 'none' | 'passphrase', passphrase (for 'passphrase') }
   * `updated` is always the time of this save.
   */
  async function buildKeyFileText(options) {
    requireSecureRandom(); // spec: without secure randomness, all key saving is turned off
    const now = new Date().toISOString();
    const meta = {
      projectLabel: String(options.projectLabel),
      created: options.created || now,
      updated: now
    };
    const fileEntries = keyEntriesForFile(options.entries);
    let obj;
    if (options.protection === PROTECTION_PASSPHRASE) {
      obj = await buildEncryptedKeyObject(meta, fileEntries, options.passphrase);
    } else if (options.protection === PROTECTION_NONE) {
      obj = {
        format: KEY_FORMAT_NAME,
        version: KEY_FORMAT_VERSION,
        protection: PROTECTION_NONE,
        projectLabel: meta.projectLabel,
        created: meta.created,
        updated: meta.updated,
        entries: fileEntries
      };
    } else {
      throw new Error('Internal error: unknown key protection.');
    }
    return JSON.stringify(obj, null, 2);
  }

  /**
   * Key validation steps 1 to 4 (spec "Key validation on every load"). Runs before any
   * passphrase is asked for and before any key derivation, so an altered file can't make
   * the page do excessive work. It never guesses the mode from the contents.
   * Returns, for an unencrypted key: { protection, projectLabel, created, updated, entries }
   *         for an encrypted key:   { protection, projectLabel, created, updated, salt, iv, ciphertext, aad }
   * Throws UserError with a plain-language message.
   */
  function parseKeyFile(text) {
    let obj = null;
    try {
      obj = JSON.parse(text);
    } catch (e) {
      obj = null;
    }

    // 1. JSON, the right format name, a supported version.
    if (!obj || typeof obj !== 'object' || Array.isArray(obj) || obj.format !== KEY_FORMAT_NAME) {
      throw new UserError('This doesn\'t look like a key file from this tool. Choose the key file (its name ends in .pmkey.json) that was downloaded when the data was masked.');
    }
    if (obj.version !== KEY_FORMAT_VERSION) {
      throw new UserError('This key file was made by a different version of this tool, so it can\'t be read here.');
    }

    // 2. Keys from the early test build have no "protection" field.
    if (!hasOwn(obj, 'protection')) throw new UserError(MSG_PROTOTYPE_KEY);

    // 3. The protection mode, and exactly the fields that mode requires.
    const protection = obj.protection;
    if (protection !== PROTECTION_NONE && protection !== PROTECTION_PASSPHRASE) {
      throw keyDamaged('Its "protection" setting is not one this tool knows. It must be exactly "none" or "passphrase".');
    }
    const required = protection === PROTECTION_NONE ? KEY_FIELDS_NONE : KEY_FIELDS_PASSPHRASE;
    const otherMode = protection === PROTECTION_NONE ? KEY_ONLY_IN_PASSPHRASE : KEY_ONLY_IN_NONE;
    const foreign = otherMode.filter(function (f) { return hasOwn(obj, f); });
    if (foreign.length) {
      throw keyDamaged(protection === PROTECTION_NONE
        ? 'It says it is not protected by a passphrase, but it also contains encryption data (' + foreign.join(', ') + '). It will not be read as an unprotected key.'
        : 'It says it is protected by a passphrase, but it also contains a readable list of labels ("entries"). It will not be read as an unprotected key.');
    }
    const missing = required.filter(function (f) { return !hasOwn(obj, f); });
    if (missing.length) throw keyDamaged('A required part is missing: ' + missing.join(', ') + '.');
    const extra = Object.keys(obj).filter(function (f) { return required.indexOf(f) === -1; });
    if (extra.length) {
      throw keyDamaged('It contains ' + (extra.length === 1 ? 'a part' : 'parts') + ' this tool doesn\'t recognize: ' + extra.join(', ') + '. ' +
        'A key saved by this tool contains only the parts its format needs, so an extra part means the file was edited or made by another program, and the tool can\'t tell what it was meant to do.');
    }
    if (typeof obj.projectLabel !== 'string') throw keyDamaged('Its project label is not text.');
    if (!isIsoUtc(obj.created)) throw keyDamaged('The date and time it was made ("created") is not written correctly.');
    if (!isIsoUtc(obj.updated)) throw keyDamaged('The date and time it was last saved ("updated") is not written correctly.');

    const parsed = {
      protection: protection,
      projectLabel: obj.projectLabel,
      created: obj.created,
      updated: obj.updated
    };
    if (protection === PROTECTION_NONE) {
      if (!Array.isArray(obj.entries)) throw keyDamaged('The list of labels ("entries") is not a list.');
      parsed.entries = obj.entries;
      return parsed;
    }

    // 4. Encryption parameters, checked before any passphrase is asked for.
    if (typeof obj.iterations !== 'number' || obj.iterations !== KDF_ITERATIONS) {
      throw keyDamaged('Its "iterations" setting is not 600000, the only value this tool uses.');
    }
    const parts = [
      ['salt', 'The "salt" (part of the encryption data)'],
      ['iv', 'The "iv" (part of the encryption data)'],
      ['ciphertext', 'The encrypted data ("ciphertext")']
    ];
    const bytes = {};
    parts.forEach(function (p) {
      const b = bytesFromStrictBase64(obj[p[0]]);
      if (!b) throw keyDamaged(p[1] + ' is not written as valid base64 text. It may have extra spaces, line breaks, or other characters.');
      bytes[p[0]] = b;
    });
    if (bytes.salt.length !== SALT_BYTES) {
      throw keyDamaged('The "salt" is ' + plural(bytes.salt.length, 'byte', 'bytes') + ' long. It must be exactly ' + SALT_BYTES + ' bytes.');
    }
    if (bytes.iv.length !== IV_BYTES) {
      throw keyDamaged('The "iv" is ' + plural(bytes.iv.length, 'byte', 'bytes') + ' long. It must be exactly ' + IV_BYTES + ' bytes.');
    }
    if (bytes.ciphertext.length < TAG_BYTES) {
      throw keyDamaged('The encrypted data ("ciphertext") is only ' + plural(bytes.ciphertext.length, 'byte', 'bytes') + ' long, too short to be a real key (at least ' + TAG_BYTES + ' bytes).');
    }
    parsed.salt = bytes.salt;
    parsed.iv = bytes.iv;
    parsed.ciphertext = bytes.ciphertext;
    parsed.aad = keyAadBytes(obj);
    return parsed;
  }

  /**
   * Key validation steps 5 and 6. For an encrypted key: stops if passphrase protection is
   * unavailable, otherwise derives the key and decrypts (which also checks the authenticated
   * metadata and the IV). Then validates the entries. Never tries the other mode.
   * Returns { protection, projectLabel, created, updated, entries, index }. Throws UserError.
   */
  async function unlockKey(parsed, passphrase) {
    let rawEntries;
    if (parsed.protection === PROTECTION_NONE) {
      rawEntries = parsed.entries;
    } else if (parsed.protection === PROTECTION_PASSPHRASE) {
      requireEncryption();
      if (typeof passphrase !== 'string' || passphrase === '') {
        throw new UserError('Please type the passphrase for this key.');
      }
      let plain;
      try {
        const key = await deriveAesKey(passphrase, parsed.salt);
        plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: parsed.iv, additionalData: parsed.aad, tagLength: TAG_BYTES * 8 },
          key,
          parsed.ciphertext
        );
      } catch (e) {
        if (e instanceof UserError) throw e;
        if (isNotSupportedError(e)) {
          markEncryptionUnsupported();
          throw new UserError(MSG_ENCRYPTION_UNAVAILABLE);
        }
        throw new UserError(MSG_UNLOCK_FAILED);
      }
      try {
        rawEntries = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
      } catch (e) {
        rawEntries = null;
      }
      if (!Array.isArray(rawEntries)) throw keyDamaged('Its unlocked contents are not a list of labels.');
    } else {
      throw new Error('Internal error: unknown key protection.');
    }
    const entries = validateKeyEntries(rawEntries);
    return {
      protection: parsed.protection,
      projectLabel: parsed.projectLabel,
      created: parsed.created,
      updated: parsed.updated,
      entries: entries,
      index: buildKeyIndex(entries)
    };
  }

  /** Full load of a key file's text (steps 1 to 6). An encrypted key needs its passphrase. */
  async function loadKeyText(text, passphrase) {
    return unlockKey(parseKeyFile(text), passphrase);
  }

  /**
   * Checks a new passphrase and its confirmation. Length is counted in Unicode code points.
   * Both are compared exactly as typed. Returns { ok, error, spaceHint }.
   */
  function checkNewPassphrase(passphrase, confirmation) {
    const p = typeof passphrase === 'string' ? passphrase : '';
    const c = typeof confirmation === 'string' ? confirmation : '';
    let error = '';
    if (Array.from(p).length < MIN_PASSPHRASE_CODE_POINTS) error = MSG_PASSPHRASE_TOO_SHORT;
    else if (p !== c) error = MSG_PASSPHRASE_MISMATCH;
    return { ok: error === '', error: error, spaceHint: /^\s|\s$/.test(p) };
  }

  // ---------- The shared matching function ----------

  const PREFIX_TO_TYPE = { first: 'first', last: 'last', id: 'id', email: 'email', other: 'other' };

  // The part after @ in an email label (like "masked.example"). It never ends with a dot,
  // so a period at the end of a sentence is not swallowed.
  const LABEL_DOMAIN_PATTERN = '[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+';

  // Anything shaped like a label: the exact form (First-1) or a near-variant (First 1, First_1,
  // First1), in any capitalization, not followed by another digit. This is the tool's own fixed
  // pattern; text from files or from the key is never turned into a pattern.
  const LABEL_SCAN_RE = new RegExp(
    '(?:(email)([-_ ]?)([0-9]+)@(' + LABEL_DOMAIN_PATTERN + ')|(first|last|id|other)([-_ ]?)([0-9]+))(?!\\p{N})',
    'giu'
  );
  // For the "not preceded by a letter or digit" rule.
  const ENDS_WITH_LETTER_OR_DIGIT_RE = /[\p{L}\p{M}\p{N}]$/u;

  function isTitleOrAllCaps(word) {
    const upper = word.toUpperCase();
    if (word === upper) return true;
    return word.charAt(0) === upper.charAt(0) && word.slice(1) === word.slice(1).toLowerCase();
  }

  // ---------- Values to find: names, IDs, emails, and extra words from the key ----------

  // A "word piece" for value matching: letters (with accents) and digits. Apostrophes,
  // hyphens, dots, @ and spaces separate pieces, so "O'Brien" is two pieces, "Joe's" starts
  // with the piece "Joe", and an email is several pieces.
  const ATOM_RE = /[\p{L}\p{M}\p{N}]+/gu;

  /** Comparison form: NFC, lowercase, runs of spaces as one space, curly apostrophes and dash look-alikes made plain. */
  function matchKey(s) {
    return String(s).normalize('NFC').toLowerCase()
      .replace(/[’‘ʼ`]/g, '\'')
      .replace(/[‐‑‒–]/g, '-')
      .replace(/\s+/g, ' ');
  }

  /** The comparison form with accents removed ("josé" -> "jose"). */
  function foldKey(key) {
    return key.normalize('NFD').replace(/\p{M}/gu, '').normalize('NFC');
  }

  function atomsOf(s) {
    const out = [];
    ATOM_RE.lastIndex = 0;
    let m;
    while ((m = ATOM_RE.exec(s)) !== null) out.push({ start: m.index, end: m.index + m[0].length, text: m[0] });
    return out;
  }

  /**
   * The set of values the shared matching function looks for. Each item is one spelling:
   * { text, atomEntries: [key entry (or null) for each word piece], entries: [distinct entries] }.
   * A single value (like "Joe" or "a.lee@school.example.edu") has the same entry for every piece.
   * A full name ("Joe Smith") has a first-name entry and a last-name entry, so it is found as one
   * match before its single words (longest match first). Values are only ever compared as text:
   * nothing from a file or from the key is turned into a pattern.
   */
  function ValueDictionary() {
    this.exact = new Map();       // comparison form -> [item]
    this.folded = new Map();      // comparison form without accents -> [item]
    this.firstAtoms = new Map();  // comparison form of the first piece (with and without accents) -> most pieces
    this.size = 0;
  }

  ValueDictionary.prototype.add = function (text, atomEntries) {
    const atoms = atomsOf(text);
    if (atoms.length === 0 || atoms.length !== atomEntries.length) return;
    const key = matchKey(text);
    const fold = foldKey(key);
    const list = this.exact.get(key) || [];
    const entries = [];
    atomEntries.forEach(function (e) { if (e && entries.indexOf(e) === -1) entries.push(e); });
    if (entries.length === 0) return;
    // The same spelling with the same pieces is stored once.
    for (let i = 0; i < list.length; i++) {
      if (list[i].text === text && list[i].atomEntries.map(labelOf).join('\u0000') === atomEntries.map(labelOf).join('\u0000')) return;
    }
    const item = { text: text, key: key, atomEntries: atomEntries, entries: entries };
    list.push(item);
    this.exact.set(key, list);
    const flist = this.folded.get(fold) || [];
    flist.push(item);
    this.folded.set(fold, flist);
    const first = matchKey(atoms[0].text);
    const n = atoms.length;
    [first, foldKey(first)].forEach(function (k) {
      if ((this.firstAtoms.get(k) || 0) < n) this.firstAtoms.set(k, n);
    }, this);
    this.size++;
  };

  /** Adds every spelling of a key entry (its original and each variant). */
  ValueDictionary.prototype.addEntry = function (entry) {
    const spellings = [entry.original].concat(entry.variants || []);
    const seen = new Set();
    spellings.forEach(function (sp) {
      const t = displayForm(sp);
      if (t === '' || seen.has(t)) return;
      seen.add(t);
      const n = atomsOf(t).length;
      const atomEntries = [];
      for (let i = 0; i < n; i++) atomEntries.push(entry);
      this.add(t, atomEntries);
    }, this);
  };

  function labelOf(e) {
    return e ? e.label : '';
  }

  /** Spans of text shaped like an email address (LEAK_EMAIL_RE, the pattern from Redactor). */
  function emailSpans(s) {
    const out = [];
    if (s.indexOf('@') === -1) return out;
    LEAK_EMAIL_RE.lastIndex = 0;
    let m;
    while ((m = LEAK_EMAIL_RE.exec(s)) !== null) out.push([m.index, m.index + m[0].length]);
    return out;
  }

  /**
   * Finds the values of a dictionary in a text, never inside or across a label. Inside an
   * email address only the whole address can match, so a name is never masked inside an
   * address that is not in the key (that would leave an address no one could fix).
   */
  function findValueMatches(s, labels, dict) {
    const out = [];
    const atoms = atomsOf(s);
    const emails = emailSpans(s);
    let li = 0;
    for (let i = 0; i < atoms.length; i++) {
      const a = atoms[i];
      while (li < labels.length && labels[li].end <= a.start) li++;
      if (li < labels.length && labels[li].start < a.end) continue; // inside a label
      const inEmail = emails.filter(function (sp) { return sp[0] <= a.start && a.start < sp[1]; })[0];
      if (inEmail && inEmail[0] !== a.start) continue; // only a whole address can match here
      const k1 = matchKey(a.text);
      const most = Math.max(dict.firstAtoms.get(k1) || 0, dict.firstAtoms.get(foldKey(k1)) || 0);
      if (!most) continue;
      const limit = Math.min(most, atoms.length - i);
      let chosen = null;
      for (let n = limit; n >= 1 && !chosen; n--) {
        const last = atoms[i + n - 1];
        if (li < labels.length && labels[li].start < last.end) continue; // would run into a label
        const span = s.slice(a.start, last.end);
        const key = matchKey(span);
        let items = dict.exact.get(key);
        let folded = false;
        if (!items) {
          items = dict.folded.get(foldKey(key));
          folded = !!items;
        }
        if (items && inEmail && last.end !== inEmail[1]) items = null; // part of an address
        if (items) chosen = { start: a.start, end: last.end, text: span, kind: 'value', items: items, folded: folded, pieces: n };
      }
      if (chosen) {
        out.push(chosen);
        i += chosen.pieces - 1;
      }
    }
    return out;
  }

  /**
   * THE shared matching function (spec "Matching rules"), used by unmasking, free-text
   * masking, and the leak check.
   * - Scans the text once, left to right. Matches never overlap, and replaced text is never
   *   re-scanned (replacing happens later, from these positions).
   * - Literal matching only: values are compared as text, never turned into patterns.
   * - Longest match first: a whole email label is one match, never part of it; a full name
   *   ("Joe Smith") is one match before its single words.
   * - Label boundaries: not preceded by a letter or digit, not followed by a digit
   *   (so First-1 never matches inside First-12 or MyFirst-1; "First-1's" does match).
   * - Value boundaries are Unicode-aware: accented letters are letters, so "José" is never
   *   found inside "Josée"; apostrophes and hyphens separate pieces, so "Joe's" and
   *   "Smith-Jones" are found.
   *
   * keyIndex (lowercase label -> entry) says which labels are in the key; dict (optional) is the
   * ValueDictionary of values to find. Labels are found first, and a value is never matched
   * inside a label.
   * Returns [{ start, end, text, kind, ... }] sorted by position. kind is:
   *   'exact'   - written as a label (any capitalization) and the label is in the key
   *   'variant' - "First 1", "First_1" or "First1" style, and First-1 is in the key
   *   'unknown' - written as a label but not in the key (left unchanged)
   *   'value'   - a value from dict; `items` are the dictionary spellings it matched, and
   *               `folded` is true when it matched only after removing accents
   * A near-variant whose label is not in the key is ordinary text and is not returned.
   */
  function findMatches(text, keyIndex, dict) {
    const found = findLabelMatches(text, keyIndex);
    if (!dict || dict.size === 0) return found;
    const s = text == null ? '' : String(text);
    // Near-variants ("First 1") are only labels when they are in the key; any label-shaped
    // text blocks value matching inside it.
    const values = findValueMatches(s, found, dict);
    if (values.length === 0) return found;
    return found.concat(values).sort(function (a, b) { return a.start - b.start; });
  }

  function findLabelMatches(text, keyIndex) {
    const found = [];
    const s = text == null ? '' : String(text);
    if (s === '') return found;
    const re = LABEL_SCAN_RE;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(s)) !== null) {
      const start = m.index;
      if (start > 0 && ENDS_WITH_LETTER_OR_DIGIT_RE.test(s.slice(Math.max(0, start - 2), start))) {
        re.lastIndex = start + 1;
        continue;
      }
      const isEmail = m[1] !== undefined;
      const prefix = isEmail ? m[1] : m[5];
      const sep = isEmail ? m[2] : m[6];
      const digits = isEmail ? m[3] : m[7];
      const type = PREFIX_TO_TYPE[prefix.toLowerCase()];
      if (!type) continue; // unusual Unicode look-alike letters; not a label
      const exactForm = (LABEL_PREFIX[type] + '-' + digits + (isEmail ? '@' + m[4] : '')).toLowerCase();
      const entry = keyIndex ? keyIndex.get(exactForm) : undefined;
      const match = { start: start, end: start + m[0].length, text: m[0], kind: '', entry: entry || null, precheck: false };
      if (sep === '-') {
        match.kind = entry ? 'exact' : 'unknown';
        match.precheck = !!entry;
      } else if (entry) {
        match.kind = 'variant';
        match.precheck = isTitleOrAllCaps(prefix);
      } else {
        continue;
      }
      found.push(match);
    }
    return found;
  }

  // ---------- Finding, reviewing, and restoring labels ----------

  /**
   * Finds every label in a set of rows (a CSV file, or pasted text as a single cell).
   * Each found item also gets its place (row, col) and `checked` (its starting state in the review).
   */
  async function scanForUnmask(rows, keyIndex, onProgress) {
    const report = onProgress || function () {};
    const occ = [];
    const cells = [];   // { row, col, from, to }: cells with at least one item, in order
    const entriesFound = new Set();
    const counts = { exact: 0, variant: 0, unknown: 0 };
    const total = rows.length;
    for (let start = 0; start < total; start += CHUNK_ROWS) {
      const end = Math.min(total, start + CHUNK_ROWS);
      for (let r = start; r < end; r++) {
        const row = rows[r];
        for (let c = 0; c < row.length; c++) {
          const found = findMatches(row[c], keyIndex);
          if (found.length === 0) continue;
          const from = occ.length;
          for (let i = 0; i < found.length; i++) {
            const f = found[i];
            f.row = r;
            f.col = c;
            f.checked = f.precheck;
            counts[f.kind]++;
            if (f.entry) entriesFound.add(f.entry);
            occ.push(f);
          }
          cells.push({ row: r, col: c, from: from, to: occ.length });
        }
      }
      report(total ? end / total : 1);
      await nextTick();
    }
    return {
      mode: 'csv',
      rows: rows,
      keySize: keyIndex ? keyIndex.size : 0,
      occ: occ,
      cells: cells,
      entriesFound: entriesFound,
      counts: counts,
      lineStarts: null
    };
  }

  /** True when none of the key's labels were found (the key may be the wrong one). */
  function keyMayNotMatch(scan) {
    return scan.entriesFound.size === 0;
  }

  function labelSortValue(entry) {
    return LABEL_TYPES.indexOf(entry.type) * 1e9 + labelNumber(entry.type, entry.label);
  }

  /** Groups found items for the review: Needs a look, Not in key, and Confident. */
  function buildUnmaskGroups(scan) {
    const look = new Map();
    const confident = new Map();
    const notInKey = new Map();
    scan.occ.forEach(function (o) {
      let map;
      let id;
      let heading;
      if (o.kind === 'exact') {
        map = confident;
        id = o.entry.label;
        heading = o.entry.label + ' → ' + o.entry.original;
      } else if (o.kind === 'variant') {
        map = look;
        id = o.text;
        heading = '"' + o.text + '" (' + o.entry.label + ') → ' + o.entry.original;
      } else {
        map = notInKey;
        id = o.text.toLowerCase();
        heading = o.text;
      }
      let g = map.get(id);
      if (!g) {
        // The sort value is worked out once per group (fast with 100,000 labels).
        g = { heading: heading, entry: o.entry, sortText: id, sortValue: o.entry ? labelSortValue(o.entry) : 0, items: [] };
        map.set(id, g);
      }
      g.items.push(o);
    });
    function byText(a, b) {
      return a.sortText < b.sortText ? -1 : (a.sortText > b.sortText ? 1 : 0);
    }
    function byLabel(a, b) {
      return (a.sortValue - b.sortValue) || byText(a, b);
    }
    return {
      look: Array.from(look.values()).sort(byLabel),
      confident: Array.from(confident.values()).sort(byLabel),
      notInKey: Array.from(notInKey.values()).sort(byText)
    };
  }

  function flattenSpaces(s) {
    return s.replace(/[\r\n\t]+/g, ' ');
  }

  function lineNumberAt(scan, text, pos) {
    if (!scan.lineStarts) {
      const starts = [0];
      for (let i = 0; i < text.length; i++) {
        const ch = text.charCodeAt(i);
        if (ch === 10 || (ch === 13 && text.charCodeAt(i + 1) !== 10)) starts.push(i + 1);
      }
      scan.lineStarts = starts;
    }
    const starts = scan.lineStarts;
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }

  /** Where an item is, plus about 40 characters of context around it (for the review). */
  function describeUnmaskItem(scan, o) {
    const text = String(scan.rows[o.row][o.col]);
    const where = scan.mode === 'text'
      ? 'Line ' + lineNumberAt(scan, text, o.start)
      : 'Row ' + (o.row + 1) + ', Column ' + columnLetter(o.col);
    const a = Math.max(0, o.start - CONTEXT_CHARS);
    const b = Math.min(text.length, o.end + CONTEXT_CHARS);
    return {
      where: where,
      before: (a > 0 ? '…' : '') + flattenSpaces(text.slice(a, o.start)),
      match: flattenSpaces(text.slice(o.start, o.end)),
      after: flattenSpaces(text.slice(o.end, b)) + (b < text.length ? '…' : '')
    };
  }

  /**
   * Formula-injection protection for restored spreadsheet cells (AI output is untrusted).
   * A text cell starting with =, +, @, a tab, or a carriage return, or with - when the cell is
   * not a plain number, gets a single quote (') in front so spreadsheet programs show it as text.
   */
  function neutralizeFormula(v) {
    if (typeof v !== 'string' || v === '') return v;
    const c = v.charAt(0);
    if (c === '=' || c === '+' || c === '@' || c === '\t' || c === '\r' || (c === '-' && !PLAIN_NUMBER_RE.test(v))) {
      return '\'' + v;
    }
    return v;
  }

  /**
   * Builds the restored rows. Every checked item that is in the key is replaced by the
   * key's canonical original. Unchecked items and labels not in the key stay as they are.
   * options.neutralize turns on formula protection (for files, not for pasted text).
   */
  async function applyUnmask(scan, options, onProgress) {
    const neutralize = !!(options && options.neutralize);
    const report = onProgress || function () {};
    const rows = scan.rows;
    const total = rows.length;
    const out = new Array(total);
    const replacedPerType = {};
    LABEL_TYPES.forEach(function (t) { replacedPerType[t] = 0; });
    let replaced = 0;
    let variantsApplied = 0;
    let neutralized = 0;
    let ci = 0;
    for (let start = 0; start < total; start += CHUNK_ROWS) {
      const end = Math.min(total, start + CHUNK_ROWS);
      for (let r = start; r < end; r++) {
        const row = rows[r].slice();
        while (ci < scan.cells.length && scan.cells[ci].row === r) {
          const cell = scan.cells[ci++];
          const text = String(row[cell.col]);
          let s = '';
          let pos = 0;
          for (let i = cell.from; i < cell.to; i++) {
            const o = scan.occ[i];
            if (!o.checked || !o.entry) continue;
            s += text.slice(pos, o.start) + o.entry.original;
            pos = o.end;
            replaced++;
            replacedPerType[o.entry.type]++;
            if (o.kind === 'variant') variantsApplied++;
          }
          row[cell.col] = s + text.slice(pos);
        }
        if (neutralize) {
          for (let c = 0; c < row.length; c++) {
            const v = row[c];
            const n = neutralizeFormula(v);
            if (n !== v) {
              row[c] = n;
              neutralized++;
            }
          }
        }
        out[r] = row;
      }
      report(total ? end / total : 1);
      await nextTick();
    }
    const notInKeyLabels = new Set();
    scan.occ.forEach(function (o) { if (o.kind === 'unknown') notInKeyLabels.add(o.text.toLowerCase()); });
    return {
      rows: out,
      stats: {
        replaced: replaced,
        replacedPerType: replacedPerType,
        variantsFound: scan.counts.variant,
        variantsApplied: variantsApplied,
        notInKey: scan.counts.unknown,
        notInKeyLabels: notInKeyLabels.size,
        neutralized: neutralized,
        keySize: scan.keySize,
        keyLabelsFound: scan.entriesFound.size,
        keyLabelsNotFound: scan.keySize - scan.entriesFound.size
      }
    };
  }

  // ============================================================
  // 8. Synthetic sample data (made up; no real people)
  // ============================================================

  // [id, first, last, full-name style, extra]
  const SAMPLE_STUDENTS = [
    ['004512', 'Joe', 'Smith', 'fl'],
    ['004513', 'Joe', 'Nguyen', 'lf'],
    ['000789', 'José', 'García', 'lf'],
    ['000790', 'Jose', 'Ramirez', 'fl'],
    ['001044', 'Zoë', 'Adeyemi', 'fl'],
    ['001045', 'Will', 'Thompson', 'fl'],
    ['001101', 'Mary', 'Lee', 'fl', { middle: 'Ann' }],
    ['001102', 'Ana', 'Smith-Jones', 'lf'],
    ['001150', 'Robert', 'Brown', 'fl', { suffix: 'Jr.' }],
    ['001151', 'Liam', 'O\'Brien', 'fl'],
    ['001152', 'Mary-Kate', 'Dunn', 'fl'],
    ['001200', 'Aaliyah', 'Washington', 'lf'],
    ['001201', 'Mateo', 'Hernández', 'fl'],
    ['001202', 'Priya', 'Patel', 'fl'],
    ['001203', 'Wei', 'Chen', 'lf'],
    ['001204', 'Fatima', 'Khan', 'fl'],
    ['001205', 'Ethan', 'Miller', 'fl'],
    ['001206', 'Sofia', 'Rossi', 'fl'],
    ['001207', 'Jamal', 'Carter', 'lf'],
    ['001208', 'Hannah', 'Kim', 'fl'],
    ['001209', 'Diego', 'Morales', 'fl'],
    ['001210', 'Chloe', 'Dubois', 'fl'],
    ['001211', 'Noah', 'Williams', 'lf'],
    ['001212', 'Ava', 'Johnson', 'fl'],
    ['001213', 'Isaiah', 'Robinson', 'fl'],
    ['001214', 'Leilani', 'Kahale', 'fl'],
    ['001215', 'Omar', 'Haddad', 'fl'],
    ['001216', 'Grace', 'Okafor', 'lf'],
    ['001217', 'Kai', 'Nakamura', 'fl'],
    ['001218', 'Emma', 'Larsen', 'fl']
  ];

  // Which student each of the 40 rows is (some students appear on several rows).
  const SAMPLE_ROW_STUDENTS = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 0, 0, 0, 5, 2, 4, 6, 19, 28, 28
  ];

  // Per-row overrides to create messy spellings (mixed case, trailing spaces).
  const SAMPLE_FIRST_OVERRIDE = { 30: 'joe ', 31: 'JOE', 35: 'Zoë ', 33: 'will' };
  const SAMPLE_FULL_OVERRIDE = { 31: 'SMITH, JOE', 32: 'smith, joe ' };

  const SAMPLE_COMMENTS = {
    0: 'Joe is reading above grade level.',
    1: 'Check on joe after lunch.',
    2: 'José\'s science project was excellent.',
    3: 'Joe Smith\'s mom asked about the field trip.',
    5: 'Will is a strong helper in class.',
    6: 'They will finish the project at Lincoln Elementary.',
    10: 'Joey needs extra time on tests.',
    12: 'Good effort this week.',
    20: 'Absent twice in September.'
  };

  function stripForEmail(s) {
    return s.normalize('NFD').replace(/\p{M}/gu, '').replace(/[^A-Za-z-]/g, '').toLowerCase();
  }

  function sampleFullName(stu, rowIndex) {
    if (SAMPLE_FULL_OVERRIDE[rowIndex] !== undefined) return SAMPLE_FULL_OVERRIDE[rowIndex];
    const first = stu[1];
    const last = stu[2];
    const extra = stu[4] || {};
    if (stu[3] === 'lf') return last + ', ' + first;
    let s = first;
    if (extra.middle) s += ' ' + extra.middle;
    s += ' ' + last;
    if (extra.suffix) s += ' ' + extra.suffix;
    return s;
  }

  const SAMPLE_SHEET_NAME = 'Roster';
  const SAMPLE_HEADERS = ['Student ID', 'Last Name', 'First Name', 'Student Name', 'Email', 'Birthdate', 'Reading Points', 'Percent Correct', 'Comments', 'Parent Contact'];
  const SAMPLE_PERCENT_ROW = 4;        // this row's percentage has more decimals than it shows
  const SAMPLE_PERCENT_VALUE = 0.8765432;
  const SAMPLE_FORMULA_ROW = 0;        // this row's Reading Points is a formula with a saved result
  const SAMPLE_NOTE_ROW = 0;           // this row's Comments cell has a cell comment (note)
  const SAMPLE_NOTE_TEXT = 'Made-up note: Joe Smith\'s parent asked for a call.';

  /** Excel's date number for a calendar date (1900 date system). */
  function excelDateNumber(y, m, d) {
    return (Date.UTC(y, m - 1, d) - Date.UTC(1899, 11, 30)) / 86400000;
  }

  /**
   * Builds the synthetic sample roster as an .xlsx file (spec "Sample data"; since build step 5).
   * It has a title row above the headers, IDs stored as numbers shown with leading zeros
   * (format 000000), real dates, a percentage with more decimals than it shows, a formula with
   * a saved result, and a cell comment. Returns the file's bytes.
   */
  function buildSampleXlsxBytes() {
    const X = xlsxLib();
    const data = [];
    data.push([{ t: 's', v: 'Room 12 Reading Roster - Teacher: Ms. Rivera - Printed 2026-09-15' }]);
    data.push(SAMPLE_HEADERS.map(function (h) { return { t: 's', v: h }; }));
    for (let r = 0; r < SAMPLE_ROW_STUDENTS.length; r++) {
      const stu = SAMPLE_STUDENTS[SAMPLE_ROW_STUDENTS[r]];
      const first = SAMPLE_FIRST_OVERRIDE[r] !== undefined ? SAMPLE_FIRST_OVERRIDE[r] : stu[1];
      const row = [];
      const text = function (c, v) { if (v !== '') row[c] = { t: 's', v: v }; };
      row[0] = { t: 'n', v: parseInt(stu[0], 10), z: '000000' };
      text(1, stu[2]);
      text(2, first);
      text(3, sampleFullName(stu, r));
      text(4, (r === 3 || r === 20) ? '' : stripForEmail(stu[1]) + '.' + stripForEmail(stu[2]) + '@students.example.edu');
      if (r !== 8 && r !== 25) row[5] = { t: 'n', v: excelDateNumber(2015, (r % 12) + 1, (r % 27) + 1), z: 'yyyy-mm-dd' };
      row[6] = { t: 'n', v: r === 7 ? 12450 : 850 + ((r * 37) % 400) };
      if (r === SAMPLE_FORMULA_ROW) row[6].f = 'SUM(800,' + (row[6].v - 800) + ')';
      row[7] = r === SAMPLE_PERCENT_ROW
        ? { t: 'n', v: SAMPLE_PERCENT_VALUE, z: '0.0%' }
        : { t: 'n', v: Math.round((0.6 + ((r * 7) % 40) / 100) * 100) / 100, z: '0%' };
      text(8, SAMPLE_COMMENTS[r] || '');
      if (r === SAMPLE_NOTE_ROW) row[8].c = [{ a: 'Sample', t: SAMPLE_NOTE_TEXT }];
      text(9, r === 2 ? 'Call the García family at rgarcia.family@example.org about 000789' : '');
      data.push(row);
    }
    const ws = { '!data': data, '!ref': X.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: data.length - 1, c: SAMPLE_HEADERS.length - 1 } }) };
    const wb = X.utils.book_new();
    X.utils.book_append_sheet(wb, ws, SAMPLE_SHEET_NAME);
    return new Uint8Array(X.write(wb, { type: 'array', bookType: 'xlsx', bookSST: true }));
  }

  // ============================================================
  // 9. Page state and DOM helpers
  // ============================================================

  const $ = function (id) { return document.getElementById(id); };

  function el(tag, props, children) {
    const node = document.createElement(tag);
    if (props) {
      Object.keys(props).forEach(function (k) {
        if (k === 'text') node.textContent = props[k];
        else if (k === 'className') node.className = props[k];
        else if (k === 'hidden') node.hidden = !!props[k];
        else node.setAttribute(k, props[k]);
      });
    }
    if (children) {
      children.forEach(function (ch) {
        if (ch == null) return;
        node.appendChild(typeof ch === 'string' ? document.createTextNode(ch) : ch);
      });
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function show(node, visible) {
    node.hidden = !visible;
  }

  function setAlert(node, message) {
    clear(node);
    if (message) {
      node.textContent = message;
      node.hidden = false;
    } else {
      node.hidden = true;
    }
  }

  function setProgress(wrapId, barId, textId, fraction, text) {
    const wrap = $(wrapId);
    const bar = $(barId);
    const pct = Math.max(0, Math.min(100, Math.round(fraction * 100)));
    bar.value = pct;
    bar.textContent = pct + '%';
    $(textId).textContent = text + ' ' + pct + '%';
    wrap.hidden = false;
  }

  const state = {
    busy: false,
    mask: null,
    unmaskBusy: false,
    unmask: null,
    selfTestRunning: false,
    downloadUrls: new Map(), // kind -> object URL
    // While the self-test runs, downloads are handed to this function instead of being
    // saved, so testing never puts files in the Downloads folder.
    downloadSink: null,
    // Likewise, text the "Copy" buttons would put on the clipboard is handed to this function.
    clipboardSink: null,
    perfHook: null,      // the performance check's notes on library steps (null outside that check)
    viewBusy: false,
    view: null,          // View key tab: { key, pendingKey }
    unmaskDrop: null     // the promise of the latest drop on the Unmask tab (the self-test waits for it)
  };

  function freshMaskState() {
    return {
      sourceName: '',
      format: 'csv',                   // 'csv' or 'xlsx': the masked file is written in the same format
      workbook: null,                  // .xlsx only: the workbook as read (for choosing a sheet)
      sheets: [],                      // .xlsx only: [{ name, hidden }]
      sheetIndex: 0,                   // .xlsx only: the sheet being masked
      allCells: null,                  // .xlsx only: each cell's value, type, and number format
      formulaProblems: [],             // .xlsx only: formula cells with no saved result or an error
      allRows: null,
      headerIndex: 0,
      table: null,
      columnTypes: [],
      suggested: [],
      splitGroups: new Set(),
      labelMemory: freshLabelMemory(), // labels given out so far, so masking again keeps them
      garbled: false,
      result: null,
      projectLabel: '',
      emailDomain: DEFAULT_EMAIL_DOMAIN,
      keyCreated: '',                  // "created" time of this result's key, set at its first save
      fileCode: '',                    // the matching code in both file names, made at the first masking
      keyDownloaded: false,            // the key for the current result was downloaded
      unencryptedKeyDownloaded: false, // an unprotected key was downloaded in this masking session
      extraWords: [],                  // from the "Extra words to mask" box: [{ type, text }]
      everywhere: [],                  // values chosen with "Mask it everywhere": [{ type, text }]
      reviewChoices: new Map(),        // free-text places whose checkbox the user changed (id -> checked)
      review: null,                    // the free-text Replacement Review on the page
      reviewDirty: false,              // checkboxes changed but "Apply checked" not pressed yet
      reuse: null,                     // a reused key: { key (checked and unlocked), passphrase (encrypted keys only) }
      reusePending: null               // a chosen key to reuse that passed checks 1 to 4 and waits for its passphrase
    };
  }

  // ---------- Downloads ----------

  function triggerDownload(kind, blob, fileName) {
    if (state.downloadSink) {
      state.downloadSink({ kind: kind, blob: blob, fileName: fileName });
      return;
    }
    revokeDownload(kind);
    const url = URL.createObjectURL(blob);
    state.downloadUrls.set(kind, url);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.hidden = true;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  function revokeDownload(kind) {
    const url = state.downloadUrls.get(kind);
    if (url) {
      URL.revokeObjectURL(url);
      state.downloadUrls.delete(kind);
    }
  }

  function revokeAllDownloads() {
    state.downloadUrls.forEach(function (url) { URL.revokeObjectURL(url); });
    state.downloadUrls.clear();
  }

  // ============================================================
  // 10. Capability checks (secure randomness and encryption, checked separately)
  // ============================================================

  /**
   * Looks at a browser environment (normally `window`) and reports what it can do.
   * random:     crypto.getRandomValues exists
   * encryption: the page is a secure context and crypto.subtle exists
   */
  function detectCapabilities(env) {
    const c = env && env.crypto;
    return {
      random: !!(c && typeof c.getRandomValues === 'function'),
      encryption: !!(env && env.isSecureContext && c && c.subtle)
    };
  }

  /** True when the page has both secure randomness and Web Crypto encryption. */
  function checkSecureContext() {
    const d = detectCapabilities(window);
    return d.random && d.encryption;
  }

  /** Sets what the tool may use and updates the page to match. */
  function setCapabilities(c) {
    caps.random = !!c.random;
    caps.encryption = !!c.encryption;
    refreshCapabilityUi();
  }

  /** Puts back the capabilities the browser really has (after a simulation in the self-test). */
  function restoreDetectedCapabilities() {
    setCapabilities(caps.detected);
  }

  /** Shows or hides the "unavailable" messages and turns controls on or off. */
  function refreshCapabilityUi() {
    const randomBox = $('random-unavailable');
    const encBox = $('encryption-unavailable');
    if (!randomBox || !encBox) return; // page not ready yet
    setAlert(randomBox, caps.random ? '' : MSG_RANDOM_UNAVAILABLE);
    setAlert(encBox, caps.encryption ? '' : MSG_ENCRYPTION_UNAVAILABLE);
    setBusy(state.busy);
    setUnmaskBusy(state.unmaskBusy);
    setViewBusy(state.viewBusy);
  }

  // ============================================================
  // 11. Tabs
  // ============================================================

  const TAB_IDS = ['tab-mask', 'tab-unmask', 'tab-view'];

  function selectedTabId() {
    for (let i = 0; i < TAB_IDS.length; i++) {
      if ($(TAB_IDS[i]).getAttribute('aria-selected') === 'true') return TAB_IDS[i];
    }
    return TAB_IDS[0];
  }

  function selectTab(tabId, focusTab) {
    // Leaving the View key tab forgets the key shown there (spec "Mode 3: VIEW KEY").
    if (selectedTabId() === 'tab-view' && tabId !== 'tab-view') startOverView();
    TAB_IDS.forEach(function (id) {
      const tab = $(id);
      const selected = id === tabId;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.tabIndex = selected ? 0 : -1;
      $(tab.getAttribute('aria-controls')).hidden = !selected;
    });
    if (focusTab) $(tabId).focus();
  }

  function setupTabs() {
    TAB_IDS.forEach(function (id, index) {
      const tab = $(id);
      tab.addEventListener('click', function () { selectTab(id, false); });
      tab.addEventListener('keydown', function (e) {
        let next = null;
        if (e.key === 'ArrowRight') next = TAB_IDS[(index + 1) % TAB_IDS.length];
        else if (e.key === 'ArrowLeft') next = TAB_IDS[(index - 1 + TAB_IDS.length) % TAB_IDS.length];
        else if (e.key === 'Home') next = TAB_IDS[0];
        else if (e.key === 'End') next = TAB_IDS[TAB_IDS.length - 1];
        if (next) {
          e.preventDefault();
          selectTab(next, true);
        }
      });
    });
  }

  // ============================================================
  // 7c. Free-text masking: classifying matches, extra words, "Mask it everywhere"
  // ============================================================

  const TYPE_ORDER = ['first', 'last', 'other', 'id', 'email'];
  const NAME_TYPES = new Set(['first', 'last', 'other']);
  // Words that end a sentence-like phrase only when they are not an abbreviation ("Ms. Lee").
  const TITLE_ABBREVIATIONS = new Set(['mr', 'mrs', 'ms', 'mx', 'dr', 'st', 'jr', 'sr', 'prof']);

  const LOOK_REASON_TEXT = {
    common: 'also an everyday word',
    case: 'different capital letters',
    accent: 'different accents',
    both: 'both a first and a last name in your file'
  };

  /** True when the text before `pos` is empty or ends a sentence (". ", "! ", a line break, ...). */
  function atSentenceStart(text, pos) {
    let i = pos - 1;
    while (i >= 0) {
      const ch = text.charAt(i);
      if (ch === '\n' || ch === '\r') return true;
      if (/\s/.test(ch) || '"\'“‘([{-–—•*>'.indexOf(ch) !== -1) {
        i--;
        continue;
      }
      break;
    }
    if (i < 0) return true;
    const ch = text.charAt(i);
    if (ch === '!' || ch === '?' || ch === ':' || ch === ';') return true;
    if (ch === '.') {
      const m = /(\p{L}+)\.$/u.exec(text.slice(Math.max(0, i - 6), i + 1));
      return !(m && TITLE_ABBREVIATIONS.has(m[1].toLowerCase()));
    }
    return false;
  }

  function isSingleItem(item) {
    return item.entries.length === 1 && item.atomEntries.every(function (e) { return e === item.entries[0]; });
  }

  /** Picks which dictionary spelling a match stands for. Exact spelling first, then first names before last names. */
  function pickItem(m) {
    const exact = m.text.normalize('NFC');
    let best = null;
    let bestScore = Infinity;
    const singleTypes = new Set();
    m.items.forEach(function (it) {
      const single = isSingleItem(it);
      if (single) singleTypes.add(it.entries[0].type);
      const score = (it.text === exact ? 0 : 100) + (single ? 10 : 0) + TYPE_ORDER.indexOf(it.entries[0].type);
      if (score < bestScore) {
        best = it;
        bestScore = score;
      }
    });
    return { item: best, ambiguous: singleTypes.has('first') && singleTypes.has('last') };
  }

  /** The masked text for a match: each piece's label in place of the value, separators and suffixes kept. */
  function replacementText(text, item) {
    const atoms = atomsOf(text);
    if (atoms.length !== item.atomEntries.length) throw new Error('Internal error: a match does not line up with its value.');
    let out = '';
    let pos = 0;
    let i = 0;
    while (i < atoms.length) {
      const e = item.atomEntries[i];
      let j = i;
      if (e) while (j + 1 < atoms.length && item.atomEntries[j + 1] === e) j++;
      out += text.slice(pos, atoms[i].start) + (e ? e.label : text.slice(atoms[i].start, atoms[j].end));
      pos = atoms[j].end;
      i = j + 1;
    }
    return out + text.slice(pos);
  }

  function isProperCase(text, item) {
    const t = text.normalize('NFC');
    // Lowercase is never "proper", even when the file also spells the name that way ("joe ").
    if (t === t.toLowerCase() && t !== t.toUpperCase()) return false;
    if (t === item.text) return true;
    if (isSingleItem(item) && (item.entries[0].variants || []).indexOf(t) !== -1) return true;
    return atomsOf(t).every(function (a) { return /^\p{N}+$/u.test(a.text) || isTitleOrAllCaps(a.text); });
  }

  /**
   * Decides how sure the tool is about a value match (spec "Free text columns"):
   *   auto  (checked)   Title Case or ALL CAPS known names, exact IDs, emails
   *   look  (checked)   lowercase or odd capital letters, accent variants, first/last ambiguity
   *   look  (unchecked) names that are also everyday words, when lowercase or starting a sentence
   * Returns { item, entry, replacement, confidence, checked, reason }.
   */
  function classifyValueMatch(cellText, m) {
    const picked = pickItem(m);
    const item = picked.item;
    const entry = item.entries[0];
    const single = isSingleItem(item);
    const type = entry.type;
    let confidence = 'auto';
    let checked = true;
    let reason = '';
    const lower = m.text === m.text.toLowerCase() && m.text !== m.text.toUpperCase();
    if (single && NAME_TYPES.has(type) && COMMON_WORD_NAMES.has(foldKey(matchKey(m.text))) &&
        (lower || atSentenceStart(cellText, m.start))) {
      confidence = 'look';
      checked = false;
      reason = 'common';
    } else if (m.folded) {
      confidence = 'look';
      reason = 'accent';
    } else if (single && type === 'email') {
      confidence = 'auto';
    } else if (single && type === 'id') {
      if (m.text.normalize('NFC') !== item.text && (entry.variants || []).indexOf(m.text.normalize('NFC')) === -1) {
        confidence = 'look';
        reason = 'case';
      }
    } else if (!isProperCase(m.text, item)) {
      confidence = 'look';
      reason = 'case';
    } else if (single && picked.ambiguous) {
      confidence = 'look';
      reason = 'both';
    }
    return {
      item: item,
      entry: entry,
      replacement: replacementText(m.text, item),
      confidence: confidence,
      checked: checked,
      reason: reason
    };
  }

  // ---------- "Extra words to mask" box ----------

  const EXTRA_WORD_TAGS = { first: 'first', 'first name': 'first', last: 'last', 'last name': 'last', other: 'other' };

  /**
   * Reads the "Extra words to mask" box: one entry per line, tagged with "First:", "Last:",
   * or "Other:" at the start of the line (lines without a tag are Other).
   * Returns [{ type, text }]. Throws UserError with a plain-language message.
   */
  function parseExtraWords(text) {
    const out = [];
    const seen = new Set();
    const lines = String(text || '').split(/\r\n|\r|\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (line === '') continue;
      const where = 'Line ' + (i + 1) + ' of "Extra words to mask"';
      let type = 'other';
      let word = line;
      const m = /^([\p{L} ]{1,12}):(.*)$/u.exec(line);
      if (m) {
        const tag = m[1].trim().toLowerCase().replace(/\s+/g, ' ');
        if (EXTRA_WORD_TAGS[tag]) {
          type = EXTRA_WORD_TAGS[tag];
          word = m[2].trim();
        } else if (/^\p{L}+$/u.test(tag)) {
          throw new UserError(where + ' starts with "' + m[1].trim() + ':", which is not a tag this tool knows. Start the line with First:, Last:, or Other:, or leave the tag off to use Other.');
        }
      }
      if (word === '') throw new UserError(where + ' has a tag but no word after it.');
      if (word.length > EXTRA_WORD_MAX_LENGTH) throw new UserError(where + ' is longer than ' + EXTRA_WORD_MAX_LENGTH + ' characters. Put one name or word on each line.');
      if (!/[\p{L}\p{N}]/u.test(word)) throw new UserError(where + ' has no letters or numbers in it.');
      if (findLabelMatches(word, null).length) {
        throw new UserError(where + ' looks like a placeholder label (like First-1). Placeholder labels can\'t be masked again.');
      }
      const k = type + '\u0000' + matchKey(word);
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ type: type, text: displayForm(word) });
    }
    return out;
  }

  // ============================================================
  // 7d. Leak check (blockers and warnings)
  // ============================================================

  // The email pattern and the Social Security number rule are adapted from Redactor
  // (https://github.com/its30NA/redactor), MIT License, Copyright (c) 2026 Sina Kashani.
  // Redactor's email pattern, unchanged:
  const LEAK_EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}/g;
  // Redactor's SSN shape (ddd-dd-dddd) with spaces also allowed (the same separator twice),
  // not part of a longer word or number.
  const LEAK_SSN_RE = /(?<![\p{L}\p{N}_])(?<!\p{N}-)([0-9]{3})([- ])([0-9]{2})\2([0-9]{4})(?![\p{L}\p{N}_])(?!-\p{N})/gu;
  const LEAK_DIGITS_RE = /(?<![0-9])[0-9]{5,}(?![0-9])/g;
  const LEAK_WORD_RE = /[\p{L}\p{M}]+(?:['’][\p{L}\p{M}]+)*/gu;
  const LABEL_EMAIL_RE = /^email-[1-9][0-9]*@(.+)$/i;

  const MONTH_NAME_WORDS = new Set(['may', 'june', 'april', 'august']);
  const MONTH_CONTEXT_WORDS = new Set(['in', 'of', 'by', 'on', 'until', 'till', 'since', 'during', 'before', 'after', 'early', 'late', 'mid', 'this', 'next', 'last', 'every', 'each', 'from', 'through']);

  /** Redactor's US SSN rule: area not 000, 666 or 9xx; group not 00; serial not 0000. */
  function isPossibleSsn(area, group, serial) {
    return !(area === '000' || area === '666' || area.charAt(0) === '9' || group === '00' || serial === '0000');
  }

  function isLabelEmail(email, emailDomain) {
    const m = LABEL_EMAIL_RE.exec(email);
    return !!m && m[1].toLowerCase() === String(emailDomain || '').toLowerCase();
  }

  /** "May" or "June" used as a month (next to a number, or after "in", "by", ...). */
  function looksLikeMonth(text, start, end) {
    if (/[0-9]/.test(text.slice(Math.max(0, start - 4), end + 5))) return true;
    const prev = /(\p{L}+)[^\p{L}]*$/u.exec(text.slice(Math.max(0, start - 20), start));
    return !!(prev && MONTH_CONTEXT_WORDS.has(prev[1].toLowerCase()));
  }

  function overlapsAny(spans, start, end) {
    for (let i = 0; i < spans.length; i++) if (spans[i][0] < end && start < spans[i][1]) return true;
    return false;
  }

  function nameListKey(word) {
    return foldKey(matchKey(word)).replace(/'/g, '');
  }

  function isCapitalized(word) {
    const c = word.charAt(0);
    return c !== c.toLowerCase();
  }

  const UNSELECTED_HEADER_HINTS = [
    ['names', /\b(name|names|first|last|surname|nickname|student|teacher|staff)\b/],
    ['emails', /\b(e ?mail|emails)\b/],
    ['ID numbers', /\b(id|ids|number|no|num|lasid|sasid|ssid|ssn|social)\b/],
    ['phone numbers', /\b(phone|phones|cell|mobile|tel|telephone)\b/],
    ['birthdates', /\b(birth|birthday|birthdate|dob|born|age)\b/],
    ['addresses', /\b(address|street|city|zip|postal|apt|residence)\b/],
    ['parent or guardian information', /\b(parent|parents|guardian|guardians|mother|father|mom|dad|emergency|contact|family|household)\b/]
  ];
  // Phone numbers and street addresses. The column check uses them to describe a kept column;
  // the warnings below also look for them inside every text cell. The idea of looking for these
  // (and for the cue-word birthdates, short IDs, and titles below) inside sentences came from
  // Shush (https://github.com/adityaarsharma/shush), MIT License, Copyright (c) 2026 Aditya
  // Sharma and Shush contributors. The patterns themselves are written for this tool.
  // A US phone number: optional +1, a 3-digit area code (in brackets or followed by a
  // separator), then 3 and 4 digits with a separator. Not part of a longer word or number.
  const PHONE_RE = /(?<![\p{L}\p{N}_+-])(?:\+?1[ .-]?)?(?:\([0-9]{3}\) ?|[0-9]{3}[ .-])[0-9]{3}[ .-][0-9]{4}(?![\p{L}\p{N}_])(?!-\p{N})/u;
  const LEAK_PHONE_RE = new RegExp(PHONE_RE.source, 'gu');
  const ADDRESS_RE = /(?<![0-9])[0-9]{1,6}\s+(?:[NSEW]\.?\s+)?\p{Lu}\p{Ll}+(?:\s+\p{Lu}\p{Ll}+)*\s+(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Ln|Lane|Dr|Drive|Ct|Court|Way|Pl|Place|Ter|Terrace|Cir|Circle|Pkwy|Parkway|Hwy|Highway)\b/u;
  const LEAK_ADDRESS_RE = new RegExp(ADDRESS_RE.source, 'gu');
  // A birthdate: a date right after DOB, date of birth, birthdate, birthday, or born
  // (optionally followed by ":", "is", "was", "on", or "in"). Group 1 is the cue, group 2 the date.
  const MONTH_WORDS_SRC = '(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\\.?';
  const LEAK_DOB_RE = new RegExp(
    '(?<![\\p{L}\\p{N}])((?:D\\.?O\\.?B\\.?|date\\s+of\\s+birth|birth\\s?date|birthday|born)(?:\\s*[:#-]\\s*|\\s+(?:is|was|on|in)\\s+|\\s+))' +
    '([0-9]{4}-[0-9]{1,2}-[0-9]{1,2}|[0-9]{1,2}[/.-][0-9]{1,2}(?:[/.-][0-9]{2,4})?|' +
    MONTH_WORDS_SRC + '\\s+[0-9]{1,2}(?:st|nd|rd|th)?(?:,?\\s+[0-9]{4})?|' +
    '[0-9]{1,2}(?:st|nd|rd|th)?\\s+' + MONTH_WORDS_SRC + '(?:,?\\s+[0-9]{4})?)' +
    '(?![\\p{L}\\p{N}])', 'giu');
  // A short ID: 3 or more digits right after ID, ID#, student number, PIN, or lunch number.
  // Group 1 is the cue, group 2 the number.
  const LEAK_ID_CUE_RE = /(?<![\p{L}\p{N}])((?:ID|PIN|student\s+(?:number|no\.?|#)|lunch\s+(?:number|no\.?|#|PIN|code))(?:\s*(?:#|no\.?|number))?\s*[:#]?\s*)([0-9]{3,})(?![\p{L}\p{N}_])(?![.,][0-9])/giu;
  // A title (Mr., Mrs., Ms., Mx., Dr., Coach) followed by one or two capitalized words.
  // Group 1 is the title and space, group 2 the first word, group 3 an optional second word.
  const LEAK_TITLE_RE = /(?<![\p{L}\p{N}])((?:Mrs|Mr|Ms|Mx|Dr)\.?\s+|Coach\s+)(\p{Lu}[\p{L}\p{M}]*(?:['’-][\p{L}\p{M}]+)*)(?:(\s+)(\p{Lu}[\p{L}\p{M}]*(?:['’-][\p{L}\p{M}]+)*))?/gu;
  const PARENT_WORDS_RE = /\b(mom|dad|mother|father|guardian|parent|grandma|grandpa|grandmother|grandfather|stepmom|stepdad|stepmother|stepfather)\b/i;
  const DATE_RE = /^(?:([0-9]{4})-[0-9]{1,2}-[0-9]{1,2}|[0-9]{1,2}\/[0-9]{1,2}\/([0-9]{4}|[0-9]{2}))$/;

  function headerWords(h) {
    return String(h || '').toLowerCase().normalize('NFC').replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  }

  function dateYear(v) {
    const m = DATE_RE.exec(String(v).trim());
    if (!m) return null;
    let y = parseInt(m[1] || m[2], 10);
    if (!m[1] && m[2].length === 2) y += y > 50 ? 1900 : 2000;
    return y;
  }

  function looksLikePersonName(v) {
    const s = displayForm(v);
    if (s.length > 40) return false;
    const words = s.split(/[ ,]+/).filter(Boolean);
    if (words.length === 0 || words.length > 4) return false;
    let known = 0;
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      if (!/^\p{L}[\p{L}\p{M}'’.-]*$/u.test(w) || !isCapitalized(w)) return false;
      const k = nameListKey(w.replace(/\.$/, ''));
      if (NAME_LIST_FIRST.has(k) || NAME_LIST_LAST.has(k)) known++;
    }
    return known > 0;
  }

  /** Spreadsheet row number shown to the user for data row r (or the header row when r < 0). */
  function fileRowNumber(droppedAbove, r) {
    return r < 0 ? droppedAbove + 1 : droppedAbove + 2 + r;
  }

  function contextOf(text, start, end) {
    const a = Math.max(0, start - CONTEXT_CHARS);
    const b = Math.min(text.length, end + CONTEXT_CHARS);
    return {
      before: (a > 0 ? '…' : '') + flattenSpaces(text.slice(a, start)),
      match: flattenSpaces(text.slice(start, end)),
      after: flattenSpaces(text.slice(end, b)) + (b < text.length ? '…' : '')
    };
  }

  const WARNING_KIND_TEXT = {
    digits: 'Numbers with 5 or more digits',
    'name-list': 'Capitalized words that are common first names or surnames',
    'name-word': 'Words that match a name in your file but may be ordinary words (left as they are)',
    phone: 'Phone numbers',
    address: 'Street addresses',
    birthdate: 'Dates after a birthday word (such as DOB, birthday, or born)',
    'id-cue': 'Numbers after "ID", "PIN", "student number", or "lunch number"',
    'title-name': 'Names after a title (Mr., Mrs., Ms., Mx., Dr., or Coach)',
    formula: 'Text that starts like a formula (with =, +, -, or @). It was not changed, but a spreadsheet program could run it when the masked file is opened. To avoid that, save your file as .xlsx and mask that copy: there, text is never run as a formula',
    'id-column': 'Looks like an ID column: mostly unique whole numbers with the same number of digits (5 or more)',
    unselected: 'Kept as-is, but it may hold personal information'
  };

  // Words that often follow a name in a header ("John Score") and are not part of the name.
  const HEADER_PLAIN_WORDS = new Set(('absences attendance average avg behavior class column comments count course data date days email final goal goals ' +
    'grade grades group homework id level math minutes name names notes number percent period phone points progress project quiz rank reading ' +
    'report room school science score scores section semester status student teacher team term test time total week writing year').split(' '));

  /**
   * What "Mask it everywhere" masks for a warning found in a header: [{ type, text }].
   * For a name, the capitalized words next to it are included, because half a name can still
   * identify someone and the other half may not be on the built-in name lists.
   */
  function headerValuesToMask(kind, text, start, end) {
    const found = text.slice(start, end);
    if (kind === 'formula') return [];
    if (kind === 'digits' || kind === 'id-cue') return [{ type: 'id', text: found }];
    if (kind !== 'name-list' && kind !== 'title-name') return [{ type: 'other', text: found }];
    const words = [];
    const re = new RegExp(LEAK_WORD_RE.source, 'gu');
    let e;
    while ((e = re.exec(text)) !== null) words.push({ text: e[0], start: e.index, end: e.index + e[0].length });
    function joined(a, b) { return /^(?:\s+|\.\s*|-)$/.test(text.slice(a.end, b.start)); }
    function couldBeName(w) { return isCapitalized(w.text) && !HEADER_PLAIN_WORDS.has(w.text.toLowerCase()) && !/^(?:Mrs|Mr|Ms|Mx|Dr|Coach)$/i.test(w.text); }
    let from = words.findIndex(function (w) { return w.end > start; });
    let to = from;
    while (to + 1 < words.length && words[to + 1].start < end) to++;
    const listedFirst = NAME_LIST_FIRST.has(nameListKey(words[from].text));
    while (to + 1 < words.length && to - from < 2 && joined(words[to], words[to + 1]) && couldBeName(words[to + 1])) to++;
    // A surname from the list: the word before it is probably the first name.
    if (kind === 'name-list' && !listedFirst && from > 0 && joined(words[from - 1], words[from]) && couldBeName(words[from - 1])) from--;
    const run = words.slice(from, to + 1);
    if (run.length === 1) {
      const isFirst = kind === 'name-list' && listedFirst;
      return [{ type: isFirst ? 'first' : 'last', text: run[0].text }];
    }
    return run.map(function (w, i) { return { type: i === 0 ? 'first' : 'last', text: w.text }; });
  }

  /**
   * The leak check (spec "Review screen"), run on the final masked output with the shared
   * matching function. Every match is judged on its own: a label in a cell does not make the
   * rest of the cell safe.
   * ctx: { outHeader, outRows, outTypes (column type for each output column), outInputCols,
   *        droppedAbove, dict, keyIndex, exempt, emailDomain, currentYear,
   *        collect (optional array: the self-test gets every finding here) }
   * Returns { blockers: [group], warnings: [columnGroup], blockerCount, warningCount }.
   *   group:       { id, kind: 'original'|'email'|'ssn', value, type, outCol, col, count, places: [{ row, fileRow, before, match, after }] }
   *   columnGroup: { outCol, col, kinds: [{ kind, count, detail, examples }],
   *                  headerValues: [{ type, text }] what "Mask it everywhere" would mask from the header }
   */
  async function runLeakCheck(ctx, onProgress) {
    const report = onProgress || function () {};
    const blockerMap = new Map();
    const warnCols = new Map();
    const outRows = ctx.outRows;
    const width = ctx.outHeader.length;
    const colStats = [];
    for (let k = 0; k < width; k++) {
      colStats.push({ nonBlank: 0, whole: 0, lengths: new Map(), unique: new Set(), phone: null, address: null, oldDates: 0, names: 0, parent: null });
    }

    function addBlocker(kind, value, type, k, r, text, start, end) {
      const id = kind + '\u0000' + matchKey(value) + '\u0000' + k;
      let g = blockerMap.get(id);
      if (!g) {
        g = { id: id, kind: kind, value: value, type: type, outCol: k, col: ctx.outInputCols[k], count: 0, places: [] };
        blockerMap.set(id, g);
      }
      g.count++;
      if (ctx.collect) ctx.collect.push({ cat: 'blocker', kind: kind, r: r, k: k, start: start, end: end });
      if (g.places.length < BLOCKER_EXAMPLES) {
        const c = contextOf(text, start, end);
        g.places.push({ row: r, fileRow: fileRowNumber(ctx.droppedAbove, r), before: c.before, match: c.match, after: c.after });
      }
    }

    function addWarning(kind, k, r, text, start, end, detail) {
      let wc = warnCols.get(k);
      if (!wc) {
        wc = { outCol: k, col: ctx.outInputCols[k], kinds: new Map(), headerValues: [] };
        warnCols.set(k, wc);
      }
      let w = wc.kinds.get(kind);
      if (!w) {
        w = { kind: kind, count: 0, detail: detail || '', examples: [] };
        wc.kinds.set(kind, w);
      }
      w.count++;
      if (r < 0 && text != null) {
        headerValuesToMask(kind, text, start, end).forEach(function (v) {
          if (!wc.headerValues.some(function (x) { return x.type === v.type && x.text === v.text; })) wc.headerValues.push(v);
        });
      }
      if (ctx.collect) ctx.collect.push({ cat: 'warning', kind: kind, r: r, k: k, start: text == null ? -1 : start, end: text == null ? -1 : end });
      if (text != null && w.examples.length < LEAK_EXAMPLES) {
        const c = contextOf(text, start, end);
        w.examples.push({ row: r, fileRow: fileRowNumber(ctx.droppedAbove, r), before: c.before, match: c.match, after: c.after });
      }
    }

    function scanCell(text, r, k) {
      const type = ctx.outTypes[k];
      const isData = r >= 0;
      const matches = findMatches(text, ctx.keyIndex, ctx.dict);
      const labelSpans = [];
      const taken = [];
      // In a .csv, text that starts like a formula could run when the file is opened. Only a warning.
      if (ctx.isCsv && neutralizeFormula(text) !== text) addWarning('formula', k, r, text, 0, 1);
      const exempt = isData ? (ctx.exempt.get(r + '|' + k) || []) : [];
      for (let i = 0; i < matches.length; i++) {
        const m = matches[i];
        if (m.kind !== 'value') {
          labelSpans.push([m.start, m.end]);
          continue;
        }
        taken.push([m.start, m.end]);
        if (exempt.some(function (sp) { return sp[0] === m.start && sp[1] === m.end; })) continue;
        const cls = classifyValueMatch(text, m);
        if (cls.checked || !isData) addBlocker('original', cls.entry.original, cls.entry.type, k, r, text, m.start, m.end);
        else addWarning('name-word', k, r, text, m.start, m.end);
      }
      LEAK_EMAIL_RE.lastIndex = 0;
      let e;
      while ((e = LEAK_EMAIL_RE.exec(text)) !== null) {
        const s0 = e.index;
        const s1 = s0 + e[0].length;
        if (overlapsAny(taken, s0, s1)) continue;
        // A label email is not a leak: one with this masking's domain, or one that is a label in the
        // key exactly (a reused key's email labels can have another domain).
        if (overlapsAny(labelSpans, s0, s1) &&
          (isLabelEmail(e[0], ctx.emailDomain) || (ctx.keyIndex && ctx.keyIndex.has(e[0].toLowerCase())))) continue;
        taken.push([s0, s1]);
        addBlocker('email', e[0], 'email', k, r, text, s0, s1);
      }
      LEAK_SSN_RE.lastIndex = 0;
      while ((e = LEAK_SSN_RE.exec(text)) !== null) {
        const s0 = e.index;
        const s1 = s0 + e[0].length;
        if (overlapsAny(taken, s0, s1) || overlapsAny(labelSpans, s0, s1)) continue;
        if (!isPossibleSsn(e[1], e[3], e[4])) continue;
        taken.push([s0, s1]);
        addBlocker('ssn', e[0], 'id', k, r, text, s0, s1);
      }
      // The header of every column is checked for the warnings below (build step 8), whatever its type.
      if (isData && type !== 'keep' && type !== 'free') return;
      // Warnings for phone numbers, street addresses, birthdates and short IDs after a cue word,
      // and names after a title. These run before the digit and name-list warnings, and each
      // place they report is taken, so one place is reported only once.
      function warnSpan(kind, s0, s1) {
        if (s1 <= s0 || overlapsAny(taken, s0, s1) || overlapsAny(labelSpans, s0, s1)) return false;
        taken.push([s0, s1]);
        addWarning(kind, k, r, text, s0, s1);
        return true;
      }
      LEAK_PHONE_RE.lastIndex = 0;
      while ((e = LEAK_PHONE_RE.exec(text)) !== null) warnSpan('phone', e.index, e.index + e[0].length);
      LEAK_ADDRESS_RE.lastIndex = 0;
      while ((e = LEAK_ADDRESS_RE.exec(text)) !== null) warnSpan('address', e.index, e.index + e[0].length);
      LEAK_DOB_RE.lastIndex = 0;
      while ((e = LEAK_DOB_RE.exec(text)) !== null) {
        const s0 = e.index + e[1].length;
        warnSpan('birthdate', s0, s0 + e[2].length);
      }
      LEAK_ID_CUE_RE.lastIndex = 0;
      while ((e = LEAK_ID_CUE_RE.exec(text)) !== null) {
        const s0 = e.index + e[1].length;
        warnSpan('id-cue', s0, s0 + e[2].length);
      }
      LEAK_TITLE_RE.lastIndex = 0;
      while ((e = LEAK_TITLE_RE.exec(text)) !== null) {
        const s0 = e.index + e[1].length;
        let s1 = s0 + e[2].length;
        if (overlapsAny(taken, s0, s1) || overlapsAny(labelSpans, s0, s1)) continue;
        // Include a second capitalized word when it is not a label or already reported.
        if (e[4]) {
          const t0 = s1 + e[3].length;
          const t1 = t0 + e[4].length;
          if (!overlapsAny(taken, t0, t1) && !overlapsAny(labelSpans, t0, t1)) s1 = t1;
        }
        warnSpan('title-name', s0, s1);
      }
      // Warning: digit strings of 5 or more characters (not the digits after a decimal point).
      LEAK_DIGITS_RE.lastIndex = 0;
      while ((e = LEAK_DIGITS_RE.exec(text)) !== null) {
        const s0 = e.index;
        const s1 = s0 + e[0].length;
        if (overlapsAny(taken, s0, s1) || overlapsAny(labelSpans, s0, s1)) continue;
        if (s0 >= 2 && text.charAt(s0 - 1) === '.' && /[0-9]/.test(text.charAt(s0 - 2))) continue;
        addWarning('digits', k, r, text, s0, s1);
      }
      // Warning: capitalized words that are common names.
      LEAK_WORD_RE.lastIndex = 0;
      while ((e = LEAK_WORD_RE.exec(text)) !== null) {
        const w = e[0];
        if (w.length < 2 || !isCapitalized(w)) continue;
        const s0 = e.index;
        const s1 = s0 + w.length;
        const key = nameListKey(w);
        if (!NAME_LIST_FIRST.has(key) && !NAME_LIST_LAST.has(key)) continue;
        if (overlapsAny(taken, s0, s1) || overlapsAny(labelSpans, s0, s1)) continue;
        if (COMMON_WORD_NAMES.has(key) && atSentenceStart(text, s0)) continue;
        if (MONTH_NAME_WORDS.has(key) && (!isData || looksLikeMonth(text, s0, s1))) continue;
        addWarning('name-list', k, r, text, s0, s1);
      }
    }

    function collectColumnStats(v, k) {
      if (ctx.outTypes[k] !== 'keep' || isBlank(v)) return;
      const st = colStats[k];
      const s = String(v).trim();
      st.nonBlank++;
      if (/^[0-9]+$/.test(s)) {
        st.whole++;
        st.lengths.set(s.length, (st.lengths.get(s.length) || 0) + 1);
        st.unique.add(s);
      }
      if (!st.phone && PHONE_RE.test(s)) st.phone = s;
      if (!st.address && ADDRESS_RE.test(s)) st.address = s;
      const y = dateYear(s);
      if (y !== null && y >= ctx.currentYear - 100 && y <= ctx.currentYear - 3) st.oldDates++;
      if (looksLikePersonName(s)) st.names++;
      if (!st.parent && PARENT_WORDS_RE.test(s)) st.parent = s;
    }

    // The header row: blockers, and the same text warnings as the cells below it.
    for (let k = 0; k < width; k++) {
      const h = ctx.outHeader[k];
      if (!isBlank(h)) scanCell(String(h), -1, k);
    }
    const total = outRows.length;
    for (let start = 0; start < total; start += CHUNK_ROWS) {
      const end = Math.min(total, start + CHUNK_ROWS);
      for (let r = start; r < end; r++) {
        const row = outRows[r];
        for (let k = 0; k < width; k++) {
          const v = row[k];
          if (isBlank(v)) continue;
          scanCell(String(v), r, k);
          collectColumnStats(v, k);
        }
      }
      report(total ? end / total : 1);
      await nextTick();
    }

    // Column warnings for columns kept as-is.
    for (let k = 0; k < width; k++) {
      if (ctx.outTypes[k] !== 'keep') continue;
      const st = colStats[k];
      if (st.nonBlank >= 3 && st.whole >= Math.max(3, st.nonBlank * 0.8)) {
        let bestLen = 0;
        let bestCount = 0;
        st.lengths.forEach(function (count, len) { if (count > bestCount) { bestCount = count; bestLen = len; } });
        if (bestLen >= ID_LIKE_MIN_DIGITS && bestCount >= st.whole * 0.8 && st.unique.size >= st.whole * 0.9) {
          addWarning('id-column', k, -1, null, 0, 0);
        }
      }
      const reasons = [];
      const hw = headerWords(ctx.outHeader[k]);
      UNSELECTED_HEADER_HINTS.forEach(function (h) { if (h[1].test(hw) && reasons.indexOf(h[0]) === -1) reasons.push(h[0]); });
      const contents = [];
      if (st.nonBlank > 0 && st.names >= st.nonBlank * 0.5) contents.push('names');
      if (st.phone) contents.push('phone numbers');
      if (st.nonBlank > 0 && st.oldDates >= st.nonBlank * 0.5) contents.push('birthdates');
      if (st.address) contents.push('addresses');
      if (st.parent) contents.push('parent or guardian information');
      contents.forEach(function (c) { if (reasons.indexOf(c) === -1) reasons.push(c); });
      if (reasons.length) {
        const why = [];
        if (hw && UNSELECTED_HEADER_HINTS.some(function (h) { return h[1].test(hw); })) why.push('its header');
        if (contents.length) why.push('its contents');
        const subject = why.length ? why.join(' and ') : 'its contents';
        addWarning('unselected', k, -1, null, 0, 0, subject.charAt(0).toUpperCase() + subject.slice(1) + (why.length > 1 ? ' look like ' : ' looks like ') + reasons.join(', ') + '.');
      }
    }

    const blockers = Array.from(blockerMap.values());
    const warnings = [];
    let warningCount = 0;
    Array.from(warnCols.values()).sort(function (a, b) { return a.outCol - b.outCol; }).forEach(function (wc) {
      const kinds = Array.from(wc.kinds.values());
      kinds.forEach(function (w) { warningCount += w.count; });
      warnings.push({ outCol: wc.outCol, col: wc.col, kinds: kinds, headerValues: wc.headerValues });
    });
    let blockerCount = 0;
    blockers.forEach(function (g) { blockerCount += g.count; });
    return { blockers: blockers, warnings: warnings, blockerCount: blockerCount, warningCount: warningCount };
  }

  // ============================================================
  // 7e. Built-in name lists (used by the leak check and the "everyday word" rule)
  // ============================================================
  // Common given names and surnames reflecting a diverse US school population, written in
  // lowercase without accents. These are lists of names, not people.
  // 1133 first names
  const NAME_LIST_FIRST = new Set((
    'aaliyah aarav aaron abby abdiel abdul abdullah abel abena abigail abraham abril ada adaeze adam adan ' +
    'addison adebayo adele adeline adeola aditi aditya adrian adriana adrianna adriel ahmad ahmed ahn aidan aiden ' +
    'aileen aisha aissatou aiyana akash akeem akira alan alana alani alayna albert alberto alden alec alejandra ' +
    'alejandro alessandra alex alexa alexander alexandra alexandria alexia alexis alfonso alfredo ali alice alicia alina alisha ' +
    'alison alissa aliyah allen allison alma alondra alyssa amadou amanda amani amara amari amaya amber amelia ' +
    'amina aminata amir amira amy ana anahi analia ananya anastasia anaya anderson andre andrea andres andrew ' +
    'andy angel angela angelica angelina angelo anika anil anita anjali ann anna annabelle annie anthony antoine ' +
    'antonio anya april arabella araceli aracely archer ariana ariel arjun armando arnav aron arturo aryan asher ' +
    'ashley ashton asia aspen athena aubree aubrey audrey august augustus aurora austin autumn ava avery axel ' +
    'aya ayaan ayanna ayden ayesha ayush azalea bailey bao barbara barrett beatrice beatriz beau bella ben ' +
    'benjamin bennett bianca bilal binh blake blessing bobby bonnie bradley brady brandon braxton brayden brenda brendan ' +
    'brenna brian briana brianna bridget brielle brittany brody brooke brooklyn bruce bruno bryan bryce brylee bryson ' +
    'byron cade caden caitlyn caleb callie calvin camden cameron camila camille camilo camryn candace cara carl ' +
    'carla carlos carly carmen carolina caroline carson carter casey cassandra cassidy catalina catherine cayden cecilia cedric ' +
    'celeste cesar chance chandler charlene charles charlie charlotte chase chelsea chen cheyenne chidi chinedu chioma chloe ' +
    'chris christian christina christopher ciara ciaran cindy claire clara clarence clarissa claudia clayton clint cody colby ' +
    'cole colin colton connor conrad consuelo cooper cora corey cristian cristina cruz crystal cuong curtis cynthia ' +
    'cyrus dahlia daisy dakota dalia dallas damian damien damon dana daniel daniela danielle danny dante daphne ' +
    'darius darnell darren david dawson dayana dean deandre deborah declan deepa deja delaney delilah demetrius denise ' +
    'denisha denzel derek derrick desiree destiny devansh devin devon dexter diamond diana diego dillon divya dmitri ' +
    'dominic dominique donovan dorothy douglas drake duc dulce dung dylan eamon easton eden edgar edith eduardo ' +
    'edward edwin elaine eleanor elena eli elias elijah elisa elise eliza elizabeth ella elliana ellie elliot ' +
    'elliott eloise elsa ember emeka emerson emery emilia emiliano emilio emily emma emmanuel emmett enrique eric ' +
    'erica erik erin ernesto esme esmeralda esperanza esteban estelle esther estrella ethan eun eva evan evangeline ' +
    'evelyn everett ezekiel ezra fabian fadi faith fang farah farid fatima fatimah fatou fausto felicity felipe ' +
    'felix fernanda fernando finley finn fiona fletcher folake francesca francisco frankie freddy frederick freya gabriel gabriela ' +
    'gabriella gael gage garrett gavin gemma genesis genevieve george georgia gerald gerardo giana gianna gideon gilbert ' +
    'gillian gina giovanni giselle gloria gonzalo grace gracie graciela graham grant grayson gregory greta griffin guadalupe ' +
    'guillermo gustavo gwendolyn hadi hadley hai hailey hala haley hamza hana hanh hannah harley harmony harper ' +
    'harrison harry haruto harvey hassan hayden hazel heather hector heidi helen henry hezekiah hiba hieu hina ' +
    'hoa holly hong hope hudson hugo hui hung hunter huong hye ian ibrahim ifeoma ignacio igor ' +
    'imani india ingrid irene iris isaac isabel isabella isabelle isaiah ishaan ishita isla ismael israel itzayana ' +
    'itzel ivan ivy jabari jace jacinto jack jackson jacob jacqueline jada jaden jadyn jaime jake jakob ' +
    'jalen jamal james jamie jamila jamison jana janae jane janelle janessa janet janiya jared jasmine jason ' +
    'jasper javier jaxon jaxson jay jayden jayla jaylen jaylin jayson jazmin jean jeffrey jenna jennifer jeremiah ' +
    'jeremy jermaine jerome jesse jessica jesus ji jian jie jillian jimena jimmy jin joanna joaquin jocelyn ' +
    'joel joey johan john johnny jonah jonathan joon jordan jordyn jorge jose josefina joseph josephine joshua ' +
    'josiah josie journey joy juan juanita jude judith julia julian juliana julie juliet julio julius jun ' +
    'june justice justin kade kai kaia kaiden kailey kaitlyn kaito kalani kaleb kali kamari kamila kara ' +
    'kareem karen karim karina karla karter kasey kassandra kate katelyn katherine kathleen kathryn katie katya kavya ' +
    'kayden kayla kaylee keanu keegan keith kelly kelsey kendall kendra kenji kennedy kenneth kenta kenzie kevin ' +
    'khadija khaled khalil khanh kiara kimberly king kingston kira koa kobe kofi krish krishna kristen kwabena ' +
    'kwame kyla kyle kylie kyra kyung lachlan laila lainey lakshmi lamar lan lana lance landon laura ' +
    'lauren layal layla leah leen lei leila leilani leland lena leo leon leonardo leslie leticia levi ' +
    'lexi li liam lila liliana lillian lily lin lina lincoln linda lindsey ling linh lionel logan ' +
    'lola london long lorenzo louis luca lucas lucia lucy luis luka luke luna lupita lydia lyla ' +
    'mackenzie maddox madeline madelyn madison mae maggie mahina mahmoud mai makana makayla malachi malcolm malia malik ' +
    'mallory manuel mara marco marcus margaret maria mariah mariam mariama mariana marie mario marisela marisol marissa ' +
    'mark marley marquis martin marvin mary mason mateo matthew maurice max maximo maxwell maya mckenzie meera ' +
    'megan mei melanie melissa melody mercedes meredith mia micah michael michelle miguel mikayla mikhail mila milagros ' +
    'miles min ming minh mio miranda miriam mohamed mohammed molly monica morgan moses moussa muhammad mustafa ' +
    'my mya myles na nadia nam naomi nasir natalia natalie natasha nathan nathaniel nayeli neha nehemiah ' +
    'nevaeh ngoc nguyet nia niamh nicholas nicole nikhil nina nkechi noah noel noelani nolan nora norah ' +
    'nour nova oakley obinna octavio oisin oksana olga oliver olivia oluwaseun omar orion oscar ousmane owen ' +
    'padraig paige paisley paloma pamela paola parker patricia patrick paul paula payton pedro penelope peter peyton ' +
    'philip phoenix phuong ping piper pooja pranav precious presley preston priscilla priya qiang quang quentin quinn ' +
    'rachel rafael rahul raiden raj rajesh rami ramon randy rania raquel raul raven ravi ray rayan ' +
    'raymond reagan rebecca reem reese regina reid remy ren renee reuben rhys ricardo richard riku riley ' +
    'river robert roberto robin rocco rocio rodrigo rohan roman romeo ronald rosa rosalie rosario rose rowan ' +
    'ruby rudy rui russell ruth ryan ryder rylee saanvi sabrina sadie sakura salim salma salvador samantha ' +
    'samara sami samir samuel sandra sanjay santiago santino sara sarah sasha savannah sawyer scarlett sean sebastian ' +
    'selena seo serena sergei sergio seth seung shane shania shawn shelby shreya siddharth sienna sierra silas ' +
    'simon simone siobhan skylar sneha sofia soledad soo sophia sophie sora spencer stella stephanie stephen sterling ' +
    'steven summer sung suresh svetlana sydney sylvia tabitha talia tamara tanner tanvi tao tariq tatiana tatum ' +
    'taylor teagan terrance terrell tessa thanh thao thea theo theodore thi thomas thu thuy tiana tiffany ' +
    'timothy titus tobias tomas tony trang travis trent trevor trinity tristan troy tuan tucker tunde tuyet ' +
    'tyler tyrone tyson uriel valentina valeria valerie vanessa varun vera veronica vicente victor victoria vihaan vikram ' +
    'vincent violet vivian vladimir vy wade walker walter warren waylon wei wesley weston whitney william willow ' +
    'woo wyatt xavier xia xiao ximena xin xochitl yahir yamileth yan yang yara yaretzi yasmin yaw ' +
    'yeon yesenia ying yolanda yoon young youssef yu yui yuki yulia yun yusuf yuto yvette zachary ' +
    'zaid zainab zaire zane zara zariah zayden zeinab zhen zhi zion zoe zoey'
  ).split(' '));
  // 1183 surnames
  const NAME_LIST_LAST = new Set((
    'abbott abdullah abubakar acevedo acosta adams adeyemi adkins agarwal aguilar aguirre ahmadi ahmed ahn akana alexander ' +
    'alfaro ali allen allison alvarado alvarez andersen anderson andrade andrews anthony archer arellano arias armstrong arnold ' +
    'arroyo asante ashley atkins atkinson austin avalos avery avila ayala ayers aziz ba bailey baker baldwin ' +
    'ball ballard banerjee bangura banks barajas barber barker barnes barnett barr barrera barrett barron barry bartlett ' +
    'barton bass bates bauer bautista baxter bean beard beasley beck becker bell bello beltran bender benitez ' +
    'benjamin bennett benson bentley benton berg berger bernal bernard berry bhatt bianchi bishop black blackburn blackwell ' +
    'blair blake blanchard blankenship blevins boateng bond bonilla booker boone booth bose bowen bowers bowman boyd ' +
    'boyer boyle bradford bradley bradshaw brady brandt braun bravo brennan brewer bridges briggs brock brooks brown ' +
    'browning bruce bruno bryan bryant buchanan buck buckley bui bullock burch burgess burke burnett burns burton ' +
    'bush butler byrd cabrera cai cain calderon caldwell calhoun callahan camacho cameron campbell campos cannon cano ' +
    'cantrell cantu cao cardenas carey carlson carpenter carr carrillo carroll carson carter casey castaneda castillo castro ' +
    'cervantes chambers chan chandler chang chapman charles chase chatterjee chaudhary chavez chen cherry cho choi chopra ' +
    'christensen christian chung cisneros cisse clark clarke clay clayton clements cline cobb cochran coffey cohen cole ' +
    'coleman collier collins colombo colon combs compton conley conner conrad conteh conti contreras conway cook cooper ' +
    'copeland cordova corona correa cortes cortez costa cox craig crane crawford crosby cross cruz cuevas cummings ' +
    'cunningham curry curtis dalton dang daniel daniels das daugherty davenport david davidson davila davis dawson day ' +
    'dean decker dejesus delacruz delarosa deleon delgado deng dennis desai diallo diaz dickerson dickson dillon dinh ' +
    'dixon do dodson doherty dominguez donaldson dong donovan dorsey dougherty douglas doyle drake duarte dubois dudley ' +
    'duffy duke duncan dunlap dunn duong duran durham dyer eaton edwards elliott ellis ellison enriquez erickson ' +
    'eriksson escobar esparza espinosa espinoza esposito esquivel estes estrada evans everett eze farah farley farmer farrell ' +
    'faulkner felix feng ferguson fernandez fields figueroa finley fischer fisher fitzgerald fitzpatrick fleming fletcher flores flowers ' +
    'floyd flynn foley ford foster fowler fox francis franco frank franklin frazier frederick freeman friedman frost ' +
    'fry frye fuentes fuller gaines galindo gallagher gallegos gallo galvan gao garcia gardner garner garrett garrison ' +
    'garza gates gentry george ghosh gibbs gibson gilbert giles gill gillespie gilmore glass glenn glover golden ' +
    'gomez gonzales gonzalez goodman goodwin gordon gould graham grant graves gray greco green greene greer gregory ' +
    'griffin griffith grimes gross guerra guerrero guevara guo gupta gutierrez guzman ha haddad hahn hale haley ' +
    'hall hamilton hammond hampton han hancock hanna hansen hanson hardin harding hardy harmon harper harrell harrington ' +
    'harris harrison hart hartman harvey hassan hawkins hayashi hayden hayes haynes he heath hebert henderson hendricks ' +
    'hendrix henry hensley henson herman hernandez herrera herring hess hester hickman hicks higgins hill hines hinton ' +
    'ho hobbs hodge hodges hoffman hoffmann hogan holland holloway holmes holt hong hood hoover hopkins horn ' +
    'horne horton hosseini houston howard howe howell hu huang hubbard huber hudson huerta huff huffman hughes ' +
    'hull humphrey hunt hunter hurley hurst hussein hutchinson huynh hwang ibarra ibrahim ingram inoue ito ivanov ' +
    'iyer jackson jacobs jacobson james jang jaramillo jarvis jefferson jenkins jennings jensen jiang jimenez johansson johns ' +
    'johnson johnston jones jordan joseph joshi juarez jung kahale kahananui kamakana kamara kamau kane kang kapoor ' +
    'karimi kato kaur kavanagh kealoha keawe keita keith keller kelley kelly kemp kennedy kent kerr khan ' +
    'khoury kim kimura king kirby kirk klein kline knapp knight knox kobayashi koch kone koroma kowalczyk ' +
    'kowalski kramer krueger kumar kuznetsov kwon lam lamb lambert landry lane lang lara larsen larson laurent ' +
    'lawrence lawson le leach leal leblanc lee lefebvre leon leonard lester levy lewis li liang lim ' +
    'lin lindqvist lindsey little liu livingston lloyd logan long lopez love lowe lowery lozano lu lucas ' +
    'lucero lugo luna luo luu ly lynch lynn lyons ma macdonald macias mack madden maddox magana ' +
    'mahmoud mahoney mai maldonado malhotra malone mann manning mansour marin marino marks marquez marsh marshall martin ' +
    'martinez mason massey mata mathews mathis matsumoto matthews maxwell may mayer maynard mayo mays mbeki mcbride ' +
    'mccall mccann mccarthy mccarty mcclain mcclure mcconnell mccormick mccoy mccullough mcdaniel mcdonald mcdowell mcfarland mcgee mcgrath ' +
    'mcguire mcintosh mcintyre mckay mckee mckenzie mckinney mclaughlin mclean mcmahon mcmillan mcpherson meadows medina medrano mehta ' +
    'mejia melendez melton mendez mendoza menon mensah mercado merritt meyer meyers meza michael middleton miles miller ' +
    'mills miranda mitchell mohammadi molina monroe montes montgomery montoya moody moon moore mora morales moran moreau ' +
    'moreno morgan morozov morris morrison morrow morse morton moses mosley moss moyer mueller mukherjee mullen muller ' +
    'mullins munoz murillo murphy murray mwangi myers nair nakamura nakoa nash nasser nava navarro ndiaye neal ' +
    'nelson neumann newman newton ngo nguyen nichols nicholson nielsen nixon noble nolan norman norris norton novak ' +
    'novikov nowak nunez nwosu obi obrien ocallaghan ochoa oconnell oconnor odhiambo odom odonnell oh okafor okonkwo ' +
    'oliver olsen olson oneal oneil oneill orozco orr ortega ortiz osborne otieno owen owens owusu pace ' +
    'pacheco padilla page palacios palmer pan park parker parks parra parrish parsons patel patrick patterson patton ' +
    'paul payne pearson peck pedersen pena peng pennington peralta perez perkins perry peters petersen peterson petrov ' +
    'pham phan phelps phillips pierce pillai pineda pittman pitts pollard ponce poole pope popov porter portillo ' +
    'potter potts powell powers pratt preston price prince proctor pruitt pugh quinn quintana quintero rahimi rahman ' +
    'ramirez ramos ramsey randall randolph rangel rao rasmussen ray raymond reddy reed reese reeves reid reilly ' +
    'reyes reyna reynolds rhodes ricci rice rich richard richards richardson richmond richter riley rios rivas rivera ' +
    'rivers roach robbins roberson roberts robertson robinson robles rocha rodgers rodriguez rogers rojas rollins roman romano ' +
    'romero rosales rosario rosas rose ross rossi roth rowe rowland roy rubio ruiz rush russell russo ' +
    'ryan said saito salas salazar saleh salgado salinas sampson sanchez sanders sandoval sanford santana santiago santos ' +
    'sasaki saunders savage sawyer schaefer schmidt schmitt schneider schroeder schultz schulz schwartz scott sellers seo serrano ' +
    'sexton shaffer shah shannon sharma sharp shaw shelton shepard shepherd sheppard sherman shields shimizu shin short ' +
    'sierra silva simmons simon simpson sims singh singleton skinner sloan smirnov smith snow snyder sokolov solis ' +
    'solomon song sosa soto sow sparks spears spence spencer stafford stanley stanton stark steele stein stephens ' +
    'stephenson stevens stevenson stewart stokes stone stout strickland strong stuart suarez sullivan summers sun sutton suzuki ' +
    'swanson sweeney takahashi tanaka tang tanner tapia tate taylor terrell terry thomas thompson thornton tian todd ' +
    'torres toure townsend tran traore travis trejo trevino trinh trujillo truong tucker turner tyler underwood valdez ' +
    'valencia valentine valenzuela vance vang vargas vasquez vaughan vaughn vazquez vega velasquez velazquez velez ventura verma ' +
    'villa villalobos villanueva villarreal villegas vincent vo volkov vu vuong wade wagner walker wall wallace waller ' +
    'walls walsh walter walters walton wang ward ware warner warren washington watanabe waters watkins watson watts ' +
    'weaver webb weber webster weeks weiss welch wells west wheeler whitaker white whitehead whitney wiggins wilcox ' +
    'wiley wilkerson wilkins wilkinson williams williamson willis wilson winters wise wisniewski wolf wolfe wong wood woodard ' +
    'woods woodward wright wu wyatt xiao xie xiong xu yamada yamamoto yang yates yoder yoon york ' +
    'yoshida young yu yuan yusuf zamora zavala zeng zhang zheng zhou zhu zimmerman zimmermann zuniga'
  ).split(' '));
  // 360 names that are also common English words
  const COMMON_WORD_NAMES = new Set((
    'ace amber an angel april archer art ash aspen august autumn baker bandit banks basil bay ' +
    'bear bell best bill birch bishop black blaze bliss blue bob bond bonnie booker boss brandy ' +
    'briar brook brooks brown buck bud buddy bush buster candy cannon carpenter carter case cash cedar ' +
    'champ chance chandler charity chase cherry chip church clay cliff cole colt cook cooper coral cosmo ' +
    'crew cross crystal daisy dale dash dawn day deacon dean deb deck destiny do don dot ' +
    'dove drake drew duke dusty earl early easter eve faith fancy fern field fields finch fisher ' +
    'fleet fletcher flora ford forest fowler fox frank free frost fuller gage gale gardener gem ginger ' +
    'glass glen glory gold goldie good grace grant gray green grey gross guy ha hale hall ' +
    'han happy harbor hardy harmony hart hawk hazel heath heather hill ho holly honey honor hope ' +
    'horn house hung hunt hunter iris ivy jack jade jasper jay jewel jolly journey joy joyful ' +
    'judge june juniper justice kang kind king kit knight knox lady lake lamb lane lark laurel ' +
    'le legend li liberty lily lin little long lord love lu lucky ma magnolia mai major ' +
    'march marigold mark marks marsh marshall mason max may meadows melody mercy merit merry miles miller ' +
    'mills misty moss mount my myrtle nam nash nick noble north nova oak olive opal pace ' +
    'page paige park parks pat patience pearl pebble peck penny pepper pierce pike piper plant pope ' +
    'poppy porter potter power precious price prince princess prudence rain rains ranger raven ray rebel reed ' +
    'reeves reign rhodes rice rich rider river rivers rob robin rock rocky rod rose rosie rowe ' +
    'ruby ruger rush rusty sable saffron sage sailor saint sandy sawyer scooter scout serenity sexton sharp ' +
    'shepard shepherd ship short silver sky small snow song sonny south spark sparkle sparrow spear spring ' +
    'star stark sterling steward stone storm story strong sue summer sunny sunshine sweet swift tang tank ' +
    'tanner taylor thorn tiger tom topaz trinity trixie true tucker turner unique vale velvet verity vine ' +
    'violet wade walker walls ward ware weaver wells west white wild wilder will willow winter wise ' +
    'wolf wood woods wren wynn young zen ziggy'
  ).split(' '));

  // ============================================================
  // 12. Mask mode UI
  // ============================================================

  function maskError(message) {
    setAlert($('mask-error'), message);
    if (message) $('mask-error').scrollIntoView({ block: 'nearest' });
  }

  function setBusy(busy) {
    state.busy = busy;
    const noRandom = !caps.random; // masking needs secure randomness
    $('mask-file').disabled = busy || noRandom;
    $('mask-load-sample').disabled = busy || noRandom;
    $('mask-header-apply').disabled = busy;
    $('mask-sheet').disabled = busy;
    $('mask-start-over').disabled = busy;
    $('mask-passphrase').disabled = busy;
    $('mask-passphrase-confirm').disabled = busy;
    $('mask-reviewed').disabled = busy;
    $('mask-reuse-file').disabled = busy;
    $('mask-reuse-passphrase').disabled = busy;
    $('mask-reuse-unlock').disabled = busy;
    $('mask-reuse-clear').disabled = busy;
    document.querySelectorAll('.column-type select').forEach(function (n) { n.disabled = busy; });
    document.querySelectorAll('.merge-check input').forEach(function (n) { n.disabled = busy || noRandom || n.dataset.locked === '1'; });
    document.querySelectorAll('#mask-leak button').forEach(function (n) { n.disabled = busy || noRandom; });
    const m = state.mask;
    if (m && m.review) m.review.setDisabled(busy);
    updateRunButton();
    updateDownloadGate();
  }

  /**
   * Why the downloads are off, or '' when they may be used. Spec "Review screen": downloads
   * stay off until every blocker is fixed AND "I have reviewed the warnings above" is ticked.
   * Changed free-text checkboxes must be applied first, so the file matches what was reviewed.
   */
  function downloadBlockedReason() {
    const m = state.mask;
    if (!m || !m.result || !m.result.leak) return 'Mask the file first.';
    const formulaProblems = activeFormulaProblems(m);
    if (formulaProblems.length) {
      return 'Downloads are off because ' + plural(formulaProblems.length, 'formula cell has', 'formula cells have') +
        ' no saved result or shows an error (listed in step 2). Remove those columns, or open the file in Excel or Google Sheets, save it again, and choose it again.';
    }
    if (m.reviewDirty) return 'You changed checkboxes under "Free-text replacements". Press "Apply checked" in step 3 so the masked file matches what you chose.';
    const n = m.result.leak.blockers.length;
    if (n) return 'Downloads are off until every blocker in the leak check (step 3) is fixed. ' + plural(n, 'blocker is', 'blockers are') + ' left.';
    if (!$('mask-reviewed').checked) return 'Downloads are off until you tick "I have reviewed the warnings above" in step 3.';
    return '';
  }

  /** The review is done, so the key can be downloaded. */
  function canDownload() {
    return downloadBlockedReason() === '';
  }

  /** The masked file also waits for this result's key (build step 9), so nobody is left without one. */
  function canDownloadMasked() {
    return canDownload() && !!state.mask.keyDownloaded;
  }

  /** Turns the download buttons on or off and explains why they are off. */
  function updateDownloadGate() {
    const m = state.mask;
    const reason = m && m.result ? downloadBlockedReason() : '';
    setAlert($('mask-download-gate'), reason);
    setAlert($('mask-key-first'), m && m.result && !reason && !m.keyDownloaded ? MSG_KEY_FIRST : '');
    $('mask-download-file').disabled = state.busy || !canDownloadMasked();
    updateKeyUi();
  }

  function updateRunButton() {
    const m = state.mask;
    $('mask-run').disabled = state.busy || !caps.random || !m || !m.table || !$('mask-confirm-types').checked;
  }

  function clearPassphraseFields() {
    $('mask-passphrase').value = '';
    $('mask-passphrase-confirm').value = '';
    setAlert($('mask-pass-error'), '');
  }

  /**
   * Updates the key part of step 4: the "Protect this key with a passphrase" checkbox,
   * the passphrase fields, the red warning, the button, and the file name.
   */
  function updateKeyUi() {
    const m = state.mask;
    const protect = $('mask-key-protect');
    const reusedEncrypted = isReusingEncryptedKey(m);
    if (!caps.encryption && protect.checked && !reusedEncrypted) {
      // Passphrase protection just became unavailable: it can't be used.
      protect.checked = false;
      clearPassphraseFields();
    }
    // A reused encrypted key keeps its box checked even then: the tool never removes
    // encryption from a reused key on its own (the key download is turned off instead).
    protect.disabled = state.busy || !caps.random || !caps.encryption;
    setAlert($('mask-protect-unavailable'), caps.encryption ? '' : MSG_ENCRYPTION_UNAVAILABLE);
    setAlert($('mask-key-random-unavailable'), caps.random ? '' : MSG_RANDOM_UNAVAILABLE);
    const encrypted = protect.checked;
    // A reused encrypted key is saved again with the passphrase that unlocked it: no new fields.
    show($('mask-pass-fields'), encrypted && !reusedEncrypted);
    show($('mask-reuse-pass-note'), encrypted && reusedEncrypted);
    show($('mask-pass-space-hint'), encrypted && !reusedEncrypted && checkNewPassphrase($('mask-passphrase').value, '').spaceHint);
    setAlert($('mask-reuse-downgrade'), !encrypted && reusedEncrypted ? MSG_REUSE_DOWNGRADE : '');
    $('mask-key-warning-text').textContent = encrypted ? MSG_KEY_ENCRYPTED_WARNING : MSG_KEY_UNENCRYPTED_WARNING;
    const btn = $('mask-download-key');
    btn.textContent = encrypted ? 'Download key (protected with a passphrase)' : 'Download key (not encrypted)';
    btn.disabled = state.busy || !caps.random || !m || !m.result || !canDownload() || (encrypted && !caps.encryption);
    $('mask-download-key-name').textContent = m && m.result
      ? 'File name: ' + keyFileName(m.projectLabel, encrypted ? PROTECTION_PASSPHRASE : PROTECTION_NONE)
      : '';
  }

  /** Hides results after anything changes, so an old masked file can't be downloaded by mistake. */
  function invalidateMaskResult() {
    if (!state.mask) return;
    state.mask.result = null;
    state.mask.keyCreated = '';
    state.mask.keyDownloaded = false;
    revokeDownload('masked');
    revokeDownload('key');
    state.mask.review = null;
    state.mask.reviewDirty = false;
    show($('mask-step-3'), false);
    show($('mask-step-4'), false);
    clear($('mask-summary'));
    clear($('mask-merged'));
    clear($('mask-freetext'));
    clear($('mask-leak'));
    setAlert($('mask-freetext-status'), '');
    show($('mask-apply-progress'), false);
    $('mask-reviewed').checked = false;
    setAlert($('mask-key-error'), '');
    $('mask-key-status').textContent = '';
    $('mask-copy-ai-status').textContent = '';
    setAlert($('mask-label-problems'), '');
    updateDownloadGate();
  }

  function startOverMask() {
    state.mask = freshMaskState();
    revokeAllDownloads();
    $('mask-file').value = '';
    setAlert($('mask-error'), '');
    setAlert($('mask-file-warning'), '');
    setAlert($('mask-settings-error'), '');
    clear($('mask-file-info'));
    show($('mask-file-info'), false);
    show($('mask-step1-more'), false);
    $('mask-step1-more').open = false;
    $('mask-header-row').value = '';
    clear($('mask-sheet'));
    show($('mask-sheet-wrap'), false);
    $('mask-sheet-one').textContent = '';
    show($('mask-sheet-one'), false);
    setAlert($('mask-formula-problems'), '');
    show($('mask-read-progress'), false);
    show($('mask-run-progress'), false);
    clear($('mask-columns'));
    $('mask-confirm-types').checked = false;
    $('mask-project-label').value = defaultProjectLabel();
    $('mask-email-domain').value = DEFAULT_EMAIL_DOMAIN;
    $('mask-extra-words').value = '';
    clear($('mask-summary'));
    clear($('mask-merged'));
    clear($('mask-freetext'));
    clear($('mask-leak'));
    setAlert($('mask-freetext-status'), '');
    show($('mask-apply-progress'), false);
    $('mask-reviewed').checked = false;
    $('mask-download-file-name').textContent = '';
    $('mask-download-key-name').textContent = '';
    // A new project starts with "Protect this key with a passphrase" unchecked.
    $('mask-key-protect').checked = false;
    clearPassphraseFields();
    setAlert($('mask-key-error'), '');
    setAlert($('mask-earlier-copy'), '');
    $('mask-key-status').textContent = '';
    $('mask-copy-ai-status').textContent = '';
    setAlert($('mask-label-problems'), '');
    resetReuseUi();
    show($('mask-step-2'), false);
    show($('mask-step-3'), false);
    show($('mask-step-4'), false);
    updateRunButton();
    updateDownloadGate();
  }

  async function handleMaskFileChosen() {
    const input = $('mask-file');
    const file = input.files && input.files[0];
    if (!file) return;
    const name = file.name || '';
    startOverMask();
    // startOverMask cleared the input; keep the choice visible as text only.
    const kind = spreadsheetKind(name);
    if (kind.problem) {
      maskError(kind.problem);
      return;
    }
    let buffer;
    try {
      buffer = await file.arrayBuffer();
    } catch (e) {
      maskError('This file couldn\'t be read. It may have been moved, or it may be damaged. Please try again.');
      return;
    }
    if (kind.kind === 'xlsx') await loadXlsxBuffer(buffer, name);
    else await loadCsvBuffer(buffer, name);
  }

  /** "Load sample data": the made-up roster, as an .xlsx file (since build step 5). */
  async function handleLoadSample() {
    startOverMask();
    let bytes;
    try {
      bytes = buildSampleXlsxBytes();
    } catch (e) {
      maskError(e instanceof UserError ? e.message : 'The sample data couldn\'t be made. Please reload the page and try again.');
      return;
    }
    await loadXlsxBuffer(bytes.buffer, 'Sample data (made up, no real people)');
  }

  /** Reads an .xlsx file, then the sheet to start with (the first visible one). */
  async function loadXlsxBuffer(buffer, sourceName) {
    setBusy(true);
    let ok = false;
    try {
      setProgress('mask-read-progress', 'mask-read-progress-bar', 'mask-read-progress-text', 0, 'Reading file...');
      await nextTick(); // let the page show "Reading file..." before the workbook is opened
      const wb = readXlsxWorkbook(buffer);
      const m = state.mask;
      m.format = 'xlsx';
      m.sourceName = sourceName;
      m.workbook = wb;
      m.sheets = workbookSheets(wb);
      m.sheetIndex = defaultSheetIndex(m.sheets);
      ok = true;
    } catch (e) {
      state.mask = freshMaskState();
      maskError(e instanceof UserError ? e.message : MSG_XLSX_DAMAGED);
    } finally {
      show($('mask-read-progress'), false);
      setBusy(false);
    }
    if (ok) await selectMaskSheet(state.mask.sheetIndex);
  }

  /** Shows the sheet choice: a list for a workbook with several sheets, a note for one sheet. */
  function renderSheetPicker() {
    const m = state.mask;
    const sel = $('mask-sheet');
    clear(sel);
    const many = !!m && m.format === 'xlsx' && m.sheets.length > 1;
    show($('mask-sheet-wrap'), many);
    if (many) {
      m.sheets.forEach(function (s, i) {
        sel.appendChild(el('option', { value: String(i), text: sheetOptionText(s) }));
      });
      sel.value = String(m.sheetIndex);
    }
    const one = !!m && m.format === 'xlsx' && m.sheets.length === 1;
    $('mask-sheet-one').textContent = one ? 'Sheet: "' + sheetOptionText(m.sheets[0]) + '". This file has only one sheet.' : '';
    show($('mask-sheet-one'), one);
  }

  /** Reads the chosen sheet of the workbook and starts over from step 2 with it. */
  async function selectMaskSheet(index) {
    const m = state.mask;
    if (!m || !m.workbook || index < 0 || index >= m.sheets.length) return;
    maskError('');
    invalidateMaskResult();
    m.sheetIndex = index;
    m.allRows = null;
    m.allCells = null;
    m.table = null;
    m.formulaProblems = [];
    m.reviewChoices = new Map();
    clear($('mask-columns'));
    clear($('mask-file-info'));
    show($('mask-file-info'), false);
    show($('mask-step-2'), false);
    setAlert($('mask-formula-problems'), '');
    renderSheetPicker();
    setBusy(true);
    try {
      const grid = await sheetToGrid(m.workbook, index, function (f) {
        setProgress('mask-read-progress', 'mask-read-progress-bar', 'mask-read-progress-text', f, 'Reading sheet...');
      });
      if (state.mask !== m) return;
      if (grid.rows.length === 0) {
        throw new UserError('The sheet "' + m.sheets[index].name + '" is empty.' + (m.sheets.length > 1 ? ' Choose another sheet in step 1.' : ''));
      }
      m.allRows = grid.rows;
      m.allCells = grid.cells;
      m.formulaProblems = grid.problems;
      show($('mask-step1-more'), true);
      applyHeaderIndex(detectHeaderRow(grid.rows));
    } catch (e) {
      if (state.mask === m) maskError(e instanceof UserError ? e.message : MSG_XLSX_DAMAGED);
    } finally {
      show($('mask-read-progress'), false);
      setBusy(false);
    }
  }

  async function loadCsvBuffer(buffer, sourceName) {
    setBusy(true);
    try {
      const decoded = decodeCsvBytes(buffer);
      const allRows = await parseCsvAsync(decoded.text, function (f) {
        setProgress('mask-read-progress', 'mask-read-progress-bar', 'mask-read-progress-text', f, 'Reading file...');
      });
      show($('mask-read-progress'), false);
      if (allRows.length === 0 || allRows.every(function (r) { return countNonEmpty(r) === 0; })) {
        throw new UserError('This file is empty.');
      }
      const m = state.mask;
      m.format = 'csv';
      m.sourceName = sourceName;
      m.allRows = allRows;
      m.garbled = decoded.garbled;
      if (decoded.garbled) {
        setAlert($('mask-file-warning'), GARBLED_WARNING);
      }
      applyHeaderIndex(detectCsvHeaderRow(allRows));
    } catch (e) {
      show($('mask-read-progress'), false);
      state.mask = freshMaskState();
      maskError(e instanceof UserError ? e.message : 'This file couldn\'t be read. It may be damaged or not a normal CSV file.');
    } finally {
      setBusy(false);
    }
  }

  function applyHeaderIndex(headerIndex) {
    const m = state.mask;
    if (!m.allRows) return;
    if (headerIndex < 0 || headerIndex >= m.allRows.length) {
      maskError('That row number is outside the file. The file has ' + plural(m.allRows.length, 'row', 'rows') + '.');
      return;
    }
    if (headerIndex >= m.allRows.length - 1) {
      maskError('There are no data rows below row ' + (headerIndex + 1) + '. Please choose a different header row.');
      return;
    }
    maskError('');
    invalidateMaskResult();
    m.reviewChoices = new Map(); // places are counted from the header row, so old choices no longer fit
    m.headerIndex = headerIndex;
    m.table = buildTable(m.allRows, headerIndex, m.format === 'xlsx' ? m.allCells : null);
    m.suggested = m.table.headers.map(suggestColumnType);
    m.columnTypes = m.suggested.slice();
    $('mask-confirm-types').checked = false;
    $('mask-header-row').value = String(headerIndex + 1);
    $('mask-header-row').max = String(Math.min(m.allRows.length - 1, HEADER_SCAN_ROWS * 5));
    renderFileInfo();
    renderColumns();
    show($('mask-step1-more'), true);
    show($('mask-step-2'), true);
    updateRunButton();
    maskError(extraCellsProblem(m)); // shown right away; masking stops on it too
  }

  /**
   * Formula cells with no saved result, or with an error, that would be in the masked file:
   * in the header row or below it, in columns that are not removed (spec "Formulas in the input").
   */
  function activeFormulaProblems(m) {
    if (!m || m.format !== 'xlsx' || !m.table || !m.formulaProblems.length) return [];
    return m.formulaProblems.filter(function (p) {
      return p.r >= m.headerIndex && p.c < m.table.width && m.columnTypes[p.c] !== 'remove';
    });
  }

  /** Lists formula problem cells in step 2 (they block downloads until fixed). */
  function renderFormulaProblems() {
    const m = state.mask;
    const box = $('mask-formula-problems');
    const list = activeFormulaProblems(m);
    clear(box);
    if (!list.length) {
      box.hidden = true;
      return;
    }
    box.appendChild(el('p', null, [el('strong', {
      text: plural(list.length, 'formula cell has', 'formula cells have') + ' no saved result or shows an error. Downloads stay off until this is fixed.'
    })]));
    const ul = el('ul');
    list.slice(0, FORMULA_PROBLEMS_SHOWN).forEach(function (p) {
      ul.appendChild(el('li', { text: formulaProblemLine(p, columnDisplayName(m.table.headers, p.c)) }));
    });
    if (list.length > FORMULA_PROBLEMS_SHOWN) ul.appendChild(el('li', { text: '...and ' + (list.length - FORMULA_PROBLEMS_SHOWN) + ' more' }));
    box.appendChild(ul);
    box.appendChild(el('p', {
      text: 'To fix this, choose "Remove column entirely" for those columns. Or open the file in Excel or Google Sheets, make sure every formula shows a value, save it as .xlsx, and choose it again. The tool never writes a blank in place of a missing result.'
    }));
    box.hidden = false;
  }

  function rowPreviewText(row) {
    const cells = row.filter(function (v) { return !isBlank(v); }).map(displayForm);
    const s = cells.join(' | ');
    return s.length > 80 ? s.slice(0, 77) + '...' : (s || '(blank row)');
  }

  function renderFileInfo() {
    const m = state.mask;
    const t = m.table;
    const box = $('mask-file-info');
    clear(box);
    box.appendChild(el('p', null, [el('strong', { text: 'File: ' }), m.sourceName]));
    if (m.format === 'xlsx') {
      box.appendChild(el('p', null, [
        el('strong', { text: 'Sheet: ' }), sheetOptionText(m.sheets[m.sheetIndex]),
        m.sheets.length > 1
          ? ' (sheet ' + (m.sheetIndex + 1) + ' of ' + m.sheets.length + '). Only this sheet is included in the masked file. The other sheets are not included.'
          : ''
      ]));
    }
    box.appendChild(el('p', {
      text: 'Row ' + (m.headerIndex + 1) + ' is used as the column headers. ' +
        plural(t.rows.length, 'data row', 'data rows') + ' and ' + plural(t.width, 'column', 'columns') + ' found.'
    }));
    if (t.droppedAbove > 0) {
      box.appendChild(el('p', {
        text: plural(t.droppedAbove, 'row above the headers is', 'rows above the headers are') +
          ' dropped and will not be in the masked file (titles, teacher or school names, report dates):'
      }));
      const ul = el('ul');
      t.droppedRows.slice(0, 10).forEach(function (row, i) {
        ul.appendChild(el('li', { text: 'Row ' + (i + 1) + ': ' + rowPreviewText(row) }));
      });
      if (t.droppedRows.length > 10) ul.appendChild(el('li', { text: '...and ' + (t.droppedRows.length - 10) + ' more' }));
      box.appendChild(ul);
    }
    box.appendChild(el('p', { className: 'hint', text: 'Wrong header row? Change it under "More options" below.' }));
    show(box, true);
  }

  function renderColumns() {
    const m = state.mask;
    const t = m.table;
    const list = $('mask-columns');
    clear(list);
    for (let c = 0; c < t.width; c++) {
      list.appendChild(buildColumnCard(c));
    }
    renderFormulaProblems();
  }

  function buildColumnCard(c) {
    const m = state.mask;
    const t = m.table;
    const type = m.columnTypes[c];
    const card = el('div', { className: 'column-card' });
    updateCardClass(card, type);

    const left = el('div');
    left.appendChild(el('p', { className: 'column-name' }, [
      el('span', { className: 'column-letter', text: 'Column ' + columnLetter(c) + ': ' }),
      columnDisplayName(t.headers, c)
    ]));
    const samples = el('ul', { className: 'sample-values', 'aria-label': 'First ' + PREVIEW_ROWS + ' values' });
    const n = Math.min(PREVIEW_ROWS, t.rows.length);
    for (let r = 0; r < n; r++) {
      const v = t.rows[r][c];
      if (isBlank(v)) samples.appendChild(el('li', { className: 'blank-value', text: '(blank)' }));
      else samples.appendChild(el('li', { text: String(v) }));
    }
    left.appendChild(samples);

    const right = el('div', { className: 'column-type' });
    const selId = 'col-type-' + c;
    right.appendChild(el('label', { for: selId, text: 'Type for column ' + columnLetter(c) }));
    const sel = el('select', { id: selId });
    COLUMN_TYPES.forEach(function (opt) {
      const o = el('option', { value: opt.value, text: opt.text });
      if (opt.value === 'remove') o.title = 'Removed columns can\'t be restored.';
      sel.appendChild(o);
    });
    sel.value = type;
    right.appendChild(sel);
    if (m.suggested[c] !== 'keep') {
      right.appendChild(el('span', { className: 'suggested-tag', text: 'Suggested: ' + COLUMN_TYPE_TEXT[m.suggested[c]] }));
    }
    const removeNote = el('p', { className: 'remove-note', text: 'Removed columns can\'t be restored.', hidden: type !== 'remove' });
    right.appendChild(removeNote);

    sel.addEventListener('change', function () {
      m.columnTypes[c] = sel.value;
      updateCardClass(card, sel.value);
      removeNote.hidden = sel.value !== 'remove';
      $('mask-confirm-types').checked = false;
      invalidateMaskResult();
      renderFormulaProblems();
      updateRunButton();
    });

    card.appendChild(left);
    card.appendChild(right);
    return card;
  }

  function updateCardClass(card, type) {
    card.classList.toggle('is-masked', type !== 'keep' && type !== 'remove');
    card.classList.toggle('is-removed', type === 'remove');
  }

  function readMaskSettings() {
    const labelRaw = withoutFileCode($('mask-project-label').value.trim()).trim() || defaultProjectLabel();
    if (sanitizeForFilename(labelRaw) === '') {
      throw new UserError('Please enter a project label that includes some letters or numbers (under "More options").');
    }
    const domain = $('mask-email-domain').value.trim().toLowerCase() || DEFAULT_EMAIL_DOMAIN;
    if (!EMAIL_DOMAIN_RE.test(domain)) {
      throw new UserError('The placeholder email domain should look like "masked.example": letters, numbers, hyphens, and at least one dot, with no spaces or @.');
    }
    const extraWords = parseExtraWords($('mask-extra-words').value);
    return { projectLabel: labelRaw, emailDomain: domain, extraWords: extraWords };
  }

  async function runMask(options) {
    const m = state.mask;
    const remask = options && options.remask;
    if (!m || !m.table) return;
    setAlert($('mask-settings-error'), '');
    maskError('');
    let settings;
    try {
      settings = remask
        ? { projectLabel: m.projectLabel, emailDomain: m.emailDomain, extraWords: m.extraWords }
        : readMaskSettings();
    } catch (e) {
      setAlert($('mask-settings-error'), e instanceof UserError ? e.message : 'These settings couldn\'t be read. Please check them under "More options".');
      $('mask-settings-error').scrollIntoView({ block: 'nearest' });
      return;
    }
    if (m.reusePending) {
      maskError('You chose a key to reuse, but it isn\'t unlocked yet. Under "More options", type its passphrase and press "Unlock key", or press "Stop reusing this key".');
      return;
    }
    const misaligned = extraCellsProblem(m);
    if (misaligned) {
      maskError(misaligned);
      return;
    }
    if (!remask) m.splitGroups = new Set();
    if (m.review) saveReviewChoices(m);
    invalidateMaskResult();
    setBusy(true);
    try {
      // Label-like text in the input would make unmasking ambiguous, so it stops masking.
      const labelLike = await findLabelLikeText(m.table, m.columnTypes, LABEL_LIKE_SHOWN, function (f) {
        setProgress('mask-run-progress', 'mask-run-progress-bar', 'mask-run-progress-text', f * 0.1, 'Checking for text that looks like labels...');
      });
      if (labelLike.total) {
        renderLabelLikeProblems(labelLike);
        throw new UserError('Masking is stopped, because ' + plural(labelLike.total, 'place in your file already contains', 'places in your file already contain') +
          ' text that looks like a placeholder label (like First-1 or ID-4). The list is in step 2, above "Mask the file".');
      }
      checkShortenedNumbers(m);
      const result = await maskStructured(m.table, m.columnTypes, {
        emailDomain: settings.emailDomain,
        splitGroups: m.splitGroups,
        extraWords: settings.extraWords,
        everywhere: m.everywhere,
        reviewChoices: m.reviewChoices,
        labelMemory: m.labelMemory,
        isCsv: m.format === 'csv',
        reuseEntries: m.reuse ? m.reuse.key.entries : null
      }, function (f) {
        setProgress('mask-run-progress', 'mask-run-progress-bar', 'mask-run-progress-text', 0.1 + f * 0.9, 'Working...');
      });
      if (!m.fileCode) m.fileCode = makeFileCode();
      m.projectLabel = withoutFileCode(settings.projectLabel) + '_code-' + m.fileCode;
      m.emailDomain = settings.emailDomain;
      m.extraWords = settings.extraWords;
      m.result = result;
      $('mask-run-progress-text').textContent = 'Done.';
      renderReview();
      renderFreeTextReview();
      renderLeakCheck();
      show($('mask-step-3'), true);
      show($('mask-step-4'), true);
      $('mask-download-file-name').textContent = 'File name: ' + maskedFileName(m.projectLabel, m.format);
      $('mask-code').textContent = m.fileCode;
      renderKeptColumns();
      updateDownloadGate();
    } catch (e) {
      show($('mask-run-progress'), false);
      maskError(e instanceof UserError ? e.message : 'Something went wrong while masking, so nothing was produced. Please try again or use "Start over".');
    } finally {
      setBusy(false);
    }
    if (m.result && !remask) $('mask-step-3').querySelector('.step-title').focus();
  }

  /** Step 4: every column that goes out unmasked, so nothing kept by default is missed. */
  function renderKeptColumns() {
    const m = state.mask;
    const box = $('mask-kept');
    clear(box);
    const kept = m.result.outInputCols.filter(function (c, k) { return m.result.outTypes[k] === 'keep'; });
    if (!kept.length) {
      box.appendChild(el('p', { text: 'No columns are set to "Keep as-is".' }));
      return;
    }
    box.appendChild(el('p', null, [el('strong', {
      text: plural(kept.length, 'column goes', 'columns go') + ' out unmasked, because ' + (kept.length === 1 ? 'it is' : 'they are') + ' set to "Keep as-is":'
    })]));
    const ul = el('ul');
    kept.forEach(function (c) { ul.appendChild(el('li', { text: leakColumnName(c) })); });
    box.appendChild(ul);
    box.appendChild(el('p', { text: 'If any of these could identify someone, change its type in step 2 and mask the file again.' }));
  }

  /** Lists label-like text found in the input (step 2). Masking stays stopped until it is gone. */
  function renderLabelLikeProblems(found) {
    const m = state.mask;
    const box = $('mask-label-problems');
    clear(box);
    box.appendChild(el('p', null, [el('strong', {
      text: 'Masking is stopped: ' + plural(found.total, 'place already contains', 'places already contain') + ' text that looks like a placeholder label.'
    })]));
    box.appendChild(el('p', {
      text: 'Labels like First-1, Last-3, ID-4, Email-2, or Other-1 are what this tool puts in place of real values. If your file already has text like that, it couldn\'t be told apart from the real labels when unmasking.'
    }));
    const ul = el('ul');
    found.places.forEach(function (p) {
      const where = p.r < 0
        ? 'Header row (row ' + fileRowNumber(m.table.droppedAbove, -1) + '), Column ' + columnLetter(p.c)
        : 'Row ' + fileRowNumber(m.table.droppedAbove, p.r) + ', Column ' + columnLetter(p.c) + ' ("' + columnDisplayName(m.table.headers, p.c) + '")';
      const c = contextOf(p.text, p.start, p.end);
      ul.appendChild(el('li', null, [where + ': ' + c.before, el('mark', { text: c.match }), c.after]));
    });
    if (found.total > found.places.length) ul.appendChild(el('li', { text: '...and ' + (found.total - found.places.length) + ' more' }));
    box.appendChild(ul);
    box.appendChild(el('p', {
      text: 'To fix this, change or remove that text in your file (in Excel, Google Sheets, or a text editor), save it, and choose it again. Or, if the column isn\'t needed, set it to "Remove column entirely" and press "Mask the file" again.'
    }));
    box.hidden = false;
    box.scrollIntoView({ block: 'nearest' });
    box.focus();
  }

  function renderReview() {
    const m = state.mask;
    const r = m.result;
    const s = r.stats;
    const t = m.table;

    // ----- Summary -----
    const sum = $('mask-summary');
    clear(sum);
    const facts = el('ul');
    facts.appendChild(el('li', { text: 'Rows processed: ' + s.rowsProcessed }));
    facts.appendChild(el('li', { text: 'Rows dropped above the header: ' + s.droppedAbove }));
    facts.appendChild(el('li', { text: 'Cells masked in name, ID, and email columns: ' + s.cellsMasked }));
    if (r.free.columns.length) {
      facts.appendChild(el('li', { text: 'Free-text replacements made: ' + s.freeReplaced + '. Places left as they are: ' + s.freeLeft + '.' }));
    }
    if (s.extraWords) facts.appendChild(el('li', { text: 'Extra words to mask: ' + s.extraWords }));
    if (m.reuse) {
      facts.appendChild(el('li', {
        text: 'Reused key "' + (m.reuse.key.projectLabel || '(no project label)') + '": ' + plural(s.reusedEntries, 'label was', 'labels were') +
          ' kept as they were. New labels added: ' + s.newEntries + '. The key you download includes all of them.'
      }));
    }
    if (m.everywhere.length) {
      facts.appendChild(el('li', { text: 'Values you chose to mask everywhere: ' + m.everywhere.length + ' (' + plural(s.everywhereReplaced, 'replacement', 'replacements') + ' in columns kept as-is and the header row)' }));
    }
    if (s.removedColumns.length) {
      facts.appendChild(el('li', {
        text: 'Columns removed: ' + s.removedColumns.map(function (c) { return columnDisplayName(t.headers, c); }).join(', ')
      }));
    }
    sum.appendChild(facts);

    if (s.maskedColumns.length === 0) {
      sum.appendChild(el('div', { className: 'alert alert-warning', text: 'No columns were set to be masked. The masked file is the same as your file (minus any removed columns and rows above the header).' }));
    } else {
      const tbl = el('table', { className: 'summary-table' });
      tbl.appendChild(el('thead', null, [el('tr', null, [el('th', { scope: 'col', text: 'Masked column' }), el('th', { scope: 'col', text: 'Type' })])]));
      const tb = el('tbody');
      s.maskedColumns.forEach(function (mc) {
        tb.appendChild(el('tr', null, [
          el('td', { text: 'Column ' + columnLetter(mc.column) + ': ' + columnDisplayName(t.headers, mc.column) }),
          el('td', { text: COLUMN_TYPE_TEXT[mc.type] })
        ]));
      });
      tbl.appendChild(tb);
      sum.appendChild(el('div', { className: 'table-wrap' }, [tbl]));
    }

    const tbl2 = el('table', { className: 'summary-table' });
    tbl2.appendChild(el('thead', null, [el('tr', null, [el('th', { scope: 'col', text: 'Kind of value' }), el('th', { scope: 'col', text: 'Unique values replaced' })])]));
    const tb2 = el('tbody');
    LABEL_TYPES.forEach(function (type) {
      if (type === 'other' && s.uniquePerType.other === 0) return;
      tb2.appendChild(el('tr', null, [el('td', { text: LABEL_TYPE_NAMES[type] }), el('td', { text: String(s.uniquePerType[type]) })]));
    });
    tbl2.appendChild(tb2);
    sum.appendChild(el('div', { className: 'table-wrap' }, [tbl2]));

    // ----- Merged spellings -----
    const mg = $('mask-merged');
    clear(mg);
    if (r.mergeGroups.length === 0) {
      mg.appendChild(el('p', { text: 'No merged spellings.' }));
      return;
    }
    mg.appendChild(el('p', { text: 'Uncheck a row if those spellings are NOT the same person or value. Each spelling then gets its own label.' }));
    if (m.reuse && r.mergeGroups.some(function (g) { return g.reused; })) {
      mg.appendChild(el('p', {
        className: 'hint',
        text: 'Rows marked "from your reused key" include labels from the key you are reusing. Those labels always keep the value they had, so earlier masked files still unmask the same way. If you uncheck such a row, the other spellings in this file get new labels.'
      }));
    }
    const tbl3 = el('table', { className: 'merged-table' });
    tbl3.appendChild(el('thead', null, [el('tr', null, [
      el('th', { scope: 'col', text: 'Same value?' }),
      el('th', { scope: 'col', text: 'Kind' }),
      el('th', { scope: 'col', text: 'Spellings seen (times)' }),
      el('th', { scope: 'col', text: 'Label' })
    ])]));
    const tb3 = el('tbody');
    r.mergeGroups.forEach(function (g, i) {
      const cbId = 'merge-group-' + i;
      const cb = el('input', { type: 'checkbox', id: cbId });
      cb.checked = g.merged;
      cb.dataset.groupId = g.id;
      if (g.locked) {
        // The reused key already lists these spellings as separate values with their own labels.
        cb.disabled = true;
        cb.dataset.locked = '1';
      }
      const spellText = g.spellings.map(function (sp) {
        return '"' + sp.form + '" (' + (sp.count > 0 ? sp.count : sp.fromKey ? 'from your reused key' : 'from an earlier masking') + ')';
      }).join(', ');
      const labelText = g.merged
        ? g.spellings[0].label + ' = "' + g.canonical + '"'
        : g.spellings.map(function (sp) { return sp.label + ' = "' + sp.form + '"'; }).join(', ');
      const kindCell = el('td', { text: LABEL_TYPE_SINGULAR[g.type] });
      if (g.reused) kindCell.appendChild(el('span', { className: 'hint', text: ' (from your reused key)' }));
      if (g.locked) kindCell.appendChild(el('span', { className: 'hint', text: ' Your reused key already keeps these apart, so they can\'t be merged.' }));
      tb3.appendChild(el('tr', null, [
        el('td', { className: 'merge-check' }, [el('label', { className: 'merge-label', for: cbId }, [cb, el('span', { text: g.merged ? 'Yes' : 'No' })])]),
        kindCell,
        el('td', { text: spellText }),
        el('td', { text: labelText })
      ]));
      cb.addEventListener('change', function () { handleMergeToggle(g.id, cb.checked); });
    });
    tbl3.appendChild(tb3);
    mg.appendChild(el('div', { className: 'table-wrap' }, [tbl3]));
  }

  async function handleMergeToggle(groupId, merged) {
    const m = state.mask;
    if (merged) m.splitGroups.delete(groupId);
    else m.splitGroups.add(groupId);
    await runMask({ remask: true });
    // Put focus back on the same checkbox and tell the user labels changed.
    const boxes = document.querySelectorAll('.merge-check input');
    for (let i = 0; i < boxes.length; i++) {
      if (boxes[i].dataset.groupId === groupId) { boxes[i].focus(); break; }
    }
    if (m.result) {
      const note = el('div', { className: 'alert alert-info', role: 'status', text: MSG_LABELS_KEPT });
      $('mask-merged').insertBefore(note, $('mask-merged').firstChild);
    }
  }

  // ---------- Free-text replacements (Replacement Review on the Mask tab) ----------

  function freeTextWhere(o) {
    const m = state.mask;
    return 'Row ' + fileRowNumber(m.table.droppedAbove, o.row) + ', Column ' + columnLetter(o.col);
  }

  function describeFreeItem(o) {
    const m = state.mask;
    const c = contextOf(String(m.table.rows[o.row][o.col]), o.start, o.end);
    return { where: freeTextWhere(o), before: c.before, match: c.match, after: c.after };
  }

  /** Groups free-text places by value: "Needs a look" and "Confident". */
  function buildFreeTextGroups(result) {
    const look = new Map();
    const confident = new Map();
    result.free.occ.forEach(function (o) {
      const isLook = o.confidence === 'look';
      const map = isLook ? look : confident;
      const id = matchKey(o.text) + '\u0000' + o.replacement + '\u0000' + o.reason;
      let g = map.get(id);
      if (!g) {
        g = {
          heading: isLook
            ? '"' + o.text + '" → ' + o.replacement + ' (' + LOOK_REASON_TEXT[o.reason] + ')'
            : o.text + ' → ' + o.replacement,
          sortText: matchKey(o.text) + '\u0000' + o.reason,
          items: []
        };
        map.set(id, g);
      }
      g.items.push(o);
    });
    function byText(a, b) { return a.sortText < b.sortText ? -1 : (a.sortText > b.sortText ? 1 : 0); }
    return { look: Array.from(look.values()).sort(byText), confident: Array.from(confident.values()).sort(byText) };
  }

  function saveReviewChoices(m) {
    if (!m.result) return;
    m.result.free.occ.forEach(function (o) {
      if (o.checked !== o.defaultChecked) m.reviewChoices.set(o.id, o.checked);
      else m.reviewChoices.delete(o.id);
    });
  }

  function renderFreeTextReview() {
    const m = state.mask;
    const r = m.result;
    const box = $('mask-freetext');
    clear(box);
    setAlert($('mask-freetext-status'), '');
    m.review = null;
    m.reviewDirty = false;
    if (!r.free.columns.length) {
      box.appendChild(el('p', { text: 'No column is set to "Free text (scan for PII)", so nothing was scanned inside sentences.' }));
      return;
    }
    if (!r.free.occ.length) {
      box.appendChild(el('p', { text: 'No names, IDs, emails, or extra words were found in the free-text columns.' }));
      return;
    }
    box.appendChild(el('p', { className: 'hint', text: 'Checked places are replaced with labels in the masked file. Unchecked places are left exactly as they are. After changing checkboxes, press "Apply checked".' }));
    const groups = buildFreeTextGroups(r);
    const holder = el('div');
    box.appendChild(holder);
    m.review = createReplacementReview({
      container: holder,
      idPrefix: 'mask-rr',
      sections: [
        {
          title: 'Needs a look',
          open: true,
          groups: groups.look,
          intro: 'The tool isn\'t sure these are names or IDs. Checked ones will be masked. Unchecked ones look like everyday words (like "will" or "Will you"), so they are left as they are unless you check them.'
        },
        {
          title: 'Confident',
          open: false,
          groups: groups.confident,
          intro: 'Names written with capital letters, exact IDs, and emails from your file. They are checked and will be masked.'
        }
      ],
      describe: describeFreeItem,
      onChange: function () {
        m.reviewDirty = true;
        setAlert($('mask-freetext-status'), 'You changed some checkboxes. Press "Apply checked" to update the masked file and run the leak check again.');
        updateDownloadGate();
      },
      onApply: function () { applyMaskReview(); }
    });
  }

  async function applyMaskReview() {
    const m = state.mask;
    if (!m || !m.result || state.busy) return false;
    saveReviewChoices(m);
    maskError('');
    setBusy(true);
    let ok = false;
    try {
      await reapplyFreeText(m.result, function (f) {
        setProgress('mask-apply-progress', 'mask-apply-progress-bar', 'mask-apply-progress-text', f, 'Checking for leaks...');
      });
      m.reviewDirty = false;
      m.keyDownloaded = false; // any change to the result needs its key downloaded again
      $('mask-key-status').textContent = '';
      setAlert($('mask-freetext-status'), '');
      $('mask-reviewed').checked = false;
      revokeDownload('masked');
      renderReview();
      renderLeakCheck();
      ok = true;
    } catch (e) {
      maskError('Something went wrong while applying your choices, so nothing was changed. Please try again or use "Start over".');
    } finally {
      show($('mask-apply-progress'), false);
      setBusy(false);
    }
    if (ok) {
      $('mask-leak').insertBefore(el('div', { className: 'alert alert-info', role: 'status', text: 'Your choices were applied and the leak check ran again. If you already downloaded files, download both again.' }), $('mask-leak').firstChild);
    }
    return ok;
  }

  // ---------- Leak check display and one-click fixes ----------

  const BLOCKER_TITLES = {
    original: 'A real value from your file is still in the masked file',
    email: 'An email address is still in the masked file',
    ssn: 'A Social Security number is still in the masked file'
  };

  function leakColumnName(col) {
    const m = state.mask;
    return 'Column ' + columnLetter(col) + ': ' + columnDisplayName(m.table.headers, col);
  }

  function placeLine(p) {
    return el('li', null, [
      el('span', { className: 'rr-where', text: (p.row < 0 ? 'Header row' : 'Row ' + p.fileRow) + ': ' }),
      el('span', { className: 'rr-context' }, [p.before, el('mark', { text: p.match }), p.after])
    ]);
  }

  function leakButton(text, onClick, cls) {
    const b = el('button', { type: 'button', className: 'btn ' + (cls || 'btn-secondary'), text: text });
    b.addEventListener('click', onClick);
    return b;
  }

  function renderBlocker(g) {
    const kindDetail = g.kind === 'original'
      ? '"' + g.value + '" (' + (g.type === 'id' ? 'ID' : LABEL_TYPE_SINGULAR[g.type].toLowerCase()) + ')'
      : '"' + g.value + '"';
    const li = el('li', { className: 'leak-item' });
    li.appendChild(el('p', null, [el('strong', { text: BLOCKER_TITLES[g.kind] + ': ' }), kindDetail]));
    li.appendChild(el('p', { className: 'hint', text: leakColumnName(g.col) + '. Found ' + plural(g.count, 'time', 'times') + '.' }));
    const ul = el('ul', { className: 'leak-places' });
    g.places.forEach(function (p) { ul.appendChild(placeLine(p)); });
    if (g.count > g.places.length) ul.appendChild(el('li', { className: 'hint', text: '...and ' + (g.count - g.places.length) + ' more' }));
    li.appendChild(ul);
    const everywhereText = g.kind === 'ssn' ? 'Mask it everywhere (as an ID)' : 'Mask it everywhere';
    li.appendChild(el('div', { className: 'button-row' }, [
      leakButton(everywhereText, function () { fixMaskEverywhere(g); }, 'btn-primary'),
      leakButton('Remove this column', function () { fixRemoveColumn(g.col); }),
      leakButton('Go back to column types', function () { goToColumnType(g.col); })
    ]));
    return li;
  }

  function renderWarningColumn(wc) {
    const li = el('li', { className: 'leak-item' });
    li.appendChild(el('p', null, [el('strong', { text: leakColumnName(wc.col) })]));
    const ul = el('ul', { className: 'leak-kinds' });
    wc.kinds.forEach(function (w) {
      const item = el('li');
      const countText = w.examples.length || w.count > 1 ? ' (' + plural(w.count, 'time', 'times') + ')' : '';
      item.appendChild(el('p', null, [WARNING_KIND_TEXT[w.kind] + countText + (w.detail ? '. ' + w.detail : '')]));
      if (w.examples.length) {
        const ex = el('ul', { className: 'leak-places' });
        w.examples.forEach(function (p) { ex.appendChild(placeLine(p)); });
        item.appendChild(ex);
      }
      ul.appendChild(item);
    });
    li.appendChild(ul);
    const buttons = [];
    if (wc.headerValues.length) {
      const names = wc.headerValues.map(function (v) { return '"' + v.text + '"'; }).join(', ');
      li.appendChild(el('p', { className: 'hint', text: 'The column header may name someone. "Mask it everywhere" replaces ' + names + ' with labels in the header, and wherever else the tool finds it.' }));
      buttons.push(leakButton('Mask it everywhere', function () { fixMaskHeader(wc); }, 'btn-primary'));
      buttons.push(leakButton('Remove this column', function () { fixRemoveColumn(wc.col); }));
    }
    buttons.push(leakButton('Change this column\'s type', function () { goToColumnType(wc.col); }));
    buttons.push(leakButton('Add words to "Extra words to mask"', goToExtraWords));
    li.appendChild(el('div', { className: 'button-row' }, buttons));
    return li;
  }

  function renderLeakCheck() {
    const m = state.mask;
    const leak = m.result.leak;
    const box = $('mask-leak');
    clear(box);
    if (leak.blockers.length === 0) {
      box.appendChild(el('div', { className: 'alert alert-ok', role: 'status', text: 'No blockers found. This doesn\'t prove the file has no personal information.' }));
    } else {
      const wrap = el('div', { className: 'alert alert-error leak-blockers', role: 'alert' });
      wrap.appendChild(el('p', null, [el('strong', { text: 'Blockers (' + leak.blockers.length + '): downloads are off until each one is fixed.' })]));
      wrap.appendChild(el('p', { text: 'No checkbox can turn these off. Fix each one with a button: "Mask it everywhere" replaces it with a label in every column; "Remove this column" leaves the column out of the masked file.' }));
      const ul = el('ul', { className: 'leak-list' });
      leak.blockers.forEach(function (g) { ul.appendChild(renderBlocker(g)); });
      wrap.appendChild(ul);
      box.appendChild(wrap);
    }
    if (leak.warnings.length === 0) {
      box.appendChild(el('div', { className: 'alert alert-ok', role: 'status', text: 'No warnings found.' }));
    } else {
      const wrap = el('div', { className: 'alert alert-warning leak-warnings' });
      wrap.appendChild(el('p', null, [el('strong', { text: 'Warnings, by column (' + plural(leak.warnings.length, 'column', 'columns') + '): these might be personal information. Check each one.' })]));
      const ul = el('ul', { className: 'leak-list' });
      leak.warnings.forEach(function (wc) { ul.appendChild(renderWarningColumn(wc)); });
      wrap.appendChild(ul);
      box.appendChild(wrap);
    }
    document.querySelectorAll('#mask-leak button').forEach(function (n) { n.disabled = state.busy || !caps.random; });
  }

  async function afterLeakFix(message) {
    const m = state.mask;
    if (!m.result) return;
    $('mask-leak').insertBefore(el('div', { className: 'alert alert-info', role: 'status', text: message + ' ' + MSG_LABELS_KEPT }), $('mask-leak').firstChild);
    $('mask-leak-title').focus();
  }

  /** "Mask it everywhere": adds the value to the key and replaces it in every column. */
  async function fixMaskEverywhere(g) {
    await maskValuesEverywhere([{ type: g.type, text: g.value }]);
  }

  /** The same for the names or numbers a warning found in a column header. */
  async function fixMaskHeader(wc) {
    await maskValuesEverywhere(wc.headerValues);
  }

  async function maskValuesEverywhere(values) {
    const m = state.mask;
    if (!m || !m.result || state.busy) return;
    values.forEach(function (v) {
      const exists = m.everywhere.some(function (x) { return x.type === v.type && matchKey(x.text) === matchKey(v.text); });
      if (!exists) m.everywhere.push({ type: v.type, text: v.text });
    });
    await runMask({ remask: true });
    await afterLeakFix(values.map(function (v) { return '"' + v.text + '"'; }).join(', ') + (values.length === 1 ? ' is' : ' are') + ' now masked everywhere.');
  }

  /** "Remove this column": leaves the column out of the masked file. */
  async function fixRemoveColumn(col) {
    const m = state.mask;
    if (!m || !m.result || state.busy) return;
    m.columnTypes[col] = 'remove';
    const confirmed = $('mask-confirm-types').checked;
    renderColumns();
    $('mask-confirm-types').checked = confirmed;
    await runMask({ remask: true });
    await afterLeakFix(leakColumnName(col) + ' was removed from the masked file.');
  }

  function goToColumnType(col) {
    const sel = $('col-type-' + col);
    if (!sel) return;
    sel.scrollIntoView({ block: 'center' });
    sel.focus();
  }

  function goToExtraWords() {
    const ta = $('mask-extra-words');
    ta.closest('details').open = true;
    ta.scrollIntoView({ block: 'center' });
    ta.focus();
  }

  function downloadMaskedFile() {
    const m = state.mask;
    if (!m || !m.result || !canDownloadMasked()) return false;
    const rows = [m.result.outHeader].concat(m.result.outRows);
    let blob;
    try {
      blob = m.format === 'xlsx' ? makeMaskedXlsxBlob(m.table, m.result) : makeCsvBlob(rows);
    } catch (e) {
      maskError(e instanceof UserError ? e.message : 'Something went wrong while making the masked file, so nothing was downloaded. Please try again.');
      return false;
    }
    triggerDownload('masked', blob, maskedFileName(m.projectLabel, m.format));
    return true;
  }

  /**
   * "Download masked file": shows "Writing file..." first, because writing the file (above all an
   * .xlsx, which the library writes in one step) can pause the page for a moment with big files.
   */
  async function downloadMaskedFileWithStatus() {
    const m = state.mask;
    if (!m || !m.result || !canDownloadMasked() || state.busy) return false;
    const status = $('mask-write-status');
    status.textContent = 'Writing file...';
    setBusy(true);
    let ok = false;
    try {
      await untilPainted();
      if (state.mask === m) ok = downloadMaskedFile();
    } finally {
      status.textContent = '';
      setBusy(false);
    }
    return ok;
  }

  /**
   * The masked .xlsx: a new workbook with one sheet "Data" holding the header row and the data
   * rows. A cell the tool didn't change keeps its value, type, and number format; every changed
   * (masked) cell is written as text.
   */
  function makeMaskedXlsxBlob(table, result) {
    const rows = [result.outHeader].concat(result.outRows);
    return makeXlsxBlob(rows, function (r, k, text) {
      const c = result.outInputCols[k];
      const inText = r === 0 ? table.headers[c] : table.rows[r - 1][c];
      if (text !== (inText == null ? '' : String(inText))) return null;
      const cells = r === 0 ? table.headerCells : table.cells[r - 1];
      return (cells && cells[c]) || null;
    });
  }

  /**
   * Stops masking when a number in a column to be masked shows in scientific notation (like
   * 1.23457E+11): its displayed text has lost digits, so different IDs could share a label.
   */
  function checkShortenedNumbers(m) {
    if (m.format !== 'xlsx' || !m.table || !m.table.cells) return;
    const found = [];
    const t = m.table;
    for (let r = 0; r < t.rows.length && found.length <= 5; r++) {
      for (let c = 0; c < t.width; c++) {
        const type = m.columnTypes[c];
        if (type === 'keep' || type === 'remove') continue;
        if (isShortenedNumberText(t.cells[r] && t.cells[r][c], t.rows[r][c])) found.push(cellName(m.headerIndex + 1 + r, c));
      }
    }
    if (!found.length) return;
    throw new UserError('Some numbers in columns you chose to mask are too long for Excel to show in full (it shows them like 1.23457E+11), so different values could get the same label. ' +
      'Cells: ' + found.slice(0, 5).join(', ') + (found.length > 5 ? ', and more' : '') + '. ' +
      'In Excel or Google Sheets, format those columns as Text or as Number with 0 decimal places, save the file, and choose it again. Or set those columns to "Keep as-is" or "Remove column entirely".');
  }

  /**
   * Saves the key, unencrypted or protected with a passphrase, depending on the checkbox.
   * Returns true if a key was downloaded.
   */
  async function downloadKey() {
    const m = state.mask;
    if (!m || !m.result || state.busy || !canDownload()) return false;
    setAlert($('mask-pass-error'), '');
    setAlert($('mask-key-error'), '');
    $('mask-key-status').textContent = '';
    const protect = $('mask-key-protect').checked;
    let passphrase = null;
    if (protect && isReusingEncryptedKey(m)) {
      // A reused encrypted key is saved again with the passphrase that unlocked it.
      passphrase = m.reuse.passphrase;
    } else if (protect) {
      const check = checkNewPassphrase($('mask-passphrase').value, $('mask-passphrase-confirm').value);
      if (!check.ok) {
        setAlert($('mask-pass-error'), check.error);
        $('mask-passphrase').focus();
        return false;
      }
      passphrase = $('mask-passphrase').value;
    }
    const protection = protect ? PROTECTION_PASSPHRASE : PROTECTION_NONE;
    const result = m.result;
    const label = m.projectLabel;
    const fileName = keyFileName(label, protection);
    let text = null;
    setBusy(true);
    if (protect) $('mask-key-status').textContent = 'Working... Protecting the key can take a few seconds.';
    try {
      text = await buildKeyFileText({
        projectLabel: label,
        // A reused key keeps its "created" time; "updated" is always the time of this save.
        created: m.reuse ? m.reuse.key.created : m.keyCreated,
        entries: result.entries,
        protection: protection,
        passphrase: passphrase
      });
    } catch (e) {
      text = null;
      setAlert($('mask-key-error'), e instanceof UserError ? e.message : 'Something went wrong while saving the key, so nothing was downloaded. Please try again.');
    } finally {
      $('mask-key-status').textContent = '';
      setBusy(false);
    }
    if (text === null) return false;
    if (state.mask !== m || m.result !== result) {
      // The settings changed while the key was being made; this key would not match.
      return false;
    }
    m.keyCreated = JSON.parse(text).created;
    triggerDownload('key', new Blob([text], { type: 'application/json' }), fileName);
    if (protect) {
      if (m.unencryptedKeyDownloaded) setAlert($('mask-earlier-copy'), MSG_EARLIER_UNPROTECTED_COPY);
    } else {
      m.unencryptedKeyDownloaded = true;
    }
    m.keyDownloaded = true;
    updateDownloadGate();
    $('mask-key-status').textContent = 'Key downloaded: ' + fileName + '. ' + MSG_KEY_SAVED;
    return true;
  }

  // ---------- Reusing an existing key (Mask step 2, "More options") ----------

  function isReusingEncryptedKey(m) {
    return !!(m && m.reuse && m.reuse.key.protection === PROTECTION_PASSPHRASE);
  }

  function reuseError(message) {
    setAlert($('mask-reuse-error'), message);
  }

  /** Empties the reuse box on the page (the key itself is forgotten by the caller). */
  function resetReuseUi() {
    $('mask-reuse-file').value = '';
    $('mask-reuse-passphrase').value = '';
    $('mask-reuse-status').textContent = '';
    show($('mask-reuse-pass-wrap'), false);
    clear($('mask-reuse-info'));
    show($('mask-reuse-info'), false);
    show($('mask-reuse-clear'), false);
    setAlert($('mask-reuse-error'), '');
    show($('mask-reuse-pass-note'), false);
    setAlert($('mask-reuse-downgrade'), '');
  }

  /** "Stop reusing this key": forgets the key (and its passphrase); the next masking starts a new key. */
  function stopReusingKey() {
    const m = state.mask;
    if (!m) return;
    const hadKey = !!(m.reuse || m.reusePending);
    m.reuse = null;
    m.reusePending = null;
    resetReuseUi();
    if (hadKey) {
      invalidateMaskResult();
      // Back to a new project's default: not protected.
      $('mask-key-protect').checked = false;
      clearPassphraseFields();
      updateKeyUi();
    }
  }

  async function handleReuseKeyChosen() {
    const input = $('mask-reuse-file');
    const file = input.files && input.files[0];
    if (!file) return;
    input.value = '';
    await loadReuseKeyFile(file);
  }

  /**
   * Reads a key to reuse. Like Unmask, its protection mode is detected from the file: an
   * unencrypted key is checked and used with no passphrase; an encrypted key is checked first
   * (steps 1 to 4) and only then is the passphrase asked for.
   */
  async function loadReuseKeyFile(file) {
    const m = state.mask;
    if (!m || !m.table || state.busy) return false;
    stopReusingKey();
    maskError('');
    const lower = (file.name || '').toLowerCase();
    if (/\.(csv|xlsx|xls|xlsm|xltm|xlam|xlsb|txt)$/.test(lower)) {
      reuseError('This looks like a spreadsheet or text file, not a key. Choose the key file (its name ends in .pmkey.json) that was downloaded when you masked earlier.');
      return false;
    }
    let text;
    try {
      text = await file.text();
    } catch (e) {
      reuseError('This key file couldn\'t be read. It may have been moved, or it may be damaged. Please try again.');
      return false;
    }
    if (state.mask !== m) return false;
    let parsed;
    try {
      parsed = parseKeyFile(text);
      if (parsed.protection === PROTECTION_PASSPHRASE) requireEncryption();
    } catch (e) {
      reuseError(e instanceof UserError ? e.message : 'This key file couldn\'t be read. It may be damaged.');
      return false;
    }
    if (parsed.protection === PROTECTION_PASSPHRASE) {
      m.reusePending = parsed;
      show($('mask-reuse-pass-wrap'), true);
      show($('mask-reuse-clear'), true);
      $('mask-reuse-passphrase').focus();
      return true;
    }
    return finishReuseKeyLoad(parsed, null);
  }

  async function unlockReuseKey() {
    const m = state.mask;
    if (!m || !m.reusePending || state.busy) return false;
    reuseError('');
    const passphrase = $('mask-reuse-passphrase').value;
    if (passphrase === '') {
      reuseError('Please type the passphrase for this key.');
      $('mask-reuse-passphrase').focus();
      return false;
    }
    return finishReuseKeyLoad(m.reusePending, passphrase);
  }

  /** Last checks (and, for an encrypted key, unlocking). Then the key is used for the next masking. */
  async function finishReuseKeyLoad(parsed, passphrase) {
    const m = state.mask;
    let key = null;
    let problem = '';
    setBusy(true);
    if (parsed.protection === PROTECTION_PASSPHRASE) $('mask-reuse-status').textContent = 'Working...';
    try {
      key = await unlockKey(parsed, passphrase);
      // Make sure its entries can be used as a starting point (fails safely on an edited key).
      new KeyBuilder(DEFAULT_EMAIL_DOMAIN, null, key.entries);
    } catch (e) {
      key = null;
      problem = e instanceof UserError ? e.message : 'This key file couldn\'t be read. It may be damaged.';
      reuseError(problem);
    } finally {
      $('mask-reuse-status').textContent = '';
      setBusy(false);
    }
    if (state.mask !== m) return false; // "Start over" was pressed meanwhile
    if (!key) {
      if (parsed.protection === PROTECTION_PASSPHRASE && caps.encryption && m.reusePending === parsed) {
        // Let the person try the passphrase again; the box is emptied.
        $('mask-reuse-passphrase').value = '';
        $('mask-reuse-passphrase').focus();
      } else {
        m.reusePending = null;
        resetReuseUi();
        reuseError(problem);
      }
      return false;
    }
    // The reused key's labels come first, so a label already given out in this tab may now stand for another value.
    m.reuseChangedLabels = m.labelMemory.numbers.size > 0;
    m.fileCode = ''; // files downloaded before this no longer match, so the next ones get a new code
    m.reuse = { key: key, passphrase: key.protection === PROTECTION_PASSPHRASE ? passphrase : null };
    m.reusePending = null;
    $('mask-reuse-passphrase').value = '';
    show($('mask-reuse-pass-wrap'), false);
    show($('mask-reuse-clear'), true);
    invalidateMaskResult();
    // The protection box starts in the reused key's mode (spec "Choosing protection").
    $('mask-key-protect').checked = key.protection === PROTECTION_PASSPHRASE;
    clearPassphraseFields();
    // Keep the project's name, unless the person already typed their own label.
    const labelBox = $('mask-project-label');
    const current = labelBox.value.trim();
    if ((current === '' || current === defaultProjectLabel()) && sanitizeForFilename(withoutFileCode(key.projectLabel)) !== '') {
      labelBox.value = withoutFileCode(key.projectLabel).slice(0, 60);
    }
    renderReuseInfo();
    updateKeyUi();
    return true;
  }

  function renderReuseInfo() {
    const m = state.mask;
    const box = $('mask-reuse-info');
    clear(box);
    if (!m || !m.reuse) {
      show(box, false);
      return;
    }
    const k = m.reuse.key;
    box.appendChild(el('p', null, [el('strong', { text: 'Reusing key: ' }), k.projectLabel || '(no project label)']));
    box.appendChild(el('p', {
      text: k.protection === PROTECTION_PASSPHRASE
        ? 'This key is protected with a passphrase, and it was unlocked. The new key starts protected with the same passphrase.'
        : 'This key is not encrypted. The new key starts not encrypted too; you can protect it with a passphrase in step 4.'
    }));
    let dates = 'Made ' + formatKeyDate(k.created) + '.';
    if (k.updated && k.updated !== k.created) dates += ' Last updated ' + formatKeyDate(k.updated) + '.';
    box.appendChild(el('p', { text: dates }));
    const next = [];
    LABEL_TYPES.forEach(function (t) {
      let max = 0;
      let n = 0;
      k.entries.forEach(function (e) {
        if (e.type !== t) return;
        n++;
        const num = labelNumber(t, e.label);
        if (num > max) max = num;
      });
      if (n) next.push(n + ' ' + LABEL_TYPE_PLURAL_LOWER[t] + ' (new ones start at ' + LABEL_PREFIX[t] + '-' + (max + 1) + ')');
    });
    box.appendChild(el('p', { text: 'Contains ' + plural(k.entries.length, 'label', 'labels') + (next.length ? ': ' + next.join(', ') : '') + '.' }));
    if (m.reuseChangedLabels) {
      box.appendChild(el('p', null, [el('strong', {
        text: 'You masked this file before choosing this key, so some labels will change. If you already downloaded a masked file or key for this file, delete both and use only the new ones.'
      })]));
    }
    show(box, true);
  }

  // ---------- "Copy AI instructions" ----------

  /** Copies text to the clipboard (during the self-test it is handed to state.clipboardSink instead). */
  async function copyToClipboard(text) {
    if (state.clipboardSink) {
      state.clipboardSink(text);
      return true;
    }
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      return false;
    }
  }

  async function copyAiInstructions() {
    const status = $('mask-copy-ai-status');
    status.textContent = '';
    const ok = await copyToClipboard(AI_INSTRUCTIONS);
    if (ok) {
      status.textContent = 'Copied. Paste it into the AI tool along with the masked file.';
    } else {
      const sel = window.getSelection();
      sel.removeAllRanges();
      const range = document.createRange();
      range.selectNodeContents($('mask-ai-instructions'));
      sel.addRange(range);
      status.textContent = 'The browser blocked copying. The instructions are selected: press Ctrl+C to copy them.';
    }
    return ok;
  }

  function setupMaskMode() {
    $('mask-file').addEventListener('change', handleMaskFileChosen);
    $('mask-ai-instructions').textContent = AI_INSTRUCTIONS;
    $('mask-copy-ai').addEventListener('click', function () { copyAiInstructions(); });
    $('mask-reuse-file').addEventListener('change', handleReuseKeyChosen);
    $('mask-reuse-unlock').addEventListener('click', function () { unlockReuseKey(); });
    $('mask-reuse-passphrase').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        unlockReuseKey();
      }
    });
    $('mask-reuse-clear').addEventListener('click', function () {
      stopReusingKey();
      $('mask-reuse-file').focus();
    });
    $('mask-load-sample').addEventListener('click', handleLoadSample);
    $('mask-sheet').addEventListener('change', function () {
      selectMaskSheet(parseInt($('mask-sheet').value, 10));
    });
    $('mask-start-over').addEventListener('click', function () {
      startOverMask();
      $('mask-step-1').querySelector('.step-title').focus();
    });
    $('mask-header-apply').addEventListener('click', function () {
      const n = parseInt($('mask-header-row').value, 10);
      if (!Number.isFinite(n) || n < 1) {
        maskError('Please enter a row number of 1 or more.');
        return;
      }
      applyHeaderIndex(n - 1);
    });
    $('mask-confirm-types').addEventListener('change', updateRunButton);
    $('mask-project-label').addEventListener('input', invalidateMaskResult);
    $('mask-email-domain').addEventListener('input', invalidateMaskResult);
    $('mask-extra-words').addEventListener('input', invalidateMaskResult);
    $('mask-reviewed').addEventListener('change', updateDownloadGate);
    $('mask-run').addEventListener('click', function () { runMask(); });
    $('mask-download-file').addEventListener('click', function () { downloadMaskedFileWithStatus(); });
    $('mask-download-key').addEventListener('click', function () { downloadKey(); });
    $('mask-key-protect').addEventListener('change', function () {
      // Unchecking forgets anything typed in the passphrase boxes.
      if (!$('mask-key-protect').checked) clearPassphraseFields();
      setAlert($('mask-key-error'), '');
      $('mask-key-status').textContent = '';
      updateKeyUi();
    });
    $('mask-passphrase').addEventListener('input', function () {
      setAlert($('mask-pass-error'), '');
      updateKeyUi();
    });
    $('mask-passphrase-confirm').addEventListener('input', function () {
      setAlert($('mask-pass-error'), '');
    });
  }

  // ============================================================
  // 12a. Shared component: Replacement Review
  // ============================================================

  /** Draws items into a list a page at a time, with a "Show more" button for the rest. */
  function appendPaged(list, items, renderOne) {
    let shown = 0;
    function more(moveFocus) {
      const stop = Math.min(items.length, shown + REVIEW_PAGE_SIZE);
      let firstNew = null;
      for (let i = shown; i < stop; i++) {
        const li = renderOne(items[i]);
        if (!firstNew) firstNew = li;
        list.appendChild(li);
      }
      shown = stop;
      if (shown < items.length) {
        const rest = items.length - shown;
        const btn = el('button', {
          type: 'button',
          className: 'btn btn-secondary',
          text: 'Show ' + Math.min(rest, REVIEW_PAGE_SIZE) + ' more (' + rest + ' not shown yet)'
        });
        const li = el('li', { className: 'rr-more-row' }, [btn]);
        btn.addEventListener('click', function () {
          li.remove();
          more(true);
        });
        list.appendChild(li);
      }
      if (moveFocus && firstNew) {
        const target = firstNew.querySelector('input');
        if (target) {
          target.focus();
        } else {
          firstNew.tabIndex = -1;
          firstNew.focus();
        }
      }
    }
    more(false);
  }

  /**
   * Replacement Review (spec "Shared component"). Shows proposed replacements grouped by
   * value, each group with a checkbox and an expandable list of every place it occurs
   * (each with its own checkbox and about 40 characters of context, the match highlighted).
   * Used by Unmask and by free-text masking.
   *
   * Items are plain objects with a boolean `checked`; this component only changes that flag.
   * options:
   *   container  element to draw into (cleared first)
   *   idPrefix   unique prefix for element ids
   *   sections   [{ title, intro, open, groups: [{ heading, items }] }]   checkable groups, or
   *              [{ title, intro, open, count, renderBody(element) }]     a plain list
   *   describe(item) -> { where, before, match, after }
   *   onChange() after any checkbox change; onApply() for the "Apply checked" button
   * Returns { checkAll, uncheckAll, setDisabled }.
   * Everything is plain text; nothing here uses innerHTML.
   */
  function createReplacementReview(options) {
    const container = options.container;
    clear(container);
    const allGroups = [];
    const drawn = new Map(); // group -> { box, occBoxes: [{ item, box }] }
    let idSeq = 0;

    function nextId() { return options.idPrefix + '-' + (idSeq++); }
    function changed() { if (options.onChange) options.onChange(); }

    function countChecked(g) {
      let n = 0;
      for (let i = 0; i < g.items.length; i++) if (g.items[i].checked) n++;
      return n;
    }

    function syncGroupBox(g) {
      const d = drawn.get(g);
      if (!d) return;
      const n = countChecked(g);
      d.box.checked = n === g.items.length;
      d.box.indeterminate = n > 0 && n < g.items.length;
    }

    function renderOccurrence(g, d, item) {
      const info = options.describe(item);
      const id = nextId();
      const box = el('input', { type: 'checkbox', id: id });
      box.checked = !!item.checked;
      d.occBoxes.push({ item: item, box: box });
      box.addEventListener('change', function () {
        item.checked = box.checked;
        syncGroupBox(g);
        changed();
      });
      return el('li', null, [
        el('label', { className: 'rr-occ-label', for: id }, [
          box,
          el('span', { className: 'rr-where', text: info.where }),
          el('span', { className: 'rr-context' }, [info.before, el('mark', { text: info.match }), info.after])
        ])
      ]);
    }

    function renderGroup(g) {
      const id = nextId();
      const box = el('input', { type: 'checkbox', id: id });
      const d = { box: box, occBoxes: [] };
      drawn.set(g, d);
      syncGroupBox(g);
      box.addEventListener('change', function () {
        const v = box.checked;
        g.items.forEach(function (it) { it.checked = v; });
        d.occBoxes.forEach(function (ob) { ob.box.checked = v; });
        box.indeterminate = false;
        changed();
      });
      const occList = el('ul', { className: 'rr-occ-list' });
      const det = el('details', { className: 'rr-occ' }, [
        el('summary', { text: 'Show each place (' + g.items.length + ')' }),
        occList
      ]);
      let built = false;
      det.addEventListener('toggle', function () {
        if (!det.open || built) return;
        built = true;
        appendPaged(occList, g.items, function (item) { return renderOccurrence(g, d, item); });
      });
      return el('li', { className: 'rr-group' }, [
        el('label', { className: 'rr-group-label', for: id }, [
          box,
          el('span', { className: 'rr-heading', text: g.heading }),
          el('span', { className: 'rr-count', text: '(' + plural(g.items.length, 'time', 'times') + ')' })
        ]),
        det
      ]);
    }

    const checkAllBtn = el('button', { type: 'button', className: 'btn btn-secondary', text: 'Check all' });
    const uncheckAllBtn = el('button', { type: 'button', className: 'btn btn-secondary', text: 'Uncheck all' });
    container.appendChild(el('div', { className: 'button-row rr-toolbar' }, [checkAllBtn, uncheckAllBtn]));

    options.sections.forEach(function (sec) {
      let count = sec.count || 0;
      if (sec.groups) {
        count = 0;
        sec.groups.forEach(function (g) {
          allGroups.push(g);
          count += g.items.length;
        });
      }
      const body = el('div', { className: 'rr-section-body' });
      const det = el('details', { className: 'rr-section' }, [
        el('summary', { text: sec.title + ' (' + plural(count, 'item', 'items') + ')' }),
        body
      ]);
      det.open = !!sec.open;
      let built = false;
      function build() {
        if (built) return;
        built = true;
        if (sec.intro) body.appendChild(el('p', { className: 'hint', text: sec.intro }));
        if (sec.renderBody) {
          sec.renderBody(body);
        } else if (sec.groups.length === 0) {
          body.appendChild(el('p', { text: 'None found.' }));
        } else {
          const ul = el('ul', { className: 'rr-groups' });
          body.appendChild(ul);
          appendPaged(ul, sec.groups, renderGroup);
        }
      }
      if (det.open) build();
      det.addEventListener('toggle', function () { if (det.open) build(); });
      container.appendChild(det);
    });

    function setAll(v) {
      allGroups.forEach(function (g) { g.items.forEach(function (it) { it.checked = v; }); });
      drawn.forEach(function (d) {
        d.box.checked = v;
        d.box.indeterminate = false;
        d.occBoxes.forEach(function (ob) { ob.box.checked = v; });
      });
      changed();
    }
    checkAllBtn.addEventListener('click', function () { setAll(true); });
    uncheckAllBtn.addEventListener('click', function () { setAll(false); });

    const applyBtn = el('button', { type: 'button', className: 'btn btn-primary', text: 'Apply checked' });
    applyBtn.addEventListener('click', function () { if (options.onApply) options.onApply(); });
    container.appendChild(el('div', { className: 'button-row rr-apply-row' }, [applyBtn]));

    return {
      checkAll: function () { setAll(true); },
      uncheckAll: function () { setAll(false); },
      setDisabled: function (b) {
        container.querySelectorAll('input, button').forEach(function (n) { n.disabled = b; });
      }
    };
  }

  // ============================================================
  // 12b. Unmask mode UI
  // ============================================================

  const LABEL_TYPE_PLURAL_LOWER = { first: 'first names', last: 'last names', id: 'IDs', email: 'emails', other: 'other words' };

  function freshUnmaskState() {
    // pendingKey: an encrypted key that passed checks 1 to 4 and is waiting for its passphrase.
    // book: a chosen .xlsx workbook ({ name, workbook, sheets, sheetIndex }), kept so another sheet can be picked.
    // input: { mode: 'csv' (a spreadsheet file, .csv or .xlsx) or 'text', format: 'csv' | 'xlsx' | '', name, rows, cells }
    return { key: null, pendingKey: null, book: null, input: null, scan: null, review: null, result: null };
  }

  function unmaskError(message) {
    setAlert($('unmask-error'), message);
    if (message) $('unmask-error').scrollIntoView({ block: 'nearest' });
  }

  function setUnmaskBusy(busy) {
    state.unmaskBusy = busy;
    // Unmasking needs neither secure randomness nor encryption (unless the key is protected).
    const off = busy;
    $('unmask-key-file').disabled = off;
    $('unmask-drop-files').disabled = off;
    $('unmask-file').disabled = off;
    $('unmask-sheet').disabled = off;
    $('unmask-text').disabled = off;
    $('unmask-use-text').disabled = off;
    $('unmask-passphrase').disabled = off;
    $('unmask-unlock').disabled = off;
    $('unmask-start-over').disabled = busy;
    $('unmask-download-file').disabled = busy;
    $('unmask-copy-text').disabled = busy;
    const u = state.unmask;
    if (u && u.review) u.review.setDisabled(busy);
  }

  /** Hides the restored result after anything changes, so an old result can't be used by mistake. */
  function invalidateUnmaskResult() {
    const u = state.unmask;
    if (!u) return;
    u.result = null;
    revokeDownload('restored');
    clear($('unmask-summary'));
    $('unmask-out-text-area').value = '';
    $('unmask-copy-status').textContent = '';
    $('unmask-download-file-name').textContent = '';
    show($('unmask-apply-progress'), false);
    show($('unmask-step-4'), false);
  }

  /** Clears the review and the result. */
  function invalidateUnmaskScan() {
    const u = state.unmask;
    if (!u) return;
    invalidateUnmaskResult();
    u.scan = null;
    u.review = null;
    clear($('unmask-review'));
    clear($('unmask-found'));
    setAlert($('unmask-match-warning'), '');
    show($('unmask-step-3'), false);
  }

  /** Forgets the chosen file or pasted text (and everything after it). */
  function clearUnmaskInput() {
    const u = state.unmask;
    invalidateUnmaskScan();
    if (u) {
      u.input = null;
      u.book = null;
    }
    renderUnmaskSheetPicker();
    clear($('unmask-input-info'));
    show($('unmask-input-info'), false);
    setAlert($('unmask-input-warning'), '');
    show($('unmask-scan-progress'), false);
  }

  /** Hides the passphrase box and forgets what was typed in it. */
  function hideUnmaskPassphrase() {
    $('unmask-passphrase').value = '';
    $('unmask-unlock-status').textContent = '';
    show($('unmask-pass-wrap'), false);
  }

  function startOverUnmask() {
    state.unmask = freshUnmaskState();
    revokeDownload('restored');
    $('unmask-key-file').value = '';
    $('unmask-drop-files').value = '';
    $('unmask-drop-status').textContent = '';
    $('unmask-file').value = '';
    $('unmask-text').value = '';
    setAlert($('unmask-error'), '');
    clear($('unmask-key-info'));
    show($('unmask-key-info'), false);
    hideUnmaskPassphrase();
    clearUnmaskInput();
  }

  function formatKeyDate(iso) {
    const d = new Date(iso);
    if (!iso || isNaN(d.getTime())) return 'on an unknown date';
    return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }

  function renderUnmaskKeyInfo() {
    const k = state.unmask.key;
    const box = $('unmask-key-info');
    clear(box);
    const counts = {};
    LABEL_TYPES.forEach(function (t) { counts[t] = 0; });
    k.entries.forEach(function (e) { counts[e.type]++; });
    const parts = LABEL_TYPES.filter(function (t) { return counts[t] > 0; }).map(function (t) {
      return counts[t] + ' ' + LABEL_TYPE_PLURAL_LOWER[t];
    });
    box.appendChild(el('p', null, [el('strong', { text: 'Key loaded: ' }), withoutFileCode(k.projectLabel) || '(no project label)']));
    const code = fileCodeOf(k.projectLabel);
    if (code) {
      box.appendChild(el('p', null, [el('strong', { text: 'Matching code: ' }), code +
        '. The masked file you gave the AI should have the same code in its name. The code won\'t match if you reused this key for several files: the newest key has the last file\'s code, but it still unmasks the earlier files.']));
    } else {
      box.appendChild(el('p', { text: 'This key has no matching code. It was made before codes were added, or its label was changed. It still works.' }));
    }
    box.appendChild(el('p', {
      text: k.protection === PROTECTION_PASSPHRASE
        ? 'This key is protected with a passphrase, and it was unlocked.'
        : 'This key is not encrypted. Anyone with the key file can read it.'
    }));
    let dates = 'Made ' + formatKeyDate(k.created) + '.';
    if (k.updated && k.updated !== k.created) dates += ' Last updated ' + formatKeyDate(k.updated) + '.';
    box.appendChild(el('p', { text: dates }));
    box.appendChild(el('p', { text: 'Contains ' + plural(k.entries.length, 'label', 'labels') + (parts.length ? ': ' + parts.join(', ') : '') + '.' }));
    box.appendChild(el('p', { className: 'hint', text: 'Check that this is the key for the file or text you are unmasking.' }));
    show(box, true);
  }

  function renderUnmaskInputInfo() {
    const u = state.unmask;
    const box = $('unmask-input-info');
    clear(box);
    if (!u.input) {
      show(box, false);
      return;
    }
    if (u.input.mode === 'csv') {
      let width = 0;
      u.input.rows.forEach(function (r) { if (r.length > width) width = r.length; });
      box.appendChild(el('p', null, [el('strong', { text: 'File: ' }), u.input.name]));
      if (u.input.format === 'xlsx' && u.book) {
        box.appendChild(el('p', null, [
          el('strong', { text: 'Sheet: ' }), sheetOptionText(u.book.sheets[u.book.sheetIndex]),
          u.book.sheets.length > 1
            ? ' (sheet ' + (u.book.sheetIndex + 1) + ' of ' + u.book.sheets.length + '). Only this sheet is restored. The other sheets are not included in the restored file.'
            : ''
        ]));
      }
      box.appendChild(el('p', {
        text: plural(u.input.rows.length, 'row', 'rows') + ' and ' + plural(width, 'column', 'columns') +
          ' found. Every cell, including the header row, is checked for labels.'
      }));
    } else {
      box.appendChild(el('p', null, [el('strong', { text: 'Pasted text: ' }), plural(u.input.rows[0][0].length, 'character', 'characters') + '.']));
    }
    if (!u.key) {
      box.appendChild(el('p', {
        className: 'hint',
        text: u.pendingKey ? 'Now type the passphrase for your key in step 1.' : 'Now choose your key in step 1.'
      }));
    }
    show(box, true);
  }

  async function handleUnmaskKeyChosen() {
    const input = $('unmask-key-file');
    const file = input.files && input.files[0];
    if (!file) return;
    input.value = '';
    await loadUnmaskKeyFile(file);
  }

  /**
   * Reads a chosen key file. Its protection mode is detected from the file:
   * an unencrypted key is checked and loaded with no passphrase; an encrypted key is
   * checked first (steps 1 to 4) and only then is the passphrase asked for.
   */
  async function loadUnmaskKeyFile(file) {
    if (!state.unmask) startOverUnmask();
    const u = state.unmask;
    unmaskError('');
    forgetUnmaskKey();
    const lower = (file.name || '').toLowerCase();
    if (/\.(csv|xlsx|xls|xlsm|xltm|xlam|xlsb|txt)$/.test(lower)) {
      unmaskError('This looks like a spreadsheet or text file, not a key. In step 1, choose the key file (its name ends in .pmkey.json). Choose the file the AI gave you in step 2.');
      renderUnmaskInputInfo();
      return;
    }
    let text;
    try {
      text = await file.text();
    } catch (e) {
      unmaskError('This key file couldn\'t be read. It may have been moved, or it may be damaged. Please try again.');
      renderUnmaskInputInfo();
      return;
    }
    if (state.unmask !== u) return;
    await loadUnmaskKeyText(text);
  }

  /** Forgets the loaded key (and any key waiting for its passphrase), and everything found with it. */
  function forgetUnmaskKey() {
    const u = state.unmask;
    invalidateUnmaskScan();
    u.key = null;
    u.pendingKey = null;
    hideUnmaskPassphrase();
    clear($('unmask-key-info'));
    show($('unmask-key-info'), false);
  }

  /** Checks a key's text (steps 1 to 4), then loads it or asks for its passphrase. */
  async function loadUnmaskKeyText(text) {
    const u = state.unmask;
    forgetUnmaskKey();
    let parsed;
    try {
      parsed = parseKeyFile(text);
      if (parsed.protection === PROTECTION_PASSPHRASE) requireEncryption();
    } catch (e) {
      unmaskError(e instanceof UserError ? e.message : 'This key file couldn\'t be read. It may be damaged.');
      renderUnmaskInputInfo();
      return;
    }
    if (parsed.protection === PROTECTION_PASSPHRASE) {
      u.pendingKey = parsed;
      show($('unmask-pass-wrap'), true);
      renderUnmaskInputInfo();
      $('unmask-passphrase').focus();
      return;
    }
    await finishUnmaskKeyLoad(parsed, null);
  }

  /** Runs the last checks (and, for an encrypted key, unlocks it). */
  async function finishUnmaskKeyLoad(parsed, passphrase) {
    const u = state.unmask;
    let key = null;
    setUnmaskBusy(true);
    if (parsed.protection === PROTECTION_PASSPHRASE) $('unmask-unlock-status').textContent = 'Working...';
    try {
      key = await unlockKey(parsed, passphrase);
    } catch (e) {
      key = null;
      unmaskError(e instanceof UserError ? e.message : 'This key file couldn\'t be read. It may be damaged.');
    } finally {
      $('unmask-unlock-status').textContent = '';
      setUnmaskBusy(false);
    }
    if (state.unmask !== u) return false; // "Start over" was pressed meanwhile
    if (!key) {
      if (parsed.protection === PROTECTION_PASSPHRASE && caps.encryption) {
        // Let the person try the passphrase again; the box is emptied.
        $('unmask-passphrase').value = '';
        $('unmask-passphrase').focus();
      } else {
        u.pendingKey = null;
        hideUnmaskPassphrase();
      }
      renderUnmaskInputInfo();
      return false;
    }
    u.key = key;
    u.pendingKey = null;
    hideUnmaskPassphrase();
    renderUnmaskKeyInfo();
    renderUnmaskInputInfo();
    if (u.input) await runUnmaskScan();
    return true;
  }

  async function unlockUnmaskKey() {
    const u = state.unmask;
    if (!u || !u.pendingKey || state.unmaskBusy) return false;
    unmaskError('');
    const passphrase = $('unmask-passphrase').value;
    if (passphrase === '') {
      unmaskError('Please type the passphrase for this key.');
      $('unmask-passphrase').focus();
      return false;
    }
    return finishUnmaskKeyLoad(u.pendingKey, passphrase);
  }

  async function handleUnmaskFileChosen() {
    const input = $('unmask-file');
    const file = input.files && input.files[0];
    if (!file) return;
    input.value = '';
    await loadUnmaskDataFile(file);
  }

  /** Reads a file to unmask (.csv or .xlsx). */
  async function loadUnmaskDataFile(file) {
    if (!state.unmask) startOverUnmask();
    const u = state.unmask;
    const name = file.name || '';
    unmaskError('');
    clearUnmaskInput();
    $('unmask-text').value = '';
    if (/\.json$/i.test(name)) {
      unmaskError('This looks like a key file. Choose it in step 1 ("Choose key file"). Here in step 2, choose the file the AI gave you.');
      return;
    }
    const kind = spreadsheetKind(name);
    if (kind.problem) {
      unmaskError(kind.problem);
      return;
    }
    let buffer;
    try {
      buffer = await file.arrayBuffer();
    } catch (e) {
      unmaskError('This file couldn\'t be read. It may have been moved, or it may be damaged. Please try again.');
      return;
    }
    if (kind.kind === 'xlsx') {
      await loadUnmaskXlsx(buffer, name);
      return;
    }
    setUnmaskBusy(true);
    try {
      const decoded = decodeCsvBytes(buffer);
      const rows = await parseCsvAsync(decoded.text, function (f) {
        setProgress('unmask-scan-progress', 'unmask-scan-progress-bar', 'unmask-scan-progress-text', f, 'Reading file...');
      });
      if (rows.length === 0 || rows.every(function (r) { return countNonEmpty(r) === 0; })) {
        throw new UserError('This file is empty.');
      }
      u.input = { mode: 'csv', format: 'csv', name: name, rows: rows, cells: null };
      const notes = [];
      if (decoded.garbled) notes.push(GARBLED_WARNING);
      const extra = rowsWithExtraCells(rows, 0, EXTRA_CELL_ROWS_SHOWN);
      if (extra.total) {
        notes.push('Some rows have more cells than the first row, so some values may be in the wrong column: ' + extraCellRowsText(extra) +
          '. This is normal if the first row is a title. If not, check those rows in the restored file.');
      }
      if (notes.length) setAlert($('unmask-input-warning'), notes.join(' '));
    } catch (e) {
      u.input = null;
      unmaskError(e instanceof UserError ? e.message : 'This file couldn\'t be read. It may be damaged or not a normal CSV file.');
    } finally {
      show($('unmask-scan-progress'), false);
      setUnmaskBusy(false);
    }
    if (u.input) {
      renderUnmaskInputInfo();
      if (u.key) await runUnmaskScan();
    }
  }

  /** Reads an .xlsx file to unmask, then the sheet to start with (the first visible one). */
  async function loadUnmaskXlsx(buffer, name) {
    const u = state.unmask;
    let ok = false;
    setUnmaskBusy(true);
    try {
      setProgress('unmask-scan-progress', 'unmask-scan-progress-bar', 'unmask-scan-progress-text', 0, 'Reading file...');
      await nextTick();
      const wb = readXlsxWorkbook(buffer);
      const sheets = workbookSheets(wb);
      u.book = { name: name, workbook: wb, sheets: sheets, sheetIndex: defaultSheetIndex(sheets) };
      ok = true;
    } catch (e) {
      u.book = null;
      unmaskError(e instanceof UserError ? e.message : MSG_XLSX_DAMAGED);
    } finally {
      show($('unmask-scan-progress'), false);
      setUnmaskBusy(false);
    }
    if (ok && state.unmask === u) await selectUnmaskSheet(u.book.sheetIndex);
  }

  /** Shows the sheet list in Unmask step 2 when the chosen workbook has more than one sheet. */
  function renderUnmaskSheetPicker() {
    const u = state.unmask;
    const sel = $('unmask-sheet');
    clear(sel);
    const many = !!(u && u.book && u.book.sheets.length > 1);
    show($('unmask-sheet-wrap'), many);
    if (!many) return;
    u.book.sheets.forEach(function (s, i) { sel.appendChild(el('option', { value: String(i), text: sheetOptionText(s) })); });
    sel.value = String(u.book.sheetIndex);
  }

  /**
   * Reads one sheet of the chosen workbook as the input to unmask. A formula cell with no saved
   * result or with an error stops here with the list of cells, because the restored file would
   * otherwise get a blank or a wrong value in its place.
   */
  async function selectUnmaskSheet(index) {
    const u = state.unmask;
    if (!u || !u.book || index < 0 || index >= u.book.sheets.length) return;
    unmaskError('');
    invalidateUnmaskScan();
    u.input = null;
    setAlert($('unmask-input-warning'), '');
    u.book.sheetIndex = index;
    renderUnmaskSheetPicker();
    renderUnmaskInputInfo();
    const book = u.book;
    let input = null;
    setUnmaskBusy(true);
    try {
      const grid = await sheetToGrid(book.workbook, index, function (f) {
        setProgress('unmask-scan-progress', 'unmask-scan-progress-bar', 'unmask-scan-progress-text', f, 'Reading sheet...');
      });
      const name = book.sheets[index].name;
      if (grid.rows.length === 0) {
        throw new UserError('The sheet "' + name + '" is empty.' + (book.sheets.length > 1 ? ' Choose another sheet in step 2.' : ''));
      }
      if (grid.problems.length) {
        const lines = grid.problems.slice(0, FORMULA_PROBLEMS_SHOWN).map(function (p) { return formulaProblemLine(p, ''); });
        throw new UserError('This sheet can\'t be restored, because ' + plural(grid.problems.length, 'formula cell has', 'formula cells have') +
          ' no saved result or shows an error: ' + lines.join(' ') + (grid.problems.length > FORMULA_PROBLEMS_SHOWN ? ' ...and ' + (grid.problems.length - FORMULA_PROBLEMS_SHOWN) + ' more.' : '') +
          ' Open the file in Excel or Google Sheets, make sure every formula shows a value, save it as .xlsx, and choose it again.');
      }
      input = { mode: 'csv', format: 'xlsx', name: book.name, rows: grid.rows, cells: grid.cells };
    } catch (e) {
      input = null;
      if (state.unmask === u) unmaskError(e instanceof UserError ? e.message : MSG_XLSX_DAMAGED);
    } finally {
      show($('unmask-scan-progress'), false);
      setUnmaskBusy(false);
    }
    if (state.unmask !== u || u.book !== book) return;
    u.input = input;
    renderUnmaskInputInfo();
    if (u.input && u.key) await runUnmaskScan();
  }

  async function handleUnmaskUseText() {
    if (!state.unmask) startOverUnmask();
    const u = state.unmask;
    const text = $('unmask-text').value;
    unmaskError('');
    if (text.trim() === '') {
      unmaskError('Please paste some text into the box first.');
      return;
    }
    clearUnmaskInput();
    $('unmask-file').value = '';
    u.input = { mode: 'text', format: '', name: 'Pasted text', rows: [[text]], cells: null };
    renderUnmaskInputInfo();
    if (u.key) await runUnmaskScan();
  }

  /** Editing the pasted text after using it makes the old review out of date. */
  function handleUnmaskTextEdited() {
    const u = state.unmask;
    if (u && u.input && u.input.mode === 'text') clearUnmaskInput();
  }

  async function runUnmaskScan() {
    const u = state.unmask;
    if (!u || !u.key || !u.input) return;
    invalidateUnmaskScan();
    setUnmaskBusy(true);
    let ok = false;
    try {
      const scan = await scanForUnmask(u.input.rows, u.key.index, function (f) {
        setProgress('unmask-scan-progress', 'unmask-scan-progress-bar', 'unmask-scan-progress-text', f, 'Looking for labels...');
      });
      scan.mode = u.input.mode;
      scan.format = u.input.format;
      scan.inputCells = u.input.cells; // .xlsx: each input cell's value, type, and number format
      u.scan = scan;
      renderUnmaskReview();
      show($('unmask-step-3'), true);
      ok = true;
    } catch (e) {
      u.scan = null;
      unmaskError('Something went wrong while looking for labels, so nothing was changed. Please try again or use "Start over".');
    } finally {
      show($('unmask-scan-progress'), false);
      setUnmaskBusy(false);
    }
    if (ok) $('unmask-step-3').querySelector('.step-title').focus();
  }

  function renderNotInKey(body, groups, scan) {
    if (groups.length === 0) {
      body.appendChild(el('p', { text: 'None found.' }));
      return;
    }
    body.appendChild(el('p', { className: 'hint', text: 'These are written like labels, but your key has no such label. They stay exactly as they are.' }));
    const ul = el('ul', { className: 'rr-plain-list' });
    body.appendChild(ul);
    appendPaged(ul, groups, function (g) {
      const sub = el('ul');
      g.items.slice(0, 3).forEach(function (o) {
        const d = describeUnmaskItem(scan, o);
        sub.appendChild(el('li', null, [
          el('span', { className: 'rr-where', text: d.where + ': ' }),
          el('span', { className: 'rr-context' }, [d.before, el('mark', { text: d.match }), d.after])
        ]));
      });
      if (g.items.length > 3) sub.appendChild(el('li', { className: 'hint', text: '...and ' + (g.items.length - 3) + ' more' }));
      return el('li', null, [el('strong', { text: g.heading }), ' (' + plural(g.items.length, 'time', 'times') + ')', sub]);
    });
  }

  function renderUnmaskReview() {
    const u = state.unmask;
    const scan = u.scan;
    const what = scan.mode === 'text' ? 'text' : 'file';
    setAlert($('unmask-match-warning'), keyMayNotMatch(scan)
      ? 'This key may not match this ' + what + '. None of the key\'s labels were found. Check that you chose the right key.'
      : '');

    const found = $('unmask-found');
    clear(found);
    found.appendChild(el('ul', null, [
      el('li', { text: 'Labels from your key found: ' + scan.entriesFound.size + ' of ' + scan.keySize + '.' }),
      el('li', { text: 'Exact labels: ' + scan.counts.exact + '. Needs a look: ' + scan.counts.variant + '. Not in your key: ' + scan.counts.unknown + '.' })
    ]));

    const groups = buildUnmaskGroups(scan);
    u.review = createReplacementReview({
      container: $('unmask-review'),
      idPrefix: 'unmask-rr',
      sections: [
        {
          title: 'Needs a look',
          open: true,
          groups: groups.look,
          intro: 'These look like labels the AI changed slightly, such as "First 1" instead of "First-1". Ones written with capital letters are checked. Lowercase ones are not, because they may be ordinary words. Check only the ones that really are placeholders.'
        },
        {
          title: 'Not in your key — left unchanged (the AI may have invented these)',
          open: true,
          count: scan.counts.unknown,
          renderBody: function (body) { renderNotInKey(body, groups.notInKey, scan); }
        },
        {
          title: 'Confident',
          open: false,
          groups: groups.confident,
          intro: 'Exact labels from your key. They are checked and will be replaced.'
        }
      ],
      describe: function (o) { return describeUnmaskItem(scan, o); },
      onChange: invalidateUnmaskResult,
      onApply: applyUnmaskChecked
    });
  }

  async function applyUnmaskChecked() {
    const u = state.unmask;
    if (!u || !u.scan || state.unmaskBusy) return;
    unmaskError('');
    invalidateUnmaskResult();
    setUnmaskBusy(true);
    let ok = false;
    try {
      // Formula protection with an apostrophe is for .csv files. In an .xlsx file every restored
      // value is written as a plain text cell, which can never run as a formula.
      u.result = await applyUnmask(u.scan, { neutralize: u.scan.mode === 'csv' && u.scan.format !== 'xlsx' }, function (f) {
        setProgress('unmask-apply-progress', 'unmask-apply-progress-bar', 'unmask-apply-progress-text', f, 'Restoring...');
      });
      renderUnmaskResult();
      show($('unmask-step-4'), true);
      ok = true;
    } catch (e) {
      u.result = null;
      unmaskError('Something went wrong while restoring, so nothing was produced. Please try again or use "Start over".');
    } finally {
      show($('unmask-apply-progress'), false);
      setUnmaskBusy(false);
    }
    if (ok) $('unmask-step-4').querySelector('.step-title').focus();
  }

  function renderUnmaskResult() {
    const u = state.unmask;
    const s = u.result.stats;
    const isFile = u.scan.mode === 'csv';
    const sum = $('unmask-summary');
    clear(sum);

    const tbl = el('table', { className: 'summary-table' });
    tbl.appendChild(el('thead', null, [el('tr', null, [el('th', { scope: 'col', text: 'Kind of value' }), el('th', { scope: 'col', text: 'Replacements made' })])]));
    const tb = el('tbody');
    LABEL_TYPES.forEach(function (type) {
      tb.appendChild(el('tr', null, [el('td', { text: LABEL_TYPE_NAMES[type] }), el('td', { text: String(s.replacedPerType[type]) })]));
    });
    tb.appendChild(el('tr', null, [el('td', null, [el('strong', { text: 'Total' })]), el('td', null, [el('strong', { text: String(s.replaced) })])]));
    tbl.appendChild(tb);
    sum.appendChild(el('div', { className: 'table-wrap' }, [tbl]));

    const facts = el('ul');
    facts.appendChild(el('li', { text: '"Needs a look" items: ' + s.variantsFound + ' found, ' + s.variantsApplied + ' replaced.' }));
    facts.appendChild(el('li', { text: 'Labels not in your key (left unchanged): ' + s.notInKey + (s.notInKey ? ' (' + plural(s.notInKeyLabels, 'different label', 'different labels') + ')' : '') + '.' }));
    const isXlsx = isFile && u.scan.format === 'xlsx';
    if (isXlsx) {
      facts.appendChild(el('li', { text: 'Cells protected from running as formulas: ' + s.neutralized + '. In an Excel file, every restored value is written as a plain text cell, never as a formula, so no cell needs an apostrophe.' }));
    } else if (isFile) {
      facts.appendChild(el('li', { text: 'Cells protected from running as formulas: ' + s.neutralized + '.' }));
    }
    facts.appendChild(el('li', { text: 'Labels from your key that were not found: ' + s.keyLabelsNotFound + ' of ' + s.keySize + '. (For information only. This is normal when the AI returned only part of the data.)' }));
    sum.appendChild(facts);
    if (isFile && s.neutralized > 0) {
      sum.appendChild(el('p', { className: 'hint', text: 'Protected cells started with =, +, -, @, a tab, or a line break, so a spreadsheet program could have run them as formulas. An apostrophe (\') was added at the start of each one so it shows as plain text.' }));
    }

    show($('unmask-out-file'), isFile);
    show($('unmask-out-text'), !isFile);
    if (isFile) {
      $('unmask-download-file-name').textContent = 'File name: ' + restoredFileName(u.key.projectLabel, isXlsx ? 'xlsx' : 'csv');
    } else {
      $('unmask-out-text-area').value = u.result.rows[0][0];
    }
  }

  function downloadRestoredFile() {
    const u = state.unmask;
    if (!u || !u.result || !u.scan || u.scan.mode !== 'csv') return false;
    const isXlsx = u.scan.format === 'xlsx';
    let blob;
    try {
      blob = isXlsx ? makeRestoredXlsxBlob(u.scan, u.result) : makeCsvBlob(u.result.rows);
    } catch (e) {
      unmaskError(e instanceof UserError ? e.message : 'Something went wrong while making the restored file, so nothing was downloaded. Please try again.');
      return false;
    }
    triggerDownload('restored', blob, restoredFileName(u.key.projectLabel, isXlsx ? 'xlsx' : 'csv'));
    return true;
  }

  /** "Download restored file": shows "Writing file..." first, like the masked file. */
  async function downloadRestoredFileWithStatus() {
    const u = state.unmask;
    if (!u || !u.result || state.unmaskBusy) return false;
    const status = $('unmask-write-status');
    status.textContent = 'Writing file...';
    setUnmaskBusy(true);
    let ok = false;
    try {
      await untilPainted();
      if (state.unmask === u) ok = downloadRestoredFile();
    } finally {
      status.textContent = '';
      setUnmaskBusy(false);
    }
    return ok;
  }

  /**
   * The restored .xlsx (spec Mode 2, step 2): a new workbook with one sheet "Data", built the same
   * way as a masked file. Cells with restored values are plain text cells; every other cell keeps
   * its value, type, and number format.
   */
  function makeRestoredXlsxBlob(scan, result) {
    return makeXlsxBlob(result.rows, function (r, c, text) {
      const inText = scan.rows[r][c];
      if (text !== (inText == null ? '' : String(inText))) return null;
      return (scan.inputCells && scan.inputCells[r] && scan.inputCells[r][c]) || null;
    });
  }

  async function copyRestoredText() {
    const area = $('unmask-out-text-area');
    const status = $('unmask-copy-status');
    try {
      await navigator.clipboard.writeText(area.value);
      status.textContent = 'Copied.';
    } catch (e) {
      area.focus();
      area.select();
      status.textContent = 'The browser blocked copying. The text is selected: press Ctrl+C to copy it.';
    }
  }

  // ---------- Dropping the key and the file (together or one at a time) ----------

  /** True if a file's first bytes look like the start of a JSON object (a key file is one). */
  async function startsLikeJson(file) {
    try {
      const head = await file.slice(0, KEY_SNIFF_BYTES).text();
      return /^\uFEFF?\s*\{/.test(head);
    } catch (e) {
      return false;
    }
  }

  /**
   * Works out what a dropped file is (spec Mode 2, step 1), by looking inside it rather than
   * trusting its name: a key file is JSON with this tool's format name. Anything named .json
   * is treated as a key, so a damaged key gets the key's own error messages.
   * Returns { what: 'key', text } | { what: 'data' } | { what: 'problem', message }.
   */
  async function classifyUnmaskFile(file) {
    const name = file.name || '';
    if (await startsLikeJson(file)) {
      let text = null;
      try {
        text = await file.text();
      } catch (e) {
        text = null;
      }
      let obj = null;
      try {
        obj = text === null ? null : JSON.parse(text);
      } catch (e) {
        obj = null;
      }
      if ((obj && typeof obj === 'object' && obj.format === KEY_FORMAT_NAME) || /\.json$/i.test(name)) {
        return text === null
          ? { what: 'problem', message: '"' + name + '" couldn\'t be read. It may have been moved, or it may be damaged. Please try again.' }
          : { what: 'key', text: text };
      }
    } else if (/\.json$/i.test(name)) {
      return { what: 'key', text: null, file: file };
    }
    const kind = spreadsheetKind(name);
    if (kind.kind) return { what: 'data' };
    return { what: 'problem', message: '"' + name + '": ' + kind.problem };
  }

  /**
   * Handles files dropped on the Unmask tab (or chosen together): the key, the file to unmask,
   * or both. The key is loaded first, so an encrypted key asks for its passphrase while the file
   * waits; labels are looked for as soon as both are ready.
   */
  async function handleUnmaskFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length || state.unmaskBusy) return;
    if (!state.unmask) startOverUnmask();
    const u = state.unmask;
    unmaskError('');
    $('unmask-drop-status').textContent = '';
    if (files.length > 2) {
      unmaskError('Drop at most two files at once: the key and one file to unmask.');
      return;
    }
    const keys = [];
    const data = [];
    for (let i = 0; i < files.length; i++) {
      const c = await classifyUnmaskFile(files[i]);
      if (state.unmask !== u) return;
      if (c.what === 'problem') {
        unmaskError(c.message);
        return;
      }
      if (c.what === 'key') keys.push({ file: files[i], text: c.text });
      else data.push(files[i]);
    }
    if (keys.length > 1) {
      unmaskError('Both files look like key files. Drop one key and one file to unmask (.xlsx or .csv).');
      return;
    }
    if (data.length > 1) {
      unmaskError('Both files look like files to unmask. Drop one file to unmask at a time, with its key if it isn\'t loaded yet.');
      return;
    }
    const found = [];
    if (keys.length) found.push('Key: ' + (keys[0].file.name || 'key file'));
    if (data.length) found.push('File to unmask: ' + (data[0].name || 'file'));
    $('unmask-drop-status').textContent = found.join('. ') + '.';
    if (keys.length) {
      if (keys[0].text === null) await loadUnmaskKeyFile(keys[0].file);
      else await loadUnmaskKeyText(keys[0].text);
      if (state.unmask !== u) return;
    }
    if (data.length) await loadUnmaskDataFile(data[0]);
  }

  function dragHasFiles(e) {
    const types = e.dataTransfer && e.dataTransfer.types;
    return !!types && Array.prototype.indexOf.call(types, 'Files') !== -1;
  }

  function setupUnmaskDrop() {
    const panel = $('panel-unmask');
    const zone = $('unmask-drop');
    // Outside the Unmask tab, a dropped file must not open in the browser window.
    window.addEventListener('dragover', function (e) {
      if (!dragHasFiles(e)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'none';
    });
    window.addEventListener('drop', function (e) {
      if (dragHasFiles(e)) e.preventDefault();
    });
    panel.addEventListener('dragover', function (e) {
      if (!dragHasFiles(e)) return;
      e.preventDefault();
      e.stopPropagation();
      e.dataTransfer.dropEffect = state.unmaskBusy ? 'none' : 'copy';
      zone.classList.add('is-dragging');
    });
    panel.addEventListener('dragleave', function (e) {
      if (!panel.contains(e.relatedTarget)) zone.classList.remove('is-dragging');
    });
    panel.addEventListener('drop', function (e) {
      if (!dragHasFiles(e)) return;
      e.preventDefault();
      e.stopPropagation();
      zone.classList.remove('is-dragging');
      state.unmaskDrop = handleUnmaskFiles(e.dataTransfer.files);
    });
    $('unmask-drop-files').addEventListener('change', function () {
      const input = $('unmask-drop-files');
      const files = Array.from(input.files || []);
      input.value = '';
      state.unmaskDrop = handleUnmaskFiles(files);
    });
  }

  function setupUnmaskMode() {
    setupUnmaskDrop();
    $('unmask-key-file').addEventListener('change', handleUnmaskKeyChosen);
    $('unmask-unlock').addEventListener('click', function () { unlockUnmaskKey(); });
    $('unmask-passphrase').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        unlockUnmaskKey();
      }
    });
    $('unmask-file').addEventListener('change', handleUnmaskFileChosen);
    $('unmask-sheet').addEventListener('change', function () {
      selectUnmaskSheet(parseInt($('unmask-sheet').value, 10));
    });
    $('unmask-use-text').addEventListener('click', handleUnmaskUseText);
    $('unmask-text').addEventListener('input', handleUnmaskTextEdited);
    $('unmask-start-over').addEventListener('click', function () {
      startOverUnmask();
      $('unmask-step-1').querySelector('.step-title').focus();
    });
    $('unmask-download-file').addEventListener('click', function () { downloadRestoredFileWithStatus(); });
    $('unmask-copy-text').addEventListener('click', copyRestoredText);
  }

  // ============================================================
  // 12c. View key mode UI (spec "Mode 3: VIEW KEY")
  // ============================================================
  // The key is only shown here: nothing on this tab downloads, exports, or copies it. When the
  // person leaves the tab, the table and every loaded mapping are forgotten (startOverView).

  function freshViewState() {
    // pendingKey: an encrypted key that passed checks 1 to 4 and is waiting for its passphrase.
    return { key: null, pendingKey: null };
  }

  function viewError(message) {
    setAlert($('view-error'), message);
    if (message) $('view-error').scrollIntoView({ block: 'nearest' });
  }

  function setViewBusy(busy) {
    state.viewBusy = busy;
    $('view-key-file').disabled = busy;
    $('view-passphrase').disabled = busy;
    $('view-unlock').disabled = busy;
    $('view-start-over').disabled = busy;
    $('view-search').disabled = busy;
  }

  function hideViewPassphrase() {
    $('view-passphrase').value = '';
    $('view-unlock-status').textContent = '';
    show($('view-pass-wrap'), false);
  }

  /** Forgets the key and empties the tab. Used by "Start over" and whenever the person leaves the tab. */
  function startOverView() {
    state.view = freshViewState();
    $('view-key-file').value = '';
    setAlert($('view-error'), '');
    hideViewPassphrase();
    clear($('view-key-info'));
    show($('view-key-info'), false);
    $('view-search').value = '';
    $('view-count').textContent = '';
    clear($('view-rows'));
    show($('view-step-2'), false);
  }

  async function handleViewKeyChosen() {
    const input = $('view-key-file');
    const file = input.files && input.files[0];
    if (!file) return;
    input.value = '';
    await loadViewKeyFile(file);
  }

  /**
   * Reads a key to look at. Its protection mode is detected from the file: an unencrypted key is
   * checked and shown with no passphrase; an encrypted key is checked first (steps 1 to 4) and
   * only then is the passphrase asked for.
   */
  async function loadViewKeyFile(file) {
    if (state.viewBusy) return false;
    startOverView();
    const v = state.view;
    const lower = (file.name || '').toLowerCase();
    if (/\.(csv|xlsx|xls|xlsm|xltm|xlam|xlsb|txt)$/.test(lower)) {
      viewError('This looks like a spreadsheet or text file, not a key. Choose the key file (its name ends in .pmkey.json).');
      return false;
    }
    let text;
    try {
      text = await file.text();
    } catch (e) {
      viewError('This key file couldn\'t be read. It may have been moved, or it may be damaged. Please try again.');
      return false;
    }
    if (state.view !== v) return false; // the person left the tab meanwhile
    let parsed;
    try {
      parsed = parseKeyFile(text);
      if (parsed.protection === PROTECTION_PASSPHRASE) requireEncryption();
    } catch (e) {
      viewError(e instanceof UserError ? e.message : 'This key file couldn\'t be read. It may be damaged.');
      return false;
    }
    if (parsed.protection === PROTECTION_PASSPHRASE) {
      v.pendingKey = parsed;
      show($('view-pass-wrap'), true);
      $('view-passphrase').focus();
      return true;
    }
    return finishViewKeyLoad(parsed, null);
  }

  async function unlockViewKey() {
    const v = state.view;
    if (!v || !v.pendingKey || state.viewBusy) return false;
    viewError('');
    const passphrase = $('view-passphrase').value;
    if (passphrase === '') {
      viewError('Please type the passphrase for this key.');
      $('view-passphrase').focus();
      return false;
    }
    return finishViewKeyLoad(v.pendingKey, passphrase);
  }

  async function finishViewKeyLoad(parsed, passphrase) {
    const v = state.view;
    let key = null;
    setViewBusy(true);
    if (parsed.protection === PROTECTION_PASSPHRASE) $('view-unlock-status').textContent = 'Working...';
    try {
      key = await unlockKey(parsed, passphrase);
    } catch (e) {
      key = null;
      if (state.view === v) viewError(e instanceof UserError ? e.message : 'This key file couldn\'t be read. It may be damaged.');
    } finally {
      $('view-unlock-status').textContent = '';
      setViewBusy(false);
    }
    if (state.view !== v) return false; // the person left the tab or pressed "Start over" meanwhile
    if (!key) {
      if (parsed.protection === PROTECTION_PASSPHRASE && caps.encryption) {
        $('view-passphrase').value = '';
        $('view-passphrase').focus();
      } else {
        v.pendingKey = null;
        hideViewPassphrase();
      }
      return false;
    }
    v.key = key;
    v.pendingKey = null;
    hideViewPassphrase();
    renderViewKeyInfo();
    renderViewTable();
    show($('view-step-2'), true);
    $('view-step-2').querySelector('.step-title').focus();
    return true;
  }

  function renderViewKeyInfo() {
    const k = state.view.key;
    const box = $('view-key-info');
    clear(box);
    const counts = {};
    LABEL_TYPES.forEach(function (t) { counts[t] = 0; });
    k.entries.forEach(function (e) { counts[e.type]++; });
    const parts = LABEL_TYPES.filter(function (t) { return counts[t] > 0; }).map(function (t) {
      return counts[t] + ' ' + LABEL_TYPE_PLURAL_LOWER[t];
    });
    box.appendChild(el('p', null, [el('strong', { text: 'Key: ' }), k.projectLabel || '(no project label)']));
    box.appendChild(el('p', {
      text: k.protection === PROTECTION_PASSPHRASE
        ? 'This key is protected with a passphrase, and it was unlocked.'
        : 'This key is not encrypted. Anyone with the key file can read it.'
    }));
    let dates = 'Made ' + formatKeyDate(k.created) + '.';
    if (k.updated && k.updated !== k.created) dates += ' Last updated ' + formatKeyDate(k.updated) + '.';
    box.appendChild(el('p', { text: dates }));
    box.appendChild(el('p', { text: 'Contains ' + plural(k.entries.length, 'label', 'labels') + (parts.length ? ': ' + parts.join(', ') : '') + '.' }));
    show(box, true);
  }

  /** The other spellings of an entry (its variants other than the original). */
  function otherSpellings(e) {
    return (e.variants || []).filter(function (v) { return v !== e.original; });
  }

  /**
   * The key's entries that match the search text: a type name, a label, an original, or another
   * spelling that contains it, ignoring capitalization (and accents, so "jose" finds "José").
   */
  function viewMatches(entries, query) {
    const q = matchKey(query).trim();
    if (q === '') return entries.slice();
    const qf = foldKey(q);
    return entries.filter(function (e) {
      const fields = [LABEL_TYPE_SINGULAR[e.type], e.label, e.original].concat(otherSpellings(e));
      for (let i = 0; i < fields.length; i++) {
        const f = matchKey(fields[i]);
        if (f.indexOf(q) !== -1 || foldKey(f).indexOf(qf) !== -1) return true;
      }
      return false;
    });
  }

  function viewRow(e) {
    const others = otherSpellings(e);
    return el('tr', null, [
      el('td', { text: LABEL_TYPE_SINGULAR[e.type] }),
      el('td', { className: 'view-label', text: e.label }),
      el('td', { text: e.original }),
      others.length
        ? el('td', { text: others.map(function (v) { return '"' + v + '"'; }).join(', ') })
        : el('td', { className: 'view-none', text: 'None' })
    ]);
  }

  /** Draws the table for the current search, a page at a time ("Show more" draws the next rows). */
  function renderViewTable() {
    const v = state.view;
    const body = $('view-rows');
    clear(body);
    if (!v || !v.key) {
      $('view-count').textContent = '';
      return;
    }
    const all = v.key.entries;
    const rows = viewMatches(all, $('view-search').value);
    $('view-count').textContent = rows.length === all.length
      ? 'Showing all ' + plural(all.length, 'label', 'labels') + '.'
      : 'Showing ' + rows.length + ' of ' + plural(all.length, 'label', 'labels') + '.';
    if (!rows.length) {
      body.appendChild(el('tr', null, [el('td', { colspan: '4', className: 'view-none', text: 'No labels match your search.' })]));
      return;
    }
    let shown = 0;
    function more(moveFocus) {
      const stop = Math.min(rows.length, shown + VIEW_PAGE_SIZE);
      let firstNew = null;
      for (let i = shown; i < stop; i++) {
        const tr = viewRow(rows[i]);
        if (!firstNew) firstNew = tr;
        body.appendChild(tr);
      }
      shown = stop;
      if (shown < rows.length) {
        const rest = rows.length - shown;
        const btn = el('button', { type: 'button', className: 'btn btn-secondary', text: 'Show ' + Math.min(rest, VIEW_PAGE_SIZE) + ' more (' + rest + ' not shown yet)' });
        const tr = el('tr', null, [el('td', { colspan: '4' }, [btn])]);
        btn.addEventListener('click', function () {
          tr.remove();
          more(true);
        });
        body.appendChild(tr);
      }
      if (moveFocus && firstNew) {
        firstNew.tabIndex = -1;
        firstNew.focus();
      }
    }
    more(false);
  }

  function setupViewMode() {
    $('view-key-file').addEventListener('change', handleViewKeyChosen);
    $('view-unlock').addEventListener('click', function () { unlockViewKey(); });
    $('view-passphrase').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        unlockViewKey();
      }
    });
    $('view-search').addEventListener('input', renderViewTable);
    $('view-start-over').addEventListener('click', function () {
      startOverView();
      $('view-step-1').querySelector('.step-title').focus();
    });
  }

  // ============================================================
  // 13. Self-test harness
  // ============================================================

  function assert(cond, message) {
    if (!cond) throw new Error(message || 'Assertion failed');
  }

  function same(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
  }

  function testTable(headers, rows) {
    let width = headers.length;
    rows.forEach(function (r) { if (r.length > width) width = r.length; });
    return { headers: headers, rows: rows, width: width, droppedAbove: 0, droppedRows: [] };
  }

  function entriesByLabel(entries) {
    const map = new Map();
    entries.forEach(function (e) { map.set(e.label, e); });
    return map;
  }

  async function maskForTest(headers, rows, types, options) {
    return maskStructured(testTable(headers, rows), types, options || { emailDomain: DEFAULT_EMAIL_DOMAIN });
  }

  /** The sample .xlsx read the same way as a chosen file: { wb, grid } (grid from sheetToGrid). */
  async function readSampleGrid() {
    const wb = readXlsxWorkbook(buildSampleXlsxBytes());
    return { wb: wb, grid: await sheetToGrid(wb, 0) };
  }

  async function sampleMasked() {
    const sample = await readSampleGrid();
    const allRows = sample.grid.rows;
    const h = detectHeaderRow(allRows);
    const table = buildTable(allRows, h, sample.grid.cells);
    const types = table.headers.map(suggestColumnType);
    const result = await maskStructured(table, types, { emailDomain: DEFAULT_EMAIL_DOMAIN });
    return { allRows: allRows, headerIndex: h, table: table, types: types, result: result };
  }

  const ACCENT_SYLLABLES = ['jo', 'sé', 'zo', 'ë', 'an', 'na', 'li', 'ra', 'mi', 'ño', 'ka', 'ï', 'de', 'la', 'chu', 'wen', 'ő', 'ay', 'ša', 'tō', 'el', 'is', 'mar', 'qu'];

  function randomTestName() {
    function word() {
      let w = '';
      const parts = 1 + randomInt(3);
      for (let i = 0; i < parts; i++) w += ACCENT_SYLLABLES[randomInt(ACCENT_SYLLABLES.length)];
      return w;
    }
    let name = word();
    const shape = randomInt(6);
    if (shape === 0) name = 'o\'' + name;
    else if (shape === 1) name = name + '-' + word();
    else if (shape === 2) name = word() + '’' + name;
    const caseStyle = randomInt(4);
    if (caseStyle === 0) name = name.toUpperCase();
    else if (caseStyle === 1) name = name.charAt(0).toUpperCase() + name.slice(1);
    else if (caseStyle === 2) {
      name = Array.from(name).map(function (ch) { return randomInt(2) ? ch.toUpperCase() : ch; }).join('');
    }
    if (randomInt(5) === 0) name += ' ';
    if (randomInt(7) === 0) name = ' ' + name;
    return name;
  }

  function randomTestId() {
    let s = '0'.repeat(randomInt(4));
    const len = 3 + randomInt(6);
    for (let i = 0; i < len; i++) s += String(randomInt(10));
    return s;
  }

  // ---------- Unmask test helpers ----------

  // ---------- Key test helpers (build step 3) ----------

  /** Thrown by a check that can't run here; the runner shows it as SKIPPED with the reason. */
  function SkipTest(reason) {
    this.name = 'SkipTest';
    this.message = reason;
  }
  SkipTest.prototype = Object.create(Error.prototype);
  SkipTest.prototype.constructor = SkipTest;

  // Made-up passphrase used only by the self-test.
  const TEST_PASSPHRASE = 'maple river candle orbit';

  function unencryptedKeyText(entries, label) {
    return buildKeyFileText({ projectLabel: label || 'selftest-key', entries: entries, protection: PROTECTION_NONE });
  }

  function encryptedKeyText(entries, passphrase, label) {
    return buildKeyFileText({ projectLabel: label || 'selftest-key', entries: entries, protection: PROTECTION_PASSPHRASE, passphrase: passphrase });
  }

  /** A copy of a key file's text with one change made to its JSON. */
  function editKey(text, change) {
    const o = JSON.parse(text);
    change(o);
    return JSON.stringify(o, null, 2);
  }

  /** Base64 of the same bytes with one bit flipped at `index` (still valid base64, same length). */
  function flipBase64Byte(b64, index) {
    const bytes = bytesFromStrictBase64(b64);
    bytes[index] ^= 1;
    return base64FromBytes(bytes);
  }

  function zeroBase64(n) {
    return base64FromBytes(new Uint8Array(n));
  }

  /** Expects fn() (sync or async) to fail with a UserError whose message matches `expected`. */
  async function expectUserError(fn, expected, what) {
    let caught = null;
    try {
      await fn();
    } catch (e) {
      caught = e;
    }
    assert(caught instanceof UserError, what + ': expected a clear error message, got ' + (caught ? 'an internal error (' + caught.message + ')' : 'no error'));
    if (typeof expected === 'string') {
      assert(caught.message === expected, what + ': message was "' + caught.message + '"');
    } else if (expected) {
      assert(expected.test(caught.message), what + ': message was "' + caught.message + '"');
    }
    return caught;
  }

  /** A loaded key, made the same way as a downloaded unencrypted key file. */
  async function keyFromEntries(entries) {
    return loadKeyText(await unencryptedKeyText(entries));
  }

  /**
   * Masks the sample data through the page itself (Load sample data, confirm, Mask the file).
   * Since build step 4, downloads stay off until the leak check has no blockers and
   * "I have reviewed the warnings above" is ticked, so unless keepBlockers is set this also
   * removes the column with the sample's planted leak ("Parent Contact") and ticks the box.
   */
  async function uiMaskSample(keepBlockers) {
    startOverMask();
    await handleLoadSample();
    $('mask-confirm-types').checked = true;
    updateRunButton();
    await runMask();
    assert(state.mask && state.mask.result, 'Masking the sample data on the page did not finish: ' + $('mask-error').textContent);
    if (keepBlockers) return;
    const parentCol = state.mask.table.headers.indexOf('Parent Contact');
    await fixRemoveColumn(parentCol);
    assert(state.mask.result && state.mask.result.leak.blockers.length === 0, 'The sample still has blockers after removing "Parent Contact"');
    $('mask-reviewed').checked = true;
    $('mask-reviewed').dispatchEvent(new Event('change'));
    assert(canDownload(), 'Downloads are still off: ' + downloadBlockedReason());
  }

  function lastDownload() {
    const list = state.selfTestDownloads || [];
    return list[list.length - 1] || null;
  }

  function setMaskPassphrase(p, confirm) {
    $('mask-passphrase').value = p;
    $('mask-passphrase').dispatchEvent(new Event('input'));
    $('mask-passphrase-confirm').value = confirm === undefined ? p : confirm;
    $('mask-passphrase-confirm').dispatchEvent(new Event('input'));
  }

  /** A made-up encrypted key whose encryption settings are valid but which was never encrypted. */
  function fakeEncryptedKeyObject() {
    return {
      format: KEY_FORMAT_NAME,
      version: KEY_FORMAT_VERSION,
      protection: PROTECTION_PASSPHRASE,
      projectLabel: 'fake-key',
      created: '2026-10-27T12:00:00.000Z',
      updated: '2026-10-27T12:00:00.000Z',
      iterations: KDF_ITERATIONS,
      salt: zeroBase64(SALT_BYTES),
      iv: zeroBase64(IV_BYTES),
      ciphertext: zeroBase64(48)
    };
  }

  function keyFile(text, name) {
    return new File([text], name || 'selftest.pmkey.json', { type: 'application/json' });
  }

  function testEntry(type, label, original) {
    return { type: type, label: label, original: original, variants: [original] };
  }

  /** Unmasks pasted text using each item's starting checkbox state. */
  async function unmaskTextForTest(text, key) {
    const scan = await scanForUnmask([[text]], key.index);
    scan.mode = 'text';
    const res = await applyUnmask(scan, { neutralize: false });
    return { scan: scan, text: res.rows[0][0], stats: res.stats };
  }

  async function csvRoundTrip(rows) {
    return parseCsvAsync(decodeCsvBytes(await makeCsvBlob(rows).arrayBuffer()).text);
  }

  // ---------- Excel test helpers (build step 5) ----------

  /**
   * Makes a made-up .xlsx file. sheets: [{ name, rows, hidden }], where each row is an array of
   * cells: a string is a text cell, a number a number cell, an object is used as the cell, and
   * null leaves the cell empty. extra: { props, names, date1904 } for workbook-level settings.
   */
  function testXlsxBytes(sheets, extra) {
    const X = xlsxLib();
    const wb = X.utils.book_new();
    sheets.forEach(function (sh) {
      const data = [];
      let lastCol = 0;
      sh.rows.forEach(function (row) {
        const out = [];
        row.forEach(function (v, c) {
          if (v == null) return;
          out[c] = typeof v === 'string' ? { t: 's', v: v } : (typeof v === 'number' ? { t: 'n', v: v } : Object.assign({}, v));
          if (c > lastCol) lastCol = c;
        });
        data.push(out);
      });
      const ws = { '!data': data, '!ref': X.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: Math.max(0, data.length - 1), c: lastCol } }) };
      X.utils.book_append_sheet(wb, ws, sh.name);
    });
    const e = extra || {};
    wb.Workbook = { Sheets: sheets.map(function (sh) { return { Hidden: sh.hidden || 0 }; }) };
    if (e.names) wb.Workbook.Names = e.names;
    if (e.date1904) wb.Workbook.WBProps = { date1904: true };
    if (e.props) wb.Props = e.props;
    return new Uint8Array(X.write(wb, { type: 'array', bookType: 'xlsx', bookSST: true }));
  }

  /** The text of one file inside an .xlsx (zip), or null. */
  function xlsxPartText(bytes, path) {
    const z = xlsxLib().CFB.read(bytes, { type: 'array' });
    const f = xlsxLib().CFB.find(z, '/' + path);
    return f && f.content ? new TextDecoder().decode(new Uint8Array(f.content)) : null;
  }

  /** A copy of an .xlsx (zip) with one inner file changed by fn(text) or added (path, text). */
  function editXlsxPart(bytes, path, fn, addIfMissing) {
    const X = xlsxLib();
    const z = X.CFB.read(bytes, { type: 'array' });
    const f = X.CFB.find(z, '/' + path);
    if (f) f.content = new TextEncoder().encode(fn(new TextDecoder().decode(new Uint8Array(f.content))));
    else if (addIfMissing) X.CFB.utils.cfb_add(z, path, new TextEncoder().encode(fn('')));
    else throw new Error('No ' + path + ' in the test workbook');
    return new Uint8Array(X.CFB.write(z, { fileType: 'zip', type: 'array' }));
  }

  /** A zip holding only the named files (for files that are not really .xlsx). */
  function testZipBytes(files) {
    const X = xlsxLib();
    const z = X.CFB.utils.cfb_new();
    Object.keys(files).forEach(function (name) { X.CFB.utils.cfb_add(z, name, new TextEncoder().encode(files[name])); });
    return new Uint8Array(X.CFB.write(z, { fileType: 'zip', type: 'array' }));
  }

  /** Reads an .xlsx download back for checking: { bytes, names, wb, sheet, data, sheetXml, coreXml }. */
  async function readXlsxForTest(blobOrBytes) {
    const bytes = blobOrBytes instanceof Uint8Array ? blobOrBytes : new Uint8Array(await blobOrBytes.arrayBuffer());
    const names = zipEntryNames(bytes);
    assert(names, 'The .xlsx file is not a readable zip');
    const wb = xlsxLib().read(bytes, { type: 'array', dense: true, cellFormula: true, cellNF: true, cellText: true, sheetStubs: true });
    const sheet = wb.Sheets[wb.SheetNames[0]];
    return {
      bytes: bytes,
      names: names,
      wb: wb,
      sheet: sheet,
      data: sheet['!data'] || [],
      sheetXml: xlsxPartText(bytes, 'xl/worksheets/sheet1.xml') || '',
      coreXml: xlsxPartText(bytes, 'docProps/core.xml') || ''
    };
  }

  /** Every cell of a read-back sheet, with its place: [{ r, c, cell }]. */
  function allXlsxCells(data) {
    const out = [];
    data.forEach(function (row, r) { (row || []).forEach(function (cell, c) { if (cell) out.push({ r: r, c: c, cell: cell }); }); });
    return out;
  }

  /** Chooses a file in a file box on the page, the way a person does (for handlers that read input.files). */
  function chooseFileOnPage(inputId, bytes, name) {
    const dt = new DataTransfer();
    dt.items.add(new File([bytes], name));
    $(inputId).files = dt.files;
  }

  /** Waits until the page is not busy (a handler started by an event finishes on its own). */
  async function waitUntilIdle() {
    for (let i = 0; i < 400 && (state.busy || state.unmaskBusy); i++) await nextTick();
    await nextTick();
  }

  // ---------- Step 6 test helpers (key reuse, View key, label-like text, dropping files) ----------

  /** Loads a made-up CSV into the Mask tab, the way a chosen file is read. */
  async function uiLoadCsv(rows, name) {
    startOverMask();
    await loadCsvBuffer(new TextEncoder().encode(writeCsvText(rows)).buffer, name || 'selftest.csv');
    assert(state.mask && state.mask.table, 'The test CSV did not load: ' + $('mask-error').textContent);
  }

  /** Changes a column's type with its list on the page, the way a person does. */
  function setColumnTypeOnPage(c, type) {
    const sel = $('col-type-' + c);
    sel.value = type;
    sel.dispatchEvent(new Event('change'));
  }

  /** Ticks "I checked the type of every column" and presses "Mask the file". */
  async function uiRunMask() {
    $('mask-confirm-types').checked = true;
    updateRunButton();
    await runMask();
  }

  /** Masks the loaded sample, removes the planted-leak column, and ticks "I have reviewed". */
  async function uiMaskReady() {
    await uiRunMask();
    assert(state.mask.result, 'Masking did not finish: ' + $('mask-error').textContent);
    await fixRemoveColumn(state.mask.table.headers.indexOf('Parent Contact'));
    assert(state.mask.result && state.mask.result.leak.blockers.length === 0, 'Blockers are left');
    $('mask-reviewed').checked = true;
    $('mask-reviewed').dispatchEvent(new Event('change'));
    assert(canDownload(), 'Downloads are still off: ' + downloadBlockedReason());
  }

  /** Chooses a key to reuse (Mask step 2, "More options") and, if given, types its passphrase. */
  async function uiReuseKey(text, passphrase, name) {
    const ok = await loadReuseKeyFile(keyFile(text, name));
    if (!ok || !passphrase) return ok;
    $('mask-reuse-passphrase').value = passphrase;
    return unlockReuseKey();
  }

  /** The texts a View key row shows for an entry. */
  function viewRowTexts(e) {
    const others = otherSpellings(e);
    return [LABEL_TYPE_SINGULAR[e.type], e.label, e.original, others.length ? others.map(function (v) { return '"' + v + '"'; }).join(', ') : 'None'];
  }

  /** Every row of the View key table (pressing "Show more" until all are drawn). */
  function allViewRows() {
    for (let guard = 0; guard < 1000; guard++) {
      const more = $('view-rows').querySelector('button');
      if (!more) break;
      more.click();
    }
    return Array.from($('view-rows').querySelectorAll('tr')).map(function (tr) {
      return Array.from(tr.cells).map(function (td) { return td.textContent; });
    });
  }

  /** Drops files on the Unmask tab with a real drop event, and waits until they are handled. */
  async function dropOnUnmask(files) {
    const dt = new DataTransfer();
    files.forEach(function (f) { dt.items.add(f); });
    state.unmaskDrop = null;
    $('unmask-drop').dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
    assert(state.unmaskDrop, 'The drop was not handled');
    await state.unmaskDrop;
  }

  const SELF_TESTS = [
    {
      name: 'CSV: commas, quotes, line breaks, spaces, and accents inside cells survive writing and reading back',
      fn: async function () {
        const rows = [
          ['00123', 'a,b', 'say "hi"', 'line1\nline2', '  spaced  ', '=1+1', 'José Zoë', '', ' '],
          ['x', 'y\r\nz', '', '"', 'end,', '0042', '3/4/2025', '1e5', 'é́']
        ];
        const blob = makeCsvBlob(rows);
        const decoded = decodeCsvBytes(await blob.arrayBuffer());
        const back = await parseCsvAsync(decoded.text);
        assert(same(back, rows), 'Read-back did not match: ' + JSON.stringify(back));
        assert(!decoded.garbled, 'Clean UTF-8 was flagged as garbled');
      }
    },
    {
      name: 'CSV: output is UTF-8 with a byte-order mark',
      fn: async function () {
        const bytes = new Uint8Array(await makeCsvBlob([['José']]).arrayBuffer());
        assert(bytes[0] === 0xEF && bytes[1] === 0xBB && bytes[2] === 0xBF, 'First bytes were ' + Array.from(bytes.slice(0, 3)).join(','));
      }
    },
    {
      name: 'CSV: leading zeros are kept ("00123" stays "00123")',
      fn: async function () {
        const rows = await parseCsvAsync('ID,Other\n00123,00123\n');
        assert(rows[1][0] === '00123', 'Parsed as ' + rows[1][0]);
        const r = await maskForTest(rows[0], rows.slice(1), ['id', 'keep']);
        assert(r.outRows[0][1] === '00123', 'Kept column changed to ' + r.outRows[0][1]);
        assert(r.entries[0].original === '00123', 'Key original was ' + r.entries[0].original);
      }
    },
    {
      name: 'CSV: garbled characters (file not saved as UTF-8) trigger a warning',
      fn: async function () {
        const latin1 = new Uint8Array([0x4E, 0x61, 0x6D, 0x65, 0x0A, 0x4A, 0x6F, 0x73, 0xE9, 0x0A]); // "Name\nJos\xE9\n"
        assert(decodeCsvBytes(latin1.buffer).garbled === true, 'Latin-1 file was not flagged');
        const utf8 = new TextEncoder().encode('Name\nJosé\n');
        assert(decodeCsvBytes(utf8.buffer).garbled === false, 'UTF-8 file was flagged');
      }
    },
    {
      name: 'CSV: damaged or empty files give a clear error instead of crashing',
      fn: async function () {
        let caught = null;
        try { await parseCsvAsync('Name,Notes\n"Joe,unfinished\nAnn,ok\n'); } catch (e) { caught = e; }
        assert(caught instanceof UserError && /quotation mark/.test(caught.message), 'No clear error for an unclosed quote');
        caught = null;
        try { decodeCsvBytes(new ArrayBuffer(0)); } catch (e) { caught = e; }
        assert(caught instanceof UserError && /empty/.test(caught.message), 'No clear error for an empty file');
        caught = null;
        try { decodeCsvBytes(new Uint8Array([0x50, 0x4B, 0x03, 0x04, 0x00]).buffer); } catch (e) { caught = e; }
        assert(caught instanceof UserError && /Excel/.test(caught.message), 'No clear error for an Excel file renamed to .csv');
      }
    },
    {
      name: 'Header row: the title row above the headers is detected and dropped',
      fn: async function () {
        const s = await sampleMasked();
        assert(s.headerIndex === 1, 'Header detected at row ' + (s.headerIndex + 1));
        assert(s.table.droppedAbove === 1, 'Dropped ' + s.table.droppedAbove + ' rows');
        assert(s.table.rows.length === 40, 'Expected 40 data rows, got ' + s.table.rows.length);
        const flat = s.result.outRows.concat([s.result.outHeader]).map(function (r) { return r.join('|'); }).join('\n');
        assert(flat.indexOf('Room 12 Reading Roster') === -1, 'Title row text is in the output');
      }
    },
    {
      name: 'Column types are suggested from header names',
      fn: async function () {
        const s = await sampleMasked();
        const expect = ['id', 'last', 'first', 'full', 'email', 'keep', 'keep', 'keep', 'free', 'keep'];
        assert(same(s.types, expect), 'Suggestions were ' + s.types.join(', '));
      }
    },
    {
      name: 'Same value gets the same label; "Joe", "joe " and "JOE" share one; the most common spelling is kept',
      fn: async function () {
        const r = await maskForTest(['First'], [['Joe'], ['joe '], ['JOE'], ['Joe'], ['Ann']], ['first']);
        const o = r.outRows.map(function (x) { return x[0]; });
        assert(o[0] === o[1] && o[1] === o[2] && o[2] === o[3], 'Labels differ: ' + o.join(', '));
        assert(o[4] !== o[0], 'Ann shares a label with Joe');
        const e = entriesByLabel(r.entries).get(o[0]);
        assert(e.original === 'Joe', 'Canonical spelling was ' + e.original);
        assert(same(e.variants.slice().sort(), ['JOE', 'Joe', 'joe']), 'Variants were ' + e.variants.join(', '));
      }
    },
    {
      name: 'Accent variants get separate labels (José and Jose); the same letters typed two ways do not',
      fn: async function () {
        const r = await maskForTest(['First'], [['José'], ['Jose'], ['José']], ['first']);
        const o = r.outRows.map(function (x) { return x[0]; });
        assert(o[0] !== o[1], 'José and Jose share a label');
        assert(o[0] === o[2], 'Two encodings of José got different labels');
      }
    },
    {
      name: 'Different values never share a label; each label is one value',
      fn: async function () {
        const s = await sampleMasked();
        const labels = new Set();
        const seen = {};
        s.result.entries.forEach(function (e) {
          assert(!labels.has(e.label), 'Duplicate label ' + e.label);
          labels.add(e.label);
          const k = e.type + '|' + normalizeValue(e.original);
          assert(!seen[k], 'Value appears twice in the key: ' + e.original);
          seen[k] = true;
        });
        assert(s.result.entries.length > 50, 'Too few entries: ' + s.result.entries.length);
      }
    },
    {
      name: 'Labels are numbered 1, 2, 3... per type, with no padding',
      fn: async function () {
        const s = await sampleMasked();
        LABEL_TYPES.forEach(function (type) {
          const nums = s.result.entries.filter(function (e) { return e.type === type; })
            .map(function (e) { return labelNumber(type, e.label); })
            .sort(function (a, b) { return a - b; });
          nums.forEach(function (n, i) { assert(n === i + 1, type + ' numbers are not 1..' + nums.length + ': ' + nums.join(',')); });
        });
        assert(s.result.entries.every(function (e) { return !/-0\d/.test(e.label); }), 'A label has a padded number');
        assert(s.result.entries.some(function (e) { return e.label === 'Email-1@masked.example'; }), 'Email label format is wrong');
      }
    },
    {
      name: 'Label numbers are shuffled, not handed out in row order',
      fn: async function () {
        const rows = [];
        for (let i = 0; i < 30; i++) rows.push(['Name' + String.fromCharCode(65 + (i % 26)) + i]);
        const r1 = await maskForTest(['First'], rows, ['first']);
        const r2 = await maskForTest(['First'], rows, ['first']);
        const n1 = r1.outRows.map(function (x) { return labelNumber('first', x[0]); });
        const n2 = r2.outRows.map(function (x) { return labelNumber('first', x[0]); });
        const inOrder = n1.every(function (n, i) { return n === i + 1; });
        assert(!inOrder, 'Labels were assigned in row order');
        assert(!same(n1, n2), 'Two runs gave identical numbering');
      }
    },
    {
      name: 'Full names: "Joe Smith" and "Smith, Joe" get matching labels in the right places',
      fn: async function () {
        const r = await maskForTest(['Name'], [['Joe Smith'], ['Smith, Joe'], ['smith, joe ']], ['full']);
        const m0 = /^(First-\d+) (Last-\d+)$/.exec(r.outRows[0][0]);
        assert(m0, 'First Last output was ' + r.outRows[0][0]);
        assert(r.outRows[1][0] === m0[2] + ', ' + m0[1], 'Last, First output was ' + r.outRows[1][0]);
        assert(r.outRows[2][0] === m0[2] + ', ' + m0[1] + ' ', 'Lowercase variant output was "' + r.outRows[2][0] + '"');
      }
    },
    {
      name: 'Full names: middle names, hyphens, apostrophes, and suffixes',
      fn: async function () {
        const inputs = ['Mary Ann Lee', 'Smith-Jones, Ana', 'Mary-Kate Dunn', 'Dunn, Mary-Kate', 'Liam O\'Brien',
          'Robert Brown Jr.', 'Joe Smith, Jr.', 'Brown Jr., Robert', 'Zoë Adeyemi III'];
        const r = await maskForTest(['Name'], inputs.map(function (v) { return [v]; }), ['full']);
        const o = r.outRows.map(function (x) { return x[0]; });
        const byLabel = entriesByLabel(r.entries);
        assert(/^First-\d+ Last-\d+ Last-\d+$/.test(o[0]), 'Middle name: ' + o[0]);
        assert(/^Last-\d+-Last-\d+, First-\d+$/.test(o[1]), 'Hyphenated last name: ' + o[1]);
        const mk = /^(First-\d+) (Last-\d+)$/.exec(o[2]);
        assert(mk, 'Hyphenated first name should get ONE label: ' + o[2]);
        assert(byLabel.get(mk[1]).original === 'Mary-Kate', 'Hyphenated first name stored as ' + byLabel.get(mk[1]).original);
        assert(o[3] === mk[2] + ', ' + mk[1], 'Last, First with hyphenated first name: ' + o[3]);
        const ob = /^First-\d+ (Last-\d+)$/.exec(o[4]);
        assert(ob && byLabel.get(ob[1]).original === 'O\'Brien', 'Apostrophe name: ' + o[4]);
        assert(/^First-\d+ Last-\d+ Jr\.$/.test(o[5]), 'Suffix Jr.: ' + o[5]);
        assert(/^First-\d+ Last-\d+, Jr\.$/.test(o[6]), '"Joe Smith, Jr." should be First Last: ' + o[6]);
        assert(/^Last-\d+ Jr\., First-\d+$/.test(o[7]), '"Brown Jr., Robert": ' + o[7]);
        assert(/^First-\d+ Last-\d+ III$/.test(o[8]), 'Suffix III: ' + o[8]);
      }
    },
    {
      name: 'Full-name words share labels with First name and Last name columns',
      fn: async function () {
        const r = await maskForTest(['First', 'Last', 'Full'], [['Joe', 'Smith', 'Joe Smith'], ['Ann', 'Lee', 'Lee, Ann']], ['first', 'last', 'full']);
        assert(r.outRows[0][2] === r.outRows[0][0] + ' ' + r.outRows[0][1], 'Row 1: ' + r.outRows[0].join(' | '));
        assert(r.outRows[1][2] === r.outRows[1][1] + ', ' + r.outRows[1][0], 'Row 2: ' + r.outRows[1].join(' | '));
      }
    },
    {
      name: 'Blank cells stay blank, kept columns are byte-for-byte identical, removed columns are gone',
      fn: async function () {
        const keepVals = ['  x  ', '=SUM(A1)', '00042', 'Joe', 'é́', '', 'line\r\nbreak'];
        const rows = keepVals.map(function (k, i) {
          return [i % 2 ? '' : 'Name' + i, i === 2 ? '   ' : 'ID' + i, k, 'secret-' + i];
        });
        const r = await maskForTest(['First', 'ID', 'Notes', 'Private'], rows, ['first', 'id', 'keep', 'remove']);
        assert(same(r.outHeader, ['First', 'ID', 'Notes']), 'Header was ' + r.outHeader.join(','));
        r.outRows.forEach(function (o, i) {
          assert(o.length === 3, 'Row ' + i + ' has ' + o.length + ' cells');
          assert(o[2] === keepVals[i], 'Kept cell changed in row ' + i);
          if (i % 2) assert(o[0] === '', 'Blank cell not blank in row ' + i);
          if (i === 2) assert(o[1] === '   ', 'Whitespace-only cell changed');
        });
        assert(r.entries.every(function (e) { return e.original.indexOf('secret') === -1; }), 'Removed column values reached the key');
      }
    },
    {
      name: 'Emails: capitalization ignored, placeholder domain used',
      fn: async function () {
        const r = await maskForTest(['Email'], [['A.Smith@School.example.edu'], ['a.smith@school.example.edu ']], ['email'], { emailDomain: 'test.example' });
        assert(r.outRows[0][0] === r.outRows[1][0], 'Same email got different labels');
        assert(/^Email-\d+@test\.example$/.test(r.outRows[0][0]), 'Label was ' + r.outRows[0][0]);
      }
    },
    {
      name: 'Merged spellings: un-merging gives each spelling its own label; re-merging joins them again',
      fn: async function () {
        const rows = [['Joe'], ['JOE'], ['joe'], ['Joe'], ['Ann']];
        const r1 = await maskForTest(['First'], rows, ['first']);
        assert(r1.mergeGroups.length === 1 && r1.mergeGroups[0].merged, 'Expected one merged group');
        const split = new Set([r1.mergeGroups[0].id]);
        const r2 = await maskForTest(['First'], rows, ['first'], { emailDomain: DEFAULT_EMAIL_DOMAIN, splitGroups: split });
        const o = r2.outRows.map(function (x) { return x[0]; });
        assert(o[0] !== o[1] && o[1] !== o[2] && o[0] !== o[2], 'Spellings still share labels: ' + o.join(','));
        assert(o[0] === o[3], 'Same exact spelling got different labels');
        const byLabel = entriesByLabel(r2.entries);
        assert(byLabel.get(o[0]).original === 'Joe' && byLabel.get(o[1]).original === 'JOE' && byLabel.get(o[2]).original === 'joe', 'Originals are wrong');
        assert(r2.mergeGroups.length === 1 && !r2.mergeGroups[0].merged && r2.mergeGroups[0].spellings.length === 3, 'Un-merged group not reported');
        const nums = r2.entries.map(function (e) { return labelNumber('first', e.label); }).sort();
        assert(same(nums, [1, 2, 3, 4]), 'Numbers not 1..4: ' + nums.join(','));
        const r3 = await maskForTest(['First'], rows, ['first'], { emailDomain: DEFAULT_EMAIL_DOMAIN, splitGroups: new Set() });
        assert(r3.entries.length === 2, 'Re-merging did not join the spellings');
      }
    },
    {
      name: 'Random round trip: 1,000 random names and IDs map back to their originals through the key',
      fn: async function () {
        const rows = [];
        let count = 0;
        while (count < 1000) {
          rows.push([randomTestName(), randomTestName(), randomTestId()]);
          count += 3;
        }
        const r = await maskForTest(['First', 'Last', 'ID'], rows, ['first', 'last', 'id']);
        const byLabel = entriesByLabel(r.entries);
        const types = ['first', 'last', 'id'];
        let checked = 0;
        rows.forEach(function (row, i) {
          for (let c = 0; c < 3; c++) {
            const label = r.outRows[i][c];
            const e = byLabel.get(label);
            assert(e && e.type === types[c], 'No ' + types[c] + ' key entry for label ' + label);
            assert(normalizeValue(e.original) === normalizeValue(row[c]), 'Label ' + label + ' maps to "' + e.original + '" instead of "' + row[c] + '"');
            assert(e.variants.indexOf(displayForm(row[c])) !== -1, 'Spelling "' + row[c] + '" missing from variants');
            if (types[c] === 'id') assert(e.original === displayForm(row[c]) || e.variants.length > 1, 'ID changed: ' + row[c]);
            checked++;
          }
        });
        return checked + ' values checked';
      }
    },
    {
      name: 'Masked name/ID/email cells contain only labels (no original text left)',
      fn: async function () {
        const s = await sampleMasked();
        const structuredCols = [0, 1, 2, 4];
        s.result.outRows.forEach(function (row, i) {
          structuredCols.forEach(function (c) {
            const v = row[c];
            assert(v === '' || /^(First-\d+|Last-\d+|ID-\d+|Email-\d+@masked\.example)$/.test(v), 'Row ' + (i + 1) + ' column ' + columnLetter(c) + ' is "' + v + '"');
          });
          assert(/^((First|Last)-\d+|Jr|[ ,.-])+$/.test(row[3]), 'Full name cell is "' + row[3] + '"');
        });
      }
    },
    {
      name: 'Unencrypted key file (replaces the TEST key): correct structure with "protection": "none", exactly the required fields, UTC dates, valid entries, no duplicate labels, no passphrase',
      fn: async function () {
        const s = await sampleMasked();
        const json = await buildKeyFileText({ projectLabel: 'masked-2026-01-01', entries: s.result.entries, protection: PROTECTION_NONE });
        const k = JSON.parse(json);
        assert(k.format === KEY_FORMAT_NAME && k.version === KEY_FORMAT_VERSION, 'Wrong format/version');
        assert(k.protection === PROTECTION_NONE, 'protection was ' + JSON.stringify(k.protection));
        assert(same(Object.keys(k).sort(), KEY_FIELDS_NONE.slice().sort()), 'Fields were: ' + Object.keys(k).join(', '));
        assert(k.projectLabel === 'masked-2026-01-01' && isIsoUtc(k.created) && isIsoUtc(k.updated), 'Missing label or dates: ' + k.created + ' / ' + k.updated);
        assert(k.entries.length === s.result.entries.length, 'Entry count changed');
        const labels = new Set();
        k.entries.forEach(function (e) {
          assert(LABEL_TYPES.indexOf(e.type) !== -1, 'Bad type ' + e.type);
          assert(labelNumber(e.type, e.label) > 0, 'Bad label ' + e.label);
          assert(typeof e.original === 'string' && e.original.trim() !== '', 'Empty original for ' + e.label);
          assert(Array.isArray(e.variants) && e.variants.length > 0, 'No variants for ' + e.label);
          assert(!labels.has(e.label), 'Duplicate label ' + e.label);
          labels.add(e.label);
        });
        assert(!/passphrase/i.test(json), 'The word "passphrase" appears in the key');
      }
    },
    {
      name: 'File names come from the project label, never the original file name',
      fn: async function () {
        assert(maskedFileName('masked-2026-10-26', 'csv') === 'masked-2026-10-26_MASKED.csv', 'Got ' + maskedFileName('masked-2026-10-26', 'csv'));
        const odd = maskedFileName('Fall / Period 3: "ELA"?', 'csv');
        assert(/^[\p{L}\p{N}._-]+$/u.test(odd), 'Unsafe characters kept: ' + odd);
        assert(sanitizeForFilename('///') === '', 'Empty label not detected');
        assert(unencryptedKeyFileName('masked-2026-10-26') === 'masked-2026-10-26_UNENCRYPTED.pmkey.json', 'Unencrypted key name was ' + unencryptedKeyFileName('masked-2026-10-26'));
        assert(encryptedKeyFileName('masked-2026-10-26') === 'masked-2026-10-26.pmkey.json', 'Encrypted key name was ' + encryptedKeyFileName('masked-2026-10-26'));
      }
    },
    {
      name: 'Large files are processed in chunks with progress updates',
      fn: async function () {
        const rows = [];
        for (let i = 0; i < 10000; i++) rows.push(['First' + (i % 500), 'Last' + (i % 700), String(100000 + i), 'Some comment text for row ' + i]);
        let updates = 0;
        const t0 = performance.now();
        const r = await maskStructured(testTable(['First', 'Last', 'ID', 'Notes'], rows), ['first', 'last', 'id', 'keep'],
          { emailDomain: DEFAULT_EMAIL_DOMAIN }, function () { updates++; });
        const ms = Math.round(performance.now() - t0);
        assert(r.outRows.length === 10000, 'Wrong row count');
        assert(updates >= 10, 'Only ' + updates + ' progress updates');
        return '10,000 rows in ' + ms + ' ms, ' + updates + ' progress updates';
      }
    },
    {
      name: 'Unmask: mask the sample data, then unmask it: masked cells restore to their canonical originals; all other cells are byte-for-byte identical, except formula protection adds an apostrophe',
      fn: async function () {
        const s = await sampleMasked();
        // Add kept cells that formula protection must change, plus one it must leave alone.
        const protect = ['+1 555 0100', '=SUM(A1)', '-see note', '-5'];
        protect.forEach(function (v, i) { s.table.rows[i][9] = v; });
        s.result = await maskStructured(s.table, s.types, { emailDomain: DEFAULT_EMAIL_DOMAIN });
        const key = await keyFromEntries(s.result.entries);
        const masked = await csvRoundTrip([s.result.outHeader].concat(s.result.outRows));
        const scan = await scanForUnmask(masked, key.index);
        assert(scan.counts.variant === 0 && scan.counts.unknown === 0, 'Unexpected review items: ' + JSON.stringify(scan.counts));
        const res = await applyUnmask(scan, { neutralize: true });
        assert(res.stats.neutralized === 3, 'Formula protection changed ' + res.stats.neutralized + ' cells, expected 3');
        const back = await csvRoundTrip(res.rows);
        const canon = new Map();
        s.result.entries.forEach(function (e) { e.variants.forEach(function (v) { canon.set(e.type + '|' + v, e.original); }); });
        // Free-text cells: each masked place comes back as the canonical original of its labels.
        const byLabel = entriesByLabel(s.result.entries);
        const freeExpect = new Map();
        s.result.free.cells.forEach(function (cell) {
          let t = '';
          let pos = 0;
          for (let i = cell.from; i < cell.to; i++) {
            const o = s.result.free.occ[i];
            t += cell.input.slice(pos, o.start) + (o.checked
              ? o.replacement.replace(/Email-[0-9]+@masked\.example|(?:First|Last|ID|Other)-[0-9]+/g, function (lab) { return byLabel.get(lab).original; })
              : o.text);
            pos = o.end;
          }
          freeExpect.set(cell.row + '|' + cell.col, t + cell.input.slice(pos));
        });
        assert(s.result.free.occ.length >= 6, 'Expected free-text matches in the sample comments, found ' + s.result.free.occ.length);
        function canonical(type, raw) {
          const v = canon.get(type + '|' + displayForm(raw));
          assert(v !== undefined, 'No key entry for a ' + type + ' value');
          return v;
        }
        assert(same(back[0], s.table.headers), 'Header row changed');
        let compared = 0;
        s.table.rows.forEach(function (orig, r) {
          const got = back[r + 1];
          for (let c = 0; c < s.table.width; c++) {
            const t = s.types[c];
            const o = orig[c] == null ? '' : orig[c];
            let expect;
            if (t === 'keep' || isBlank(o)) expect = o;
            else if (t === 'free') expect = freeExpect.has(r + '|' + c) ? freeExpect.get(r + '|' + c) : o;
            else if (SINGLE_VALUE_TYPES.has(t)) expect = canonical(t, o);
            else expect = splitFullName(o).map(function (seg) { return seg.type ? canonical(seg.type, seg.text) : seg.text; }).join('');
            if (o === protect[0] || o === protect[1] || o === protect[2]) {
              assert(got[c] === '\'' + o, 'Row ' + (r + 1) + ' column ' + columnLetter(c) + ': "' + o + '" should come back with an apostrophe, got "' + got[c] + '"');
              compared++;
              continue;
            }
            assert(got[c] === expect, 'Row ' + (r + 1) + ' column ' + columnLetter(c) + ': got "' + got[c] + '", expected "' + expect + '"');
            compared++;
          }
        });
        return compared + ' cells compared';
      }
    },
    {
      name: 'Unmask: 1,000 random names (accents, apostrophes, hyphens, mixed case) and IDs (leading zeros) restore to their canonical originals',
      fn: async function () {
        const rows = [];
        while (rows.length * 3 < 1000) rows.push([randomTestName(), randomTestName(), randomTestId()]);
        const r = await maskForTest(['First', 'Last', 'ID'], rows, ['first', 'last', 'id']);
        const key = await keyFromEntries(r.entries);
        const scan = await scanForUnmask(await csvRoundTrip(r.outRows), key.index);
        const res = await applyUnmask(scan, { neutralize: true });
        const byLabel = entriesByLabel(r.entries);
        let restored = 0;
        rows.forEach(function (row, i) {
          for (let c = 0; c < 3; c++) {
            const got = res.rows[i][c];
            const e = byLabel.get(r.outRows[i][c]);
            assert(got === e.original, '"' + r.outRows[i][c] + '" restored as "' + got + '", expected "' + e.original + '"');
            assert(normalizeValue(got) === normalizeValue(row[c]), '"' + row[c] + '" came back as "' + got + '"');
            if (c === 2) assert(got === row[c], 'ID "' + row[c] + '" came back as "' + got + '"');
            restored++;
          }
        });
        return restored + ' values restored';
      }
    },
    {
      name: 'Unmask: label boundaries (with 15 first names, First-1 never matches inside First-12 or MyFirst-1); "First-1\'s" restores correctly',
      fn: async function () {
        const names = ['Ana', 'Ben', 'Cleo', 'Dev', 'Eli', 'Fay', 'Gus', 'Hal', 'Ivy', 'Jon', 'Kit', 'Lu', 'Max', 'Ned', 'Oz'];
        const entries = names.map(function (n, i) { return testEntry('first', 'First-' + (i + 1), n); });
        entries.push(testEntry('last', 'Last-1', 'Smith'));
        entries.push(testEntry('last', 'Last-2', 'Jones'));
        entries.push(testEntry('email', 'Email-2@masked.example', 'b.ruiz@school.example.edu'));
        const key = await keyFromEntries(entries);
        const cases = [
          ['First-1 and First-12 met.', 'Ana and Lu met.'],
          ['MyFirst-1 stays. First-1\'s book.', 'MyFirst-1 stays. Ana\'s book.'],
          ['first-1, FIRST-12, First-1.', 'Ana, Lu, Ana.'],
          ['Last-1-Last-2, First-3', 'Smith-Jones, Cleo'],
          ['Write to Email-2@masked.example.', 'Write to b.ruiz@school.example.edu.'],
          ['EMAIL-2@MASKED.EXAMPLE', 'b.ruiz@school.example.edu'],
          ['First-150 and xFirst-2 and First-2x', 'First-150 and xFirst-2 and Benx']
        ];
        for (let i = 0; i < cases.length; i++) {
          const r = await unmaskTextForTest(cases[i][0], key);
          assert(r.text === cases[i][1], '"' + cases[i][0] + '" became "' + r.text + '", expected "' + cases[i][1] + '"');
        }
        const r150 = await unmaskTextForTest('First-150', key);
        assert(r150.scan.occ.length === 1 && r150.scan.occ[0].kind === 'unknown' && r150.scan.occ[0].text === 'First-150', 'First-150 was not reported as one label that is not in the key');
      }
    },
    {
      name: 'Unmask sample AI text: "First 3" lands in "Needs a look"; an invented "First-999" is listed as not in key and left unchanged',
      fn: async function () {
        const s = await sampleMasked();
        const key = await keyFromEntries(s.result.entries);
        const f3 = key.index.get('first-3').original;
        const l2 = key.index.get('last-2').original;
        const text = 'Summary: First-3 Last-2 improved a lot.\nFirst 3 should keep reading. Check first 3 later.\n' +
          'FIRST_3 and First3 also did well. First-999 was mentioned too. First 87 is ordinary text.';
        const r = await unmaskTextForTest(text, key);
        const byText = {};
        r.scan.occ.forEach(function (o) { byText[o.text] = o; });
        assert(byText['First 3'] && byText['First 3'].kind === 'variant' && byText['First 3'].checked, '"First 3" should be in Needs a look, checked');
        assert(byText['first 3'] && byText['first 3'].kind === 'variant' && !byText['first 3'].checked, '"first 3" should be in Needs a look, unchecked');
        assert(byText.FIRST_3 && byText.FIRST_3.checked && byText.First3 && byText.First3.checked, '"FIRST_3" and "First3" should be checked');
        assert(byText['First-999'] && byText['First-999'].kind === 'unknown', '"First-999" is not listed as not in key');
        assert(!byText['First 87'], '"First 87" should be treated as ordinary text');
        const groups = buildUnmaskGroups(r.scan);
        assert(groups.look.some(function (g) { return g.heading.indexOf('"First 3"') === 0; }), 'No "First 3" group in Needs a look');
        assert(groups.notInKey.length === 1 && groups.notInKey[0].heading === 'First-999', 'Not-in-key list is wrong');
        assert(r.text.indexOf('Summary: ' + f3 + ' ' + l2 + ' improved') !== -1, 'Exact labels were not restored');
        assert(r.text.indexOf('\n' + f3 + ' should keep reading') !== -1, 'Checked "First 3" was not restored');
        assert(r.text.indexOf('Check first 3 later') !== -1, 'Unchecked "first 3" was replaced');
        assert(r.text.indexOf('First-999 was mentioned') !== -1, '"First-999" was changed');
        assert(r.stats.variantsFound === 4 && r.stats.variantsApplied === 3, 'Needs-a-look counts: ' + r.stats.variantsFound + ' found, ' + r.stats.variantsApplied + ' applied');
        assert(r.stats.notInKey === 1, 'Not-in-key count was ' + r.stats.notInKey);
        assert(r.stats.keyLabelsNotFound === key.entries.length - 2, 'Labels-not-found count was ' + r.stats.keyLabelsNotFound);
      }
    },
    {
      name: 'Unmask: a key whose labels are not in the input gives the "This key may not match" warning',
      fn: async function () {
        const key = await keyFromEntries([testEntry('first', 'First-1', 'Ana')]);
        const r1 = await unmaskTextForTest('Nothing here. First-50 was invented.', key);
        assert(keyMayNotMatch(r1.scan), 'No warning when none of the key labels were found');
        const r2 = await unmaskTextForTest('First-1 is here.', key);
        assert(!keyMayNotMatch(r2.scan), 'Warning shown although a key label was found');
      }
    },
    {
      name: 'Unmask: only checked places are replaced; leading zeros in IDs restore exactly',
      fn: async function () {
        const key = await keyFromEntries([testEntry('first', 'First-1', 'Ana'), testEntry('id', 'ID-1', '000123')]);
        const scan = await scanForUnmask([['First-1 met First-1.', 'ID-1'], ['First-1']], key.index);
        assert(scan.occ.length === 4, 'Found ' + scan.occ.length + ' places');
        scan.occ[1].checked = false;
        const res = await applyUnmask(scan, { neutralize: true });
        assert(same(res.rows, [['Ana met First-1.', '000123'], ['Ana']]), 'Result was ' + JSON.stringify(res.rows));
        assert(res.stats.replaced === 3 && res.stats.replacedPerType.first === 2 && res.stats.replacedPerType.id === 1, 'Counts were ' + JSON.stringify(res.stats.replacedPerType));
      }
    },
    {
      name: 'Replacement Review: the group checkbox checks and unchecks every place; one unchecked place shows the group as partly checked',
      fn: async function () {
        const key = await keyFromEntries([testEntry('first', 'First-1', 'Ana')]);
        const scan = await scanForUnmask([['First-1 and First-1 and First-1']], key.index);
        const groups = buildUnmaskGroups(scan);
        const box = el('div', { hidden: true });
        document.body.appendChild(box);
        let applied = 0;
        let changes = 0;
        try {
          createReplacementReview({
            container: box,
            idPrefix: 'selftest-rr',
            sections: [{ title: 'Confident', open: true, groups: groups.confident }],
            describe: function (o) { return describeUnmaskItem(scan, o); },
            onChange: function () { changes++; },
            onApply: function () { applied++; }
          });
          const groupBox = box.querySelector('.rr-group-label input');
          assert(groupBox && groupBox.checked, 'The group should start checked');
          groupBox.click();
          assert(scan.occ.every(function (o) { return !o.checked; }), 'Unchecking the group left places checked');
          groupBox.click();
          assert(scan.occ.every(function (o) { return o.checked; }), 'Checking the group left places unchecked');
          box.querySelector('details.rr-occ').open = true;
          await nextTick();
          await nextTick();
          const occBoxes = box.querySelectorAll('.rr-occ-label input');
          assert(occBoxes.length === 3, occBoxes.length + ' places shown');
          const mark = box.querySelector('.rr-occ-label mark');
          assert(mark && mark.textContent === 'First-1', 'The match is not highlighted');
          occBoxes[1].click();
          assert(!scan.occ[1].checked && scan.occ[0].checked && scan.occ[2].checked, 'Unchecking one place changed others');
          assert(groupBox.indeterminate, 'The group is not shown as partly checked');
          const buttons = Array.from(box.querySelectorAll('button'));
          buttons.filter(function (b) { return b.textContent === 'Uncheck all'; })[0].click();
          assert(scan.occ.every(function (o) { return !o.checked; }) && Array.from(occBoxes).every(function (b) { return !b.checked; }), '"Uncheck all" did not uncheck everything');
          buttons.filter(function (b) { return b.textContent === 'Apply checked'; })[0].click();
          assert(applied === 1, '"Apply checked" did not run');
          assert(changes >= 4, 'Changes were not reported');
        } finally {
          box.remove();
        }
      }
    },
    {
      name: 'Restored CSV: cells starting with "=HYPERLINK(", "+", "@", "-text", tab, or line break are neutralized; "-5" and "-3.2" are not',
      fn: async function () {
        const bad = ['=HYPERLINK("http://example.com","x")', '+1 555 0100', '@SUM(A1)', '-text', '\tTab', '\rCR'];
        const fine = ['-5', '-3.2', 'plain', '', '5-3', 'a=b'];
        const key = await keyFromEntries([testEntry('first', 'First-1', 'Ana')]);
        const scan = await scanForUnmask([bad.concat(fine), ['=First-1']], key.index);
        const res = await applyUnmask(scan, { neutralize: true });
        bad.forEach(function (v, i) { assert(res.rows[0][i] === '\'' + v, JSON.stringify(v) + ' was not neutralized'); });
        fine.forEach(function (v, i) { assert(res.rows[0][bad.length + i] === v, JSON.stringify(v) + ' was changed'); });
        assert(res.rows[1][0] === '\'=Ana', 'A restored cell starting with = was not neutralized: ' + res.rows[1][0]);
        assert(res.stats.neutralized === bad.length + 1, 'Neutralized count was ' + res.stats.neutralized);
        const back = await csvRoundTrip(res.rows);
        assert(back[0][0] === '\'' + bad[0], 'A neutralized cell did not survive saving as CSV');
        const t = await unmaskTextForTest('=First-1', key);
        assert(t.text === '=Ana' && t.stats.neutralized === 0, 'Pasted text should not get formula protection');
      }
    },
    {
      name: 'Unencrypted key (replaces the TEST key): broken or changed key files are rejected with a clear message',
      fn: async function () {
        const goodText = await unencryptedKeyText([
          testEntry('first', 'First-1', 'Joe'),
          testEntry('first', 'First-2', 'JOE'),
          testEntry('email', 'Email-1@masked.example', 'a.lee@school.example.edu')
        ], 'k');
        assert((await loadKeyText(goodText)).entries.length === 3, 'A valid key (with un-merged "Joe" and "JOE") was rejected');
        function broken(change) {
          return editKey(goodText, change);
        }
        const bad = [
          ['not JSON', 'this is not a key', /look like a key/],
          ['wrong format name', broken(function (o) { o.format = 'something-else'; }), /look like a key/],
          ['unsupported version', broken(function (o) { o.version = 99; }), /different version/],
          ['missing entries', broken(function (o) { delete o.entries; }), /damaged/],
          ['unknown type', broken(function (o) { o.entries[0].type = 'nickname'; }), /unknown type/],
          ['label of the wrong type', broken(function (o) { o.entries[0].label = 'Last-1'; }), /doesn't fit/],
          ['padded label number', broken(function (o) { o.entries[0].label = 'First-01'; }), /doesn't fit/],
          ['bad email label', broken(function (o) { o.entries[2].label = 'Email-1@nodot'; }), /doesn't fit/],
          ['empty original', broken(function (o) { o.entries[0].original = '  '; }), /no original/],
          ['duplicate label', broken(function (o) { o.entries[1].label = 'First-1'; }), /same label/],
          ['same original under two labels', broken(function (o) { o.entries[1].original = 'Joe'; }), /two labels/]
        ];
        for (let i = 0; i < bad.length; i++) {
          await expectUserError(function () { return loadKeyText(bad[i][1]); }, bad[i][2], 'No clear error for: ' + bad[i][0]);
        }
        return bad.length + ' broken keys rejected';
      }
    },
    {
      name: 'Unmask: large files are processed in chunks with progress updates',
      fn: async function () {
        const entries = [];
        for (let i = 1; i <= 500; i++) entries.push(testEntry('first', 'First-' + i, 'Name' + i));
        const key = await keyFromEntries(entries);
        const rows = [];
        for (let i = 0; i < 10000; i++) {
          rows.push(['First-' + (1 + (i % 500)), 'Note about First-' + (1 + ((i * 7) % 500)) + ' and First 3 on row ' + i, String(100000 + i)]);
        }
        let updates = 0;
        const t0 = performance.now();
        const scan = await scanForUnmask(rows, key.index, function () { updates++; });
        const res = await applyUnmask(scan, { neutralize: true }, function () { updates++; });
        const ms = Math.round(performance.now() - t0);
        assert(res.rows.length === 10000 && res.rows[9999][0] === 'Name500', 'Wrong result');
        assert(updates >= 10, 'Only ' + updates + ' progress updates');
        return '10,000 rows scanned and restored in ' + ms + ' ms, ' + updates + ' progress updates';
      }
    },
    {
      name: 'Restored file name comes from the key\'s project label',
      fn: async function () {
        assert(restoredFileName('masked-2026-10-26', 'csv') === 'masked-2026-10-26_RESTORED.csv', 'Got ' + restoredFileName('masked-2026-10-26', 'csv'));
        assert(restoredFileName('///', 'csv') === 'unmasked_RESTORED.csv', 'Empty label not handled');
      }
    },
    // ---------------- Build step 3: key formats, validation, passphrase encryption ----------------
    {
      name: 'Both key formats, Mask/Unmask round trip: mask the sample data, save the key unencrypted and encrypted, load each key, and unmask: both give identical restored output',
      needsEncryption: true,
      fn: async function () {
        const s = await sampleMasked();
        const masked = await csvRoundTrip([s.result.outHeader].concat(s.result.outRows));
        const expectedEntries = validateKeyEntries(keyEntriesForFile(s.result.entries));
        async function restoreWith(index) {
          const scan = await scanForUnmask(masked, index);
          assert(scan.counts.variant === 0 && scan.counts.unknown === 0, 'Unexpected review items: ' + JSON.stringify(scan.counts));
          return writeCsvText((await applyUnmask(scan, { neutralize: true })).rows);
        }
        const fromMemory = await restoreWith(buildKeyIndex(expectedEntries));
        const outputs = {};
        const formats = [PROTECTION_NONE, PROTECTION_PASSPHRASE];
        for (let i = 0; i < formats.length; i++) {
          const prot = formats[i];
          const pass = prot === PROTECTION_PASSPHRASE ? TEST_PASSPHRASE : null;
          const text = await buildKeyFileText({ projectLabel: 'roundtrip-test', entries: s.result.entries, protection: prot, passphrase: pass });
          // Save it as a file and read it back, the way a downloaded key is chosen later.
          const fileText = await keyFile(text, keyFileName('roundtrip-test', prot)).text();
          const key = await loadKeyText(fileText, pass);
          assert(key.protection === prot, 'Loaded protection was ' + key.protection);
          assert(key.projectLabel === 'roundtrip-test', 'Project label changed');
          assert(same(key.entries, expectedEntries), 'The ' + prot + ' key did not give back the same entries');
          if (prot === PROTECTION_PASSPHRASE) {
            assert(fileText.indexOf(TEST_PASSPHRASE) === -1, 'The passphrase is stored in the key');
            // The readable parts of the file (everything except the base64 salt, IV, and
            // encrypted data, where short letter runs can appear by chance) hold no real values.
            const readablePart = JSON.stringify(Object.assign({}, JSON.parse(fileText), { salt: '', iv: '', ciphertext: '' }));
            expectedEntries.forEach(function (e) {
              assert(readablePart.indexOf(e.original) === -1, 'A real value can be read in the encrypted key: ' + e.original);
            });
          }
          outputs[prot] = await restoreWith(key.index);
        }
        assert(outputs[PROTECTION_NONE] === outputs[PROTECTION_PASSPHRASE], 'Restored output differs between the two key formats');
        assert(outputs[PROTECTION_NONE] === fromMemory, 'Restored output differs from restoring with the in-memory key');
        assert(outputs[PROTECTION_NONE].indexOf('004512') !== -1, 'Leading zeros were lost');
        return 'Restored output is identical with both formats (' + masked.length + ' rows)';
      }
    },
    {
      name: 'Defaults and fields: a new project\'s "Protect this key with a passphrase" box starts unchecked with no passphrase fields and the key named _UNENCRYPTED.pmkey.json; checking shows the fields, unchecking hides them; an unencrypted key loads in Unmask without asking for a passphrase (and in View key, step 6)',
      needsEncryption: true,
      fn: async function () {
        await uiMaskSample();
        const label = state.mask.projectLabel;
        const protect = $('mask-key-protect');
        assert(!protect.checked, 'The box starts checked');
        assert(!protect.disabled, 'The box is disabled');
        assert($('mask-pass-fields').hidden, 'Passphrase fields are shown for a new project');
        assert(/_UNENCRYPTED\.pmkey\.json$/.test($('mask-download-key-name').textContent), 'Key file name shown: ' + $('mask-download-key-name').textContent);
        assert($('mask-key-warning-text').textContent === MSG_KEY_UNENCRYPTED_WARNING, 'Unencrypted warning not shown');
        protect.click();
        assert(protect.checked && !$('mask-pass-fields').hidden, 'Checking the box did not show the passphrase fields');
        assert($('mask-download-key-name').textContent === 'File name: ' + encryptedKeyFileName(label), 'Protected key file name shown: ' + $('mask-download-key-name').textContent);
        assert($('mask-key-warning-text').textContent === MSG_KEY_ENCRYPTED_WARNING, 'Encrypted warning not shown');
        setMaskPassphrase('typed then hidden');
        protect.click();
        assert(!protect.checked && $('mask-pass-fields').hidden, 'Unchecking the box did not hide the passphrase fields');
        assert($('mask-passphrase').value === '' && $('mask-passphrase-confirm').value === '', 'Unchecking did not clear the passphrase boxes');
        const ok = await downloadKey();
        const d = lastDownload();
        assert(ok && d && d.kind === 'key', 'The key was not downloaded: ' + $('mask-key-error').textContent);
        assert(d.fileName === label + '_UNENCRYPTED.pmkey.json', 'Downloaded key name was ' + d.fileName);
        const text = await d.blob.text();
        const obj = JSON.parse(text);
        assert(obj.protection === PROTECTION_NONE && Array.isArray(obj.entries), 'The downloaded key is not an unencrypted key');
        startOverUnmask();
        await loadUnmaskKeyFile(keyFile(text, d.fileName));
        assert(state.unmask.key && state.unmask.key.entries.length === obj.entries.length, 'Unmask did not load the key: ' + $('unmask-error').textContent);
        assert($('unmask-pass-wrap').hidden && !state.unmask.pendingKey, 'Unmask asked for a passphrase for an unencrypted key');
        assert($('unmask-error').hidden, 'Unmask showed an error: ' + $('unmask-error').textContent);
        assert(!$('unmask-key-info').hidden, 'Key details (project label and date) were not shown');
        // Step 6: View key also loads it without asking for a passphrase.
        assert(await loadViewKeyFile(keyFile(text, d.fileName)), 'View key did not load the key: ' + $('view-error').textContent);
        assert(state.view.key && state.view.key.entries.length === obj.entries.length, 'View key did not load every entry');
        assert($('view-pass-wrap').hidden && !state.view.pendingKey, 'View key asked for a passphrase for an unencrypted key');
        assert($('view-rows').children.length > 0 && !$('view-key-info').hidden, 'View key did not show the table');
        startOverView();
      }
    },
    {
      name: 'Encryption: an encrypted key round-trips; a wrong passphrase fails cleanly; two saves of the same key use different IVs and salts; an encrypted key file is named <label>.pmkey.json',
      needsEncryption: true,
      fn: async function () {
        const entries = [testEntry('first', 'First-1', 'Zoë'), testEntry('last', 'Last-1', 'O\'Brien'), testEntry('id', 'ID-1', '000123')];
        const t1 = await encryptedKeyText(entries, TEST_PASSPHRASE, 'enc-test');
        const t2 = await encryptedKeyText(entries, TEST_PASSPHRASE, 'enc-test');
        const o1 = JSON.parse(t1);
        const o2 = JSON.parse(t2);
        assert(same(Object.keys(o1).sort(), KEY_FIELDS_PASSPHRASE.slice().sort()), 'Encrypted key fields were: ' + Object.keys(o1).join(', '));
        assert(o1.protection === PROTECTION_PASSPHRASE && o1.iterations === KDF_ITERATIONS, 'Wrong protection or iterations');
        assert(bytesFromStrictBase64(o1.salt).length === SALT_BYTES && bytesFromStrictBase64(o1.iv).length === IV_BYTES, 'Wrong salt or IV size');
        assert(bytesFromStrictBase64(o1.ciphertext).length >= TAG_BYTES, 'Ciphertext too short');
        assert(o1.salt !== o2.salt, 'Two saves used the same salt');
        assert(o1.iv !== o2.iv, 'Two saves used the same IV');
        assert(o1.ciphertext !== o2.ciphertext, 'Two saves gave the same ciphertext');
        const k1 = await loadKeyText(t1, TEST_PASSPHRASE);
        const k2 = await loadKeyText(t2, TEST_PASSPHRASE);
        assert(same(k1.entries, validateKeyEntries(entries)) && same(k2.entries, k1.entries), 'Decrypted entries differ from the originals');
        await expectUserError(function () { return loadKeyText(t1, 'maple river candle orbiT'); }, MSG_UNLOCK_FAILED, 'Wrong passphrase');
        await expectUserError(function () { return loadKeyText(t1, 'something else entirely'); }, MSG_UNLOCK_FAILED, 'Wrong passphrase');
        assert(encryptedKeyFileName('enc-test') === 'enc-test.pmkey.json', 'Encrypted key name was ' + encryptedKeyFileName('enc-test'));
        // Through the page: protect the key, download it, and unlock it in Unmask.
        await uiMaskSample();
        const label = state.mask.projectLabel;
        $('mask-key-protect').click();
        setMaskPassphrase(TEST_PASSPHRASE);
        const ok = await downloadKey();
        const d = lastDownload();
        assert(ok && d && d.fileName === label + '.pmkey.json', 'Protected key download: ' + (d ? d.fileName : 'none') + ' ' + $('mask-key-error').textContent + $('mask-pass-error').textContent);
        const text = await d.blob.text();
        assert(JSON.parse(text).protection === PROTECTION_PASSPHRASE, 'The downloaded key is not encrypted');
        startOverUnmask();
        await loadUnmaskKeyFile(keyFile(text, d.fileName));
        assert(!$('unmask-pass-wrap').hidden && state.unmask.pendingKey && !state.unmask.key, 'Unmask did not ask for the passphrase');
        $('unmask-passphrase').value = 'not the passphrase at all';
        await unlockUnmaskKey();
        assert(!state.unmask.key && $('unmask-error').textContent === MSG_UNLOCK_FAILED, 'Wrong passphrase in Unmask: ' + $('unmask-error').textContent);
        assert($('unmask-passphrase').value === '' && !$('unmask-pass-wrap').hidden, 'After a wrong passphrase the box should be emptied for another try');
        $('unmask-passphrase').value = TEST_PASSPHRASE;
        await unlockUnmaskKey();
        assert(state.unmask.key && state.unmask.key.protection === PROTECTION_PASSPHRASE, 'The right passphrase did not unlock the key: ' + $('unmask-error').textContent);
        assert($('unmask-pass-wrap').hidden && $('unmask-passphrase').value === '', 'The passphrase box was not cleared after unlocking');
        assert(same(state.unmask.key.entries, validateKeyEntries(keyEntriesForFile(state.mask.result.entries))), 'Unlocked entries differ from the masked result');
      }
    },
    {
      name: 'Passphrase handling: used exactly as typed (a trailing space, or an accent typed as one code point vs two, does not unlock the other key); 11 characters rejected and 12 accepted, counted as code points (12 emoji accepted); a leading or trailing space shows the hint but is allowed',
      needsEncryption: true,
      fn: async function () {
        const entries = [testEntry('first', 'First-1', 'Ana')];
        const base = 'correct horse battery staple';
        const t = await encryptedKeyText(entries, base);
        assert((await loadKeyText(t, base)).entries.length === 1, 'The right passphrase did not unlock');
        await expectUserError(function () { return loadKeyText(t, base + ' '); }, MSG_UNLOCK_FAILED, 'Passphrase with an added trailing space');
        await expectUserError(function () { return loadKeyText(t, ' ' + base); }, MSG_UNLOCK_FAILED, 'Passphrase with an added leading space');
        await expectUserError(function () { return loadKeyText(t, 'Correct horse battery staple'); }, MSG_UNLOCK_FAILED, 'Passphrase with a capital letter');
        const tSpace = await encryptedKeyText(entries, base + ' ');
        assert((await loadKeyText(tSpace, base + ' ')).entries.length === 1, 'A passphrase ending in a space did not unlock its own key');
        await expectUserError(function () { return loadKeyText(tSpace, base); }, MSG_UNLOCK_FAILED, 'Passphrase without its trailing space');
        const nfc = 'café crème brûlée'.normalize('NFC');
        const nfd = 'café crème brûlée'.normalize('NFD');
        assert(nfc !== nfd, 'Test setup: the two spellings should differ');
        const tNfc = await encryptedKeyText(entries, nfc);
        const tNfd = await encryptedKeyText(entries, nfd);
        assert((await loadKeyText(tNfc, nfc)).entries.length === 1 && (await loadKeyText(tNfd, nfd)).entries.length === 1, 'An accented passphrase did not unlock its own key');
        await expectUserError(function () { return loadKeyText(tNfc, nfd); }, MSG_UNLOCK_FAILED, 'Accents typed as two code points unlocked a one-code-point key');
        await expectUserError(function () { return loadKeyText(tNfd, nfc); }, MSG_UNLOCK_FAILED, 'Accents typed as one code point unlocked a two-code-point key');
        // Length, counted in code points.
        assert(!checkNewPassphrase('a'.repeat(11), 'a'.repeat(11)).ok, '11 characters were accepted');
        assert(checkNewPassphrase('a'.repeat(11), 'a'.repeat(11)).error === MSG_PASSPHRASE_TOO_SHORT, 'Wrong message for 11 characters');
        assert(checkNewPassphrase('a'.repeat(12), 'a'.repeat(12)).ok, '12 characters were rejected');
        const emoji11 = '\u{1F600}'.repeat(11);
        const emoji12 = '\u{1F600}'.repeat(12);
        assert(emoji11.length === 22, 'Test setup: 11 emoji should be 22 code units');
        assert(!checkNewPassphrase(emoji11, emoji11).ok, '11 emoji (22 code units) were accepted');
        assert(checkNewPassphrase(emoji12, emoji12).ok, '12 emoji were rejected');
        assert(!checkNewPassphrase('é'.repeat(11), 'é'.repeat(11)).ok && checkNewPassphrase('é'.repeat(12), 'é'.repeat(12)).ok, 'Accented letters were not counted as one character each');
        const tEmoji = await encryptedKeyText(entries, emoji12);
        assert((await loadKeyText(tEmoji, emoji12)).entries.length === 1, 'A 12-emoji passphrase did not unlock its own key');
        // Confirmation is compared exactly.
        assert(checkNewPassphrase(base, base + ' ').error === MSG_PASSPHRASE_MISMATCH, 'A confirmation with an extra space was accepted');
        assert(checkNewPassphrase(nfc, nfd).error === MSG_PASSPHRASE_MISMATCH, 'A confirmation with different accent code points was accepted');
        // Leading or trailing space: hint, but allowed.
        const lead = checkNewPassphrase(' ' + base, ' ' + base);
        const trail = checkNewPassphrase(base + ' ', base + ' ');
        assert(lead.ok && lead.spaceHint && trail.ok && trail.spaceHint, 'A passphrase with a leading or trailing space was blocked or got no hint');
        assert(!checkNewPassphrase(base, base).spaceHint, 'The space hint showed for a passphrase without outer spaces');
        // Through the page.
        await uiMaskSample();
        $('mask-key-protect').click();
        setMaskPassphrase('a'.repeat(11));
        const before = (state.selfTestDownloads || []).length;
        assert(!(await downloadKey()), 'An 11-character passphrase was accepted on the page');
        assert($('mask-pass-error').textContent === MSG_PASSPHRASE_TOO_SHORT && (state.selfTestDownloads || []).length === before, 'No clear message, or a key was downloaded, for an 11-character passphrase');
        setMaskPassphrase(base, base + 'x');
        assert(!(await downloadKey()) && $('mask-pass-error').textContent === MSG_PASSPHRASE_MISMATCH, 'Mismatched passphrases were accepted on the page');
        setMaskPassphrase(base + ' ');
        assert(!$('mask-pass-space-hint').hidden && $('mask-pass-space-hint').textContent === MSG_PASSPHRASE_SPACE_HINT, 'The space hint is not shown on the page');
        assert(await downloadKey(), 'A passphrase ending in a space was blocked on the page: ' + $('mask-pass-error').textContent + $('mask-key-error').textContent);
        const pageKey = await lastDownload().blob.text();
        assert((await loadKeyText(pageKey, base + ' ')).entries.length > 0, 'The page key did not unlock with the passphrase exactly as typed');
        await expectUserError(function () { return loadKeyText(pageKey, base); }, MSG_UNLOCK_FAILED, 'The page key unlocked without the trailing space');
        setMaskPassphrase(base);
        assert($('mask-pass-space-hint').hidden, 'The space hint stayed after the space was removed');
      }
    },
    {
      name: 'Authenticated metadata: changing the project label, created, updated, salt, IV, or ciphertext of an encrypted key makes loading fail with a clear message',
      needsEncryption: true,
      fn: async function () {
        const entries = [testEntry('first', 'First-1', 'Ana'), testEntry('id', 'ID-1', '00042')];
        const t = await encryptedKeyText(entries, TEST_PASSPHRASE, 'meta-test');
        assert((await loadKeyText(t, TEST_PASSPHRASE)).entries.length === 2, 'The untouched key did not unlock');
        const o = JSON.parse(t);
        const cbytes = bytesFromStrictBase64(o.ciphertext).length;
        const changes = [
          ['project label', function (k) { k.projectLabel = 'meta-test-2'; }],
          ['created', function (k) { k.created = '2020-01-01T00:00:00.000Z'; }],
          ['updated', function (k) { k.updated = '2030-12-31T23:59:59.999Z'; }],
          ['salt', function (k) { k.salt = flipBase64Byte(k.salt, 0); }],
          ['IV', function (k) { k.iv = flipBase64Byte(k.iv, 5); }],
          ['ciphertext (data)', function (k) { k.ciphertext = flipBase64Byte(k.ciphertext, 0); }],
          ['ciphertext (authentication tag)', function (k) { k.ciphertext = flipBase64Byte(k.ciphertext, cbytes - 1); }]
        ];
        for (let i = 0; i < changes.length; i++) {
          const changed = editKey(t, changes[i][1]);
          parseKeyFile(changed); // still well-formed, so it reaches decryption
          await expectUserError(function () { return loadKeyText(changed, TEST_PASSPHRASE); }, MSG_UNLOCK_FAILED, 'Changed ' + changes[i][0]);
        }
        return changes.length + ' changes detected';
      }
    },
    {
      name: 'Encryption parameters checked before key derivation: iterations other than 600000 (including a huge one), invalid base64, a salt that isn\'t 16 bytes, an IV that isn\'t 12 bytes, a ciphertext shorter than 16 bytes, and a malformed date (in either format) are each rejected with a specific message before any passphrase is asked for or key derivation runs',
      fn: async function () {
        const goodText = JSON.stringify(fakeEncryptedKeyObject());
        const start = cryptoStats.derivations;
        assert(parseKeyFile(goodText).protection === PROTECTION_PASSPHRASE, 'A well-formed encrypted key was rejected');
        const salt = zeroBase64(SALT_BYTES); // "AAAAAAAAAAAAAAAAAAAAAA=="
        const enc = [
          ['iterations 100000', function (k) { k.iterations = 100000; }, /"iterations"/],
          ['iterations 600001', function (k) { k.iterations = 600001; }, /"iterations"/],
          ['huge iterations', function (k) { k.iterations = 1e15; }, /"iterations"/],
          ['iterations as text', function (k) { k.iterations = '600000'; }, /"iterations"/],
          ['iterations missing', function (k) { delete k.iterations; }, /missing: iterations/],
          ['salt with a space', function (k) { k.salt = salt.slice(0, 8) + ' ' + salt.slice(8); }, /"salt".*base64/],
          ['salt with a line break', function (k) { k.salt = salt.slice(0, 8) + '\n' + salt.slice(8); }, /"salt".*base64/],
          ['salt without padding', function (k) { k.salt = salt.replace(/=+$/, ''); }, /"salt".*base64/],
          ['salt with a URL-safe character', function (k) { k.salt = '-' + salt.slice(1); }, /"salt".*base64/],
          ['salt with stray bits in the padding', function (k) { k.salt = salt.slice(0, 21) + 'B=='; }, /"salt".*base64/],
          ['iv with an illegal character', function (k) { k.iv = '*' + k.iv.slice(1); }, /"iv".*base64/],
          ['ciphertext that is not base64', function (k) { k.ciphertext = 'not base64!'; }, /ciphertext.*base64/],
          ['salt of 15 bytes', function (k) { k.salt = zeroBase64(15); }, /"salt" is 15 bytes.*16/],
          ['salt of 17 bytes', function (k) { k.salt = zeroBase64(17); }, /"salt" is 17 bytes.*16/],
          ['IV of 11 bytes', function (k) { k.iv = zeroBase64(11); }, /"iv" is 11 bytes.*12/],
          ['IV of 16 bytes', function (k) { k.iv = zeroBase64(16); }, /"iv" is 16 bytes.*12/],
          ['ciphertext of 15 bytes', function (k) { k.ciphertext = zeroBase64(15); }, /too short/],
          ['empty ciphertext', function (k) { k.ciphertext = ''; }, /too short/],
          ['created without milliseconds', function (k) { k.created = '2026-10-27T12:00:00Z'; }, /"created"/],
          ['created as a date only', function (k) { k.created = '2026-10-27'; }, /"created"/],
          ['created with month 13', function (k) { k.created = '2026-13-01T00:00:00.000Z'; }, /"created"/],
          ['created on February 30', function (k) { k.created = '2026-02-30T00:00:00.000Z'; }, /"created"/],
          ['updated with a time zone offset', function (k) { k.updated = '2026-10-27T12:00:00.000+00:00'; }, /"updated"/],
          ['updated as a number', function (k) { k.updated = 1761566400000; }, /"updated"/]
        ];
        for (let i = 0; i < enc.length; i++) {
          const text = editKey(goodText, enc[i][1]);
          await expectUserError(function () { return parseKeyFile(text); }, enc[i][2], 'Encrypted key, ' + enc[i][0]);
          // The full load stops at the same point, even with a passphrase supplied.
          await expectUserError(function () { return loadKeyText(text, TEST_PASSPHRASE); }, enc[i][2], 'Encrypted key (full load), ' + enc[i][0]);
        }
        // Malformed dates in an unencrypted key.
        const plainText = await unencryptedKeyText([testEntry('first', 'First-1', 'Ana')]);
        const plain = [
          ['created without milliseconds', function (k) { k.created = '2026-10-27T12:00:00Z'; }, /"created"/],
          ['created in local time', function (k) { k.created = '2026-10-27T12:00:00.000'; }, /"created"/],
          ['updated as words', function (k) { k.updated = 'yesterday'; }, /"updated"/],
          ['updated missing', function (k) { delete k.updated; }, /missing: updated/]
        ];
        for (let i = 0; i < plain.length; i++) {
          const text = editKey(plainText, plain[i][1]);
          await expectUserError(function () { return loadKeyText(text); }, plain[i][2], 'Unencrypted key, ' + plain[i][0]);
        }
        assert(cryptoStats.derivations === start, 'Key derivation ran ' + (cryptoStats.derivations - start) + ' times for keys that should have been rejected first');
        // On the page: a damaged encrypted key is rejected without asking for a passphrase.
        startOverUnmask();
        await loadUnmaskKeyFile(keyFile(editKey(goodText, function (k) { k.iterations = 1e15; })));
        assert($('unmask-pass-wrap').hidden && !state.unmask.pendingKey, 'The page asked for a passphrase for a key with a huge iteration count');
        assert(/"iterations"/.test($('unmask-error').textContent), 'The page did not explain the problem: ' + $('unmask-error').textContent);
        await loadUnmaskKeyFile(keyFile(editKey(goodText, function (k) { k.iv = zeroBase64(16); })));
        assert($('unmask-pass-wrap').hidden && /"iv"/.test($('unmask-error').textContent), 'The page asked for a passphrase for a key with a wrong IV size');
        assert(cryptoStats.derivations === start, 'Key derivation ran on the page for a damaged key');
        return (enc.length + plain.length) + ' damaged keys rejected with no key derivation';
      }
    },
    {
      name: 'No unencrypted fallback: an encrypted key that fails to decrypt is never read as unencrypted, including when an "entries" field has been added or "protection" has been changed to "none"',
      needsEncryption: true,
      fn: async function () {
        const entries = [testEntry('first', 'First-1', 'Ana'), testEntry('last', 'Last-1', 'Lee')];
        const t = await encryptedKeyText(entries, TEST_PASSPHRASE);
        const readable = keyEntriesForFile(entries);
        const start = cryptoStats.derivations;
        const cases = [
          ['an "entries" field added', function (k) { k.entries = readable; }, /readable list of labels/],
          ['"protection" changed to "none"', function (k) { k.protection = PROTECTION_NONE; }, /not protected by a passphrase, but it also contains encryption data/],
          ['"protection" changed to "none" and "entries" added', function (k) { k.protection = PROTECTION_NONE; k.entries = readable; }, /encryption data/]
        ];
        for (let i = 0; i < cases.length; i++) {
          const text = editKey(t, cases[i][1]);
          await expectUserError(function () { return loadKeyText(text); }, cases[i][2], cases[i][0] + ' (no passphrase)');
          await expectUserError(function () { return loadKeyText(text, TEST_PASSPHRASE); }, cases[i][2], cases[i][0] + ' (with the passphrase)');
          startOverUnmask();
          await loadUnmaskKeyFile(keyFile(text));
          assert(!state.unmask.key && !state.unmask.pendingKey && $('unmask-pass-wrap').hidden, 'The page loaded or asked about a key with ' + cases[i][0]);
        }
        assert(cryptoStats.derivations === start, 'Key derivation ran for a key with mixed-up fields');
        // A wrong passphrase stops: nothing is read from the key.
        const withEntries = editKey(t, function (k) { k.entries = readable; });
        await expectUserError(function () { return unlockKey(parseKeyFile(t), 'wrong passphrase here'); }, MSG_UNLOCK_FAILED, 'Wrong passphrase');
        let parsedBad = null;
        try { parsedBad = parseKeyFile(withEntries); } catch (e) { parsedBad = null; }
        assert(parsedBad === null, 'A key with both encrypted data and readable entries was accepted');
      }
    },
    {
      name: 'Invalid keys in either format: each entry problem (unknown type, label that doesn\'t fit its type, empty original, duplicate label, same original under two labels) is rejected in an unencrypted key and inside a correctly encrypted key; unknown "protection" values and mode/field mismatches are rejected; a prototype TEST key gets the prototype message',
      needsEncryption: true,
      fn: async function () {
        const good = [
          testEntry('first', 'First-1', 'Joe'),
          testEntry('first', 'First-2', 'JOE'),
          testEntry('email', 'Email-1@masked.example', 'a.lee@school.example.edu')
        ];
        function variant(change) {
          const list = keyEntriesForFile(good);
          change(list);
          return list;
        }
        const entryCases = [
          ['unknown type', variant(function (l) { l[0].type = 'nickname'; }), /unknown type/],
          ['label of the wrong type', variant(function (l) { l[0].label = 'Last-1'; }), /doesn't fit/],
          ['padded label number', variant(function (l) { l[0].label = 'First-01'; }), /doesn't fit/],
          ['bad email label', variant(function (l) { l[2].label = 'Email-1@nodot'; }), /doesn't fit/],
          ['empty original', variant(function (l) { l[0].original = '  '; }), /no original/],
          ['missing original', variant(function (l) { delete l[0].original; }), /no original/],
          ['duplicate label', variant(function (l) { l[1].label = 'First-1'; }), /same label/],
          ['same original under two labels', variant(function (l) { l[1].original = 'Joe'; }), /two labels/]
        ];
        assert((await loadKeyText(await unencryptedKeyText(good))).entries.length === 3, 'A valid unencrypted key was rejected');
        assert((await loadKeyText(await encryptedKeyText(good, TEST_PASSPHRASE), TEST_PASSPHRASE)).entries.length === 3, 'A valid encrypted key was rejected');
        for (let i = 0; i < entryCases.length; i++) {
          const c = entryCases[i];
          const plainText = await unencryptedKeyText(c[1]);
          await expectUserError(function () { return loadKeyText(plainText); }, c[2], 'Unencrypted key, ' + c[0]);
          const encText = await encryptedKeyText(c[1], TEST_PASSPHRASE);
          const err = await expectUserError(function () { return loadKeyText(encText, TEST_PASSPHRASE); }, c[2], 'Encrypted key, ' + c[0]);
          assert(err.message !== MSG_UNLOCK_FAILED, 'Encrypted key, ' + c[0] + ': it should unlock and then fail the entry check');
        }
        const plainGood = await unencryptedKeyText(good);
        const encGood = await encryptedKeyText(good, TEST_PASSPHRASE);
        const modeCases = [
          ['protection "aes"', plainGood, function (k) { k.protection = 'aes'; }, /"protection" setting/],
          ['protection "None"', plainGood, function (k) { k.protection = 'None'; }, /"protection" setting/],
          ['protection "passphrase " with a space', encGood, function (k) { k.protection = 'passphrase '; }, /"protection" setting/],
          ['protection empty', plainGood, function (k) { k.protection = ''; }, /"protection" setting/],
          ['protection null', plainGood, function (k) { k.protection = null; }, /"protection" setting/],
          ['protection true', encGood, function (k) { k.protection = true; }, /"protection" setting/],
          ['unencrypted key with a salt', plainGood, function (k) { k.salt = zeroBase64(16); }, /encryption data \(salt\)/],
          ['unencrypted key with iterations', plainGood, function (k) { k.iterations = KDF_ITERATIONS; }, /encryption data \(iterations\)/],
          ['unencrypted key without entries', plainGood, function (k) { delete k.entries; }, /missing: entries/],
          ['unencrypted key with an extra field', plainGood, function (k) { k.warning = 'TEST BUILD ONLY'; }, /recognize: warning\. .*edited or made by another program/],
          ['encrypted key without an IV', encGood, function (k) { delete k.iv; }, /missing: iv/],
          ['encrypted key without ciphertext', encGood, function (k) { delete k.ciphertext; }, /missing: ciphertext/],
          ['encrypted key with an extra field', encGood, function (k) { k.note = 'hello'; }, /recognize: note\. .*edited or made by another program/],
          ['project label that is not text', plainGood, function (k) { k.projectLabel = 42; }, /project label/]
        ];
        for (let i = 0; i < modeCases.length; i++) {
          const c = modeCases[i];
          const text = editKey(c[1], c[2]);
          await expectUserError(function () { return loadKeyText(text, TEST_PASSPHRASE); }, c[3], c[0]);
        }
        // A key exactly as the early test build (build steps 1 and 2) wrote it.
        const prototypeKey = JSON.stringify({
          format: KEY_FORMAT_NAME,
          version: KEY_FORMAT_VERSION,
          warning: 'TEST BUILD ONLY. NOT ENCRYPTED. This file contains real values. Never upload it to an AI.',
          projectLabel: 'masked-2026-10-26',
          created: '2026-10-26T15:00:00.000Z',
          updated: '2026-10-26T15:00:00.000Z',
          entries: keyEntriesForFile(good)
        }, null, 2);
        await expectUserError(function () { return loadKeyText(prototypeKey); }, MSG_PROTOTYPE_KEY, 'Prototype TEST key');
        startOverUnmask();
        await loadUnmaskKeyFile(keyFile(prototypeKey, 'masked-2026-10-26_TEST-KEY-UNENCRYPTED.json'));
        assert(!state.unmask.key && $('unmask-error').textContent === MSG_PROTOTYPE_KEY, 'The page did not show the prototype message: ' + $('unmask-error').textContent);
        return (entryCases.length * 2 + modeCases.length + 1) + ' invalid keys rejected';
      }
    },
    {
      name: 'Earlier copies: after an unencrypted key download, downloading an encrypted key shows the message about deleting the earlier unprotected copy',
      needsEncryption: true,
      fn: async function () {
        await uiMaskSample();
        const protect = $('mask-key-protect');
        // Protected first, with no earlier unprotected copy: no message.
        protect.click();
        setMaskPassphrase(TEST_PASSPHRASE);
        assert(await downloadKey(), 'The first protected key was not downloaded');
        const first = JSON.parse(await lastDownload().blob.text());
        assert($('mask-earlier-copy').hidden, 'The earlier-copy message showed although no unprotected key was downloaded');
        // Then an unprotected copy.
        protect.click();
        assert(await downloadKey(), 'The unprotected key was not downloaded');
        assert(lastDownload().fileName === state.mask.projectLabel + '_UNENCRYPTED.pmkey.json', 'Unprotected key name was ' + lastDownload().fileName);
        assert($('mask-earlier-copy').hidden, 'The earlier-copy message showed after an unprotected download');
        // Then protected again: now the message shows.
        protect.click();
        setMaskPassphrase(TEST_PASSPHRASE);
        assert(await downloadKey(), 'The second protected key was not downloaded');
        const last = JSON.parse(await lastDownload().blob.text());
        assert(!$('mask-earlier-copy').hidden && $('mask-earlier-copy').textContent === MSG_EARLIER_UNPROTECTED_COPY, 'The earlier-copy message was not shown');
        // Same key saved again in this session: "created" is kept, salt and IV are new.
        assert(last.created === first.created, '"created" changed between saves of the same key');
        assert(last.salt !== first.salt && last.iv !== first.iv, 'A later save reused the salt or IV');
        startOverMask();
        assert($('mask-earlier-copy').hidden, '"Start over" did not clear the message');
      }
    },
    {
      name: 'Encryption unavailable (simulated): the protection box is disabled with the unavailability message; loading an encrypted key stops with that message; masking, saving, and unmasking with an unencrypted key still work',
      fn: async function () {
        const fakeEnc = JSON.stringify(fakeEncryptedKeyObject());
        const start = cryptoStats.derivations;
        setCapabilities({ random: caps.detected.random, encryption: false });
        try {
          assert(!$('encryption-unavailable').hidden && $('encryption-unavailable').textContent === MSG_ENCRYPTION_UNAVAILABLE, 'The page-wide message is not shown');
          await uiMaskSample();
          const protect = $('mask-key-protect');
          assert(protect.disabled && !protect.checked, 'The protection box is not disabled');
          assert(!$('mask-protect-unavailable').hidden && $('mask-protect-unavailable').textContent === MSG_ENCRYPTION_UNAVAILABLE, 'The message next to the box is not shown');
          protect.click();
          assert(!protect.checked && $('mask-pass-fields').hidden, 'The disabled box could still be checked');
          assert(await downloadKey(), 'Saving an unencrypted key failed: ' + $('mask-key-error').textContent);
          const d = lastDownload();
          assert(/_UNENCRYPTED\.pmkey\.json$/.test(d.fileName), 'Key name was ' + d.fileName);
          const keyText = await d.blob.text();
          await expectUserError(function () {
            return buildKeyFileText({ projectLabel: 'x', entries: state.mask.result.entries, protection: PROTECTION_PASSPHRASE, passphrase: TEST_PASSPHRASE });
          }, MSG_ENCRYPTION_UNAVAILABLE, 'Saving a protected key');
          // Unmask with the unencrypted key.
          startOverUnmask();
          await loadUnmaskKeyFile(keyFile(keyText, d.fileName));
          assert(state.unmask.key, 'The unencrypted key did not load: ' + $('unmask-error').textContent);
          const entry = state.unmask.key.entries[0];
          $('unmask-text').value = 'A note about ' + entry.label + '.';
          await handleUnmaskUseText();
          await applyUnmaskChecked();
          assert($('unmask-out-text-area').value === 'A note about ' + entry.original + '.', 'Unmasking did not work: ' + $('unmask-out-text-area').value);
          // An encrypted key stops with the message, before any passphrase or derivation.
          await expectUserError(function () { return loadKeyText(fakeEnc, TEST_PASSPHRASE); }, MSG_ENCRYPTION_UNAVAILABLE, 'Loading an encrypted key');
          startOverUnmask();
          await loadUnmaskKeyFile(keyFile(fakeEnc));
          assert($('unmask-error').textContent === MSG_ENCRYPTION_UNAVAILABLE, 'The page showed: ' + $('unmask-error').textContent);
          assert($('unmask-pass-wrap').hidden && !state.unmask.pendingKey && !state.unmask.key, 'The page asked for a passphrase anyway');
          assert(cryptoStats.derivations === start, 'Key derivation ran while encryption was unavailable');
        } finally {
          restoreDetectedCapabilities();
          startOverMask();
          startOverUnmask();
        }
        assert($('encryption-unavailable').hidden === caps.detected.encryption, 'The real setting was not put back');
      }
    },
    {
      name: 'Secure randomness unavailable (simulated, separately from encryption): masking and all key saving are disabled with the secure-randomness message; unmasking with an unencrypted key still works; Math.random is never used as a substitute',
      fn: async function () {
        // Made with real randomness before the simulation starts.
        const s = await sampleMasked();
        const keyText = await unencryptedKeyText(s.result.entries, 'random-test');
        const entry = s.result.entries[0];
        startOverMask();
        startOverUnmask();
        const realMathRandom = Math.random;
        let mathRandomCalls = 0;
        Math.random = function () { mathRandomCalls++; return realMathRandom(); };
        setCapabilities({ random: false, encryption: caps.detected.encryption });
        try {
          assert(!$('random-unavailable').hidden && $('random-unavailable').textContent === MSG_RANDOM_UNAVAILABLE, 'The page-wide message is not shown');
          assert($('mask-file').disabled && $('mask-load-sample').disabled && $('mask-run').disabled, 'Masking controls are not disabled');
          assert($('mask-download-key').disabled && $('mask-key-protect').disabled, 'Key saving controls are not disabled');
          assert(!$('mask-key-random-unavailable').hidden, 'The message is not shown next to the key download');
          await expectUserError(function () { return maskStructured(s.table, s.types, { emailDomain: DEFAULT_EMAIL_DOMAIN }); }, MSG_RANDOM_UNAVAILABLE, 'Masking');
          await expectUserError(function () { return maskForTest(['First'], [['Ann']], ['first']); }, MSG_RANDOM_UNAVAILABLE, 'Masking a single value');
          await expectUserError(function () { return unencryptedKeyText(s.result.entries); }, MSG_RANDOM_UNAVAILABLE, 'Saving an unencrypted key');
          await expectUserError(function () { return encryptedKeyText(s.result.entries, TEST_PASSPHRASE); }, MSG_RANDOM_UNAVAILABLE, 'Saving an encrypted key');
          await expectUserError(function () { return randomInt(10); }, MSG_RANDOM_UNAVAILABLE, 'A random number');
          await expectUserError(function () { return randomBytes(16); }, MSG_RANDOM_UNAVAILABLE, 'Random bytes');
          // Even if someone gets past the disabled buttons, nothing is masked.
          await handleLoadSample();
          $('mask-confirm-types').checked = true;
          await runMask();
          assert(!state.mask.result && $('mask-error').textContent === MSG_RANDOM_UNAVAILABLE, 'Masking ran anyway: ' + $('mask-error').textContent);
          // Unmasking with an unencrypted key still works.
          assert(!$('unmask-key-file').disabled && !$('unmask-text').disabled, 'Unmask controls are disabled');
          await loadUnmaskKeyFile(keyFile(keyText, 'random-test_UNENCRYPTED.pmkey.json'));
          assert(state.unmask.key, 'The unencrypted key did not load: ' + $('unmask-error').textContent);
          $('unmask-text').value = 'Check on ' + entry.label + ' today.';
          await handleUnmaskUseText();
          await applyUnmaskChecked();
          assert($('unmask-out-text-area').value === 'Check on ' + entry.original + ' today.', 'Unmasking did not work: ' + $('unmask-out-text-area').value);
          assert(mathRandomCalls === 0, 'Math.random was called ' + mathRandomCalls + ' times');
        } finally {
          Math.random = realMathRandom;
          restoreDetectedCapabilities();
          startOverMask();
          startOverUnmask();
        }
        assert(!$('mask-load-sample').disabled === caps.detected.random, 'The real setting was not put back');
      }
    },
    {
      name: 'Page is in a secure context with secure randomness and Web Crypto (needed for passphrase protection)',
      fn: async function () {
        assert(checkSecureContext(), 'window.isSecureContext, crypto.getRandomValues, or crypto.subtle is missing');
      }
    },
    // ---------------- Build step 4: free text, extra words, leak check ----------------
    {
      name: 'Free text: "will" and "Lincoln Elementary" are unchanged after masking; lowercase "joe" is in "Needs a look" and is masked when approved (and left as it is when unchecked)',
      fn: async function () {
        const s = await sampleMasked();
        const c = s.table.headers.indexOf('Comments');
        assert(s.types[c] === 'free', 'Comments should be suggested as Free text');
        const out = function (r) { return s.result.outRows[r][c]; };
        assert(out(6) === 'They will finish the project at Lincoln Elementary.', 'Row 7 comment changed: ' + out(6));
        assert(out(5) === 'Will is a strong helper in class.', '"Will" at the start of a sentence should be left for review: ' + out(5));
        const willOcc = s.result.free.occ.filter(function (o) { return o.row === 5 && o.text === 'Will'; })[0];
        assert(willOcc && willOcc.confidence === 'look' && !willOcc.checked && willOcc.reason === 'common', '"Will is..." should be in Needs a look, unchecked');
        const joe = s.result.free.occ.filter(function (o) { return o.row === 1 && o.text === 'joe'; })[0];
        assert(joe && joe.confidence === 'look' && joe.checked, 'Lowercase "joe" should be in Needs a look, checked');
        const joeEntry = entriesByLabel(s.result.entries).get(joe.replacement);
        assert(joeEntry && joeEntry.original === 'Joe', '"joe" should get Joe\'s label, got ' + joe.replacement);
        assert(out(1) === 'Check on ' + joe.replacement + ' after lunch.', 'Approved "joe" was not masked: ' + out(1));
        assert(out(3).indexOf('Smith') === -1 && /^First-\d+ Last-\d+'s mom/.test(out(3)), 'Full name with possessive: ' + out(3));
        assert(/^First-\d+'s science/.test(out(2)), 'Possessive "José\'s": ' + out(2));
        assert(out(10) === 'Joey needs extra time on tests.', '"Joey" is not "Joe" and must not be masked: ' + out(10));
        // Unchecked: left as it is, and the leak check treats it as reviewed (not a blocker).
        joe.checked = false;
        await reapplyFreeText(s.result);
        assert(out(1) === 'Check on joe after lunch.', 'Unchecked "joe" was changed: ' + out(1));
        assert(!s.result.leak.blockers.some(function (g) { return g.kind === 'original' && g.value === 'Joe'; }), 'A place unchecked during review became a blocker');
      }
    },
    {
      name: 'Leak check on the sample: the planted email and ID are BLOCKERS even though their cell also contains a label, and downloads stay off until they are fixed; the 5-digit score is a warning only',
      fn: async function () {
        await uiMaskSample(true);
        const m = state.mask;
        const pc = m.table.headers.indexOf('Parent Contact');
        const kinds = function () { return m.result.leak.blockers.map(function (g) { return g.kind + ':' + g.value; }).sort(); };
        assert(same(kinds(), ['email:rgarcia.family@example.org', 'original:000789', 'original:García']), 'Blockers were ' + kinds().join(', '));
        assert(!canDownload() && $('mask-download-file').disabled && $('mask-download-key').disabled, 'Downloads are on although there are blockers');
        assert(!$('mask-download-gate').hidden, 'No message says why downloads are off');
        // Fix the last name only: the cell now contains a label, and the email and ID still block.
        const g1 = m.result.leak.blockers.filter(function (g) { return g.value === 'García'; })[0];
        await fixMaskEverywhere(g1);
        const cell = m.result.outRows[2][pc];
        assert(/^Call the Last-\d+ family at rgarcia\.family@example\.org about 000789$/.test(cell), 'Parent Contact cell after masking the name: ' + cell);
        assert(same(kinds(), ['email:rgarcia.family@example.org', 'original:000789']), 'After masking the name, blockers were ' + kinds().join(', '));
        $('mask-reviewed').checked = true;
        $('mask-reviewed').dispatchEvent(new Event('change'));
        assert(!canDownload() && $('mask-download-file').disabled, 'Ticking "I have reviewed" turned downloads on despite blockers');
        assert(!downloadMaskedFile() && !(await downloadKey()), 'A download worked despite blockers');
        // The 5-digit score is a warning, not a blocker.
        const rp = m.table.headers.indexOf('Reading Points');
        const rpWarn = m.result.leak.warnings.filter(function (w) { return w.col === rp; })[0];
        assert(rpWarn && rpWarn.kinds.some(function (k) { return k.kind === 'digits' && k.examples[0].match === '12450'; }), 'The 5-digit score is not listed as a warning');
        assert(!m.result.leak.blockers.some(function (g) { return g.col === rp; }), 'The 5-digit score is a blocker');
        // Fix the rest with "Mask it everywhere".
        for (const v of ['000789', 'rgarcia.family@example.org']) {
          await fixMaskEverywhere(m.result.leak.blockers.filter(function (g) { return g.value === v; })[0]);
        }
        assert(m.result.leak.blockers.length === 0, 'Blockers left: ' + kinds().join(', '));
        const fixed = m.result.outRows[2][pc];
        const idEntry = m.result.entries.filter(function (e) { return e.original === '000789'; })[0];
        const emailEntry = m.result.entries.filter(function (e) { return e.original === 'rgarcia.family@example.org'; })[0];
        assert(idEntry && idEntry.type === 'id' && emailEntry && emailEntry.type === 'email', 'The fixed values were not added to the key with the right type');
        assert(fixed === 'Call the ' + m.result.entries.filter(function (e) { return e.original === 'García'; })[0].label + ' family at ' + emailEntry.label + ' about ' + idEntry.label, 'Fixed cell: ' + fixed);
        assert(m.result.outRows[2][0] === idEntry.label, 'The ID in the Parent Contact cell did not get the same label as the Student ID column');
        // Fixing re-masks, so the review box must be ticked again.
        assert(!$('mask-reviewed').checked && !canDownload(), 'The review box should be cleared after the file changed');
        $('mask-reviewed').checked = true;
        $('mask-reviewed').dispatchEvent(new Event('change'));
        assert(canDownload() && $('mask-download-file').disabled && !$('mask-download-key').disabled, 'Downloads are still off: ' + downloadBlockedReason());
        assert(await downloadKey() && !$('mask-download-file').disabled, 'The key did not turn on the masked file');
        assert(downloadMaskedFile() && lastDownload().kind === 'masked', 'The masked file did not download');
        // Since build step 5 the sample is an .xlsx, so the masked file is read back cell by cell.
        assert(/_MASKED\.xlsx$/.test(lastDownload().fileName), 'Masked file name was ' + lastDownload().fileName);
        const back = await readXlsxForTest(lastDownload().blob);
        const text = allXlsxCells(back.data).map(function (x) { return String(x.cell.v) + ' ' + String(x.cell.w); }).join('\n') + back.sheetXml;
        assert(text.indexOf('rgarcia') === -1 && text.indexOf('García') === -1 && text.indexOf('000789') === -1, 'The masked file still contains a fixed value');
      }
    },
    {
      name: 'Leak check: "Remove this column" and "Go back to column types" work; the reviewed box is required; changed free-text checkboxes must be applied before downloading',
      fn: async function () {
        await uiMaskSample(true);
        const m = state.mask;
        const pc = m.table.headers.indexOf('Parent Contact');
        const btns = Array.from($('mask-leak').querySelectorAll('button'));
        assert(btns.some(function (b) { return b.textContent === 'Mask it everywhere'; }) && btns.some(function (b) { return b.textContent === 'Remove this column'; }) && btns.some(function (b) { return b.textContent === 'Go back to column types'; }), 'A blocker is missing one of its three fix buttons');
        btns.filter(function (b) { return b.textContent === 'Go back to column types'; })[0].click();
        assert(document.activeElement === $('col-type-' + pc), '"Go back to column types" did not move to the Parent Contact type');
        btns.filter(function (b) { return b.textContent === 'Remove this column'; })[0].click();
        for (let i = 0; i < 200 && (state.busy || m.result === null || m.result.leak.blockers.length); i++) await nextTick();
        assert(m.columnTypes[pc] === 'remove' && $('col-type-' + pc).value === 'remove', 'The column was not set to Remove');
        assert(m.result.leak.blockers.length === 0 && m.result.outHeader.indexOf('Parent Contact') === -1, 'Removing the column did not clear the blockers');
        assert(!canDownload() && /reviewed the warnings/.test(downloadBlockedReason()), 'Downloads should wait for the review box');
        const warnBtns = Array.from($('mask-leak').querySelectorAll('button')).filter(function (b) { return b.textContent === 'Add words to "Extra words to mask"'; });
        assert(warnBtns.length > 0, 'Warnings have no link to the Extra words box');
        warnBtns[0].click();
        assert(document.activeElement === $('mask-extra-words') && $('mask-extra-words').closest('details').open, 'The Extra words link did not open the box');
        $('mask-reviewed').checked = true;
        $('mask-reviewed').dispatchEvent(new Event('change'));
        assert(canDownload(), 'Downloads are off: ' + downloadBlockedReason());
        // Change a free-text checkbox on the page: downloads wait for "Apply checked".
        const section = $('mask-freetext').querySelector('details.rr-section');
        assert(section && section.open, 'The "Needs a look" section is not open');
        const joeLabel = Array.from(section.querySelectorAll('.rr-group-label')).filter(function (l) { return l.textContent.indexOf('"joe" →') === 0; })[0];
        assert(joeLabel, 'No "joe" group in Needs a look');
        joeLabel.querySelector('input').click();
        assert(m.reviewDirty && !canDownload() && /Apply checked/.test(downloadBlockedReason()), 'Changed checkboxes did not turn downloads off');
        assert(await applyMaskReview(), 'Apply checked failed');
        const c = m.table.headers.indexOf('Comments');
        const k = m.result.outInputCols.indexOf(c);
        assert(m.result.outRows[1][k] === 'Check on joe after lunch.', 'The unchecked place was masked: ' + m.result.outRows[1][k]);
        assert(m.result.leak.blockers.length === 0, 'The reviewed place became a blocker');
        assert(!$('mask-reviewed').checked, 'The review box should be cleared after applying changes');
        // The choice is kept when the file is masked again.
        const lp = m.table.headers.indexOf('Percent Correct');
        await fixRemoveColumn(lp);
        const k2 = m.result.outInputCols.indexOf(c);
        assert(m.result.outRows[1][k2] === 'Check on joe after lunch.', 'The review choice was lost after masking again');
      }
    },
    {
      name: 'Social Security numbers (rule adapted from Redactor): valid numbers with dashes or spaces are blockers; impossible ones (000, 666, 9xx, 00 in the middle, 0000 at the end) and look-alikes are not; a 9-digit number without separators is a digit-string warning; "Mask it everywhere" masks it as an ID',
      fn: async function () {
        const cells = [
          ['123-45-6789', 'ssn'], ['123 45 6789', 'ssn'], ['SSN: 219-09-9999.', 'ssn'], ['(078-05-1120)', 'ssn'],
          ['000-12-3456', ''], ['666-12-3456', ''], ['900-12-3456', ''], ['987-65-4321', ''], ['123-00-4567', ''], ['123-45-0000', ''],
          ['123-45-678', ''], ['1123-45-6789', ''], ['123-45-67890', 'digits'], ['123-45 6789', ''], ['A123-45-6789', ''], ['5-123-45-6789', ''], ['123-45-6789-1', ''],
          ['123456789', 'digits']
        ];
        const rows = cells.map(function (c) { return ['Ana', c[0]]; });
        const r = await maskForTest(['First', 'Code'], rows, ['first', 'keep']);
        const collect = [];
        await runLeakCheck(Object.assign(leakContext(r), { collect: collect }));
        cells.forEach(function (c, i) {
          const got = collect.filter(function (f) { return f.r === i && f.k === 1 && f.start >= 0; }).map(function (f) { return f.kind; });
          assert(same(got, c[1] ? [c[1]] : []), '"' + c[0] + '": expected ' + (c[1] || 'nothing') + ', got ' + (got.join(', ') || 'nothing'));
        });
        const r2 = await maskForTest(['First', 'Code'], rows, ['first', 'keep'], { emailDomain: DEFAULT_EMAIL_DOMAIN, everywhere: [{ type: 'id', text: '123-45-6789' }] });
        const e = r2.entries.filter(function (x) { return x.original === '123-45-6789'; })[0];
        assert(e && e.type === 'id', 'The SSN was not added to the key as an ID');
        assert(r2.outRows[0][1] === e.label, 'The SSN was not masked: ' + r2.outRows[0][1]);
        assert(!r2.leak.blockers.some(function (g) { return g.value === '123-45-6789'; }), 'The masked SSN is still a blocker');
        return cells.length + ' cases checked';
      }
    },
    {
      name: 'Email addresses (pattern from Redactor): any email that is not a label email is a blocker, in any column, even next to a label; label emails are not',
      fn: async function () {
        const cells = [
          ['a.b@school.example.org', true], ['First.Last+tag@sub.school.example.org', true], ['UPPER@EXAMPLE.COM', true],
          ['write to x_y%z@mail-host.example.co now', true], ['Email-2@other.example', true],
          ['Email-2@masked.example', false], ['no email here: a@b', false], ['x@y.c', false], ['@handle', false]
        ];
        const rows = cells.map(function (c) { return ['Ana', c[0]]; });
        const r = await maskForTest(['First', 'Contact'], rows, ['first', 'keep']);
        const collect = [];
        await runLeakCheck(Object.assign(leakContext(r), { collect: collect }));
        cells.forEach(function (c, i) {
          const got = collect.filter(function (f) { return f.r === i && f.kind === 'email'; }).length;
          assert(got === (c[1] ? 1 : 0), '"' + c[0] + '": ' + got + ' email blockers');
        });
        // An email in a free-text cell next to a label is still a blocker.
        const r2 = await maskForTest(['First', 'Notes'], [['Ana', 'Ana wrote from ana.home@example.net today.']], ['first', 'free']);
        assert(/^First-\d+ wrote from ana\.home@example\.net today\.$/.test(r2.outRows[0][1]), 'Free-text cell (a name inside an unknown address must not be masked): ' + r2.outRows[0][1]);
        const r3 = await maskForTest(['First', 'Notes'], [['Ana', 'Ana wrote from ana.home@example.net today.']], ['first', 'free'],
          { emailDomain: DEFAULT_EMAIL_DOMAIN, everywhere: [{ type: 'email', text: 'ana.home@example.net' }] });
        assert(/^First-\d+ wrote from Email-\d+@masked\.example today\.$/.test(r3.outRows[0][1]) && r3.leak.blockers.length === 0, '"Mask it everywhere" did not fix the address: ' + r3.outRows[0][1]);
        assert(r2.leak.blockers.length === 1 && r2.leak.blockers[0].kind === 'email', 'The email next to a label was not a blocker');
      }
    },
    {
      name: 'Contact details (idea from Shush): in free-text and kept columns, phone numbers, street addresses, birthdates and short IDs after a cue word, and names after a title are warnings, never blockers; a titled name already masked to a label is not; look-alikes are not',
      fn: async function () {
        // [cell text, expected warning kind ('' = nothing), the exact text that must be reported]
        const cells = [
          ['Call (555) 010-2671 after 3', 'phone', '(555) 010-2671'], ['Call 555-010-2671.', 'phone', '555-010-2671'],
          ['Call 555.010.2671', 'phone', '555.010.2671'], ['Call +1 555-010-2671', 'phone', '+1 555-010-2671'],
          ['Lives at 42 Maple Street now', 'address', '42 Maple Street'], ['Moved to 1187 Cedar Grove Ave', 'address', '1187 Cedar Grove Ave'],
          ['Notes: DOB: 3/14/2015', 'birthdate', '3/14/2015'], ['She was born on June 2, 2015', 'birthdate', 'June 2, 2015'],
          ['Her birthday is March 14', 'birthdate', 'March 14'],
          ['Student number 4821', 'id-cue', '4821'], ['Lunch PIN 4471', 'id-cue', '4471'], ['ID# 0417', 'id-cue', '0417'],
          ['Met with Ms. Adaeze Whitfield', 'title-name', 'Adaeze Whitfield'], ['Ask Coach Darnell', 'title-name', 'Darnell'],
          ['Read 2024 2025 2026 minutes', ''], ['Covers pages 120-145', ''], ['Finished 42 worksheets on the street project', ''],
          ['The birthday party is Friday', ''], ['ID cards are due soon', ''], ['Lunch number 7 is vegetarian', ''], ['Dr. appointment on Tuesday', '']
        ];
        const r = await maskForTest(['First', 'Comments', 'Memo'], cells.map(function (c) { return ['Ana', c[0], c[0]]; }), ['first', 'free', 'keep']);
        const collect = [];
        await runLeakCheck(Object.assign(leakContext(r), { collect: collect }));
        cells.forEach(function (c, i) {
          [1, 2].forEach(function (k) {
            const got = collect.filter(function (f) { return f.r === i && f.k === k && f.start >= 0; })
              .map(function (f) { return f.cat + ' ' + f.kind + ' ' + r.outRows[i][k].slice(f.start, f.end); });
            const want = c[1] ? ['warning ' + c[1] + ' ' + c[2]] : [];
            assert(same(got, want), '"' + c[0] + '" in the ' + (k === 1 ? 'free-text' : 'kept') + ' column: expected ' + (want.join(', ') || 'nothing') + ', got ' + (got.join(', ') || 'nothing'));
          });
        });
        // A titled name that masking already replaced with a label is not reported.
        const t = await maskForTest(['Last', 'Comments'], [['Mensah', 'Spoke with Mr. Mensah today']], ['last', 'free']);
        assert(t.outRows[0][1] === 'Spoke with Mr. Last-1 today', 'The titled name was not masked: ' + t.outRows[0][1]);
        assert(t.leak.blockers.length === 0 && t.leak.warnings.length === 0, 'A masked titled name was still reported');
        return cells.length + ' cases checked in both kinds of column';
      }
    },
    {
      name: 'Extra words to mask: one per line, tagged First:, Last:, or Other: (no tag means Other); unknown tags, labels, empty and overlong lines get clear messages; extra words are masked in free text and restore through the key',
      fn: async function () {
        const parsed = parseExtraWords('First: Joey\nlast name: Rivera\n  Lincoln   Elementary \n\nOther:  Room 12 \nfirst:joey\nRoom 12: Ms. Rivera');
        assert(same(parsed, [
          { type: 'first', text: 'Joey' }, { type: 'last', text: 'Rivera' }, { type: 'other', text: 'Lincoln Elementary' },
          { type: 'other', text: 'Room 12' }, { type: 'other', text: 'Room 12: Ms. Rivera' }
        ]), 'Parsed as ' + JSON.stringify(parsed));
        await expectUserError(function () { return parseExtraWords('Joey\nNick: Jo'); }, /Line 2 .*"Nick:"/, 'Unknown tag');
        await expectUserError(function () { return parseExtraWords('First:'); }, /no word/, 'Tag without a word');
        await expectUserError(function () { return parseExtraWords('Other: First-3'); }, /placeholder label/, 'A label as an extra word');
        await expectUserError(function () { return parseExtraWords('x'.repeat(101)); }, /longer than 100/, 'Overlong line');
        await expectUserError(function () { return parseExtraWords('!!!'); }, /no letters or numbers/, 'Punctuation only');
        const r = await maskForTest(['First', 'Notes', 'Kept'], [['Joe', 'Joey and Ms. Rivera met at Lincoln Elementary. JOEY waved.', 'Lincoln Elementary']],
          ['first', 'free', 'keep'], { emailDomain: DEFAULT_EMAIL_DOMAIN, extraWords: parsed });
        const byOrig = {};
        r.entries.forEach(function (e) { byOrig[e.type + ':' + e.original] = e.label; });
        assert(byOrig['first:Joey'] && byOrig['last:Rivera'] && byOrig['other:Lincoln Elementary'] && /^Other-\d+$/.test(byOrig['other:Lincoln Elementary']), 'Extra words are not in the key with their tags: ' + JSON.stringify(byOrig));
        assert(r.outRows[0][1] === byOrig['first:Joey'] + ' and Ms. ' + byOrig['last:Rivera'] + ' met at ' + byOrig['other:Lincoln Elementary'] + '. ' + byOrig['first:Joey'] + ' waved.', 'Free text: ' + r.outRows[0][1]);
        assert(r.leak.blockers.length === 1 && r.leak.blockers[0].value === 'Lincoln Elementary' && r.leak.blockers[0].col === 2, 'An extra word left in a kept column should be a blocker');
        const key = await keyFromEntries(r.entries);
        const back = await unmaskTextForTest(r.outRows[0][1], key);
        assert(back.text === 'Joey and Ms. Rivera met at Lincoln Elementary. Joey waved.', 'Restored as: ' + back.text);
        // On the page: a bad line stops masking with the message.
        await handleLoadSample();
        $('mask-extra-words').value = 'Teacher: Ms. Rivera';
        $('mask-confirm-types').checked = true;
        await runMask();
        assert(!state.mask.result && /"Teacher:"/.test($('mask-settings-error').textContent), 'The page did not explain the bad line: ' + $('mask-settings-error').textContent);
      }
    },
    {
      name: 'Shared matching in free text: literal, Unicode-aware boundaries (José is not found in Josée, Joe is not found in Joey or Joe2), possessives and hyphenated parts match, full names win over single words, a word that is both a first and a last name gets the first-name label in "Needs a look", and values are never found inside labels',
      fn: async function () {
        const r = await maskForTest(['First', 'Last', 'ID', 'Notes'], [
          ['Joe', 'Smith', '0042', 'Joey, Joe\'s, JOE, Josée, José, Smith-Jones, xJoe, Joe2, 00042, 0042, Joe.Smith.'],
          ['José', 'Lee', '7', 'Mary Brown and Lee Park met Lee. Then a.*b and (Joe) and [Smith].'],
          ['Lee', 'Park', '12', ''],
          ['Mary', 'Brown', '13', '']
        ], ['first', 'last', 'id', 'free']);
        const occ0 = r.free.occ.filter(function (o) { return o.row === 0; }).map(function (o) { return o.text; });
        assert(same(occ0, ['Joe', 'JOE', 'José', 'Smith', '0042', 'Joe', 'Smith']), 'Row 1 matches: ' + occ0.join(' | '));
        const occ1 = r.free.occ.filter(function (o) { return o.row === 1; });
        assert(same(occ1.map(function (o) { return o.text; }), ['Mary Brown', 'Lee Park', 'Lee', 'Joe', 'Smith']), 'Row 2 matches: ' + occ1.map(function (o) { return o.text; }).join(' | '));
        assert(occ1[0].confidence === 'auto' && /^First-\d+ Last-\d+$/.test(occ1[0].replacement), '"Mary Brown" should be one full-name match: ' + occ1[0].replacement);
        const lone = occ1[2];
        assert(lone.confidence === 'look' && lone.reason === 'both' && lone.checked && lone.entry.type === 'first', 'A lone "Lee" should use the first-name label and need a look');
        // Values are never found inside labels: the ID "12" is in the key, but not inside "First-12".
        const key = buildKeyIndex(r.entries);
        const probe = 'First-12 and Email-7@masked.example and 12';
        const found = findMatches(probe, key, r.dict).filter(function (m) { return m.kind === 'value'; });
        assert(found.length === 1 && found[0].text === '12' && found[0].start === probe.lastIndexOf('12'), 'Value matches around labels: ' + JSON.stringify(found.map(function (m) { return [m.text, m.start]; })));
        // Without a dictionary, the function finds labels only (unmasking is unchanged).
        assert(findMatches('Joe met First-1', key).every(function (m) { return m.kind !== 'value'; }), 'Unmask matching found values');
      }
    },
    {
      name: 'Built-in name lists: at least 1,000 first names and 1,000 surnames for the leak check, and about 300 names that are also everyday words',
      fn: async function () {
        assert(NAME_LIST_FIRST.size >= 1000, 'Only ' + NAME_LIST_FIRST.size + ' first names');
        assert(NAME_LIST_LAST.size >= 1000, 'Only ' + NAME_LIST_LAST.size + ' surnames');
        assert(COMMON_WORD_NAMES.size >= 280, 'Only ' + COMMON_WORD_NAMES.size + ' everyday-word names');
        ['will', 'may', 'grace', 'hope', 'mark', 'young', 'long'].forEach(function (w) { assert(COMMON_WORD_NAMES.has(w), '"' + w + '" is missing from the everyday-word names'); });
        ['aaliyah', 'jose', 'nguyen', 'okafor', 'patel', 'washington'].forEach(function (w) {
          assert(NAME_LIST_FIRST.has(w) || NAME_LIST_LAST.has(w), '"' + w + '" is missing from the name lists');
        });
        return NAME_LIST_FIRST.size + ' first names, ' + NAME_LIST_LAST.size + ' surnames, ' + COMMON_WORD_NAMES.size + ' everyday-word names';
      }
    },
    {
      name: 'Planted-data test sets (approach adapted from Redactor\'s test corpus): every planted item in the positive sets gets exactly the expected result, nothing else is reported, and the clean sets produce no matches, blockers, or warnings',
      fn: async function () {
        let planted = 0;
        let found = 0;
        let falseAlarms = 0;
        const problems = [];
        for (let i = 0; i < PLANTED_SETS.length; i++) {
          const res = await runPlantedSet(PLANTED_SETS[i]);
          planted += res.planted;
          found += res.found;
          res.problems.forEach(function (p) { problems.push(PLANTED_SETS[i].name + ': ' + p); });
        }
        for (let i = 0; i < CLEAN_SETS.length; i++) {
          const res = await runPlantedSet(CLEAN_SETS[i]);
          falseAlarms += res.problems.length;
          res.problems.forEach(function (p) { problems.push(CLEAN_SETS[i].name + ' (clean): ' + p); });
        }
        const summary = found + ' of ' + planted + ' planted items found as expected in ' + PLANTED_SETS.length + ' sets; ' +
          falseAlarms + ' false alarms in ' + CLEAN_SETS.length + ' clean sets';
        assert(problems.length === 0, summary + '. ' + problems.slice(0, 6).join(' / ') + (problems.length > 6 ? ' / ...' : ''));
        return summary;
      }
    },
    {
      name: 'Review screen text: the reminder about small groups and the limits of the leak check is shown, with the required "I have reviewed the warnings above" checkbox',
      fn: async function () {
        await uiMaskSample(true);
        assert($('mask-reminder').textContent.trim() === MSG_REVIEW_REMINDER, 'Reminder text: ' + $('mask-reminder').textContent.trim());
        assert($('mask-reviewed').parentNode.textContent.trim() === 'I have reviewed the warnings above.', 'Checkbox text is wrong');
        const sum = $('mask-summary').textContent;
        assert(/Rows processed: 40/.test(sum) && /Rows dropped above the header: 1/.test(sum) && /Free-text replacements made: \d+/.test(sum), 'Summary is missing facts: ' + sum.slice(0, 200));
        const leakText = $('mask-leak').textContent;
        assert(/Blockers \(3\)/.test(leakText) && /Warnings, by column/.test(leakText), 'Leak check display: ' + leakText.slice(0, 200));
        assert(/Birthdate/.test(leakText) && /Kept as-is, but it may hold personal information/.test(leakText), 'The kept Birthdate column has no warning');
      }
    },
    // ---------------- Build step 5: Excel (.xlsx) files ----------------
    {
      name: 'XLSX file types: only .csv and .xlsx are accepted; .xls, .xlsb, .ods, and .numbers get the "save it as .xlsx or .csv" message; .xlsm and other macro-enabled files are rejected, also when renamed to .xlsx; older or password-protected files are explained',
      fn: async function () {
        assert(spreadsheetKind('Roster.xlsx').kind === 'xlsx' && spreadsheetKind('ROSTER.XLSX').kind === 'xlsx' && spreadsheetKind('roster.csv').kind === 'csv', '.xlsx or .csv was not accepted');
        ['old.xls', 'big.xlsb', 'open.ods', 'mac.numbers'].forEach(function (n) {
          assert(fileNameProblem(n) === MSG_OTHER_SPREADSHEET, n + ' got: ' + fileNameProblem(n));
        });
        ['macro.xlsm', 'template.xltm', 'addin.xlam'].forEach(function (n) {
          assert(fileNameProblem(n) === MSG_MACRO_FILE, n + ' got: ' + fileNameProblem(n));
        });
        assert(/\.xlsx and \.csv/.test(fileNameProblem('notes.pdf')), 'A .pdf got: ' + fileNameProblem('notes.pdf'));
        const good = testXlsxBytes([{ name: 'S', rows: [['Name'], ['Ana']] }]);
        readXlsxWorkbook(good); // a normal workbook reads without an error
        const macro = editXlsxPart(good, 'xl/vbaProject.bin', function () { return 'not really a macro'; }, true);
        await expectUserError(function () { return readXlsxWorkbook(macro); }, MSG_MACRO_FILE, 'A macro workbook renamed to .xlsx');
        await expectUserError(function () { return readXlsxWorkbook(testZipBytes({ '[Content_Types].xml': '<x/>', 'xl/workbook.bin': 'x' })); }, MSG_OTHER_SPREADSHEET, 'An .xlsb renamed to .xlsx');
        await expectUserError(function () { return readXlsxWorkbook(testZipBytes({ mimetype: 'application/vnd.oasis.opendocument.spreadsheet', 'content.xml': '<x/>' })); }, MSG_OTHER_SPREADSHEET, 'An .ods renamed to .xlsx');
        await expectUserError(function () { return readXlsxWorkbook(new Uint8Array([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0, 0, 0])); }, MSG_XLSX_OLD_OR_LOCKED, 'An old .xls renamed to .xlsx');
        // On the page, through the file boxes.
        startOverMask();
        chooseFileOnPage('mask-file', good, 'Roster.xlsm');
        await handleMaskFileChosen();
        assert($('mask-error').textContent === MSG_MACRO_FILE && !state.mask.table, 'Mask accepted an .xlsm file: ' + $('mask-error').textContent);
        chooseFileOnPage('mask-file', good, 'Roster.xls');
        await handleMaskFileChosen();
        assert($('mask-error').textContent === MSG_OTHER_SPREADSHEET, 'Mask message for .xls: ' + $('mask-error').textContent);
        chooseFileOnPage('mask-file', macro, 'Roster.xlsx');
        await handleMaskFileChosen();
        assert($('mask-error').textContent === MSG_MACRO_FILE && $('mask-step-2').hidden, 'Mask accepted a macro workbook named .xlsx: ' + $('mask-error').textContent);
        startOverUnmask();
        chooseFileOnPage('unmask-file', good, 'AI result.xlsm');
        await handleUnmaskFileChosen();
        assert($('unmask-error').textContent === MSG_MACRO_FILE && !state.unmask.input, 'Unmask accepted an .xlsm file');
        chooseFileOnPage('unmask-file', good, 'AI result.ods');
        await handleUnmaskFileChosen();
        assert($('unmask-error').textContent === MSG_OTHER_SPREADSHEET, 'Unmask message for .ods: ' + $('unmask-error').textContent);
        startOverMask();
        startOverUnmask();
      }
    },
    {
      name: 'XLSX reading: cells are read as Excel shows them (an ID stored as the number 123 with format 00000 reads as "00123"; dates and percentages as shown); "00123" is the original in the key and restores as the text "00123"; kept cells keep their value, type, and number format',
      fn: async function () {
        const born = excelDateNumber(2015, 3, 4);
        const bytes = testXlsxBytes([{ name: 'Class', rows: [
          ['ID', 'Name', 'Born', 'Score', 'Flag', 'Count'],
          [{ t: 'n', v: 123, z: '00000' }, 'Ana', { t: 'n', v: born, z: 'yyyy-mm-dd' }, { t: 'n', v: 0.12345, z: '0.0%' }, { t: 'b', v: true }, 7]
        ] }]);
        const grid = await sheetToGrid(readXlsxWorkbook(bytes), 0);
        assert(same(grid.rows[1], ['00123', 'Ana', '2015-03-04', '12.3%', 'TRUE', '7']), 'Displayed text was ' + JSON.stringify(grid.rows[1]));
        const table = buildTable(grid.rows, 0, grid.cells);
        const r = await maskStructured(table, ['id', 'first', 'keep', 'keep', 'keep', 'keep'], { emailDomain: DEFAULT_EMAIL_DOMAIN });
        const idEntry = r.entries.filter(function (e) { return e.type === 'id'; })[0];
        assert(idEntry && idEntry.original === '00123', 'The key original was ' + (idEntry && idEntry.original));
        const masked = await readXlsxForTest(makeMaskedXlsxBlob(table, r));
        const row = masked.data[1];
        assert(row[0].t === 's' && row[0].v === idEntry.label && row[1].t === 's' && /^First-\d+$/.test(row[1].v), 'Masked cells are not text labels: ' + JSON.stringify(row.slice(0, 2)));
        assert(row[2].t === 'n' && row[2].v === born && row[2].z === 'yyyy-mm-dd', 'The date changed: ' + JSON.stringify(row[2]));
        assert(row[3].t === 'n' && row[3].v === 0.12345 && row[3].z === '0.0%', 'The percentage changed: ' + JSON.stringify(row[3]));
        assert(row[4].t === 'b' && row[4].v === true && row[5].t === 'n' && row[5].v === 7, 'True/false or plain number changed: ' + JSON.stringify(row.slice(4)));
        // Unmask the masked .xlsx: the ID comes back as the text "00123".
        const key = await keyFromEntries(r.entries);
        const g2 = await sheetToGrid(readXlsxWorkbook(masked.bytes), 0);
        const scan = await scanForUnmask(g2.rows, key.index);
        scan.inputCells = g2.cells;
        const res = await applyUnmask(scan, { neutralize: false });
        const back = await readXlsxForTest(makeRestoredXlsxBlob(scan, res));
        const b = back.data[1];
        assert(b[0].t === 's' && b[0].v === '00123', 'The ID came back as ' + JSON.stringify(b[0]));
        assert(b[1].t === 's' && b[1].v === 'Ana' && b[2].t === 'n' && b[2].v === born && b[2].z === 'yyyy-mm-dd' && b[3].v === 0.12345, 'Restored row: ' + JSON.stringify(b));
        // A workbook using the 1904 date system: the date still shows the same day in the new workbook.
        const g1904 = await sheetToGrid(readXlsxWorkbook(testXlsxBytes([{ name: 'S', rows: [['Born'], [{ t: 'n', v: born - XLSX_DATE1904_OFFSET, z: 'yyyy-mm-dd' }]] }], { date1904: true })), 0);
        assert(g1904.rows[1][0] === '2015-03-04' && g1904.cells[1][0].v === born, '1904 date read as ' + g1904.rows[1][0] + ' / ' + g1904.cells[1][0].v);
      }
    },
    {
      name: 'XLSX sheets: every sheet is listed, including hidden ones; the user picks ONE and the page says the other sheets are not included; the output has only that sheet, named "Data"; Unmask lists sheets too',
      fn: async function () {
        const bytes = testXlsxBytes([
          { name: 'Notes', rows: [['Topic'], ['Lunch duty list for the cafeteria']] },
          { name: 'Roster', hidden: 1, rows: [['First Name', 'Score'], ['Marisol', 91], ['Kofi', 85]] },
          { name: 'Secret', hidden: 2, rows: [['Code'], ['Only on the very hidden sheet']] }
        ]);
        startOverMask();
        await loadXlsxBuffer(bytes.buffer, 'three-sheets.xlsx');
        const m = state.mask;
        const opts = Array.from($('mask-sheet').options).map(function (o) { return o.textContent; });
        assert(same(opts, ['Notes', 'Roster (hidden)', 'Secret (very hidden)']), 'Sheet list was ' + JSON.stringify(opts));
        assert(!$('mask-sheet-wrap').hidden && /other sheets.*not included/i.test($('mask-sheet-wrap').textContent), 'The sheet choice or its note is not shown');
        assert(m.sheetIndex === 0 && m.table.headers[0] === 'Topic', 'The first visible sheet was not chosen first');
        $('mask-sheet').value = '1';
        $('mask-sheet').dispatchEvent(new Event('change'));
        await waitUntilIdle();
        assert(state.mask.sheetIndex === 1 && same(state.mask.table.headers, ['First Name', 'Score']), 'Choosing the hidden sheet did not load it');
        assert(/Roster \(hidden\)/.test($('mask-file-info').textContent) && /other sheets are not included/i.test($('mask-file-info').textContent), 'File info: ' + $('mask-file-info').textContent);
        $('mask-confirm-types').checked = true;
        updateRunButton();
        await runMask();
        $('mask-reviewed').checked = true;
        $('mask-reviewed').dispatchEvent(new Event('change'));
        assert(await downloadKey(), 'The key did not download');
        assert(downloadMaskedFile(), 'The masked file did not download: ' + downloadBlockedReason());
        const out = await readXlsxForTest(lastDownload().blob);
        assert(same(out.wb.SheetNames, [XLSX_OUTPUT_SHEET]), 'Output sheets: ' + out.wb.SheetNames.join(', '));
        const text = allXlsxCells(out.data).map(function (x) { return String(x.cell.v); }).join('|');
        assert(text.indexOf('Lunch duty') === -1 && text.indexOf('very hidden') === -1 && text.indexOf('Marisol') === -1, 'Other sheets or a name got into the output: ' + text);
        assert(out.data.length === 3 && out.data[1][1].t === 'n' && out.data[1][1].v === 91, 'The chosen sheet was not written correctly');
        // One sheet only: no list; the sheet is named under "More options".
        startOverMask();
        await loadXlsxBuffer(testXlsxBytes([{ name: 'Only', rows: [['Name'], ['Ana']] }]).buffer, 'one.xlsx');
        assert($('mask-sheet-wrap').hidden && !$('mask-sheet-one').hidden && /"Only"/.test($('mask-sheet-one').textContent) && $('mask-sheet-one').closest('details') === $('mask-step1-more'), 'One-sheet note: ' + $('mask-sheet-one').textContent);
        // Unmask: the same list, and choosing a sheet reads that sheet.
        startOverUnmask();
        await loadUnmaskXlsx(bytes.buffer, 'three-sheets.xlsx');
        const uopts = Array.from($('unmask-sheet').options).map(function (o) { return o.textContent; });
        assert(same(uopts, opts) && !$('unmask-sheet-wrap').hidden, 'Unmask sheet list: ' + JSON.stringify(uopts));
        $('unmask-sheet').value = '2';
        $('unmask-sheet').dispatchEvent(new Event('change'));
        await waitUntilIdle();
        assert(state.unmask.input && state.unmask.input.rows[1][0] === 'Only on the very hidden sheet', 'Unmask did not read the chosen sheet');
        assert(/other sheets are not included/i.test($('unmask-input-info').textContent), 'Unmask does not say other sheets are left out');
        startOverMask();
        startOverUnmask();
      }
    },
    {
      name: 'XLSX formulas: the saved result is used; a formula with no saved result or with an error lists those cells and blocks downloads until the column is removed (never a silent blank); Unmask stops with the list',
      fn: async function () {
        let bytes = testXlsxBytes([{ name: 'Grades', rows: [
          ['Name', 'Total', 'Average', 'Bonus', 'Notes'],
          ['Ana', { t: 'n', v: 30, f: 'SUM(10,20)' }, { t: 'n', v: 15, f: 'B2/2' }, { t: 'n', v: 0, f: 'B2*2' }, 'ok'],
          ['Ben', { t: 'n', v: 40, f: 'SUM(20,20)' }, { t: 'e', v: 7, w: '#DIV/0!', f: 'B3/0' }, 3, 'ok']
        ] }]);
        // Remove the saved result of D2, as some programs save formulas without one.
        bytes = editXlsxPart(bytes, 'xl/worksheets/sheet1.xml', function (xml) {
          const changed = xml.replace(/(<c r="D2"[^>]*>)<f>([^<]*)<\/f><v>[^<]*<\/v>/, '$1<f>$2</f>');
          if (changed === xml) throw new Error('Test setup: could not remove the saved result');
          return changed;
        });
        startOverMask();
        await loadXlsxBuffer(bytes.buffer, 'grades.xlsx');
        const m = state.mask;
        assert(m.table && m.table.rows[0][1] === '30' && m.table.cells[0][1].t === 'n' && m.table.cells[0][1].v === 30, 'The saved result of a formula was not used');
        const box = $('mask-formula-problems');
        assert(!box.hidden && /Cell D2 \(column "Bonus"\): the formula has no saved result/.test(box.textContent) && /Cell C3 \(column "Average"\): shows an error \(#DIV\/0!\)/.test(box.textContent), 'Formula problems shown: ' + box.textContent);
        $('mask-confirm-types').checked = true;
        updateRunButton();
        await runMask();
        assert(m.result, 'Masking did not run: ' + $('mask-error').textContent);
        $('mask-reviewed').checked = true;
        $('mask-reviewed').dispatchEvent(new Event('change'));
        assert(!canDownload() && /formula cells have no saved result/.test(downloadBlockedReason()) && !downloadMaskedFile() && !(await downloadKey()), 'Downloads are on although formulas have no result');
        assert(/formula/.test($('mask-download-gate').textContent), 'Step 4 does not say why downloads are off');
        // Removing one column leaves the other problem; removing both clears it.
        [2, 3].forEach(function (c, i) {
          const sel = $('col-type-' + c);
          sel.value = 'remove';
          sel.dispatchEvent(new Event('change'));
          if (i === 0) assert(!box.hidden && !/Average/.test(box.textContent) && /Bonus/.test(box.textContent), 'After removing Average: ' + box.textContent);
        });
        assert(box.hidden, 'The problem list is still shown after both columns were removed');
        $('mask-confirm-types').checked = true;
        updateRunButton();
        await runMask();
        $('mask-reviewed').checked = true;
        $('mask-reviewed').dispatchEvent(new Event('change'));
        assert(canDownload() && (await downloadKey()) && downloadMaskedFile(), 'Downloads are still off: ' + downloadBlockedReason());
        const out = await readXlsxForTest(lastDownload().blob);
        assert(out.data[1][1].t === 'n' && out.data[1][1].v === 30 && out.data[2][1].v === 40, 'The saved results were not written as numbers');
        assert(allXlsxCells(out.data).every(function (x) { return !x.cell.f; }) && out.sheetXml.indexOf('<f') === -1, 'A cell was written as a formula');
        // Unmask: the same file stops with the list of cells.
        startOverUnmask();
        await loadUnmaskXlsx(bytes.buffer, 'grades.xlsx');
        assert(!state.unmask.input && /C3/.test($('unmask-error').textContent) && /D2/.test($('unmask-error').textContent), 'Unmask message: ' + $('unmask-error').textContent);
        startOverMask();
        startOverUnmask();
      }
    },
    {
      name: 'XLSX output: a brand-new workbook with one sheet "Data" and no workbook properties, comments, hyperlinks, or named ranges; no cell is a formula; masked cells are text',
      fn: async function () {
        const bytes = testXlsxBytes([
          { name: 'Roster', rows: [
            ['First Name', 'Website', 'Score', 'Notes'],
            [{ t: 's', v: 'Marisol', c: [{ a: 'Teacher', t: 'Made-up note about Marisol' }] }, { t: 's', v: 'class page', l: { Target: 'https://example.org/class' } }, { t: 'n', v: 12, f: 'SUM(5,7)' }, 'ok'],
            ['Kofi', 'none', 9, '=not a formula']
          ] },
          { name: 'Other', rows: [['Extra'], ['x']] }
        ], { props: { Author: 'Made-up Author', Title: 'Made-up Title', Company: 'Made-up School' }, names: [{ Name: 'ScoreCell', Ref: 'Roster!$C$2' }] });
        const src = await readXlsxForTest(bytes);
        assert(src.wb.Props.Author === 'Made-up Author' && src.wb.Workbook.Names.length === 1 && src.data[1][0].c && src.data[1][1].l, 'Test setup: the source workbook is missing its extras');
        const grid = await sheetToGrid(readXlsxWorkbook(bytes), 0);
        const table = buildTable(grid.rows, 0, grid.cells);
        const r = await maskStructured(table, ['first', 'keep', 'keep', 'keep'], { emailDomain: DEFAULT_EMAIL_DOMAIN });
        const out = await readXlsxForTest(makeMaskedXlsxBlob(table, r));
        assert(same(out.wb.SheetNames, [XLSX_OUTPUT_SHEET]), 'Sheets: ' + out.wb.SheetNames.join(', '));
        const extras = out.names.filter(function (n) { return /comment|vmlDrawing|threaded|persons|worksheets\/_rels|externalLink|vbaProject|customXml|docProps\/custom|definedName|xl\/tables|xl\/drawings|xl\/media/i.test(n); });
        assert(extras.length === 0, 'Extra parts in the output: ' + extras.join(', '));
        assert(!/<dc:|<cp:keywords|<cp:lastModifiedBy|<dcterms:/.test(out.coreXml), 'Workbook properties were set: ' + out.coreXml);
        const props = out.wb.Props || {};
        assert(!props.Author && !props.Title && !props.Company && !props.LastAuthor && !props.CreatedDate, 'Properties came back: ' + JSON.stringify(props));
        assert(!(out.wb.Workbook && out.wb.Workbook.Names && out.wb.Workbook.Names.length), 'Named ranges came back');
        assert(xlsxPartText(out.bytes, 'xl/workbook.xml').indexOf('definedName') === -1, 'The workbook defines names');
        allXlsxCells(out.data).forEach(function (x) {
          assert(!x.cell.f && !x.cell.l && !x.cell.c, 'Cell ' + cellName(x.r, x.c) + ' has a formula, link, or comment');
        });
        assert(out.sheetXml.indexOf('<f') === -1 && out.sheetXml.indexOf('hyperlink') === -1 && out.sheetXml.indexOf('legacyDrawing') === -1, 'The sheet has formulas, links, or comments');
        assert(out.sheetXml.indexOf('t="str"') === -1 && out.sheetXml.indexOf('inlineStr') === -1, 'Text was not written as plain shared text');
        assert(out.data[1][0].t === 's' && /^First-\d+$/.test(out.data[1][0].v) && out.data[2][0].t === 's', 'Masked cells are not text');
        assert(out.data[1][2].t === 'n' && out.data[1][2].v === 12 && out.data[2][3].t === 's' && out.data[2][3].v === '=not a formula', 'Kept cells changed: ' + JSON.stringify([out.data[1][2], out.data[2][3]]));
      }
    },
    {
      name: 'Sample .xlsx round trip on the page: dates stay dates; the percentage keeps full precision; blank cells stay blank; leading zeros in original IDs restore exactly; the formula and the cell comment are not carried over',
      fn: async function () {
        await uiMaskSample();
        const m = state.mask;
        assert(m.format === 'xlsx' && /_MASKED\.xlsx$/.test($('mask-download-file-name').textContent), 'The sample is not handled as .xlsx: ' + $('mask-download-file-name').textContent);
        assert(await downloadKey(), 'The key did not download');
        assert(downloadMaskedFile(), 'The masked sample did not download');
        const maskedBlob = lastDownload().blob;
        assert(/_MASKED\.xlsx$/.test(lastDownload().fileName), 'Masked file name was ' + lastDownload().fileName);
        const masked = await readXlsxForTest(maskedBlob);
        const hdr = masked.data[0].map(function (c) { return c ? c.v : ''; });
        const col = function (h) { const i = hdr.indexOf(h); assert(i >= 0, 'No ' + h + ' column in the masked file'); return i; };
        const bc = col('Birthdate');
        const pc = col('Percent Correct');
        const rp = col('Reading Points');
        const src = await readSampleGrid();
        const srcCell = function (r, h) { return src.grid.cells[r + 2][SAMPLE_HEADERS.indexOf(h)]; };
        let dates = 0;
        for (let r = 0; r < SAMPLE_ROW_STUDENTS.length; r++) {
          const got = masked.data[r + 1][bc];
          if (r === 8 || r === 25) {
            assert(!got, 'Blank birthdate in row ' + (r + 1) + ' is not blank: ' + JSON.stringify(got));
          } else {
            assert(got && got.t === 'n' && got.v === srcCell(r, 'Birthdate').v && xlsxLib().SSF.is_date(got.z), 'Row ' + (r + 1) + ' birthdate is not a date: ' + JSON.stringify(got));
            dates++;
          }
        }
        const pct = masked.data[SAMPLE_PERCENT_ROW + 1][pc];
        assert(pct.t === 'n' && pct.v === SAMPLE_PERCENT_VALUE && pct.z === '0.0%', 'Percentage: ' + JSON.stringify(pct));
        const f = masked.data[SAMPLE_FORMULA_ROW + 1][rp];
        assert(f.t === 'n' && f.v === srcCell(SAMPLE_FORMULA_ROW, 'Reading Points').v && !f.f, 'Formula cell: ' + JSON.stringify(f));
        assert(allXlsxCells(masked.data).every(function (x) { return !x.cell.c && !x.cell.f; }) && !masked.names.some(function (n) { return /comment/i.test(n); }), 'A comment or formula was carried over');
        assert(allXlsxCells(masked.data).every(function (x) { return String(x.cell.v).indexOf('Joe Smith') === -1; }), 'The cell comment text got into the file');
        // Unmask it through the page, with the key downloaded from the page.
        assert(await downloadKey(), 'The key did not download');
        const keyText = await lastDownload().blob.text();
        startOverUnmask();
        await loadUnmaskKeyFile(keyFile(keyText, lastDownload().fileName));
        chooseFileOnPage('unmask-file', new Uint8Array(await maskedBlob.arrayBuffer()), 'From the AI.xlsx');
        await handleUnmaskFileChosen();
        assert(state.unmask.scan && state.unmask.scan.format === 'xlsx', 'Unmask did not read the masked .xlsx: ' + $('unmask-error').textContent);
        await applyUnmaskChecked();
        assert(state.unmask.result && state.unmask.result.stats.neutralized === 0, 'Restoring failed: ' + $('unmask-error').textContent);
        assert(/_RESTORED\.xlsx$/.test($('unmask-download-file-name').textContent) && /plain text cell/.test($('unmask-summary').textContent), 'Restored file name or summary: ' + $('unmask-download-file-name').textContent);
        assert(downloadRestoredFile(), 'The restored file did not download');
        const back = await readXlsxForTest(lastDownload().blob);
        const bh = back.data[0].map(function (c) { return c ? c.v : ''; });
        const idc = bh.indexOf('Student ID');
        for (let r = 0; r < SAMPLE_ROW_STUDENTS.length; r++) {
          const want = SAMPLE_STUDENTS[SAMPLE_ROW_STUDENTS[r]][0];
          const got = back.data[r + 1][idc];
          assert(got && got.t === 's' && got.v === want, 'Row ' + (r + 1) + ' ID came back as ' + JSON.stringify(got) + ', expected "' + want + '"');
          const d = back.data[r + 1][bh.indexOf('Birthdate')];
          if (r === 8 || r === 25) assert(!d, 'A blank birthdate is not blank after unmasking');
          else assert(d && d.t === 'n' && d.v === srcCell(r, 'Birthdate').v && xlsxLib().SSF.is_date(d.z), 'Row ' + (r + 1) + ' birthdate after unmasking: ' + JSON.stringify(d));
        }
        assert(back.data[SAMPLE_PERCENT_ROW + 1][bh.indexOf('Percent Correct')].v === SAMPLE_PERCENT_VALUE, 'Percentage lost precision after unmasking');
        assert(back.data[1][bh.indexOf('First Name')].v === 'Joe' && back.data[1][bh.indexOf('First Name')].t === 's', 'A restored name is not a text cell');
        startOverMask();
        startOverUnmask();
        return dates + ' dates, 40 IDs, and the percentage checked after mask and unmask';
      }
    },
    {
      name: 'A corrupted .xlsx (truncated bytes) produces a clear error, not a crash',
      fn: async function () {
        const full = buildSampleXlsxBytes();
        const cuts = [3, 40, 500, Math.floor(full.length / 3), Math.floor(full.length / 2), full.length - 100, full.length - 23, full.length - 1];
        for (let i = 0; i < cuts.length; i++) {
          await expectUserError(function () { return readXlsxWorkbook(full.slice(0, cuts[i])); }, /couldn't be read|isn't a normal|empty/, 'File cut to ' + cuts[i] + ' bytes');
        }
        await expectUserError(function () { return readXlsxWorkbook(new Uint8Array(0)); }, /empty/, 'An empty .xlsx');
        await expectUserError(function () { return readXlsxWorkbook(new TextEncoder().encode('Name,ID\nAna,1\n')); }, MSG_XLSX_DAMAGED, 'A text file named .xlsx');
        await expectUserError(function () { return readXlsxWorkbook(testZipBytes({ 'readme.txt': 'hello' })); }, MSG_XLSX_DAMAGED, 'A zip that is not a workbook');
        const broken = editXlsxPart(full, 'xl/workbook.xml', function () { return '<workbook><sheets><sheet name="x" r:id="rId9"/'; });
        await expectUserError(function () { return readXlsxWorkbook(broken); }, MSG_XLSX_DAMAGED, 'A workbook with a damaged inside');
        // On the page: a clear message, no masking steps, and the page still works afterwards.
        startOverMask();
        chooseFileOnPage('mask-file', full.slice(0, Math.floor(full.length / 2)), 'Roster.xlsx');
        await handleMaskFileChosen();
        assert($('mask-error').textContent === MSG_XLSX_DAMAGED && $('mask-step-2').hidden && !state.busy, 'Mask showed: ' + $('mask-error').textContent);
        startOverUnmask();
        chooseFileOnPage('unmask-file', full.slice(0, full.length - 1), 'From the AI.xlsx');
        await handleUnmaskFileChosen();
        assert($('unmask-error').textContent === MSG_XLSX_DAMAGED && !state.unmask.input && !state.unmaskBusy, 'Unmask showed: ' + $('unmask-error').textContent);
        await handleLoadSample();
        assert(state.mask.table && $('mask-error').hidden, 'The page did not recover after the damaged file');
        startOverMask();
        startOverUnmask();
        return cuts.length + ' cut points and 4 other damaged files checked';
      }
    },
    {
      name: 'Restored .xlsx: restored labels are plain text cells, never formulas (even when the cell starts with "=" or "+"); other cells keep their value, type, and number format; no apostrophe is added',
      fn: async function () {
        const key = await keyFromEntries([testEntry('first', 'First-1', 'Ana'), testEntry('id', 'ID-1', '00123')]);
        const bytes = testXlsxBytes([{ name: 'AI', rows: [
          ['Who', 'ID', 'Points', 'Link', 'Sum'],
          ['=First-1', 'ID-1', { t: 'n', v: 5, z: '0.00' }, '=HYPERLINK("https://example.org","First-1")', '+First-1'],
          ['@First-1', { t: 'n', v: 77 }, { t: 'b', v: false }, '-First-1', 'First-1']
        ] }]);
        const grid = await sheetToGrid(readXlsxWorkbook(bytes), 0);
        const scan = await scanForUnmask(grid.rows, key.index);
        scan.inputCells = grid.cells;
        const res = await applyUnmask(scan, { neutralize: false });
        assert(res.stats.neutralized === 0, 'Apostrophes were added: ' + res.stats.neutralized);
        const out = await readXlsxForTest(makeRestoredXlsxBlob(scan, res));
        const d = out.data;
        const expectText = [[1, 0, '=Ana'], [1, 1, '00123'], [1, 3, '=HYPERLINK("https://example.org","Ana")'], [1, 4, '+Ana'], [2, 0, '@Ana'], [2, 3, '-Ana'], [2, 4, 'Ana']];
        expectText.forEach(function (e) {
          const c = d[e[0]][e[1]];
          assert(c && c.t === 's' && c.v === e[2] && !c.f, cellName(e[0], e[1]) + ' is ' + JSON.stringify(c) + ', expected the text "' + e[2] + '"');
        });
        assert(out.sheetXml.indexOf('<f') === -1 && out.sheetXml.indexOf('t="str"') === -1, 'The sheet has formula cells');
        assert(d[1][2].t === 'n' && d[1][2].v === 5 && d[1][2].z === '0.00' && d[2][1].t === 'n' && d[2][1].v === 77 && d[2][2].t === 'b' && d[2][2].v === false, 'Other cells changed: ' + JSON.stringify([d[1][2], d[2][1], d[2][2]]));
        assert(same(out.wb.SheetNames, [XLSX_OUTPUT_SHEET]), 'Restored sheets: ' + out.wb.SheetNames.join(', '));
      }
    },
    {
      name: 'XLSX numbers Excel shows in scientific notation (like 1.23457E+11) in a column to be masked stop masking with a clear message, so different IDs can never share a label',
      fn: async function () {
        const bytes = testXlsxBytes([{ name: 'S', rows: [['Student ID', 'Score'], [123456789012, 123456789012], [123456789013, 5]] }]);
        startOverMask();
        await loadXlsxBuffer(bytes.buffer, 'long-ids.xlsx');
        const m = state.mask;
        assert(m.table.rows[0][0] === '1.23457E+11' && m.table.rows[1][0] === '1.23457E+11', 'Test setup: displayed text was ' + m.table.rows[0][0]);
        assert(m.columnTypes[0] === 'id', 'Student ID should be suggested as an ID');
        $('mask-confirm-types').checked = true;
        updateRunButton();
        await runMask();
        assert(!m.result && /1\.23457E\+11/.test($('mask-error').textContent) && /A2, A3/.test($('mask-error').textContent), 'Masking was not stopped: ' + $('mask-error').textContent);
        // Kept as-is, the same numbers are fine (they are copied with their full value).
        $('col-type-0').value = 'keep';
        $('col-type-0').dispatchEvent(new Event('change'));
        $('mask-confirm-types').checked = true;
        updateRunButton();
        await runMask();
        assert(m.result, 'Masking with the column kept as-is failed: ' + $('mask-error').textContent);
        startOverMask();
      }
    },
    {
      name: 'Load sample data: the sample is an .xlsx with a title row, IDs with leading zeros, real dates, a percentage with more decimals than shown, a formula cell with a saved result, and a cell comment',
      fn: async function () {
        const wb = xlsxLib().read(buildSampleXlsxBytes(), { type: 'array', dense: true, cellFormula: true, cellNF: true });
        const d = wb.Sheets[wb.SheetNames[0]]['!data'];
        const h = SAMPLE_HEADERS;
        assert(/Roster/.test(d[0][0].v) && same(d[1].map(function (c) { return c.v; }), h), 'Title row or headers are wrong');
        assert(d.length === 42, 'Expected 40 data rows, got ' + (d.length - 2));
        const id = d[2][h.indexOf('Student ID')];
        assert(id.t === 'n' && id.z === '000000' && id.w === '004512', 'ID cell: ' + JSON.stringify(id));
        const b = d[2][h.indexOf('Birthdate')];
        assert(b.t === 'n' && xlsxLib().SSF.is_date(b.z) && b.w === '2015-01-01', 'Date cell: ' + JSON.stringify(b));
        const p = d[SAMPLE_PERCENT_ROW + 2][h.indexOf('Percent Correct')];
        assert(p.v === SAMPLE_PERCENT_VALUE && p.w === '87.7%', 'Percentage cell: ' + JSON.stringify(p));
        const f = d[SAMPLE_FORMULA_ROW + 2][h.indexOf('Reading Points')];
        assert(f.f && typeof f.v === 'number', 'Formula cell: ' + JSON.stringify(f));
        const note = d[SAMPLE_NOTE_ROW + 2][h.indexOf('Comments')];
        assert(note.c && note.c[0] && note.c[0].t === SAMPLE_NOTE_TEXT, 'No cell comment');
        startOverMask();
        await handleLoadSample();
        assert(state.mask.format === 'xlsx' && state.mask.table.rows.length === 40 && /Sheet:/.test($('mask-file-info').textContent), 'The sample did not load as .xlsx');
        startOverMask();
      }
    },
    {
      name: 'Label-like text check: an input cell already holding "Last-3" (any capitalization) blocks masking and the page shows where it is; "Email-2", "id-77", and "Other-1" in the header row are found too; look-alikes ("MyFirst-1", "Covid-19", "Grid-3", "First 3") are not; removed columns are not checked, and removing the column lets masking run',
      fn: async function () {
        // The finder on its own: every capitalization, the header row, and look-alikes.
        const t = testTable(['Other-1 notes', 'B', 'C'], [
          ['Email-2@masked.example', 'see id-77', 'MyFirst-1 Covid-19 Grid-3 First 3 first_1 ID 4 mid-1990s'],
          ['', 'LAST-3 and lAsT-3', 'Last-3x']
        ]);
        const all = await findLabelLikeText(t, ['keep', 'free', 'keep'], 50);
        const texts = all.places.map(function (p) { return p.text.slice(p.start, p.end); });
        assert(same(texts, ['Other-1', 'Email-2', 'id-77', 'LAST-3', 'lAsT-3', 'Last-3']), 'Found: ' + JSON.stringify(texts));
        assert(all.places[0].r === -1 && all.places[0].c === 0, 'The header row place is wrong');
        const removed = await findLabelLikeText(t, ['remove', 'keep', 'remove'], 50);
        assert(removed.total === 3, 'Removed columns were checked: ' + removed.total);
        const limited = await findLabelLikeText(t, ['keep', 'keep', 'keep'], 2);
        assert(limited.total === 6 && limited.places.length === 2, 'The list limit is wrong');

        // On the page: masking stops, with the places listed.
        await uiLoadCsv([
          ['First Name', 'Notes', 'Code'],
          ['Ana', 'see last-3 for details', 'A1'],
          ['Ben', 'all good', 'LAST-3'],
          ['Cara', 'MyFirst-1 Covid-19 Grid-3 First 3', 'B2']
        ]);
        const m = state.mask;
        setColumnTypeOnPage(0, 'first');
        setColumnTypeOnPage(1, 'free');
        setColumnTypeOnPage(2, 'keep');
        await uiRunMask();
        assert(!m.result, 'Masking was not stopped');
        assert(/looks like a placeholder label/.test($('mask-error').textContent), 'Top message: ' + $('mask-error').textContent);
        const box = $('mask-label-problems');
        assert(!box.hidden, 'The list of places is not shown');
        const items = Array.from(box.querySelectorAll('li')).map(function (li) { return li.textContent; });
        assert(items.length === 2, 'Expected 2 places, got: ' + JSON.stringify(items));
        assert(/^Row 2, Column B \("Notes"\): see last-3 for details$/.test(items[0]), 'First place: ' + items[0]);
        assert(/^Row 3, Column C \("Code"\): LAST-3$/.test(items[1]), 'Second place: ' + items[1]);
        assert(box.querySelector('mark') && box.querySelector('mark').textContent === 'last-3', 'The label-like text is not highlighted');
        assert(/2 places already contain text that looks like a placeholder label/.test(box.textContent), 'Box heading: ' + box.textContent);
        // Removing one column is not enough; removing both lets masking run.
        setColumnTypeOnPage(2, 'remove');
        assert(box.hidden, 'Changing a column type did not hide the old list');
        await uiRunMask();
        assert(!m.result && box.querySelectorAll('li').length === 1, 'After removing "Code", one place should be left');
        setColumnTypeOnPage(1, 'remove');
        await uiRunMask();
        assert(m.result && box.hidden && $('mask-error').hidden, 'Masking did not run after the columns were removed: ' + $('mask-error').textContent);
        startOverMask();
        assert(box.hidden, '"Start over" did not clear the list');
      }
    },
    {
      name: 'Both key formats, View key and reuse (step 6): for each format, View key shows the same entries (an unencrypted key without a passphrase, an encrypted key after its passphrase), and reusing the key keeps the existing labels and continues numbering for new values',
      needsEncryption: true,
      fn: async function () {
        const tabBefore = selectedTabId();
        const s = await sampleMasked();
        const E = validateKeyEntries(keyEntriesForFile(s.result.entries));
        const expectedRows = E.map(function (e) { return viewRowTexts(e); });
        const formats = [PROTECTION_NONE, PROTECTION_PASSPHRASE];
        const shown = {};
        const reused = {};
        function byOriginal(entries, type, original) {
          return entries.filter(function (e) { return e.type === type && e.original === original; })[0];
        }
        function maxOf(entries, type) {
          let max = 0;
          entries.forEach(function (e) { if (e.type === type) max = Math.max(max, labelNumber(type, e.label)); });
          return max;
        }
        const joe = byOriginal(E, 'first', 'Joe');
        const smith = byOriginal(E, 'last', 'Smith');
        const id = byOriginal(E, 'id', '004512');
        const oldEmail = E.filter(function (e) { return e.type === 'email'; })[0];
        assert(joe && smith && id && oldEmail, 'The sample key is missing an expected value');
        for (let i = 0; i < formats.length; i++) {
          const prot = formats[i];
          const pass = prot === PROTECTION_PASSPHRASE ? TEST_PASSPHRASE : null;
          const text = await buildKeyFileText({ projectLabel: 'view-reuse-test', entries: s.result.entries, protection: prot, passphrase: pass });

          // View key.
          selectTab('tab-view', false);
          await loadViewKeyFile(keyFile(text, keyFileName('view-reuse-test', prot)));
          if (prot === PROTECTION_NONE) {
            assert($('view-pass-wrap').hidden && state.view.key, 'View key asked for a passphrase for an unencrypted key: ' + $('view-error').textContent);
          } else {
            assert(!$('view-pass-wrap').hidden && !state.view.key && $('view-rows').children.length === 0, 'View key did not ask for the passphrase first');
            $('view-passphrase').value = TEST_PASSPHRASE;
            assert(await unlockViewKey(), 'View key did not unlock: ' + $('view-error').textContent);
          }
          shown[prot] = allViewRows();
          assert(same(shown[prot], expectedRows), 'View key (' + prot + ') did not show the key\'s entries');
          selectTab(tabBefore === 'tab-view' ? 'tab-mask' : tabBefore, false);

          // Reuse it on a new file with old and new values.
          await uiLoadCsv([
            ['First Name', 'Last Name', 'Student ID', 'Email'],
            ['Joe', 'Smith', '004512', oldEmail.original],
            ['JOE ', 'Quintrell', '777001', 'z.quintrell@school.example'],
            ['Zebulon', 'Smith', '777002', ''],
            ['Marisol', 'Okonkwo-Hale', '004512', '']
          ]);
          $('mask-email-domain').value = 'other.example';
          assert(await uiReuseKey(text, pass), 'The key was not loaded for reuse: ' + $('mask-reuse-error').textContent);
          assert(!$('mask-reuse-info').hidden && /First-\d+\)/.test($('mask-reuse-info').textContent), 'The reused key\'s details are not shown');
          assert($('mask-project-label').value === 'view-reuse-test', 'The project label was not taken from the reused key');
          await uiRunMask();
          const r = state.mask.result;
          assert(r, 'Masking with a reused key failed: ' + $('mask-error').textContent);
          const out = r.outRows;
          assert(out[0][0] === joe.label && out[1][0] === joe.label, 'An existing first name got a new label');
          assert(out[0][1] === smith.label && out[2][1] === smith.label, 'An existing last name got a new label');
          assert(out[0][2] === id.label && out[3][2] === id.label, 'An existing ID got a new label');
          assert(out[0][3] === oldEmail.label, 'An existing email got a new label');
          const now = validateKeyEntries(keyEntriesForFile(r.entries));
          E.forEach(function (e) {
            const n = now.filter(function (x) { return x.label === e.label; })[0];
            assert(n && n.type === e.type && n.original === e.original, 'Entry ' + e.label + ' changed or is missing');
            assert(same(n.variants.slice(0, e.variants.length), e.variants), 'Entry ' + e.label + ' lost spellings');
          });
          // New values: numbered on from the highest existing number, in shuffled order.
          const newFirst = [out[2][0], out[3][0]].map(function (l) { return labelNumber('first', l); }).sort(function (a, b) { return a - b; });
          const mf = maxOf(E, 'first');
          assert(same(newFirst, [mf + 1, mf + 2]), 'New first names got ' + JSON.stringify(newFirst) + ', expected ' + (mf + 1) + ' and ' + (mf + 2));
          const newLast = [out[1][1], out[3][1]].map(function (l) { return labelNumber('last', l); }).sort(function (a, b) { return a - b; });
          const ml = maxOf(E, 'last');
          assert(same(newLast, [ml + 1, ml + 2]), 'New last names got ' + JSON.stringify(newLast));
          const newIds = [out[1][2], out[2][2]].map(function (l) { return labelNumber('id', l); }).sort(function (a, b) { return a - b; });
          const mi = maxOf(E, 'id');
          assert(same(newIds, [mi + 1, mi + 2]), 'New IDs got ' + JSON.stringify(newIds));
          assert(out[1][3] === 'Email-' + (maxOf(E, 'email') + 1) + '@other.example', 'New email label: ' + out[1][3]);
          assert(now.length === E.length + 7, 'Expected 7 new entries, the key has ' + (now.length - E.length));
          assert(r.leak.blockers.length === 0, 'Labels from the reused key were reported as leaks: ' + JSON.stringify(r.leak.blockers.map(function (b) { return b.value; })));
          assert(/Reused key "view-reuse-test"/.test($('mask-summary').textContent) && /New labels added: 7/.test($('mask-summary').textContent), 'The summary does not mention the reused key');
          // The merged "Joe"/"JOE " spelling uses the old label and keeps the old original.
          const g = r.mergeGroups.filter(function (x) { return x.type === 'first' && x.spellings[0].label === joe.label; })[0];
          assert(g && g.reused && g.canonical === 'Joe', 'The reused merged spelling is not shown as from the reused key');
          // Files masked with the old key still unmask the same way with the new key.
          const masked = [s.result.outHeader].concat(s.result.outRows);
          const before = writeCsvText((await applyUnmask(await scanForUnmask(masked, buildKeyIndex(E)), { neutralize: true })).rows);
          const after = writeCsvText((await applyUnmask(await scanForUnmask(masked, buildKeyIndex(now)), { neutralize: true })).rows);
          assert(before === after, 'The new key restores the earlier masked file differently');
          reused[prot] = { E: E.length, now: now.length };
          startOverMask();
        }
        assert(same(shown[PROTECTION_NONE], shown[PROTECTION_PASSPHRASE]), 'View key showed different entries for the two formats');
        selectTab(tabBefore, false);
        return 'View key showed ' + E.length + ' entries in both formats; reuse kept them and added 7 new ones in both formats';
      }
    },
    {
      name: 'Labels stay put (step 8): after a leak fix, an un-merge, and a column type change, every value keeps its label; an older masked file restores exactly with the newer key; no number is ever given to a different value',
      fn: async function () {
        const first = ['Joe', 'Ana', 'Ben', 'Zoe', 'Kai', 'Mia', 'Leo', 'Eva', 'Sam', 'Tia', 'JOE', 'Joe'];
        const rows = [['First Name', 'Last Name', 'Memo']].concat(first.map(function (f, i) {
          return [f, 'Quill' + String.fromCharCode(97 + i), i === 0 ? 'write to pat@home.example' : 'ok'];
        }));
        await uiLoadCsv(rows, 'stable.csv');
        const m = state.mask;
        setColumnTypeOnPage(0, 'first');
        setColumnTypeOnPage(1, 'last');
        setColumnTypeOnPage(2, 'keep');
        const seen = new Map(); // label -> value, over every masking of this file
        function note(what) {
          assert(m.result, what + ': masking failed: ' + $('mask-error').textContent);
          m.result.entries.forEach(function (e) {
            const v = seen.get(e.label);
            assert(v === undefined || v === e.original, what + ': ' + e.label + ' stood for "' + v + '" and now stands for "' + e.original + '"');
            seen.set(e.label, e.original);
          });
          return { rows: m.result.outRows.map(function (r) { return r.slice(); }), entries: m.result.entries };
        }
        async function restored(rowsIn, entries) {
          return (await applyUnmask(await scanForUnmask(rowsIn, buildKeyIndex(entries)), { neutralize: true })).rows;
        }
        await uiRunMask();
        const before = note('First masking');
        const blocker = m.result.leak.blockers[0];
        assert(blocker && blocker.kind === 'email', 'The planted email is not a blocker');
        await fixMaskEverywhere(blocker);
        const after = note('After the leak fix');
        assert(same(before.rows.map(function (r) { return r.slice(0, 2); }), after.rows.map(function (r) { return r.slice(0, 2); })), 'Labels changed after a leak fix');
        assert(/stay the same/.test($('mask-leak').textContent), 'The message after a leak fix is missing');
        const back = await restored(before.rows, after.entries);
        back.forEach(function (r, i) {
          const want = first[i] === 'JOE' ? 'Joe' : first[i];
          assert(r[0] === want && r[1] === rows[i + 1][1], 'The older file restored row ' + (i + 1) + ' as ' + r[0] + ' ' + r[1]);
        });
        // Un-merging: "Joe" keeps the shared label; "JOE" gets a number that was never used.
        const joe = before.rows[0][0];
        await handleMergeToggle(m.result.mergeGroups[0].id, false);
        const split = note('After un-merging');
        assert(split.rows[0][0] === joe, '"Joe" lost its label when un-merged');
        assert(split.rows[10][0] === 'First-11', '"JOE" should be First-11, not ' + split.rows[10][0]);
        await handleMergeToggle(m.result.mergeGroups[0].id, true);
        assert(note('After merging again').rows[10][0] === joe, 'Merging again did not give the shared label back');
        // A value that stops being masked keeps its number reserved.
        setColumnTypeOnPage(1, 'remove');
        await uiRunMask();
        note('With last names removed');
        $('mask-extra-words').value = 'Last: Newperson';
        await uiRunMask();
        const extra = note('With an extra word').entries.filter(function (e) { return e.type === 'last'; });
        assert(extra.length === 1 && extra[0].label === 'Last-13', 'A reserved number was reused: ' + JSON.stringify(extra));
        setColumnTypeOnPage(1, 'last');
        await uiRunMask();
        assert(same(note('With last names back').rows.map(function (r) { return r[1]; }), before.rows.map(function (r) { return r[1]; })), 'Last names did not get their labels back');
        // Numbers are still shuffled for a new file.
        await uiLoadCsv(rows, 'stable.csv');
        assert(state.mask.labelMemory.numbers.size === 0, 'A new file should start with no labels given out');
        // Choosing a key after masking can change labels, so the page says to delete earlier downloads.
        await uiRunMask();
        assert(await uiReuseKey(await unencryptedKeyText([testEntry('first', 'First-1', 'Zelda')], 'old')), 'The key was not loaded for reuse');
        assert(/delete both/.test($('mask-reuse-info').textContent), 'No message about earlier downloads after choosing a key');
        await uiRunMask();
        const reused = state.mask.result.entries;
        assert(reused.filter(function (e) { return e.label === 'First-1'; }).length === 1 && entriesByLabel(reused).get('First-1').original === 'Zelda', 'The reused key\'s label was changed');
        startOverMask();
      }
    },
    {
      name: 'Labels keep their original (step 8): when a file is masked again and another spelling becomes the most common, each label still stands for the spelling it first had; the first downloaded masked file restores exactly with the newer downloaded key, in both key formats; after stopping key reuse, no label moves to another person',
      fn: async function () {
        const table = [['Name A', 'Name B'], ['Joe', 'joe'], ['Joe', 'joe'], ['Joe', 'joe']];
        // Masks with the given column types and downloads the key and the masked file, as a person would.
        async function save(types, passphrase) {
          types.forEach(function (t, c) { setColumnTypeOnPage(c, t); });
          await uiRunMask();
          return saveCurrent(passphrase);
        }
        async function saveCurrent(passphrase) {
          assert(state.mask.result, 'Masking failed: ' + $('mask-error').textContent);
          $('mask-reviewed').checked = true;
          $('mask-key-protect').checked = !!passphrase;
          $('mask-key-protect').dispatchEvent(new Event('change'));
          if (passphrase) setMaskPassphrase(passphrase, passphrase);
          assert(await downloadKey(), 'No key: ' + downloadBlockedReason() + $('mask-key-error').textContent);
          const keyText = await lastDownload().blob.text();
          assert(downloadMaskedFile(), 'No masked file');
          return { keyText: keyText, csv: await lastDownload().blob.text() };
        }
        // Reads a downloaded unencrypted key with plain JSON and swaps labels by hand, without the tool's own code.
        function byHand(csv, keyText) {
          const map = {};
          JSON.parse(keyText).entries.forEach(function (e) { map[e.label] = e.original; });
          return csv.replace(/^\uFEFF/, '').trim().split(/\r?\n/).slice(1).map(function (line) {
            return line.split(',').map(function (v) { return /^First-\d+$/.test(v) ? map[v] || '(' + v + ' missing)' : v; }).join(',');
          }).join('|');
        }
        function check(what, got, want) { assert(got === want, what + ': expected ' + want + ' but got ' + got); }

        // 1. Another column is masked instead, or as well.
        for (const second of [['remove', 'first'], ['first', 'first']]) {
          await uiLoadCsv(table, 'original.csv');
          const a = await save(['first', 'remove']);
          const b = await save(second);
          check('Column change', byHand(a.csv, b.keyText), 'Joe|Joe|Joe');
          const e = JSON.parse(b.keyText).entries;
          assert(e.length === 1 && e[0].variants.indexOf('Joe') !== -1 && e[0].variants.indexOf('joe') !== -1, 'Spellings in the key: ' + JSON.stringify(e));
        }
        await uiLoadCsv([['Name B', 'Name A'], ['joe', 'Joe']], 'original.csv');
        const tieA = await save(['remove', 'first']);
        check('Added column on the left', byHand(tieA.csv, (await save(['first', 'first'])).keyText), 'Joe');

        // 2. A spelling that is no longer in the masked columns is shown as from an earlier masking; un-merging gives "joe" its own label.
        await uiLoadCsv(table, 'original.csv');
        const c1 = await save(['first', 'remove']);
        await save(['remove', 'first']);
        assert(/"Joe" \(from an earlier masking\), "joe" \(3\)/.test($('mask-merged').textContent), 'Merged spellings shows: ' + $('mask-merged').textContent);
        await handleMergeToggle(state.mask.result.mergeGroups[0].id, false);
        const c2 = await saveCurrent();
        assert(JSON.parse(c2.keyText).entries.every(function (e) { return e.label === 'First-2' && e.original === 'joe'; }), 'Un-merged "joe" took over a label: ' + c2.keyText);
        check('A label left out of the newer key', byHand(c1.csv, c2.keyText), '(First-1 missing)|(First-1 missing)|(First-1 missing)');

        // 3. Leak fix: the email's original stays, and so does the name's.
        await uiLoadCsv([['Name A', 'Name B', 'Memo'], ['Joe', 'joe', 'pat@home.example']], 'original.csv');
        ['first', 'remove', 'keep'].forEach(function (t, c) { setColumnTypeOnPage(c, t); });
        await uiRunMask();
        await fixMaskEverywhere(state.mask.result.leak.blockers[0]);
        const d1 = await saveCurrent();
        setColumnTypeOnPage(0, 'remove');
        setColumnTypeOnPage(1, 'first');
        await uiRunMask();
        if (state.mask.result.leak.blockers.length) await fixMaskEverywhere(state.mask.result.leak.blockers[0]);
        check('After a leak fix', byHand(d1.csv, (await saveCurrent()).keyText).split(',')[0], 'Joe');

        // 4. A reused key's original stays after the person stops reusing the key.
        const oldKey = await unencryptedKeyText([testEntry('first', 'First-1', 'Zelda')], 'old');
        await uiLoadCsv([['Name A', 'Name B'], ['Ben', 'ZELDA']], 'original.csv');
        assert(await uiReuseKey(oldKey), 'The key was not loaded for reuse');
        const r1 = await save(['remove', 'first']);
        stopReusingKey();
        check('After stopping key reuse', byHand(r1.csv, (await save(['remove', 'first'])).keyText), 'Zelda');
        // The same number was given to Ben before the key was chosen. It must not go back to Ben.
        await uiLoadCsv([['Name A', 'Name B'], ['Ben', 'Zelda']], 'original.csv');
        await save(['first', 'remove']);
        assert(await uiReuseKey(oldKey), 'The key was not loaded for reuse');
        const r2 = await save(['remove', 'first']);
        stopReusingKey();
        const r3 = await save(['first', 'first']);
        check('A label moved to another person', byHand(r2.csv, r3.keyText), 'Zelda');
        check('The newest file with its own key', byHand(r3.csv, r3.keyText), 'Ben,Zelda');

        // 5. The same with keys protected by a passphrase, restored on the Unmask tab.
        let protectedToo = false;
        if (caps.encryption) {
          await uiLoadCsv(table, 'original.csv');
          const p1 = await save(['first', 'remove'], TEST_PASSPHRASE);
          const p2 = await save(['remove', 'first'], TEST_PASSPHRASE);
          const entries = (await loadKeyText(p2.keyText, TEST_PASSPHRASE)).entries;
          const back = (await applyUnmask(await scanForUnmask(await parseCsvAsync(p1.csv.replace(/^\uFEFF/, '')), buildKeyIndex(entries)), { neutralize: true })).rows;
          check('Protected key', back.slice(1).map(function (r) { return r[0]; }).join('|'), 'Joe|Joe|Joe');
          protectedToo = true;
        }
        startOverMask();
        return 'Checked with unencrypted keys' + (protectedToo ? ' and protected keys' : ' only, because passphrase protection is unavailable here');
      }
    },
    {
      name: 'Malformed CSV (step 8): text after a closing quotation mark, a space before an opening one, and rows with more cells than the headers stop with the row named; harmless quotation marks (6\'2", William "Bill" Smith, spaces after a quote) are kept exactly; Unmask warns about extra cells',
      fn: async function () {
        const bad = [
          ['Name,Note\nJoe,"a"junk\n', 2, /closing quotation mark/],
          ['Name,Note\nAna,ok\nJoe,"said "hi, there" to Ana"\n', 3, /closing quotation mark/],
          ['Name,Last,Grade\nAna, "Lopez, Ruiz",10\n', 2, /starts with a space/],
          ['Name,Note\nAna,x\nBen, "Lopez\n', 3, /starts with a space/],
          ['Name,Note\nAna, "say ""hi"", ok"\n', 2, /starts with a space/],
          ['Name,Note\nJoe,"never closed\nAna,x\n', 2, /never closed/]
        ];
        for (let i = 0; i < bad.length; i++) {
          const text = (await expectUserError(function () { return parseCsvAsync(bad[i][0]); }, bad[i][2], JSON.stringify(bad[i][0]))).message;
          assert(text.indexOf('near row ' + bad[i][1] + ':') !== -1 && /CSV UTF-8/.test(text), 'Message: ' + text);
        }
        // The row number is right in a later chunk too.
        let late = '';
        try { await parseCsvAsync('A,B\n' + 'x,y\n'.repeat(CHUNK_ROWS + 5) + 'x,"a"b\n'); } catch (e) { late = e.message; }
        assert(late.indexOf('near row ' + (CHUNK_ROWS + 7) + ':') !== -1, 'Row number in a later chunk: ' + late);
        const good = await parseCsvAsync('Name,Height\nJoe,6\'2"\nWilliam "Bill" Smith,"5\'10"""\n"Ana" ,"a,b"  \nBen, "ok"\nCy,"line1\nline2"\nDee,""\n');
        assert(same(good, [['Name', 'Height'], ['Joe', '6\'2"'], ['William "Bill" Smith', '5\'10"'], ['Ana ', 'a,b  '], ['Ben', ' "ok"'], ['Cy', 'line1\nline2'], ['Dee', '']]), 'Harmless file read as ' + JSON.stringify(good));

        // On the page: extra cells stop masking, and choosing another header row clears it.
        const bytes = function (t) { return new TextEncoder().encode(t).buffer; };
        startOverMask();
        await loadCsvBuffer(bytes('First Name,Grade\nAna,9\nBen,8,Ruizzo\nCy,7\n'), 'extra.csv');
        assert(/more cells than the header row/.test($('mask-error').textContent) && /: row 3\./.test($('mask-error').textContent), 'Message at loading: ' + $('mask-error').textContent);
        await uiRunMask();
        assert(!state.mask.result && /Masking is stopped/.test($('mask-error').textContent), 'Masking was not stopped');
        assert(state.mask.headerIndex === 0, 'The malformed row was taken for the header row');
        applyHeaderIndex(2);
        assert($('mask-error').hidden, 'The message stayed after choosing a row that fits');
        startOverMask();
        await loadCsvBuffer(bytes('First Name,Grade,,\nAna,9,,\nBen,8,x,\nCy,7\n'), 'blank.csv');
        await uiRunMask();
        assert(state.mask.result, 'Blank headers and short rows should not stop masking: ' + $('mask-error').textContent);
        startOverMask();
        await loadCsvBuffer(bytes('First Name,Note\nAna,"a"b\n'), 'quote.csv');
        assert(!state.mask.table && /near row 2/.test($('mask-error').textContent), 'The page did not show the CSV error: ' + $('mask-error').textContent);
        startOverMask();

        // Unmask: a warning only.
        startOverUnmask();
        await loadUnmaskDataFile(new File(['Name,Grade\nFirst-1,9\nFirst-2,8,extra\n'], 'ai.csv'));
        assert(state.unmask.input && /more cells than the first row/.test($('unmask-input-warning').textContent) && /row 3\./.test($('unmask-input-warning').textContent), 'Unmask warning: ' + $('unmask-input-warning').textContent);
        startOverUnmask();
        return bad.length + ' malformed files stopped';
      }
    },
    {
      name: 'Column headers (step 8): names, titled names, phone numbers, and long numbers in any column\'s header are warnings; ordinary headers are not; "Mask it everywhere" masks the whole name and "Remove this column" removes it; a known name in a header stays a blocker that can be fixed',
      fn: async function () {
        // [header, expected warning kinds, the header after "Mask it everywhere"]
        const cases = [
          ['John Doe', 'name-list', /^First-\d+ Last-\d+$/], ['Notes for Mrs. Garcia', 'title-name', /^Notes for Mrs\. Last-\d+$/],
          ['Zorblat Garcia Score', 'name-list', /^First-\d+ Last-\d+ Score$/], ['Period 3 Maria Score', 'name-list', /^Period 3 First-\d+ Score$/],
          ['Call 555-010-2671', 'phone', /^Call Other-\d+$/], ['Section 481516', 'digits', /^Section ID-\d+$/], ['PIN 4471', 'id-cue', /^PIN ID-\d+$/]
        ];
        for (let i = 0; i < cases.length; i++) {
          const types = ['keep', 'first', 'free'];
          for (let t = 0; t < types.length; t++) {
            const headers = ['ID', cases[i][0]];
            const r = await maskForTest(headers, [['1', 'Xylo'], ['2', 'Quor']], ['id', types[t]]);
            const w = r.leak.warnings.filter(function (x) { return x.outCol === 1; })[0];
            const kinds = w ? w.kinds.map(function (k) { return k.kind; }).filter(function (k) { return k !== 'unselected'; }) : [];
            assert(same(kinds, [cases[i][1]]), '"' + cases[i][0] + '" (' + types[t] + '): ' + kinds.join(', '));
            assert(r.leak.blockers.length === 0, '"' + cases[i][0] + '" is a blocker');
            const fixed = await maskForTest(headers, [['1', 'Xylo'], ['2', 'Quor']], ['id', types[t]], { emailDomain: DEFAULT_EMAIL_DOMAIN, everywhere: w.headerValues });
            assert(cases[i][2].test(fixed.outHeader[1]), '"' + cases[i][0] + '" became "' + fixed.outHeader[1] + '"');
            assert(fixed.leak.blockers.length === 0 && !fixed.leak.warnings.some(function (x) { return x.headerValues.length; }), 'Still reported after masking: ' + fixed.outHeader[1]);
          }
        }
        const plain = ['Student Name', 'First Name', 'Last Name', 'Preferred Name', 'Student ID', 'ID Number', 'Email', 'Parent Contact', 'Guardian Phone', 'Date of Birth',
          'Birthdate', 'Reading Points', 'Grade', 'Grade Level', 'Homeroom', 'Period 3', 'Reading Score', 'Math Total', 'Percent Correct', 'Comments', 'Teacher Notes', 'Days Absent', 'Fall 2026',
          'April', 'May', 'June', 'August', 'April Attendance', 'Absences June', 'Quiz 1', 'Unit 4 Test', 'IEP', '504 Plan', 'ELL Status', 'Lunch Number', 'Bus Route', 'State Assessment', 'Art', 'Science', 'Final Grade', 'Will Attend', 'Q1 Avg'];
        const p = await maskForTest(plain, [plain.map(function () { return ''; })], plain.map(function () { return 'keep'; }));
        const alarms = p.leak.warnings.filter(function (w) { return w.headerValues.length; }).map(function (w) { return plain[w.col]; });
        assert(alarms.length === 0, 'Ordinary headers reported: ' + alarms.join(', '));

        // On the page.
        await uiLoadCsv([['First Name', 'John Doe', 'Will total', 'Mrs. Garcia'], ['Will', '9', '4', 'a'], ['Ana', '8', '5', 'b']], 'headers.csv');
        const m = state.mask;
        setColumnTypeOnPage(0, 'first');
        [1, 2, 3].forEach(function (c) { setColumnTypeOnPage(c, 'keep'); });
        await uiRunMask();
        assert(m.result.leak.blockers.length === 1 && m.result.leak.blockers[0].col === 2, 'A known name in a header should be a blocker');
        async function press(col, text) {
          const items = Array.from($('mask-leak').querySelectorAll('.leak-item')).filter(function (li) { return li.textContent.indexOf('Column ' + columnLetter(col) + ':') !== -1; });
          const b = items.length && Array.from(items[0].querySelectorAll('button')).filter(function (x) { return x.textContent === text; })[0];
          assert(b, 'No "' + text + '" button for column ' + columnLetter(col));
          b.click();
          await nextTick();
          for (let i = 0; i < 200 && (state.busy || m.result === null); i++) await nextTick();
        }
        await press(2, 'Mask it everywhere');
        assert(m.result.leak.blockers.length === 0 && /^First-\d+ total$/.test(m.result.outHeader[2]), 'The everyday-word name stayed in the header: ' + m.result.outHeader[2]);
        await press(1, 'Mask it everywhere');
        assert(/^First-\d+ Last-\d+$/.test(m.result.outHeader[1]), 'Header after masking: ' + m.result.outHeader[1]);
        const back = await applyUnmask(await scanForUnmask([m.result.outHeader], buildKeyIndex(m.result.entries)), { neutralize: true });
        assert(back.rows[0][1] === 'John Doe', 'The header restored as ' + back.rows[0][1]);
        await press(3, 'Remove this column');
        assert(m.columnTypes[3] === 'remove' && m.result.outHeader.length === 3, 'The column was not removed');
        startOverMask();
        return cases.length + ' headers reported, ' + plain.length + ' ordinary headers not';
      }
    },
    {
      name: 'Key first (step 9): the masked file can\'t be downloaded until this result\'s key has been; a failed key download doesn\'t count; a leak fix, "Apply checked", and masking again each need the key downloaded again',
      fn: async function () {
        await uiLoadCsv([['First Name', 'Comments', 'Memo'], ['Joe', 'check on joe', 'ok'], ['Ana', 'fine', 'pat@home.example']], 'first.csv');
        const m = state.mask;
        setColumnTypeOnPage(0, 'first');
        setColumnTypeOnPage(1, 'free');
        setColumnTypeOnPage(2, 'keep');
        const file = $('mask-download-file');
        const note = $('mask-key-first');
        function review() {
          $('mask-reviewed').checked = true;
          $('mask-reviewed').dispatchEvent(new Event('change'));
        }
        function locked(what) {
          review();
          assert(file.disabled && !downloadMaskedFile(), what + ': the masked file can be downloaded without its key');
          assert(!note.hidden && /download its key/.test(note.textContent), what + ': the page does not say why');
        }
        async function unlock(what) {
          assert(await downloadKey(), what + ': the key was not downloaded: ' + $('mask-key-error').textContent);
          assert(!file.disabled && note.hidden && downloadMaskedFile(), what + ': the masked file stayed off after the key');
          assert(/Downloads folder/.test($('mask-key-status').textContent) && /can't tell where/.test($('mask-key-status').textContent), 'Key message: ' + $('mask-key-status').textContent);
        }
        await uiRunMask();
        await fixMaskEverywhere(m.result.leak.blockers[0]);
        locked('After masking');
        // A key that wasn't saved (passphrases don't match) doesn't count.
        $('mask-key-protect').checked = true;
        $('mask-key-protect').dispatchEvent(new Event('change'));
        setMaskPassphrase(TEST_PASSPHRASE, TEST_PASSPHRASE + 'x');
        assert(!(await downloadKey()), 'Mismatched passphrases were accepted');
        locked('After a failed key download');
        $('mask-key-protect').checked = false;
        $('mask-key-protect').dispatchEvent(new Event('change'));
        await unlock('First');
        await fixRemoveColumn(2);
        locked('After a leak fix');
        await unlock('Second');
        m.result.free.occ[0].checked = false;
        assert(await applyMaskReview(), 'Apply checked failed');
        locked('After Apply checked');
        assert($('mask-key-status').textContent === '', 'The old "Key downloaded" message stayed');
        await unlock('Third');
        await uiRunMask();
        locked('After masking again');
        // On the page, the key comes before the masked file.
        assert($('mask-download-key').compareDocumentPosition(file) & Node.DOCUMENT_POSITION_FOLLOWING, 'The key is not above the masked file');
        startOverMask();
      }
    },
    {
      name: 'Matching code (step 9): both file names carry the same random code, also with a long label; it stays the same after a leak fix and is new for each file and when a key is reused; it is not inside the masked file; Unmask shows it; keys without a code still work',
      fn: async function () {
        const rows = [['First Name', 'Memo'], ['Joe', 'pat@home.example'], ['Ana', 'ok']];
        async function maskIt(label) {
          setColumnTypeOnPage(0, 'first');
          setColumnTypeOnPage(1, 'keep');
          if (label) $('mask-project-label').value = label;
          await uiRunMask();
          assert(state.mask.result, 'Masking failed: ' + $('mask-error').textContent);
        }
        async function getBoth() {
          $('mask-reviewed').checked = true;
          assert(await downloadKey(), 'No key: ' + downloadBlockedReason() + $('mask-key-error').textContent);
          const key = lastDownload();
          assert(downloadMaskedFile(), 'No masked file');
          return { keyName: key.fileName, keyText: await key.blob.text(), fileName: lastDownload().fileName, fileText: await lastDownload().blob.text() };
        }
        await uiLoadCsv(rows, 'code.csv');
        await maskIt('Fall Roster');
        const code = state.mask.fileCode;
        assert(new RegExp('^[' + FILE_CODE_CHARS + ']{4}$').test(code) && !/[01OILS5B8Z2]/.test(FILE_CODE_CHARS), 'Code: ' + code);
        await fixMaskEverywhere(state.mask.result.leak.blockers[0]);
        const a = await getBoth();
        assert(a.fileName === 'Fall-Roster_code-' + code + '_MASKED.csv' && a.keyName === 'Fall-Roster_code-' + code + '_UNENCRYPTED.pmkey.json', 'Names: ' + a.fileName + ', ' + a.keyName);
        assert($('mask-code').textContent === code, 'The page does not show the code');
        assert(a.fileText.indexOf(code) === -1, 'The code is inside the masked file');
        assert(same(Object.keys(JSON.parse(a.keyText)), KEY_FIELDS_NONE), 'The key format changed');
        // Reusing the key: the label box shows the name without the code, and the code is new.
        await uiLoadCsv(rows.concat([['Kofi', 'ok']]), 'code2.csv');
        assert(await uiReuseKey(a.keyText), 'The key was not loaded for reuse');
        assert($('mask-project-label').value === 'Fall Roster', 'Label box: ' + $('mask-project-label').value);
        await maskIt();
        const code2 = state.mask.fileCode;
        assert(code2 && code2 !== code, 'The code was not renewed for the second file');
        await fixMaskEverywhere(state.mask.result.leak.blockers[0] || { type: 'email', value: 'pat@home.example' });
        const b = await getBoth();
        assert(b.fileName === 'Fall-Roster_code-' + code2 + '_MASKED.csv' && b.keyName.indexOf('Fall-Roster_code-' + code2 + '_') === 0, 'Names: ' + b.fileName + ', ' + b.keyName);
        // The newest key still unmasks the first file.
        const newest = await unlockKey(parseKeyFile(b.keyText), null);
        const back = (await applyUnmask(await scanForUnmask(await parseCsvAsync(decodeCsvBytes(new TextEncoder().encode(a.fileText).buffer).text), newest.index), { neutralize: true })).rows;
        assert(back[1][0] === 'Joe' && back[2][0] === 'Ana', 'The newest key did not restore the first file');
        // Choosing a key after masking: earlier downloads no longer match, so the code changes.
        assert(await uiReuseKey(a.keyText), 'The key was not loaded for reuse');
        await maskIt();
        assert(state.mask.fileCode !== code2, 'The code stayed the same after choosing another key');
        // A long label is shortened, never the code. A label typed with a code gets this file's code.
        await maskIt('L'.repeat(60));
        assert(new RegExp('^L{60}_code-' + state.mask.fileCode + '_MASKED\\.csv$').test(maskedFileName(state.mask.projectLabel, 'csv')), 'Long name: ' + maskedFileName(state.mask.projectLabel, 'csv'));
        await maskIt('Spring_code-WXYZ');
        assert(state.mask.projectLabel === 'Spring_code-' + state.mask.fileCode, 'Label: ' + state.mask.projectLabel);
        const codes = new Set();
        for (let i = 0; i < 200; i++) codes.add(makeFileCode());
        assert(codes.size > 190, 'Codes repeat too often: ' + codes.size);
        // Unmask shows the code; an older key has none and still works.
        startOverUnmask();
        await loadUnmaskKeyText(b.keyText);
        assert($('unmask-key-info').textContent.indexOf('Matching code: ' + code2) !== -1 && /still unmasks the earlier files/.test($('unmask-key-info').textContent), 'Unmask shows: ' + $('unmask-key-info').textContent);
        startOverUnmask();
        await loadUnmaskKeyText(await unencryptedKeyText([testEntry('first', 'First-1', 'Zelda')], 'masked-2026-12-01'));
        assert(state.unmask.key && /This key has no matching code/.test($('unmask-key-info').textContent), 'Older key: ' + $('unmask-key-info').textContent + $('unmask-error').textContent);
        startOverUnmask();
        startOverMask();
      }
    },
    {
      name: 'Kept columns and formula warning (step 9): step 4 lists every "Keep as-is" column; "No blockers found" says it isn\'t proof; in a .csv, unmasked text that starts like a formula gives a warning and is not changed; plain negative numbers and .xlsx files give none',
      fn: async function () {
        const link = '=HYPERLINK("https://example.invalid/","Open")';
        const rows = [['First Name', 'Link', '=Change', 'Comments', 'Bus'], ['Joe', link, '-5', '- ask Joe', 'x'], ['Ana', '@here', '-3.2', 'fine', 'y'], ['Kofi', '+ extra', '7', '-late', 'z']];
        await uiLoadCsv(rows, 'formula.csv');
        const m = state.mask;
        ['first', 'keep', 'keep', 'free', 'remove'].forEach(function (t, c) { setColumnTypeOnPage(c, t); });
        await uiRunMask();
        assert(m.result, 'Masking failed: ' + $('mask-error').textContent);
        const found = {};
        m.result.leak.warnings.forEach(function (w) { w.kinds.forEach(function (k) { if (k.kind === 'formula') found[w.col] = k.count; }); });
        assert(same(found, { 1: 3, 2: 1, 3: 2 }), 'Formula warnings: ' + JSON.stringify(found));
        assert(m.result.leak.blockers.length === 0 && m.result.outRows[0][1] === link && m.result.outRows[1][1] === '@here' && m.result.outRows[2][3] === '-late', 'A formula-like cell was changed or blocked');
        assert(/starts like a formula/.test($('mask-leak').textContent) && /\.xlsx/.test($('mask-leak').textContent), 'The warning is not on the page');
        assert(/No blockers found\. This doesn't prove/.test($('mask-leak').textContent), 'The "No blockers" text is missing its caution');
        assert(!m.result.leak.warnings.some(function (w) { return w.headerValues.length; }), 'A formula-like header should not offer to mask "="');
        const items = Array.from($('mask-kept').querySelectorAll('li')).map(function (li) { return li.textContent; });
        assert(same(items, ['Column B: Link', 'Column C: =Change']) && /2 columns go out unmasked/.test($('mask-kept').textContent), 'Kept columns: ' + $('mask-kept').textContent);
        setColumnTypeOnPage(1, 'remove');
        setColumnTypeOnPage(2, 'remove');
        await uiRunMask();
        assert(/No columns are set/.test($('mask-kept').textContent), 'With none kept: ' + $('mask-kept').textContent);
        startOverMask();
        await loadXlsxBuffer(testXlsxBytes([{ name: 'S', rows: [['First Name', 'Link'], ['Joe', '=not a formula'], ['Ana', '@here']] }]).buffer, 'formula.xlsx');
        await uiRunMask();
        assert(state.mask.result && !/starts like a formula/.test($('mask-leak').textContent), 'An .xlsx file got the formula warning');
        startOverMask();
      }
    },
    {
      name: 'Several files with one key: for each key format, three files masked in a row, reusing the newest key each time, with new values in files 2 and 3; values already in the key keep their labels; the last key restores all three files and a merged file exactly; an older key lists the newer labels as not in the key',
      needsEncryption: true,
      fn: async function () {
        const H = ['First Name', 'Last Name', 'Student ID', 'Email', 'Comments'];
        const files = [
          [H,
            ['Ana', 'Lopez', '004512', 'ana.l@school.example', 'Ana helped Ben today.'],
            ['Ben', 'Carter', '004513', 'ben.c@school.example', 'Ben is on track.'],
            ['Joe', 'Nguyen', '004514', 'joe.n@school.example', '']],
          [H,
            ['Ben', 'Carter', '004513', 'ben.c@school.example', 'Worked with Zebulon.'],
            ['Zebulon', 'Quintrell', '005001', 'zeb.q@school.example', ''],
            ['Joe', 'Okonkwo', '005002', 'joe.o@school.example', 'Joe met Ben.']],
          [H,
            ['Ana', 'Lopez', '004512', 'ana.l@school.example', ''],
            ['Zebulon', 'Quintrell', '005001', 'zeb.q@school.example', 'Zebulon helped Marisol.'],
            ['Marisol', 'Tanaka', '006001', 'mar.t@school.example', 'New this week.']]
        ];
        // File 1: 3 first names, 3 last names, 3 IDs, 3 emails. File 2 adds Zebulon, 2 last names,
        // 2 IDs, and 2 emails. File 3 adds Marisol, Tanaka, an ID, and an email.
        const keySizes = [12, 19, 23];
        async function restore(rows, key) {
          return (await applyUnmask(await scanForUnmask(rows, buildKeyIndex(key.entries)), { neutralize: true })).rows;
        }
        const formats = [PROTECTION_NONE, PROTECTION_PASSPHRASE];
        for (let f = 0; f < formats.length; f++) {
          const pass = formats[f] === PROTECTION_PASSPHRASE ? TEST_PASSPHRASE : null;
          const masked = [];
          const keys = [];
          let keyText = '';
          for (let i = 0; i < files.length; i++) {
            const where = 'File ' + (i + 1) + ' (' + formats[f] + '): ';
            await uiLoadCsv(files[i], 'class' + (i + 1) + '.csv');
            if (i > 0) assert(await uiReuseKey(keyText, pass), where + 'the key was not loaded for reuse: ' + $('mask-reuse-error').textContent);
            setColumnTypeOnPage(4, 'free');
            await uiRunMask();
            const r = state.mask.result;
            assert(r, where + 'masking failed: ' + $('mask-error').textContent);
            assert(r.leak.blockers.length === 0, where + 'blockers were found: ' + JSON.stringify(r.leak.blockers.map(function (b) { return b.value; })));
            masked.push([r.outHeader].concat(r.outRows).map(function (row) { return row.slice(); }));
            const flat = JSON.stringify(masked[i].slice(1));
            files.forEach(function (rows) {
              rows.slice(1).forEach(function (row) {
                row.slice(0, 4).forEach(function (v) { assert(flat.indexOf(v) === -1, where + '"' + v + '" is still in the masked file'); });
              });
            });
            $('mask-reviewed').checked = true;
            $('mask-reviewed').dispatchEvent(new Event('change'));
            if (i === 0 && pass) {
              $('mask-key-protect').click();
              setMaskPassphrase(pass);
            }
            assert(await downloadKey(), where + 'the key was not saved: ' + $('mask-key-error').textContent);
            keyText = await lastDownload().blob.text();
            const key = await loadKeyText(keyText, pass);
            assert(key.protection === formats[f], where + 'the key was saved in the wrong format');
            assert(key.entries.length === keySizes[i], where + 'the key has ' + key.entries.length + ' entries, expected ' + keySizes[i]);
            if (i > 0) {
              keys[i - 1].entries.forEach(function (e) {
                const n = key.entries.filter(function (x) { return x.label === e.label; })[0];
                assert(n && n.type === e.type && n.original === e.original, where + 'entry ' + e.label + ' changed or is missing');
              });
            }
            keys.push(key);
          }
          // Each file restores exactly with its own key and with every newer key.
          for (let i = 0; i < files.length; i++) {
            for (let k = i; k < keys.length; k++) {
              assert(same(await restore(masked[i], keys[k]), files[i]), 'File ' + (i + 1) + ' was not restored exactly with key ' + (k + 1) + ' (' + formats[f] + ')');
            }
          }
          // The three files merged in another order, as an AI tool might return them.
          const order = [2, 0, 1];
          let mergedMasked = [H];
          let mergedReal = [H];
          order.forEach(function (i) {
            mergedMasked = mergedMasked.concat(masked[i].slice(1));
            mergedReal = mergedReal.concat(files[i].slice(1));
          });
          assert(same(await restore(mergedMasked, keys[2]), mergedReal), 'The merged file was not restored exactly (' + formats[f] + ')');
          // An older key can't know the newer labels, so it lists them.
          const old = await scanForUnmask(masked[1], buildKeyIndex(keys[0].entries));
          assert(old.counts.unknown === 8, 'The file 1 key listed ' + old.counts.unknown + ' labels in file 2 as not in the key, expected 8');
          startOverMask();
        }
        return 'In both formats, the key grew from 12 to 19 to 23 entries, and the last key restored all three files and the merged file';
      }
    },
    {
      name: 'Reuse modes (step 6): a reused encrypted key starts with protection checked and no new passphrase fields; it saves as an encrypted key that unlocks with the same passphrase, with a new salt and IV and the same "created"; unchecking shows the inline downgrade warning, and only then does it save unencrypted; a reused unencrypted key starts unchecked',
      needsEncryption: true,
      fn: async function () {
        const s = await sampleMasked();
        const encText = await encryptedKeyText(s.result.entries, TEST_PASSPHRASE, 'reuse-test');
        const orig = JSON.parse(encText);
        const protect = $('mask-key-protect');

        startOverMask();
        await handleLoadSample();
        // A protected key asks for its passphrase; masking waits until it is unlocked.
        assert(await loadReuseKeyFile(keyFile(encText, 'reuse-test.pmkey.json')), 'The key was not read: ' + $('mask-reuse-error').textContent);
        assert(!$('mask-reuse-pass-wrap').hidden && !state.mask.reuse, 'The passphrase was not asked for');
        await uiRunMask();
        assert(!state.mask.result && /isn't unlocked yet/.test($('mask-error').textContent), 'Masking ran before the reused key was unlocked');
        $('mask-reuse-passphrase').value = 'wrong passphrase here';
        assert(!(await unlockReuseKey()), 'A wrong passphrase unlocked the key');
        assert($('mask-reuse-error').textContent === MSG_UNLOCK_FAILED && $('mask-reuse-passphrase').value === '', 'Wrong passphrase message: ' + $('mask-reuse-error').textContent);
        $('mask-reuse-passphrase').value = TEST_PASSPHRASE;
        assert(await unlockReuseKey(), 'The key did not unlock: ' + $('mask-reuse-error').textContent);
        assert($('mask-reuse-pass-wrap').hidden && $('mask-reuse-passphrase').value === '', 'The passphrase box was not emptied and hidden');
        assert(protect.checked, 'A reused encrypted key did not start with protection checked');

        await uiMaskReady();
        assert(protect.checked && $('mask-pass-fields').hidden, 'Passphrase fields are shown for a reused encrypted key');
        assert(!$('mask-reuse-pass-note').hidden, 'The note about using the same passphrase is not shown');
        assert($('mask-reuse-downgrade').hidden, 'The downgrade warning shows while the box is checked');
        assert($('mask-download-key-name').textContent === 'File name: reuse-test_code-' + state.mask.fileCode + '.pmkey.json', 'Key name: ' + $('mask-download-key-name').textContent);
        const countBefore = state.selfTestDownloads.length;
        assert(await downloadKey(), 'The reused encrypted key was not saved: ' + $('mask-key-error').textContent);
        const d1 = lastDownload();
        const k1 = JSON.parse(await d1.blob.text());
        assert(d1.fileName === 'reuse-test_code-' + state.mask.fileCode + '.pmkey.json' && k1.protection === PROTECTION_PASSPHRASE, 'The saved key is not encrypted: ' + d1.fileName);
        assert(k1.salt !== orig.salt && k1.iv !== orig.iv, 'The salt or IV was reused');
        assert(k1.created === orig.created, '"created" was not kept');
        assert(isIsoUtc(k1.updated) && k1.updated >= orig.updated, '"updated" is wrong: ' + k1.updated);
        const unlocked = await loadKeyText(JSON.stringify(k1), TEST_PASSPHRASE);
        const origEntries = validateKeyEntries(keyEntriesForFile(s.result.entries));
        assert(same(unlocked.entries, origEntries), 'The saved key does not have the same entries');
        await expectUserError(function () { return loadKeyText(JSON.stringify(k1), TEST_PASSPHRASE + ' '); }, MSG_UNLOCK_FAILED, 'Another passphrase');

        // Unchecking: the downgrade warning shows, and only then does it save unencrypted.
        assert(state.selfTestDownloads.slice(countBefore).every(function (d) { return !/_UNENCRYPTED\.pmkey\.json$/.test(d.fileName); }), 'An unencrypted key was saved before the box was unchecked');
        protect.click();
        assert(!protect.checked && $('mask-pass-fields').hidden && $('mask-reuse-pass-note').hidden, 'Unchecking did not switch to unencrypted');
        assert(!$('mask-reuse-downgrade').hidden && $('mask-reuse-downgrade').textContent === MSG_REUSE_DOWNGRADE, 'The downgrade warning was not shown');
        assert($('mask-key-warning-text').textContent === MSG_KEY_UNENCRYPTED_WARNING, 'The unencrypted red warning was not shown');
        assert(await downloadKey(), 'The unencrypted key was not saved');
        const d2 = lastDownload();
        const k2 = JSON.parse(await d2.blob.text());
        assert(d2.fileName === 'reuse-test_code-' + state.mask.fileCode + '_UNENCRYPTED.pmkey.json' && k2.protection === PROTECTION_NONE && Array.isArray(k2.entries), 'The downgraded key is wrong: ' + d2.fileName);
        assert(k2.created === orig.created, '"created" was not kept in the unencrypted key');
        // Checking again uses the same passphrase again; the earlier-copy message now shows.
        protect.click();
        assert(protect.checked && $('mask-pass-fields').hidden && $('mask-reuse-downgrade').hidden, 'Checking again did not go back to the reused passphrase');
        assert(await downloadKey(), 'The key was not saved protected again');
        assert(lastDownload().fileName === 'reuse-test_code-' + state.mask.fileCode + '.pmkey.json' && !$('mask-earlier-copy').hidden, 'The earlier-copy message did not show');
        await loadKeyText(await lastDownload().blob.text(), TEST_PASSPHRASE);

        // The tool never removes encryption on its own: if protection becomes unavailable, the box stays checked and saving stops.
        setCapabilities({ random: true, encryption: false });
        try {
          assert(protect.checked && protect.disabled, 'The box was unchecked when protection became unavailable');
          assert($('mask-download-key').disabled, 'The key could still be saved');
        } finally {
          restoreDetectedCapabilities();
        }

        // A reused unencrypted key starts unchecked; checking asks for a new passphrase.
        const plainText = await unencryptedKeyText(s.result.entries, 'reuse-plain');
        startOverMask();
        await handleLoadSample();
        assert(await loadReuseKeyFile(keyFile(plainText, 'reuse-plain_UNENCRYPTED.pmkey.json')), 'The unencrypted key was not loaded: ' + $('mask-reuse-error').textContent);
        assert($('mask-reuse-pass-wrap').hidden && state.mask.reuse, 'A passphrase was asked for an unencrypted key');
        await uiMaskReady();
        assert(!protect.checked && $('mask-reuse-downgrade').hidden, 'A reused unencrypted key did not start unchecked');
        protect.click();
        assert(!$('mask-pass-fields').hidden && $('mask-reuse-pass-note').hidden, 'Checking the box for a reused unencrypted key did not ask for a new passphrase');
        setMaskPassphrase('a brand new passphrase');
        assert(await downloadKey(), 'The key was not saved with a new passphrase');
        await loadKeyText(await lastDownload().blob.text(), 'a brand new passphrase');
        // "Stop reusing this key" goes back to a new project's defaults.
        stopReusingKey();
        assert(!state.mask.reuse && !protect.checked && $('mask-reuse-info').hidden && !state.mask.result, '"Stop reusing this key" did not reset');
        startOverMask();
      }
    },
    {
      name: 'View key tab: a searchable table of type, label, original, and other spellings, shown as plain text; nothing on the tab downloads, exports, or copies the key; leaving the tab clears the table and every loaded mapping, so returning needs the key (and its passphrase) again',
      needsEncryption: true,
      fn: async function () {
        const tabBefore = selectedTabId();
        const away = tabBefore === 'tab-view' ? 'tab-mask' : tabBefore;
        const entries = [
          { type: 'first', label: 'First-1', original: 'José', variants: ['José', 'JOSÉ', 'josé'] },
          testEntry('last', 'Last-2', 'García'),
          testEntry('id', 'ID-3', '004512'),
          testEntry('email', 'Email-1@masked.example', 'a.b@school.example'),
          testEntry('other', 'Other-1', '<img src=x>')
        ];
        const downloadsBefore = state.selfTestDownloads.length;
        selectTab('tab-view', false);
        await loadViewKeyFile(keyFile(await unencryptedKeyText(entries, 'view-test')));
        assert(state.view.key && !$('view-step-2').hidden, 'The key was not shown: ' + $('view-error').textContent);
        assert(/view-test/.test($('view-key-info').textContent), 'The project label is not shown');
        const rows = allViewRows();
        assert(rows.length === 5, 'Expected 5 rows, got ' + rows.length);
        assert(same(rows[0], ['First name', 'First-1', 'José', '"JOSÉ", "josé"']), 'First row: ' + JSON.stringify(rows[0]));
        assert(same(rows[1], ['Last name', 'Last-2', 'García', 'None']), 'Second row: ' + JSON.stringify(rows[1]));
        assert(!$('view-rows').querySelector('img') && rows[4][2] === '<img src=x>', 'Key contents were not shown as plain text');
        function search(q) {
          $('view-search').value = q;
          $('view-search').dispatchEvent(new Event('input'));
          return allViewRows().map(function (r) { return r[1]; });
        }
        assert(same(search('jose'), ['First-1']), 'Search "jose" (no accent) failed');
        assert(same(search('JOSÉ'), ['First-1']), 'Search "JOSÉ" failed');
        assert(same(search('last name'), ['Last-2']), 'Search by type failed');
        assert(same(search('id-3'), ['ID-3']), 'Search by label failed');
        assert(same(search('school'), ['Email-1@masked.example']), 'Search by original failed');
        search('zzz');
        assert($('view-rows').textContent === 'No labels match your search.' && $('view-count').textContent === 'Showing 0 of 5 labels.', 'Search with no match: ' + $('view-count').textContent);
        search('');
        assert($('view-count').textContent === 'Showing all 5 labels.', 'Count: ' + $('view-count').textContent);
        // No download, export, or copy.
        const panel = $('panel-view');
        assert(!panel.querySelector('a'), 'The View key tab has a link');
        const buttons = Array.from(panel.querySelectorAll('button')).map(function (b) { return b.id; });
        assert(same(buttons.sort(), ['view-start-over', 'view-unlock']), 'Unexpected buttons on the View key tab: ' + JSON.stringify(buttons));
        assert(!/download|export|save|copy/i.test(Array.from(panel.querySelectorAll('button, label')).map(function (b) { return b.textContent; }).join(' ')), 'A control on the View key tab offers to download, export, save, or copy');
        assert(state.selfTestDownloads.length === downloadsBefore && state.selfTestClipboard.length === 0, 'Something was downloaded or copied');
        // Leaving the tab clears everything.
        search('jose');
        selectTab(away, false);
        assert(!state.view.key && !state.view.pendingKey, 'The key is still loaded after leaving the tab');
        assert($('view-rows').children.length === 0 && $('view-search').value === '' && $('view-key-info').hidden && $('view-step-2').hidden, 'The table or details are still on the page');
        selectTab('tab-view', false);
        assert(!state.view.key && $('view-rows').children.length === 0, 'Returning to the tab brought the key back');
        // An encrypted key: leaving before or after unlocking forgets it, and the passphrase box is emptied.
        const encText = await encryptedKeyText(entries, TEST_PASSPHRASE, 'view-test');
        await loadViewKeyFile(keyFile(encText));
        assert(state.view.pendingKey && !$('view-pass-wrap').hidden, 'The passphrase was not asked for');
        $('view-passphrase').value = TEST_PASSPHRASE;
        selectTab(away, false);
        assert(!state.view.pendingKey && $('view-pass-wrap').hidden && $('view-passphrase').value === '', 'Leaving the tab kept the waiting key or the typed passphrase');
        selectTab('tab-view', false);
        await loadViewKeyFile(keyFile(encText));
        $('view-passphrase').value = 'not the passphrase';
        assert(!(await unlockViewKey()) && $('view-error').textContent === MSG_UNLOCK_FAILED, 'A wrong passphrase: ' + $('view-error').textContent);
        $('view-passphrase').value = TEST_PASSPHRASE;
        assert(await unlockViewKey() && same(allViewRows(), rows), 'The encrypted key did not show the same table');
        selectTab(away, false);
        assert(!state.view.key && $('view-rows').children.length === 0, 'Leaving the tab did not clear the unlocked key');
        // A big key is drawn a page at a time.
        selectTab('tab-view', false);
        const many = [];
        for (let i = 1; i <= 450; i++) many.push(testEntry('id', 'ID-' + i, 'S' + (100000 + i)));
        await loadViewKeyFile(keyFile(await unencryptedKeyText(many, 'big')));
        assert($('view-rows').children.length === VIEW_PAGE_SIZE + 1, 'The first page has ' + $('view-rows').children.length + ' rows');
        assert(allViewRows().length === 450, 'Not every row could be shown');
        startOverView();
        selectTab(tabBefore, false);
      }
    },
    {
      name: '"Copy AI instructions" copies exactly the text from the spec, which is also shown on the page',
      fn: async function () {
        const SPEC_TEXT = 'This file uses placeholder labels instead of real names and IDs (for example First-1, Last-1, ID-1, Email-1@masked.example). Keep every placeholder exactly as written, including the hyphen and number. Keep the ID column in any table you return. Do not invent new placeholders or change their numbers.';
        await uiMaskSample(true);
        assert(!$('mask-step-4').hidden, 'Step 4 is not shown');
        assert($('mask-ai-instructions').textContent === SPEC_TEXT, 'The instructions on the page differ from the spec');
        const before = state.selfTestClipboard.length;
        $('mask-copy-ai').click();
        for (let i = 0; i < 50 && (state.selfTestClipboard.length === before || !$('mask-copy-ai-status').textContent); i++) await nextTick();
        assert(state.selfTestClipboard.length === before + 1, 'Nothing was copied');
        assert(state.selfTestClipboard[before] === SPEC_TEXT, 'Copied text differs from the spec: ' + state.selfTestClipboard[before]);
        assert(/^Copied\./.test($('mask-copy-ai-status').textContent), 'Status: ' + $('mask-copy-ai-status').textContent);
        assert(!$('mask-copy-ai').disabled, 'The button is off while downloads are off (the instructions hold no data)');
        startOverMask();
      }
    },
    {
      name: 'Drop-both-files unmasking (step 6): the key and the file can be dropped together (in either order) or one at a time, and the tool works out which one is the key by looking inside the files; an encrypted key asks for its passphrase while the file waits; two keys, two files, or a wrong file type get clear messages',
      needsEncryption: true,
      fn: async function () {
        const s = await sampleMasked();
        const masked = [s.result.outHeader].concat(s.result.outRows);
        const csv = writeCsvText(masked);
        const E = validateKeyEntries(keyEntriesForFile(s.result.entries));
        const expected = writeCsvText((await applyUnmask(await scanForUnmask(masked, buildKeyIndex(E)), { neutralize: true })).rows);
        const plain = await unencryptedKeyText(s.result.entries, 'drop-test');
        const enc = await encryptedKeyText(s.result.entries, TEST_PASSPHRASE, 'drop-test');
        function dataFile(name) { return new File([csv], name || 'drop-test_MASKED.csv', { type: 'text/csv' }); }
        async function restoredText() {
          const u = state.unmask;
          assert(u.key && u.input && u.scan && !$('unmask-step-3').hidden, 'Labels were not looked for: ' + $('unmask-error').textContent);
          return writeCsvText((await applyUnmask(u.scan, { neutralize: true })).rows);
        }
        // Together, file first, by a real drop on the page.
        startOverUnmask();
        await dropOnUnmask([dataFile(), keyFile(plain, 'drop-test_UNENCRYPTED.pmkey.json')]);
        assert(await restoredText() === expected, 'Dropping both gave a different result');
        assert(/Key: drop-test_UNENCRYPTED\.pmkey\.json\. File to unmask: drop-test_MASKED\.csv\./.test($('unmask-drop-status').textContent), 'Drop status: ' + $('unmask-drop-status').textContent);
        // Together, key first, chosen with the "together" button; the key is named like anything but a key.
        startOverUnmask();
        const dt = new DataTransfer();
        dt.items.add(keyFile(plain, 'mykey.dat'));
        dt.items.add(dataFile());
        $('unmask-drop-files').files = dt.files;
        $('unmask-drop-files').dispatchEvent(new Event('change'));
        await state.unmaskDrop;
        assert(await restoredText() === expected, 'Choosing both together gave a different result');
        // One at a time: the file, then the key (even named .csv, the inside shows it is a key).
        startOverUnmask();
        await dropOnUnmask([dataFile()]);
        assert(state.unmask.input && !state.unmask.key && /Now choose your key/.test($('unmask-input-info').textContent), 'The file alone was not loaded');
        await dropOnUnmask([keyFile(plain, 'key-saved-as.csv')]);
        assert(await restoredText() === expected, 'File then key gave a different result');
        // One at a time: the key, then the file.
        startOverUnmask();
        await dropOnUnmask([keyFile(plain)]);
        assert(state.unmask.key && !state.unmask.input && $('unmask-pass-wrap').hidden, 'The key alone was not loaded');
        await dropOnUnmask([dataFile()]);
        assert(await restoredText() === expected, 'Key then file gave a different result');
        // An encrypted key: the passphrase is asked for while the file waits.
        startOverUnmask();
        await dropOnUnmask([dataFile(), keyFile(enc, 'drop-test.pmkey.json')]);
        const u = state.unmask;
        assert(u.pendingKey && !u.key && u.input && !u.scan && !$('unmask-pass-wrap').hidden, 'The encrypted key did not wait for its passphrase');
        $('unmask-passphrase').value = TEST_PASSPHRASE;
        assert(await unlockUnmaskKey(), 'The key did not unlock: ' + $('unmask-error').textContent);
        assert(await restoredText() === expected, 'The encrypted key gave a different result');
        // Clear messages.
        startOverUnmask();
        await dropOnUnmask([keyFile(plain, 'a.pmkey.json'), keyFile(plain, 'b.dat')]);
        assert(/Both files look like key files/.test($('unmask-error').textContent) && !state.unmask.key, 'Two keys: ' + $('unmask-error').textContent);
        await dropOnUnmask([dataFile('one.csv'), dataFile('two.csv')]);
        assert(/Both files look like files to unmask/.test($('unmask-error').textContent) && !state.unmask.input, 'Two files: ' + $('unmask-error').textContent);
        await dropOnUnmask([dataFile('a.csv'), dataFile('b.csv'), keyFile(plain)]);
        assert(/at most two files/.test($('unmask-error').textContent), 'Three files: ' + $('unmask-error').textContent);
        await dropOnUnmask([new File(['x'], 'old.xls')]);
        assert($('unmask-error').textContent.indexOf(MSG_OTHER_SPREADSHEET) !== -1, 'Old Excel file: ' + $('unmask-error').textContent);
        await dropOnUnmask([new File(['{"format":"something-else"}'], 'other.json')]);
        assert(/doesn't look like a key file/.test($('unmask-error').textContent), 'A .json file that is not a key: ' + $('unmask-error').textContent);
        startOverUnmask();
      }
    },
    // ---------------- Build step 7 ----------------
    {
      name: 'Performance: a generated 50,000-row, 10-column .xlsx file with long comment cells masks and unmasks on the page without freezing it (apart from the .xlsx library step, which shows "Reading file..." or "Writing file..." first), and the check reports how long it took and the longest pause',
      fn: async function () {
        const N = 50000;
        const MAX_TOOL_PAUSE_MS = 1000; // the longest the page may stop responding outside the library step
        // Made-up names from syllables (no real people). A fixed seed keeps the file the same every run.
        let seed = 20261228;
        function rnd(n) {
          seed = (seed * 1103515245 + 12345) % 2147483648;
          return seed % n;
        }
        const A = ['Ka', 'Lo', 'Mi', 'Ra', 'Te', 'Vu', 'Zo', 'Ne', 'Pa', 'Si', 'Do', 'Fe', 'Gi', 'Ha', 'Ju', 'Be', 'Co', 'Ya', 'Wi', 'Xa'];
        const B = ['bren', 'dalo', 'misa', 'toni', 'vex', 'lira', 'nor', 'quin', 'sel', 'tam', 'udo', 'vin', 'wex', 'yan', 'zel', 'rik', 'pol', 'mund', 'gar', 'fen'];
        const C = ['', 'a', 'o', 'y', 'e'];
        const D = ['son', 'ley', 'ova', 'ez', 'ani', 'berg', 'ski', 'ton'];
        const notes = [
          'Homework turned in on time this week. Practiced multiplication facts and reviewed vocabulary for the unit test on ecosystems.',
          'Participated in the group project about weather patterns and helped organize the poster. Library book is due back next Tuesday.',
          'Working on paragraph structure in writing class. Reading log is complete through chapter six of the class novel.'
        ];
        const headers = ['Student ID', 'First Name', 'Last Name', 'Student Name', 'Email', 'Grade', 'Score', 'Enrolled', 'Comments', 'Notes'];
        const rows = [headers];
        const people = [];
        for (let i = 0; i < N; i++) {
          const f = rnd(2000);
          const l = rnd(3200);
          const first = A[f % 20] + B[Math.floor(f / 20) % 20] + C[Math.floor(f / 400) % 5];
          const last = B[l % 20].charAt(0).toUpperCase() + B[l % 20].slice(1) + A[Math.floor(l / 20) % 20].toLowerCase() + D[Math.floor(l / 400) % 8];
          const id = String(100000 + i);
          const email = first.toLowerCase() + '.' + last.toLowerCase() + i + '@school.example';
          const comment = first + ' finished the reading log and asked thoughtful questions about the chapter during small-group time. ' +
            first + ' ' + last + ' should keep practicing fractions at home; the next check-in is after the unit test in three weeks.';
          people.push({ id: id, first: first, last: last, email: email, comment: comment });
          rows.push([id, first, last, i % 2 ? last + ', ' + first : first + ' ' + last, email, String(3 + (i % 3)), String(rnd(101)),
            '2026-0' + (1 + (i % 9)) + '-1' + (i % 10), comment, notes[i % 3]]);
        }
        const buffer = await makeXlsxBlob(rows).arrayBuffer(); // making the test file is not timed

        // Watch for pauses: a timer that should fire every 15 ms; a late firing is a pause.
        const gaps = [];
        let last = performance.now();
        const meter = setInterval(function () {
          const now = performance.now();
          gaps.push({ from: last, to: now });
          last = now;
        }, 15);
        state.perfHook = { steps: [] };
        const times = {};
        const stages = [];
        let steps = [];
        function timed(name, t0) {
          times[name] = performance.now() - t0;
          stages.push({ name: name, from: t0, to: performance.now() });
        }
        let m;
        let u;
        try {
          startOverMask();
          let t0 = performance.now();
          await loadXlsxBuffer(buffer, 'performance-test.xlsx');
          timed('read', t0);
          m = state.mask;
          assert(m && m.table && m.table.rows.length === N, 'The 50,000-row file did not load: ' + $('mask-error').textContent);
          ['id', 'first', 'last', 'full', 'email', 'keep', 'keep', 'keep', 'free', 'keep'].forEach(function (type, c) { setColumnTypeOnPage(c, type); });
          t0 = performance.now();
          await uiRunMask();
          timed('mask', t0);
          assert(m.result, 'Masking failed: ' + $('mask-error').textContent);
          assert(m.result.leak.blockers.length === 0, 'Unexpected blockers: ' + JSON.stringify(m.result.leak.blockers.slice(0, 3).map(function (b) { return b.value; })));
          $('mask-reviewed').checked = true;
          $('mask-reviewed').dispatchEvent(new Event('change'));
          t0 = performance.now();
          assert(await downloadKey(), 'The key did not download');
          assert(await downloadMaskedFileWithStatus(), 'The masked file was not written: ' + downloadBlockedReason());
          timed('writeMasked', t0);
          const maskedBlob = lastDownload().blob;

          startOverUnmask();
          await loadUnmaskKeyText(await unencryptedKeyText(m.result.entries, 'performance-test'));
          u = state.unmask;
          assert(u.key, 'The key did not load: ' + $('unmask-error').textContent);
          t0 = performance.now();
          await loadUnmaskDataFile(new File([maskedBlob], 'performance-test_MASKED.xlsx', { type: XLSX_MIME }));
          timed('unmaskRead', t0);
          assert(u.scan && u.scan.rows.length === N + 1, 'The masked file was not read back: ' + $('unmask-error').textContent);
          t0 = performance.now();
          await applyUnmaskChecked();
          timed('restore', t0);
          assert(u.result, 'Restoring failed: ' + $('unmask-error').textContent);
          t0 = performance.now();
          assert(await downloadRestoredFileWithStatus(), 'The restored file was not written');
          timed('writeRestored', t0);
        } finally {
          clearInterval(meter);
          gaps.push({ from: last, to: performance.now() });
          steps = state.perfHook.steps;
          state.perfHook = null;
        }

        // Every library step showed "Reading file..." or "Writing file..." before it started.
        assert(steps.filter(function (st) { return st.kind === 'read'; }).length === 2 && steps.filter(function (st) { return st.kind === 'write'; }).length === 2,
          'Expected 2 library reads and 2 writes, saw ' + JSON.stringify(steps.map(function (st) { return st.kind; })));
        steps.forEach(function (st) {
          const want = st.kind === 'read' ? 'Reading file...' : 'Writing file...';
          assert(st.shown.indexOf(want) !== -1, 'A library ' + st.kind + ' started without "' + want + '" on the page (it showed: "' + st.shown + '")');
        });
        // The longest pause outside the library steps.
        let toolPause = 0;
        let pauseAt = '';
        let libraryPause = 0;
        const stageNames = { read: 'reading the file to mask', mask: 'masking', writeMasked: 'writing the masked file', unmaskRead: 'reading the file to unmask',
          restore: 'restoring', writeRestored: 'writing the restored file' };
        steps.forEach(function (st) { libraryPause = Math.max(libraryPause, st.end - st.start); });
        gaps.forEach(function (g) {
          let overlap = 0;
          steps.forEach(function (st) { overlap += Math.max(0, Math.min(g.to, st.end) - Math.max(g.from, st.start)); });
          if (g.to - g.from - overlap > toolPause) {
            toolPause = g.to - g.from - overlap;
            const stage = stages.filter(function (x) { return g.to >= x.from && g.from <= x.to; })[0];
            pauseAt = stage ? ' (while ' + stageNames[stage.name] + ')' : '';
          }
        });

        // The restored file matches the generated one.
        const back = await readXlsxForTest(lastDownload().blob);
        assert(back.data.length === N + 1, 'The restored file has ' + back.data.length + ' rows');
        function cellText(r, c) {
          const cell = back.data[r] && back.data[r][c];
          return cell ? String(cell.w !== undefined ? cell.w : cell.v) : '';
        }
        for (let i = 0; i < N; i += 997) {
          const p = people[i];
          const got = [cellText(i + 1, 0), cellText(i + 1, 1), cellText(i + 1, 2), cellText(i + 1, 4), cellText(i + 1, 8), cellText(i + 1, 9)];
          assert(same(got, [p.id, p.first, p.last, p.email, p.comment, notes[i % 3]]), 'Row ' + (i + 2) + ' did not restore: ' + JSON.stringify(got));
        }
        startOverMask();
        startOverUnmask();

        function sec(ms) { return (ms / 1000).toFixed(1) + ' s'; }
        const summary = 'Mask: read ' + sec(times.read) + ', masked ' + sec(times.mask) + ', wrote ' + sec(times.writeMasked) +
          '. Unmask: read and scanned ' + sec(times.unmaskRead) + ', restored ' + sec(times.restore) + ', wrote ' + sec(times.writeRestored) +
          '. Longest pause outside the library step: ' + Math.round(toolPause) + ' ms' + pauseAt + '. Longest library step: ' + sec(libraryPause) + '.';
        assert(toolPause <= MAX_TOOL_PAUSE_MS, 'The page stopped responding for ' + Math.round(toolPause) + ' ms outside the library step (limit ' + MAX_TOOL_PAUSE_MS + ' ms). ' + summary);
        return summary;
      }
    },
    {
      name: 'Sample data: a made-up 40-row roster with every tricky case the spec lists (names, spellings, blanks, comments, and the planted leak)',
      fn: async function () {
        const s = await sampleMasked();
        const rows = s.table.rows;
        const col = function (h) { return SAMPLE_HEADERS.indexOf(h); };
        const values = function (h) { return rows.map(function (r) { return r[col(h)]; }); };
        const ids = values('Student ID');
        const first = values('First Name');
        const last = values('Last Name');
        const full = values('Student Name');
        const comments = values('Comments');
        const has = function (list, what, test) { assert(list.some(test), 'The sample has no ' + what); };
        assert(rows.length === 40 && s.table.droppedAbove === 1, 'Expected 40 rows under one title row');
        assert(ids.every(function (v) { return /^0\d{5}$/.test(v); }), 'An ID has no leading zero');
        assert(new Set(ids).size < ids.length, 'No student is on more than one row');
        has(ids, 'two different students with the same first name', function (id, i) {
          return ids.some(function (other, j) { return other !== id && first[j] === first[i]; });
        });
        has(values('Reading Points'), '5-digit score', function (v) { return /^\d{5}$/.test(v); });
        has(full, '"Last, First" name', function (v) { return v === 'Nguyen, Joe'; });
        has(full, 'middle name', function (v) { return v === 'Mary Ann Lee'; });
        has(full, '"Jr."', function (v) { return / Jr\.$/.test(v); });
        has(last, 'hyphenated last name', function (v) { return v === 'Smith-Jones'; });
        has(first, 'hyphenated first name', function (v) { return v === 'Mary-Kate'; });
        ['José', 'Zoë', 'Will'].forEach(function (n) { has(first, 'student named ' + n, function (v) { return v === n; }); });
        has(first, 'ALL CAPS name', function (v) { return v === 'JOE'; });
        has(first, 'name with a trailing space', function (v) { return v === 'joe '; });
        has(values('Email'), 'blank cell', function (v) { return v === ''; });
        assert(values('Email').every(function (v) { return v === '' || /@students\.example\.edu$/.test(v); }), 'An email is not at a made-up example address');
        [['a first name', /^Joe is /], ['a full name', /^Joe Smith/], ['a possessive', /^José's /], ['a lowercase name', /^Check on joe /], ['a nickname', /^Joey /],
          ['the Lincoln Elementary sentence', /^They will finish the project at Lincoln Elementary\.$/]].forEach(function (c) {
          has(comments, 'comment with ' + c[0], function (v) { return c[1].test(v); });
        });
        const planted = values('Parent Contact').filter(function (v) { return v !== ''; });
        assert(planted.length === 1 && s.types[col('Parent Contact')] === 'keep', 'The planted leak is missing or its column is not left unselected');
        const m = /^Call the García family at (\S+@example\.org) about (\d{6})$/.exec(planted[0]);
        assert(m && ids.indexOf(m[2]) !== -1, 'The planted cell does not hold a parent email and a student\'s ID: ' + planted[0]);
      }
    },
    // Last on purpose: by now every other check has run, so anything they stored would show too.
    {
      name: 'No storage used: localStorage, sessionStorage, and IndexedDB are empty after a full mask and unmask',
      fn: async function () {
        await uiMaskSample();
        assert(await downloadKey(), 'The key did not download');
        assert(downloadMaskedFile(), 'The masked file did not download');
        const maskedBytes = new Uint8Array(await lastDownload().blob.arrayBuffer());
        assert(await downloadKey(), 'The key did not download');
        const key = lastDownload();
        startOverUnmask();
        await loadUnmaskKeyFile(keyFile(await key.blob.text(), key.fileName));
        chooseFileOnPage('unmask-file', maskedBytes, 'From the AI.xlsx');
        await handleUnmaskFileChosen();
        await applyUnmaskChecked();
        assert(state.unmask.result && downloadRestoredFile(), 'Unmasking did not finish: ' + $('unmask-error').textContent);
        const hint = ' (if this page shares its web address with other pages, one of those may have stored it; see the README)';
        assert(window.localStorage.length === 0, 'localStorage has ' + window.localStorage.length + ' items' + hint);
        assert(window.sessionStorage.length === 0, 'sessionStorage has ' + window.sessionStorage.length + ' items' + hint);
        if (window.indexedDB && typeof indexedDB.databases === 'function') {
          const dbs = await indexedDB.databases();
          assert(dbs.length === 0, 'IndexedDB has ' + dbs.length + ' databases' + hint);
        }
        startOverMask();
        startOverUnmask();
      }
    }
  ];

  // ---------- Planted-data test sets ----------
  // Adapted from the test corpus of Redactor (https://github.com/its30NA/redactor, MIT License):
  // positive sets mark every planted item with what the tool must do with it, and clean sets
  // must produce no findings at all. Everything here is made up; no real people.
  // A mark is written ⟦what|text⟧ inside a cell. "what" is one of:
  //   auto / look / skip         free text: Confident / Needs a look (checked) / Needs a look (unchecked)
  //   block-original / block-email / block-ssn       leak-check blockers
  //   warn-digits / warn-name / warn-word            leak-check warnings for a place in a cell
  //   warn-phone / warn-address / warn-dob / warn-idcue / warn-title   (ideas from Shush, see above)
  // Column warnings (id-column, unselected) are listed per column header in columnWarnings.
  const PLANT_MARK_RE = /⟦([a-z-]+)\|([^⟧]*)⟧/g;
  const WARN_MARK = {
    digits: 'warn-digits', 'name-list': 'warn-name', 'name-word': 'warn-word',
    phone: 'warn-phone', address: 'warn-address', birthdate: 'warn-dob', 'id-cue': 'warn-idcue', 'title-name': 'warn-title'
  };

  const PLANTED_SETS = [
    {
      name: 'Roster with comments',
      headers: ['Student ID', 'First Name', 'Last Name', 'Email', 'Comments'],
      types: ['id', 'first', 'last', 'email', 'free'],
      extra: 'First: Joey\nOther: Maple Grove Elementary',
      rows: [
        ['100231', 'Marisol', 'Okafor', 'marisol.okafor@students.example.edu', '⟦auto|Marisol⟧ finished early. ⟦auto|Marisol Okafor⟧\'s poster won.'],
        ['100232', 'Will', 'Dunn', 'will.dunn@students.example.edu', '⟦skip|Will⟧ is quiet. They ⟦skip|will⟧ present. Ask ⟦auto|Will⟧ to lead.'],
        ['100233', 'José', 'Ruiz', 'jose.ruiz@students.example.edu', 'Check on ⟦look|jose⟧ and ⟦look|ruiz⟧ today.'],
        ['100234', 'Lee', 'Park', 'lee.park@students.example.edu', '⟦look|Lee⟧ helped a classmate.'],
        ['100235', 'Ana', 'Lee', 'ana.lee@students.example.edu', 'Email ⟦auto|ana.lee@students.example.edu⟧ or ID ⟦auto|100235⟧.'],
        ['100236', 'Mary-Kate', 'Smith-Jones', 'mk.smithjones@students.example.edu', '⟦auto|Mary-Kate Smith-Jones⟧ sat with ⟦warn-name|Smith⟧ today.'],
        ['100237', 'Zoë', 'Adeyemi', 'zoe.adeyemi@students.example.edu', '⟦auto|ZOË⟧ and ⟦look|Zoe⟧ read together.'],
        ['100238', 'Kofi', 'Mensah', 'kofi.mensah@students.example.edu', '⟦auto|Joey⟧ visited ⟦auto|Maple Grove Elementary⟧. Talked with ⟦warn-name|Priya⟧ too.'],
        ['100239', 'Grace', 'Hall', 'grace.hall@students.example.edu', 'Old form ⟦block-ssn|123-45-6789⟧, home ⟦block-email|family.home@example.org⟧, ⟦auto|Grace⟧ signed.'],
        ['100240', 'Diego', 'Flores', 'diego.flores@students.example.edu', 'Bus pass ⟦warn-digits|8820045⟧. In May ⟦auto|Diego⟧ moved up.']
      ]
    },
    {
      name: 'Columns kept as-is',
      headers: ['Student', 'Locker', 'Home Phone', 'Guardian', 'Ref'],
      types: ['full', 'keep', 'keep', 'keep', 'keep'],
      columnWarnings: { Locker: ['id-column'], 'Home Phone': ['unselected'], Guardian: ['unselected'] },
      rows: [
        ['Rivera, Elena', '⟦warn-digits|40211⟧', '⟦warn-phone|(555) 010-2234⟧', 'Mother: ⟦block-original|Elena Rivera⟧', 'Code ⟦block-ssn|219 09 9999⟧'],
        ['Tran, Bao', '⟦warn-digits|40212⟧', '⟦warn-phone|555.010.4410⟧', 'Aunt: May ⟦block-original|Tran⟧', 'Ref 666-45-6789'],
        ['Nguyen, Linh', '⟦warn-digits|40213⟧', '', 'Grandpa can pick up', 'Ref 000-12-3456'],
        ['Okafor, Chidi', '⟦warn-digits|40214⟧', '⟦warn-phone|+1 555 010 7788⟧', '', 'Ref 900-11-2222']
      ]
    },
    {
      name: 'Notes with an SSN and a spare email',
      headers: ['Name', 'Notes'],
      types: ['first', 'free'],
      rows: [
        ['Kenji', '⟦auto|Kenji⟧ wrote ⟦block-ssn|078-05-1120⟧ on the form.'],
        ['Imani', '⟦auto|Imani⟧ uses a spare ⟦block-email|Backup.Account+1@Mail.Example.COM⟧ address.']
      ]
    },
    {
      name: 'Notes with contact details',
      headers: ['First Name', 'Last Name', 'Notes', 'Office Note'],
      types: ['first', 'last', 'free', 'keep'],
      columnWarnings: { 'Office Note': ['unselected'] },
      rows: [
        ['Marisol', 'Okafor', '⟦auto|Marisol⟧\'s mom can be reached at ⟦warn-phone|(555) 014-2671⟧ after 3.', 'Front desk: ⟦warn-phone|555-010-3300⟧'],
        ['Bao', 'Tran', 'New address: ⟦warn-address|42 Maple Street⟧, apt 3.', 'Moved to ⟦warn-address|1187 N Cedar Grove Ave⟧'],
        ['Linh', 'Nguyen', '⟦auto|Linh⟧ DOB: ⟦warn-dob|3/14/2015⟧. Her birthday is ⟦warn-dob|March 14⟧.', 'Born in ⟦warn-dob|June 2, 2015⟧'],
        ['Chidi', 'Okonkwo', 'Lunch PIN ⟦warn-idcue|4471⟧ and Student ID: ⟦warn-idcue|4821⟧ are on the card.', 'Student number ⟦warn-idcue|100245⟧'],
        ['Imani', 'Brooks', 'Met with Ms. ⟦warn-title|Adaeze Whitfield⟧ and Coach ⟦warn-title|Darnell⟧ today.', 'Ask Dr. ⟦warn-title|Oyelaran⟧'],
        ['Kofi', 'Mensah', 'Born on ⟦warn-dob|2015-06-02⟧; call ⟦warn-phone|+1 555-010-9921⟧. Spoke with Mr. ⟦auto|Mensah⟧ about ⟦auto|Kofi⟧.', 'ID# ⟦warn-idcue|0417⟧']
      ]
    }
  ];

  const CLEAN_SETS = [
    {
      name: 'Class notes',
      headers: ['Student ID', 'Student Name', 'Unit', 'Score', 'Notes'],
      types: ['id', 'full', 'keep', 'keep', 'free'],
      rows: [
        ['200101', 'Okonkwo, Chidi', 'Fractions', '88', 'Finished the fractions unit early.'],
        ['200102', 'Tanaka, Hina', 'Geometry', '91', 'Will retake the quiz on May 5 if needed.'],
        ['200103', 'Brooks, Imani', 'Decimals', '79', 'Grace period for late work ends Friday.'],
        ['200104', 'Haddad, Omar', 'Ratios', '84', 'Scored 0.87654 on the practice set and 92 on the test.'],
        ['200105', 'Patel, Priya', 'Fractions', '95', 'Version 2.1.3 of the math app is installed.'],
        ['200106', 'Kim, Joon', 'Geometry', '70', 'Lab codes 000-12-3456, 666-45-6789, 900-12-3456, 123-00-4567 and 123-45-0000 are samples.'],
        ['200107', 'Garcia, Lupita', 'Ratios', '86', 'Great effort in April and in June.'],
        ['200108', 'Nakamura, Ren', 'Decimals', '90', 'They will present when they may.']
      ]
    },
    {
      name: 'Bell schedule',
      headers: ['Period', 'Course', 'Room', 'Start', 'End'],
      types: ['keep', 'keep', 'keep', 'keep', 'keep'],
      rows: [
        ['1', 'Algebra I', 'B-114', '08:05', '08:55'],
        ['2', 'World History', 'C-210', '09:00', '09:50'],
        ['3', 'Biology', 'Lab 3', '09:55', '10:45'],
        ['4', 'Spanish II', 'A-102', '10:50', '11:40'],
        ['5', 'Physical Education', 'Gym', '12:20', '13:10'],
        ['6', 'Chemistry', 'Lab 1', '13:15', '14:05']
      ]
    },
    {
      name: 'Gradebook',
      headers: ['Assignment', 'Points', 'Percent', 'Due'],
      types: ['keep', 'keep', 'keep', 'keep'],
      rows: [
        ['Quiz 1', '12/15', '0.8', '2026-10-01'],
        ['Essay draft', '45/50', '0.9', '2026-10-08'],
        ['Lab report', '18/20', '0.873456', '2026-10-15'],
        ['Unit test', '88/100', '0.88', '2026-10-22']
      ]
    },
    {
      name: 'Notes that mention no one',
      headers: ['First', 'Last', 'Notes'],
      types: ['first', 'last', 'free'],
      rows: [
        ['Kenji', 'Tanaka', 'Reviewed chapter 4 and the vocabulary list.'],
        ['Imani', 'Brooks', 'Asked for 2 extra worksheets after class.'],
        ['Bao', 'Tran', 'Score went from 78 to 91 this term.'],
        ['Fatima', 'Khan', 'Visited the library at 10:45 with the class.'],
        ['Liam', 'Walsh', 'Ticket 4410-22 was printed for the field trip.']
      ]
    },
    {
      name: 'Look-alikes for phone numbers, addresses, birthdates, IDs, and titles',
      headers: ['First', 'Last', 'Notes', 'Reminder'],
      types: ['first', 'last', 'free', 'keep'],
      rows: [
        ['Ren', 'Nakamura', 'Logged 2024 2025 2026 reading minutes across three years.', 'Version 3.2.1 was released 2024-01-15.'],
        ['Hina', 'Tanaka', 'Ticket 4410-22 covers pages 120-145.', 'Locker combination 12-34-56.'],
        ['Omar', 'Haddad', 'The class birthday party is on Friday.', 'Born to Read week starts in May.'],
        ['Fatima', 'Khan', 'Pin the 3 best drawings on the board. Idea: 125 practice words.', 'ID cards are due by October 3.'],
        ['Liam', 'Walsh', 'Dr. appointment on Tuesday, so leaving at 12:30.', 'Lunch number 7 is the vegetarian option.'],
        ['Joon', 'Kim', 'Score went from 81.5 to 90.25 this term; ratio 3:2.', 'Read chapter 7, pages 12-19, for Monday.'],
        ['Priya', 'Patel', 'Room 210-B has 555 seats for the assembly at 08:05.', 'Due 10/22 and 11/05.']
      ]
    },
    {
      name: 'Attendance and clubs',
      headers: ['Status', 'Club', 'Bus'],
      types: ['keep', 'keep', 'keep'],
      rows: [
        ['Present', 'Chess', '12'],
        ['Absent', 'Robotics', '7'],
        ['Tardy', 'Art', '12'],
        ['Excused', 'Choir', '3']
      ]
    }
  ];

  /** Removes the ⟦what|text⟧ marks from a cell; returns { text, marks: [{ tag, start, end }] }. */
  function plantedCell(raw) {
    const marks = [];
    let text = '';
    let pos = 0;
    PLANT_MARK_RE.lastIndex = 0;
    let m;
    while ((m = PLANT_MARK_RE.exec(raw)) !== null) {
      text += raw.slice(pos, m.index);
      marks.push({ tag: m[1], start: text.length, end: text.length + m[2].length });
      text += m[2];
      pos = m.index + m[0].length;
    }
    return { text: text + raw.slice(pos), marks: marks };
  }

  /** Output position in a free-text cell -> position in the original cell (or null inside a replacement). */
  function inputSpanOf(result, r, c, start, end) {
    const cell = result.free.cells.filter(function (x) { return x.row === r && x.col === c; })[0];
    if (!cell) return [start, end];
    let delta = 0;
    let outPos = 0;
    let inPos = 0;
    for (let i = cell.from; i < cell.to; i++) {
      const o = result.free.occ[i];
      outPos += o.start - inPos;
      inPos = o.start;
      const outLen = o.checked ? o.replacement.length : o.end - o.start;
      if (start < outPos + outLen && end > outPos) return o.checked ? null : [start - delta, end - delta];
      if (outPos + outLen <= start) delta += outLen - (o.end - o.start);
      outPos += outLen;
      inPos = o.end;
    }
    return [start - delta, end - delta];
  }

  /** Masks one test set and compares every finding with its marks. */
  async function runPlantedSet(set) {
    const marks = [];
    const rows = set.rows.map(function (row, r) {
      return row.map(function (raw, c) {
        const p = plantedCell(raw);
        p.marks.forEach(function (mk) { marks.push({ tag: mk.tag, r: r, c: c, start: mk.start, end: mk.end, text: p.text.slice(mk.start, mk.end), used: false }); });
        return p.text;
      });
    });
    const result = await maskStructured(testTable(set.headers, rows), set.types, {
      emailDomain: DEFAULT_EMAIL_DOMAIN,
      extraWords: set.extra ? parseExtraWords(set.extra) : []
    });
    const collect = [];
    await runLeakCheck(Object.assign(leakContext(result), { collect: collect }));
    const problems = [];
    function claim(tag, r, c, start, end, what) {
      const mk = marks.filter(function (x) { return x.r === r && x.c === c && x.start === start && x.end === end; })[0];
      const where = 'row ' + (r + 1) + ' ' + set.headers[c];
      if (!mk) problems.push('unexpected ' + tag + ' "' + what + '" (' + where + ')');
      else if (mk.tag !== tag) problems.push('"' + mk.text + '" was ' + tag + ', expected ' + mk.tag + ' (' + where + ')');
      else mk.used = true;
    }
    result.free.occ.forEach(function (o) {
      claim(o.confidence === 'auto' ? 'auto' : (o.defaultChecked ? 'look' : 'skip'), o.row, o.col, o.start, o.end, o.text);
    });
    collect.forEach(function (f) {
      if (f.start < 0) return; // column warnings are compared below
      const c = result.outInputCols[f.k];
      const span = f.r < 0 ? [f.start, f.end] : inputSpanOf(result, f.r, c, f.start, f.end);
      const tag = f.cat === 'blocker' ? 'block-' + f.kind : WARN_MARK[f.kind];
      if (!span) {
        problems.push(tag + ' inside a replacement (row ' + (f.r + 1) + ' ' + set.headers[c] + ')');
        return;
      }
      claim(tag, f.r, c, span[0], span[1], rows[f.r] ? rows[f.r][c].slice(span[0], span[1]) : '');
    });
    marks.forEach(function (mk) {
      if (!mk.used) problems.push('missed ' + mk.tag + ' "' + mk.text + '" (row ' + (mk.r + 1) + ' ' + set.headers[mk.c] + ')');
    });
    const expectedCols = set.columnWarnings || {};
    let colPlanted = 0;
    let colFound = 0;
    set.headers.forEach(function (h, c) {
      const want = (expectedCols[h] || []).slice().sort();
      colPlanted += want.length;
      const k = result.outInputCols.indexOf(c);
      const wc = result.leak.warnings.filter(function (w) { return w.outCol === k; })[0];
      const got = wc ? wc.kinds.filter(function (w) { return w.kind === 'id-column' || w.kind === 'unselected'; }).map(function (w) { return w.kind; }).sort() : [];
      want.forEach(function (w) { if (got.indexOf(w) !== -1) colFound++; else problems.push('missed column warning ' + w + ' (' + h + ')'); });
      got.forEach(function (w) { if (want.indexOf(w) === -1) problems.push('unexpected column warning ' + w + ' (' + h + ')'); });
    });
    const foundMarks = marks.filter(function (mk) { return mk.used; }).length;
    return { planted: marks.length + colPlanted, found: foundMarks + colFound, problems: problems };
  }

  /**
   * Runs every check and shows PASS, FAIL, or SKIPPED for each. A skipped check says why.
   * The summary counts passed, failed, and skipped separately, and only says "All checks
   * passed" when nothing failed AND nothing was skipped.
   * Encryption checks are skipped (never passed) when passphrase protection is really
   * unavailable in this browser. While the checks run, downloads are captured instead of
   * saved, and afterwards the Mask and Unmask tabs are reset and the real capabilities restored.
   */
  async function runSelfTests() {
    if (state.selfTestRunning) return;
    state.selfTestRunning = true;
    const btn = $('selftest-run');
    const list = $('selftest-results');
    const summary = $('selftest-summary');
    btn.disabled = true;
    clear(list);
    summary.className = 'selftest-summary';
    summary.textContent = 'Running... (this can take a minute)';
    state.selfTestDownloads = [];
    state.downloadSink = function (d) { state.selfTestDownloads.push(d); };
    state.selfTestClipboard = [];
    state.clipboardSink = function (t) { state.selfTestClipboard.push(t); };
    startOverMask();
    startOverUnmask();
    startOverView();
    const t0 = performance.now();
    let passed = 0;
    let failed = 0;
    let skipped = 0;
    try {
      for (let i = 0; i < SELF_TESTS.length; i++) {
        const test = SELF_TESTS[i];
        let status = 'FAIL';
        let detail = '';
        if (test.needsEncryption && !caps.detected.encryption) {
          status = 'SKIPPED';
          detail = 'Skipped: ' + MSG_ENCRYPTION_UNAVAILABLE.split('. ')[0] + '.';
        } else {
          try {
            const d = await test.fn();
            status = 'PASS';
            if (typeof d === 'string') detail = d;
          } catch (e) {
            if (e instanceof SkipTest) {
              status = 'SKIPPED';
              detail = 'Skipped: ' + e.message;
            } else {
              status = 'FAIL';
              detail = e && e.message ? e.message : String(e);
            }
          } finally {
            // A check that simulated a missing capability must never leave it that way.
            if (caps.random !== caps.detected.random || caps.encryption !== caps.detected.encryption) {
              restoreDetectedCapabilities();
            }
          }
        }
        if (status === 'PASS') passed++;
        else if (status === 'SKIPPED') skipped++;
        else failed++;
        const cls = status === 'PASS' ? 'st-pass' : (status === 'SKIPPED' ? 'st-skip' : 'st-fail');
        const li = el('li', { className: cls }, [
          el('span', { className: 'st-badge', text: status }),
          test.name
        ]);
        if (detail) li.appendChild(el('span', { className: 'st-detail', text: detail }));
        list.appendChild(li);
        await nextTick();
      }
    } finally {
      state.downloadSink = null;
      state.selfTestDownloads = null;
      state.clipboardSink = null;
      state.selfTestClipboard = null;
      startOverMask();
      startOverUnmask();
      startOverView();
      state.selfTestRunning = false;
      btn.disabled = false;
    }
    const total = SELF_TESTS.length;
    const secs = ((performance.now() - t0) / 1000).toFixed(1);
    if (failed === 0 && skipped === 0) {
      summary.textContent = 'All ' + total + ' checks passed (' + secs + ' s).';
      summary.className = 'selftest-summary st-pass';
    } else {
      summary.textContent = passed + ' passed, ' + failed + ' failed, ' + skipped + ' skipped, out of ' + total + ' checks (' + secs + ' s). ' +
        (failed ? 'Some checks FAILED.' : 'Not every check ran, so this is not a full pass.');
      summary.className = 'selftest-summary ' + (failed ? 'st-fail' : 'st-skip');
    }
  }

  // ============================================================
  // 14. Start-up and cleanup
  // ============================================================

  function init() {
    // Secure randomness and encryption are checked separately (spec "Non-negotiable rules").
    caps.detected = detectCapabilities(window);
    setupTabs();
    setupMaskMode();
    setupUnmaskMode();
    setupViewMode();
    $('selftest-run').addEventListener('click', runSelfTests);
    startOverMask();
    startOverUnmask();
    startOverView();
    setCapabilities(caps.detected); // shows any "unavailable" messages and sets the controls
  }

  window.addEventListener('pagehide', function () {
    revokeAllDownloads();
    state.mask = null;
    state.unmask = null;
    state.view = null;
    ['mask-file', 'mask-passphrase', 'mask-passphrase-confirm', 'mask-reuse-file', 'mask-reuse-passphrase',
      'unmask-key-file', 'unmask-drop-files', 'unmask-passphrase', 'unmask-file', 'unmask-text', 'unmask-out-text-area',
      'view-key-file', 'view-passphrase', 'view-search'].forEach(function (id) {
      const node = $(id);
      if (node) node.value = '';
    });
    const review = $('unmask-review');
    if (review) clear(review);
    const summary = $('unmask-summary');
    if (summary) clear(summary);
    const viewRows = $('view-rows');
    if (viewRows) clear(viewRows);
  });

  // If the browser brings the page back from its back/forward cache, start Unmask fresh.
  window.addEventListener('pageshow', function (e) {
    if (e.persisted && $('unmask-review')) {
      startOverUnmask();
      setUnmaskBusy(false);
      startOverView();
      setViewBusy(false);
    }
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
