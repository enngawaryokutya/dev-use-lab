// SPDX-License-Identifier: MIT
// Makes text from the audited repository safe to show to a person or a model.
// Invisible and direction-changing characters are how hidden instructions and
// Trojan Source attacks travel, so the report must never pass them through raw:
// each one is replaced with a visible <U+XXXX> marker (Markdown) or a \uXXXX
// escape (JSON, which keeps the data intact for tools that parse it).

// C0/C1 controls, soft hyphen, combining grapheme joiner, Arabic letter mark,
// Hangul fillers, Khmer/Mongolian invisibles, zero-width and bidi controls,
// line/paragraph separators, word joiner and invisible operators, variation
// selectors (both blocks, used for "emoji smuggling"), BOM, interlinear
// annotation, musical invisible formatters, and the whole Unicode tag block.
const RANGES = '\\u007F-\\u009F\\u00AD\\u034F\\u061C\\u115F\\u1160\\u17B4\\u17B5\\u180B-\\u180F' +
  '\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u206F\\u3164\\uFE00-\\uFE0F\\uFEFF\\uFFA0\\uFFF9-\\uFFFB' +
  '\\u{1D173}-\\u{1D17A}\\u{E0000}-\\u{E007F}\\u{E0100}-\\u{E01EF}';

export const INVISIBLE = new RegExp(`[\\u0000-\\u001F${RANGES}]`, 'gu');
// JSON.stringify already escapes U+0000–001F inside strings, and the newlines
// between lines of pretty-printed JSON must stay literal, so skip that range.
const INVISIBLE_IN_JSON = new RegExp(`[${RANGES}]`, 'gu');

const hex = n => n.toString(16).toUpperCase().padStart(4, '0');

/** Replaces each invisible/bidi/control character with a visible `<U+XXXX>` marker. */
export const visible = s => String(s ?? '').replace(INVISIBLE, c => `<U+${hex(c.codePointAt(0))}>`);

/** Escapes the same characters as `\uXXXX` (a surrogate pair above the BMP) in serialized JSON. */
export const jsonSafe = text => text.replace(INVISIBLE_IN_JSON, c =>
  Array.from({ length: c.length }, (_, i) => '\\u' + hex(c.charCodeAt(i))).join(''));
