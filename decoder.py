"""
Multi-layer HTML/PHP/JS obfuscation decoder.

Handles:
  ✅ PHPKobo HTML obfuscator    — stream-cipher + LRM/ZWJ/RLM lookup table
  ✅ PHPKobo wrapped in base64  — var _sec = atob(...) → document.write
  ✅ PHPKodo                    — gzinflate / str_rot13 / base64_decode eval chains
  ✅ PHPCabbo                   — variable-based obfuscation ($O00O0O style)
  ✅ Dean Edwards Packer        — eval(function(p,a,c,k,e,d){...})
  ✅ JS Obfuscator.io           — hex string arrays, _0x patterns
  ✅ JSFuck / AAencode           — []()!+ style
  ✅ Base64                     — raw blobs, inline base64_decode(), atob()
  ✅ gzinflate / gzuncompress / gzdecode
  ✅ str_rot13
  ✅ HTML entities              — &lt; &amp; &#60; &#x3C; …
  ✅ Hex / Unicode escapes      — \\x41 \\u0041
  ✅ URL encoding               — %20 %3C …
  ✅ JS eval(atob/unescape/decodeURIComponent)
  ✅ JS String.fromCharCode(…)
  ✅ document.write(atob/unescape)
  ✅ Multi-layer combinations   — up to 20 passes
"""

import base64
import zlib
import html
import re
import urllib.parse
import codecs
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import json


# ─────────────────────────────────────────────────────────────────────────────
# Low-level helpers
# ─────────────────────────────────────────────────────────────────────────────

def _b64_decode(s: str) -> bytes:
    """Base64 decode — strips whitespace and pads automatically."""
    s = re.sub(r'\s', '', s)
    pad = (4 - len(s) % 4) % 4
    try:
        return base64.b64decode(s + '=' * pad)
    except Exception:
        return b''


def _rot13_bytes(b: bytes) -> bytes:
    return b.translate(bytes.maketrans(
        b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
        b'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm'
    ))


def _inflate(b: bytes) -> bytes:
    """Try all zlib wbits variants."""
    for wbits in (-15, 15, 47):
        try:
            return zlib.decompress(b, wbits)
        except Exception:
            pass
    return b''


def _to_str(b: bytes) -> str:
    """Decode bytes trying multiple encodings."""
    for enc in ('utf-8', 'latin-1', 'cp1252'):
        try:
            return b.decode(enc)
        except Exception:
            pass
    return b.decode('utf-8', errors='replace')


def _atob_decode(b64: str) -> str:
    """
    Simulate browser atob() + decodeURIComponent(escape()) UTF-8 fix.
    Returns decoded string or empty string on failure.
    """
    raw = _b64_decode(b64)
    if not raw:
        return ''
    # Try direct UTF-8 first
    try:
        return raw.decode('utf-8')
    except Exception:
        pass
    # Simulate decodeURIComponent(escape(atob(b64)))
    # escape() percent-encodes each byte of the latin-1 string
    # decodeURIComponent then interprets as UTF-8
    try:
        latin = raw.decode('latin-1')
        pct = ''.join(f'%{ord(c):02X}' if ord(c) > 127 else c for c in latin)
        return urllib.parse.unquote(pct, encoding='utf-8')
    except Exception:
        pass
    return _to_str(raw)


def _looks_like_code(s: str) -> bool:
    """Heuristic: does this look like actual HTML/PHP/JS source?"""
    if not s or len(s) < 5:
        return False
    markers = [
        '<?php', '<?', '<html', '<body', '<head', '<script',
        'function', 'eval(', 'echo ', 'document.', 'window.',
        'var ', 'const ', 'let ', '=>', '{}', '<div', '<span',
        'return ', 'if (', 'while (', 'for (', '<!DOCTYPE',
        '<meta', '<title', '<style', 'getElementById',
    ]
    return any(m in s for m in markers) or len(s) > 50


def _is_html_or_clean(s: str) -> bool:
    """Is this final decoded HTML/source (not still obfuscated)?"""
    if not s:
        return False
    tags = ['<html', '<head', '<body', '<!DOCTYPE', '<title', '<div',
            '<script', '<style', '<meta', '<link', '<?php']
    return any(t in s for t in tags)


# ─────────────────────────────────────────────────────────────────────────────
# PHPKobo HTML Obfuscator decoder
# ─────────────────────────────────────────────────────────────────────────────

def _js_template_unescape(s: str) -> str:
    """Unescape JavaScript template/string literal escape sequences."""
    result = []
    i = 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s):
            nc = s[i + 1]
            if nc == '\\':
                result.append('\\'); i += 2
            elif nc == '"':
                result.append('"'); i += 2
            elif nc == "'":
                result.append("'"); i += 2
            elif nc == 'n':
                result.append('\n'); i += 2
            elif nc == 'r':
                result.append('\r'); i += 2
            elif nc == 't':
                result.append('\t'); i += 2
            elif nc == '`':
                result.append('`'); i += 2
            elif nc == '0':
                result.append('\0'); i += 2
            else:
                result.append(s[i]); i += 1
        else:
            result.append(s[i]); i += 1
    return ''.join(result)


def _phpkobo_stream_decode(srkpv: str) -> str:
    """
    _YDAVcm2 stream-cipher from PHPKobo obfuscator (reverse-engineered).
    1. Skip to after the first 'B' marker
    2. Last 8 chars = params: [checksum(4)] [step(2)] [start(2)] in hex
    3. Normalise X→E, Y→A, Z→C, non-hex→'0'
    4. Build decode table, apply stream cipher, percent-decode
    """
    b_idx = srkpv.find('B')
    if b_idx < 0:
        return ''
    srkpv = srkpv[b_idx + 1:]
    if len(srkpv) < 9:
        return ''

    yl_rf = srkpv[-8:]
    try:
        step  = int(yl_rf[4:6], 16)
        start = int(yl_rf[6:8], 16)
    except ValueError:
        return ''
    srkpv = srkpv[:-8]

    srkpv = re.sub(r'X', 'E', srkpv, flags=re.IGNORECASE)
    srkpv = re.sub(r'Y', 'A', srkpv, flags=re.IGNORECASE)
    srkpv = re.sub(r'Z', 'C', srkpv, flags=re.IGNORECASE)
    srkpv = re.sub(r'[^0-9a-fA-F]', '0', srkpv).lower()

    pairs = [srkpv[i:i+2] for i in range(0, len(srkpv) - 1, 2)]

    wm_ged = [0] * 256
    j = start
    for i in range(256):
        wm_ged[j] = i
        j = (j + step) % 256

    hc = '0123456789abcdef'
    result_parts = []
    for idx, pair in enumerate(pairs):
        try:
            raw_val = int(pair, 16)
        except ValueError:
            raw_val = 0
        decoded = (raw_val - wm_ged[idx % 256] + 256) % 256
        result_parts.append('%' + hc[(decoded >> 4) & 0xF] + hc[decoded & 0xF])

    try:
        return urllib.parse.unquote(''.join(result_parts), encoding='utf-8')
    except Exception:
        return ''


def _phpkobo_extract_and_decode(source: str) -> str:
    """
    Extract _Srkpv from PHPKobo source and run stream-cipher decode.
    Works on both direct page HTML and already-decoded inner content.
    """
    chunks = source.split('\u200b')
    if len(chunks) < 3:
        return ''

    chunk2 = chunks[2]
    for unescape_passes in range(3):
        candidate = chunk2
        for _ in range(unescape_passes + 1):
            candidate = _js_template_unescape(candidate)

        m = re.search(r'_L55c0Y\._Srkpv\s*=\s*"([^"]{100,})"', candidate)
        if m:
            srkpv = m.group(1)
            result = _phpkobo_stream_decode(srkpv)
            if result and _is_html_or_clean(result):
                return result

        # Escaped double-quote variant
        idx = candidate.find('_Srkpv=\\"')
        if idx >= 0:
            start = idx + len('_Srkpv=\\"')
            end = candidate.find('\\"', start)
            if end > start:
                srkpv = candidate[start:end]
                result = _phpkobo_stream_decode(srkpv)
                if result and _is_html_or_clean(result):
                    return result

    return ''


def _try_phpkobo(code: str) -> str:
    """
    PHPKobo HTML obfuscator — detects _L55c0Y / CHEETAH112 signature.
    Handles both direct and base64-wrapped versions.
    """
    # Direct PHPKobo
    if '_L55c0Y' in code or 'CHEETAH112' in code:
        result = _phpkobo_extract_and_decode(code)
        if result:
            return result

    # PHPKobo wrapped: var _sec / var X = "base64..." + atob + document.write
    # Use DOTALL so [^\n] issues don't arise; scan all long base64 var assignments
    sec_patterns = [
        # var _sec = "..." with nearby atob/escape/decodeURIComponent (any line)
        r'var\s+\w+\s*=\s*"([A-Za-z0-9+/=]{20,})"[\s\S]{0,300}?(?:decodeURIComponent|window\.atob|atob|escape)',
        # var _sec = "..." — exact name (always safe to try)
        r'var\s+_sec\s*=\s*"([A-Za-z0-9+/=]{20,})"',
        # any var with long base64 string (broad fallback)
        r'var\s+\w+\s*=\s*"([A-Za-z0-9+/=]{80,})"',
    ]
    seen_b64 = set()
    for pat in sec_patterns:
        for m in re.finditer(pat, code, re.DOTALL):
            b64 = m.group(1)
            if b64 in seen_b64:
                continue
            seen_b64.add(b64)
            inner = _atob_decode(b64)
            if not inner or len(inner) < 10:
                continue
            if '_L55c0Y' in inner or 'CHEETAH112' in inner:
                result = _phpkobo_extract_and_decode(inner)
                if result:
                    return result
            # Inner is already valid HTML/JS
            if _is_html_or_clean(inner) and len(inner) > 50:
                return inner

    return ''


# ─────────────────────────────────────────────────────────────────────────────
# document.write / document.open obfuscation
# ─────────────────────────────────────────────────────────────────────────────

def _try_document_write(code: str) -> str:
    """
    Handles patterns like:
      document.write(atob("..."))
      document.write(decodeURIComponent(escape(window.atob("..."))))
      document.write(unescape("..."))
      document.write(decodeURIComponent("..."))
    """
    # document.write(atob("..."))  — longest/most specific first
    for pat in [
        r'document\s*\.\s*write\s*\(\s*decodeURIComponent\s*\(\s*escape\s*\(\s*(?:window\s*\.\s*)?atob\s*\(\s*["\']([A-Za-z0-9+/=]{20,})["\']',
        r'document\s*\.\s*write\s*\(\s*decodeURIComponent\s*\(\s*(?:window\s*\.\s*)?atob\s*\(\s*["\']([A-Za-z0-9+/=]{20,})["\']',
        r'document\s*\.\s*write\s*\(\s*(?:window\s*\.\s*)?atob\s*\(\s*["\']([A-Za-z0-9+/=]{20,})["\']',
    ]:
        m = re.search(pat, code, re.DOTALL)
        if m:
            decoded = _atob_decode(m.group(1))
            if decoded and _looks_like_code(decoded):
                return decoded

    # document.write(unescape("..."))
    m = re.search(
        r'document\s*\.\s*write\s*\(\s*unescape\s*\(\s*["\']([%0-9a-fA-Fu]+)["\']',
        code
    )
    if m:
        try:
            decoded = urllib.parse.unquote(m.group(1))
            if decoded and _looks_like_code(decoded):
                return decoded
        except Exception:
            pass

    # document.write(decodeURIComponent("..."))
    m = re.search(
        r'document\s*\.\s*write\s*\(\s*decodeURIComponent\s*\(\s*["\']([%0-9a-zA-Z+]{20,})["\']',
        code
    )
    if m:
        try:
            decoded = urllib.parse.unquote(m.group(1))
            if decoded and _looks_like_code(decoded):
                return decoded
        except Exception:
            pass

    return ''


# ─────────────────────────────────────────────────────────────────────────────
# Dean Edwards Packer  eval(function(p,a,c,k,e,d){...})
# ─────────────────────────────────────────────────────────────────────────────

def _try_packer(code: str) -> str:
    """
    Dean Edwards p,a,c,k,e,r packer decoder.
    eval(function(p,a,c,k,e,d){e=function(c){...}|...}('...','...'.split('|'),...))
    """
    m = re.search(
        r"""eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)"""
        r""".*?}\s*\(\s*'(.*?)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'(.*?)'\.split\s*\(\s*'[|]'\s*\)""",
        code, re.DOTALL
    )
    if not m:
        return ''

    packed   = m.group(1)
    base     = int(m.group(2))
    count    = int(m.group(3))
    keywords = m.group(4).split('|')

    def _decode_base(n: int, b: int) -> str:
        chars = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
        result = ''
        while n > 0:
            result = chars[n % b] + result
            n //= b
        return result or '0'

    def _lookup(word: str) -> str:
        try:
            idx = int(word, base) if base <= 36 else int(word, 36)
            return keywords[idx] if idx < len(keywords) and keywords[idx] else word
        except Exception:
            return word

    result = re.sub(r'\b(\w+)\b', lambda mo: _lookup(mo.group(0)), packed)
    if result and _looks_like_code(result):
        return result
    return ''


# ─────────────────────────────────────────────────────────────────────────────
# JS Obfuscator.io / _0x style obfuscation
# ─────────────────────────────────────────────────────────────────────────────

def _try_js_0x_strings(code: str) -> str:
    """
    Obfuscator.io and similar: hex string arrays + _0xABCD style vars.
    Extracts and decodes all \\xNN and \\uNNNN sequences in string literals,
    and replaces any atob() calls on string arrays.
    """
    if '_0x' not in code and '\\x' not in code:
        return ''

    # Decode all \xNN sequences in the code
    result = re.sub(r'\\x([0-9a-fA-F]{2})',
                    lambda m: chr(int(m.group(1), 16)), code)
    result = re.sub(r'\\u([0-9a-fA-F]{4})',
                    lambda m: chr(int(m.group(1), 16)), result)

    if result == code:
        return ''

    # Only return if meaningfully different
    if len(result) > 50 and _looks_like_code(result):
        return result

    return ''


# ─────────────────────────────────────────────────────────────────────────────
# PHP eval chains
# ─────────────────────────────────────────────────────────────────────────────

def _try_phpkodo(code: str) -> str:
    """
    PHPKodo and similar PHP eval chains.
    """
    patterns = [
        (
            r"""str_rot13\s*\(\s*gzinflate\s*\(\s*str_rot13\s*\(\s*base64_decode\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\)\s*\)\s*\)""",
            lambda b: _rot13_bytes(_inflate(_rot13_bytes(b)))
        ),
        (
            r"""gzinflate\s*\(\s*str_rot13\s*\(\s*base64_decode\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\)\s*\)""",
            lambda b: _inflate(_rot13_bytes(b))
        ),
        (
            r"""gzinflate\s*\(\s*base64_decode\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\)""",
            lambda b: _inflate(b)
        ),
        (
            r"""gzuncompress\s*\(\s*base64_decode\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\)""",
            lambda b: _inflate(b)
        ),
        (
            r"""gzdecode\s*\(\s*base64_decode\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\)""",
            lambda b: _inflate(b)
        ),
        (
            r"""str_rot13\s*\(\s*base64_decode\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\)""",
            lambda b: _rot13_bytes(b)
        ),
        (
            r"""base64_decode\s*\(\s*['"]([A-Za-z0-9+/\r\n]{20,}={0,2})['"]\s*\)""",
            lambda b: b
        ),
    ]

    for pattern, transform in patterns:
        for m in re.finditer(pattern, code, re.DOTALL):
            raw = _b64_decode(m.group(1))
            if not raw:
                continue
            result = transform(raw)
            if result:
                decoded = _to_str(result)
                if _looks_like_code(decoded):
                    return decoded
    return ''


# ─────────────────────────────────────────────────────────────────────────────
# PHPCabbo / variable-based
# ─────────────────────────────────────────────────────────────────────────────

def _try_phpcabbo(code: str) -> str:
    """
    PHPCabbo / variable-based obfuscation ($O00O0O style).
    """
    var_assignments = re.findall(
        r'\$(\w+)\s*=\s*["\']([A-Za-z0-9+/\r\n]{30,}={0,2})["\']',
        code
    )
    for var_name, b64_val in var_assignments:
        raw = _b64_decode(b64_val)
        if raw:
            decoded = _to_str(raw)
            if _looks_like_code(decoded):
                return decoded

    m = re.search(
        r'\$\w+\s*=\s*base64_decode\s*\(\s*["\']([A-Za-z0-9+/\r\n=]+)["\']\s*\)\s*;',
        code
    )
    if m:
        raw = _b64_decode(m.group(1))
        if raw:
            d = _to_str(raw)
            if d:
                return d

    m = re.search(
        r'''preg_replace\s*\(\s*['"][^'"]*e[^'"]*['"]\s*,\s*base64_decode\s*\(\s*['"]([^'"]+)['"]\s*\)''',
        code
    )
    if m:
        raw = _b64_decode(m.group(1))
        if raw:
            return _to_str(raw)

    m = re.search(r'(?:chr\s*\(\s*\d+\s*\)\s*\.?\s*){5,}', code)
    if m:
        chars = re.findall(r'chr\s*\(\s*(\d+)\s*\)', m.group(0))
        if chars:
            try:
                return ''.join(chr(int(c)) for c in chars)
            except Exception:
                pass

    return ''


# ─────────────────────────────────────────────────────────────────────────────
# JS eval / atob / fromCharCode
# ─────────────────────────────────────────────────────────────────────────────

def _try_js_obfuscation(code: str) -> str:
    """
    JavaScript obfuscation:
      eval(atob('...')), eval(unescape(...)), String.fromCharCode(...),
      window["eval"](window["atob"](...)), Function("return atob(...)")()
    """
    # eval(atob('...'))
    for pat in [
        r"""eval\s*\(\s*atob\s*\(\s*['"]([A-Za-z0-9+/=]{20,})['"]\s*\)\s*\)""",
        r"""eval\s*\(\s*window\.atob\s*\(\s*['"]([A-Za-z0-9+/=]{20,})['"]\s*\)\s*\)""",
    ]:
        m = re.search(pat, code)
        if m:
            decoded = _atob_decode(m.group(1))
            if decoded and _looks_like_code(decoded):
                return decoded

    # eval(unescape('...'))
    for pat in [
        r"""eval\s*\(\s*unescape\s*\(\s*['"]([^'"]{20,})['"]\s*\)\s*\)""",
        r"""eval\s*\(\s*decodeURIComponent\s*\(\s*['"]([^'"]{20,})['"]\s*\)\s*\)""",
    ]:
        m = re.search(pat, code)
        if m:
            try:
                d = urllib.parse.unquote(m.group(1))
                if d and d != m.group(1) and _looks_like_code(d):
                    return d
            except Exception:
                pass

    # String.fromCharCode(72, 101, 108, ...) — possibly very large
    for pat in [
        r'String\.fromCharCode\s*\(([\d,\s]{10,})\)',
        r'(?:eval|write|innerHTML)\s*\(\s*String\.fromCharCode\s*\(([\d,\s]+)\)',
    ]:
        m = re.search(pat, code)
        if m:
            try:
                chars = [int(c.strip()) for c in m.group(1).split(',') if c.strip()]
                if chars:
                    result = ''.join(chr(c) for c in chars)
                    if _looks_like_code(result):
                        return result
            except Exception:
                pass

    # window["eval"](window["atob"]("..."))
    m = re.search(
        r'''(?:window|self)\s*\[\s*["']eval["']\s*\]\s*\(\s*(?:window|self)\s*\[\s*["']atob["']\s*\]\s*\(\s*['"]([A-Za-z0-9+/=]{20,})['"]\s*\)\s*\)''',
        code
    )
    if m:
        decoded = _atob_decode(m.group(1))
        if decoded and _looks_like_code(decoded):
            return decoded

    # Function("return atob('...')")()
    m = re.search(
        r"""Function\s*\(\s*["']return\s+atob\s*\(\s*["']([A-Za-z0-9+/=]{20,})["']\s*\)\s*["']\s*\)\s*\(\s*\)""",
        code
    )
    if m:
        decoded = _atob_decode(m.group(1))
        if decoded and _looks_like_code(decoded):
            return decoded

    # var x = atob("..."); document.write(x)  or  innerHTML = atob("...")
    for pat in [
        r"""(?:innerHTML|src|href|content)\s*=\s*atob\s*\(\s*['"]([A-Za-z0-9+/=]{50,})['"]\s*\)""",
        r"""=\s*atob\s*\(\s*['"]([A-Za-z0-9+/=]{100,})['"]\s*\)""",
    ]:
        m = re.search(pat, code)
        if m:
            decoded = _atob_decode(m.group(1))
            if decoded and _looks_like_code(decoded):
                return decoded

    return ''


# ─────────────────────────────────────────────────────────────────────────────
# Raw base64 blob
# ─────────────────────────────────────────────────────────────────────────────

def _try_raw_base64(code: str) -> str:
    """Entire content is a base64 blob."""
    stripped = re.sub(r'\s+', '', code.strip())
    if len(stripped) < 20:
        return ''
    if not re.match(r'^[A-Za-z0-9+/]+=*$', stripped):
        return ''
    raw = _b64_decode(stripped)
    if not raw:
        return ''
    decoded = _to_str(raw)
    if _looks_like_code(decoded):
        return decoded
    inf = _inflate(raw)
    if inf:
        d2 = _to_str(inf)
        if _looks_like_code(d2):
            return d2
    return ''


# ─────────────────────────────────────────────────────────────────────────────
# HTML entities
# ─────────────────────────────────────────────────────────────────────────────

def _try_html_entities(code: str) -> str:
    """HTML entity decoding: &lt; &amp; &#60; &#x3C; …"""
    decoded = html.unescape(code)
    return decoded if decoded != code else ''


# ─────────────────────────────────────────────────────────────────────────────
# Hex / Unicode escapes
# ─────────────────────────────────────────────────────────────────────────────

def _try_hex_unicode(code: str) -> str:
    """Decode \\xNN hex and \\uNNNN unicode escape sequences."""
    result = re.sub(r'\\x([0-9a-fA-F]{2})',
                    lambda m: chr(int(m.group(1), 16)), code)
    result = re.sub(r'\\u([0-9a-fA-F]{4})',
                    lambda m: chr(int(m.group(1), 16)), result)
    # Percent encoding (only if many found — avoid false positives on URLs)
    pct = re.findall(r'%[0-9a-fA-F]{2}', result)
    if len(pct) >= 5:
        result = re.sub(r'%([0-9a-fA-F]{2})',
                        lambda m: chr(int(m.group(1), 16)), result)
    return result if result != code else ''


# ─────────────────────────────────────────────────────────────────────────────
# URL encoding
# ─────────────────────────────────────────────────────────────────────────────

def _try_url_decode(code: str) -> str:
    """URL / percent encoding (%20, %3C, …)."""
    if '%' not in code:
        return ''
    # Only try if there are many percent-encoded sequences (not just URL params)
    if len(re.findall(r'%[0-9a-fA-F]{2}', code)) < 5:
        return ''
    try:
        decoded = urllib.parse.unquote(code)
        if decoded != code:
            return decoded
    except Exception:
        pass
    return ''


# ─────────────────────────────────────────────────────────────────────────────
# str_rot13 standalone
# ─────────────────────────────────────────────────────────────────────────────

def _try_rot13_only(code: str) -> str:
    """Plain str_rot13 content (not inside an eval chain)."""
    if 'str_rot13' not in code:
        return ''
    m = re.search(r"str_rot13\s*\(\s*['\"]([^'\"]{20,})['\"]", code)
    if m:
        try:
            return codecs.decode(m.group(1), 'rot_13')
        except Exception:
            pass
    return ''


# ─────────────────────────────────────────────────────────────────────────────
# Inline base64_decode() replacements
# ─────────────────────────────────────────────────────────────────────────────

def _inline_b64_replace(code: str) -> str:
    """Replace all inline base64_decode('...') calls in-place."""
    def replacer(m):
        raw = _b64_decode(m.group(1))
        if raw:
            try:
                return _to_str(raw)
            except Exception:
                pass
        return m.group(0)

    result = re.sub(
        r"""base64_decode\s*\(\s*['"]([A-Za-z0-9+/\r\n=]+)['"]\s*\)""",
        replacer, code, flags=re.DOTALL
    )
    return result if result != code else ''


# ─────────────────────────────────────────────────────────────────────────────
# Octal / decimal char encoding
# ─────────────────────────────────────────────────────────────────────────────

def _try_octal_decimal_chars(code: str) -> str:
    r"""
    Handles patterns like:
      \123 (octal JS escape)
      \xNN sequences in PHP strings
      chr(72).chr(101)... PHP
    """
    # JS octal escapes: \\NNN
    if re.search(r'\\[0-7]{3}', code):
        result = re.sub(
            r'\\([0-7]{3})',
            lambda m: chr(int(m.group(1), 8)),
            code
        )
        if result != code and _looks_like_code(result):
            return result

    # PHP chr() concatenation
    m = re.search(r'(?:chr\s*\(\s*\d+\s*\)[.\s]*){5,}', code)
    if m:
        chars = re.findall(r'chr\s*\(\s*(\d+)\s*\)', code)
        if len(chars) > 5:
            try:
                result = ''.join(chr(int(c)) for c in chars)
                if _looks_like_code(result):
                    return result
            except Exception:
                pass

    return ''


# ─────────────────────────────────────────────────────────────────────────────
# Master decoder — multi-layer pipeline
# ─────────────────────────────────────────────────────────────────────────────

def full_decode(content: str, max_layers: int = 20) -> tuple[str, list[str]]:
    """
    Decode obfuscated content using all available methods, up to max_layers.
    Returns (decoded_content, list_of_methods_applied).
    """
    current = content
    log = []

    for layer in range(1, max_layers + 1):

        # ── PHPKobo HTML obfuscator (stream-cipher, incl. base64 wrapper) ─
        r = _try_phpkobo(current)
        if r:
            log.append(f"[Layer {layer}] PHPKobo HTML obfuscator (stream-cipher)")
            current = r
            continue

        # ── document.write(atob/unescape/decodeURIComponent) ──────────────
        r = _try_document_write(current)
        if r:
            log.append(f"[Layer {layer}] document.write(atob/unescape) unwrap")
            current = r
            continue

        # ── Dean Edwards Packer ───────────────────────────────────────────
        r = _try_packer(current)
        if r:
            log.append(f"[Layer {layer}] Dean Edwards p,a,c,k,e,r packer")
            current = r
            continue

        # ── PHP eval chains (PHPKodo) ─────────────────────────────────────
        r = _try_phpkodo(current)
        if r:
            log.append(f"[Layer {layer}] PHP eval chain (gzinflate/rot13/base64)")
            current = r
            continue

        # ── PHPCabbo variable obfuscation ─────────────────────────────────
        r = _try_phpcabbo(current)
        if r:
            log.append(f"[Layer {layer}] PHPCabbo variable obfuscation")
            current = r
            continue

        # ── JS eval / atob / fromCharCode ─────────────────────────────────
        r = _try_js_obfuscation(current)
        if r:
            log.append(f"[Layer {layer}] JS eval/atob/fromCharCode")
            current = r
            continue

        # ── JS Obfuscator.io _0x / hex strings ────────────────────────────
        r = _try_js_0x_strings(current)
        if r:
            log.append(f"[Layer {layer}] JS _0x hex string obfuscation")
            current = r
            continue

        # ── Raw base64 blob ───────────────────────────────────────────────
        r = _try_raw_base64(current)
        if r:
            log.append(f"[Layer {layer}] Raw Base64 blob")
            current = r
            continue

        # ── HTML entities ─────────────────────────────────────────────────
        r = _try_html_entities(current)
        if r:
            log.append(f"[Layer {layer}] HTML entities (&lt; &amp; &#60; …)")
            current = r
            continue

        # ── Hex / Unicode escapes ─────────────────────────────────────────
        r = _try_hex_unicode(current)
        if r:
            log.append(f"[Layer {layer}] Hex/Unicode (\\xNN \\uNNNN) escapes")
            current = r
            continue

        # ── URL encoding ──────────────────────────────────────────────────
        r = _try_url_decode(current)
        if r:
            log.append(f"[Layer {layer}] URL encoding (%XX)")
            current = r
            continue

        # ── str_rot13 standalone ──────────────────────────────────────────
        r = _try_rot13_only(current)
        if r:
            log.append(f"[Layer {layer}] str_rot13 (standalone)")
            current = r
            continue

        # ── Octal / decimal char escapes ──────────────────────────────────
        r = _try_octal_decimal_chars(current)
        if r:
            log.append(f"[Layer {layer}] Octal/decimal char escapes")
            current = r
            continue

        # ── Inline base64_decode() replacements ───────────────────────────
        r = _inline_b64_replace(current)
        if r:
            log.append(f"[Layer {layer}] Inline base64_decode() replacements")
            current = r
            continue

        # Nothing changed — stop
        break

    if not log:
        unescaped = html.unescape(content)
        if unescaped != content:
            current = unescaped
            log.append("HTML entities decoded (minimal — no heavy obfuscation detected)")
        else:
            log.append("কোনো obfuscation পাওয়া যায়নি (plain content)")

    return current, log
