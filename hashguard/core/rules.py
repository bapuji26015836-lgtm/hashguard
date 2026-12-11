"""Zero-dependency YARA-style signature and IOC rule engine for file system forensics."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hashguard.core.models import Severity

# Built-in forensic IOC rule pack (YARA-compatible syntax)
BUILTIN_YARA_RULES = r'''
rule ShadowCopy_Inhibition : ransomware anti_forensics {
    meta:
        description = "Detects commands attempting to delete Windows Volume Shadow Copies or disable recovery"
        severity = "CRITICAL"
        mitre = "T1490"
    strings:
        $vss = "vssadmin delete shadows" nocase ascii wide
        $wmic = "shadowcopy delete" nocase ascii wide
        $wbadmin = "wbadmin delete catalog" nocase ascii wide
        $bcd = "bcdedit /set" nocase ascii wide
        $rec = "recoveryenabled no" nocase ascii wide
    condition:
        any of them
}

rule Encoded_PowerShell_Payload : execution obfuscation {
    meta:
        description = "Detects obfuscated or encoded PowerShell execution cradles"
        severity = "HIGH"
        mitre = "T1059.001"
    strings:
        $ps = /powershell(\.exe)?\s+.*-(enc|encodedcommand)\s+[A-Za-z0-9+\/=]{16,}/i
        $byp = /powershell(\.exe)?\s+.*-exec(utionpolicy)?\s+bypass/i
        $iex = "FromBase64String(" nocase ascii wide
        $dl = "DownloadString(" nocase ascii wide
    condition:
        $ps or ($byp and ($iex or $dl))
}

rule Webshell_Suspicious_Execution : persistence webshell {
    meta:
        description = "Detects common dynamic code execution patterns used in webshells"
        severity = "HIGH"
        mitre = "T1505.003"
    strings:
        $php_eval = /<\?php[\s\S]{0,120}(eval|assert|system|shell_exec|passthru)\s*\(/i
        $req = /\$_(GET|POST|REQUEST|COOKIE)\s*\[/i
        $py_exec = /exec\s*\(\s*base64\.b64decode\s*\(/i
    condition:
        ($php_eval and $req) or $py_exec
}

rule Exposed_Private_Key_Material : credentials ioc {
    meta:
        description = "Detects PEM-encoded private cryptographic keys stored in monitored files"
        severity = "MEDIUM"
        mitre = "T1552.004"
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----"
        $ec = "-----BEGIN EC PRIVATE KEY-----"
        $openssh = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $pkcs8 = "-----BEGIN PRIVATE KEY-----"
    condition:
        any of them
}

rule Suspicious_ELF_Header_Bytes : binary ioc {
    meta:
        description = "Detects ELF executable magic bytes"
        severity = "LOW"
        mitre = "T1027"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        $elf at 0
}
'''

_RULE_HEADER_RE = re.compile(
    r'rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_\s]+?))?\s*\{',
    re.MULTILINE,
)
_SIZE_UNIT_MULT = {"": 1, "KB": 1024, "MB": 1024 * 1024, "GB": 1024 * 1024 * 1024}


@dataclass
class StringPattern:
    """A compiled YARA string definition ($text, { hex }, or /regex/)."""

    identifier: str
    kind: str  # "text" | "hex" | "regex"
    raw: str
    compiled: re.Pattern[bytes]
    modifiers: list[str] = field(default_factory=list)


@dataclass
class YaraRule:
    """A parsed YARA-style forensic detection rule."""

    name: str
    tags: list[str]
    meta: dict[str, str]
    strings: dict[str, StringPattern]
    condition: str
    source: str = "<builtin>"

    @property
    def severity(self) -> Severity:
        raw = self.meta.get("severity", "HIGH").upper()
        try:
            return Severity(raw)
        except ValueError:
            return Severity.HIGH


@dataclass
class RuleMatchResult:
    """Match evidence produced when a YaraRule triggers on file content."""

    rule_name: str
    tags: list[str]
    severity: Severity
    meta: dict[str, str]
    source: str
    matched_strings: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_name": self.rule_name,
            "tags": self.tags,
            "severity": self.severity.value,
            "meta": self.meta,
            "source": self.source,
            "matched_strings": self.matched_strings,
        }


def _strip_comments(text: str) -> str:
    """Strip // and /* */ comments outside quoted strings and regexes."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote = False
    in_regex = False
    while i < n:
        ch = text[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = False
            i += 1
            continue
        if in_regex:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "/":
                in_regex = False
            i += 1
            continue

        if ch == '"':
            in_quote = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        elif ch == "/" and i + 1 < n and text[i + 1] not in ("/", "*"):
            in_regex = True
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _find_matching_brace(text: str, open_idx: int) -> int:
    """Find matching closing brace '}' for rule body starting at open_idx."""
    depth = 0
    in_quote = False
    in_regex = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_quote = False
        elif in_regex:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "/":
                in_regex = False
        else:
            if ch == '"':
                in_quote = True
            elif ch == "/":
                in_regex = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    raise ValueError("Unclosed '{' in YARA rule definition")


def _compile_hex_pattern(hex_body: str) -> re.Pattern[bytes]:
    """Compile YARA hex pattern { 4D 5A ?? [1-4] 00 } into a bytes regex."""
    tokens = hex_body.strip().split()
    regex_parts: list[str] = []
    for tok in tokens:
        if tok == "??":
            regex_parts.append(r".")
        elif tok.startswith("[") and tok.endswith("]"):
            inner = tok[1:-1].strip()
            if "-" in inner:
                lo, hi = inner.split("-", 1)
                lo_s = lo.strip() or "0"
                hi_s = hi.strip() or ""
                regex_parts.append(rf".{{{lo_s},{hi_s}}}")
            else:
                regex_parts.append(rf".{{{int(inner)}}}")
        elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
            regex_parts.append(re.escape(bytes.fromhex(tok)))  # type: ignore[arg-type]
        elif "?" in tok and len(tok) == 2:
            hi_n, lo_n = tok[0], tok[1]
            matches = [
                bytes([b])
                for b in range(256)
                if (hi_n == "?" or f"{b:02X}"[0] == hi_n.upper())
                and (lo_n == "?" or f"{b:02X}"[1] == lo_n.upper())
            ]
            escaped = b"|".join(re.escape(m) for m in matches)
            regex_parts.append(b"(?:" + escaped + b")")  # type: ignore[arg-type]
        else:
            raise ValueError(f"Unsupported hex token in YARA rule: {tok}")

    joined = b"".join(
        p if isinstance(p, bytes) else p.encode("ascii") for p in regex_parts
    )
    return re.compile(joined, re.DOTALL)


def _compile_string_def(identifier: str, rhs: str) -> StringPattern:
    rhs = rhs.strip()
    if rhs.startswith('"'):
        # Parse quoted string + trailing modifiers
        i = 1
        chars: list[str] = []
        while i < len(rhs):
            ch = rhs[i]
            if ch == "\\" and i + 1 < len(rhs):
                nxt = rhs[i + 1]
                esc_map = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}
                if nxt in esc_map:
                    chars.append(esc_map[nxt])
                elif nxt == "x" and i + 3 < len(rhs):
                    chars.append(chr(int(rhs[i + 2 : i + 4], 16)))
                    i += 4
                    continue
                else:
                    chars.append(nxt)
                i += 2
                continue
            if ch == '"':
                break
            chars.append(ch)
            i += 1
        literal = "".join(chars)
        mods = rhs[i + 1 :].strip().split()
        flags = re.IGNORECASE if "nocase" in mods else 0
        raw_utf8 = literal.encode("utf-8")
        alternatives: list[bytes] = []
        if "wide" in mods and "ascii" not in mods:
            alternatives.append(re.escape(literal.encode("utf-16-le")))
        elif "wide" in mods and "ascii" in mods:
            alternatives.append(re.escape(raw_utf8))
            alternatives.append(re.escape(literal.encode("utf-16-le")))
        else:
            alternatives.append(re.escape(raw_utf8))
        pat = b"|".join(alternatives)
        if "fullword" in mods:
            pat = rb"(?<![A-Za-z0-9_])(?:" + pat + rb")(?![A-Za-z0-9_])"
        return StringPattern(
            identifier=identifier,
            kind="text",
            raw=rhs,
            compiled=re.compile(pat, flags),
            modifiers=mods,
        )

    if rhs.startswith("{") and rhs.endswith("}"):
        return StringPattern(
            identifier=identifier,
            kind="hex",
            raw=rhs,
            compiled=_compile_hex_pattern(rhs[1:-1]),
        )

    if rhs.startswith("/"):
        last_slash = rhs.rfind("/")
        if last_slash <= 0:
            raise ValueError(f"Malformed regex pattern for {identifier}: {rhs}")
        pattern_str = rhs[1:last_slash]
        mod_str = rhs[last_slash + 1 :].strip()
        flags = 0
        if "i" in mod_str:
            flags |= re.IGNORECASE
        if "s" in mod_str:
            flags |= re.DOTALL
        if "m" in mod_str:
            flags |= re.MULTILINE
        return StringPattern(
            identifier=identifier,
            kind="regex",
            raw=rhs,
            compiled=re.compile(pattern_str.encode("utf-8"), flags),
            modifiers=list(mod_str),
        )

    raise ValueError(f"Unsupported string literal syntax for {identifier}: {rhs}")


def _split_sections(body: str) -> dict[str, str]:
    """Split a rule body into meta, strings, and condition sections."""
    sec_re = re.compile(r'^\s*(meta|strings|condition)\s*:', re.MULTILINE)
    matches = list(sec_re.finditer(body))
    sections: dict[str, str] = {}
    for idx, m in enumerate(matches):
        name = m.group(1)
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        sections[name] = body[start:end].strip()
    return sections


def parse_yara_rules(text: str, source: str = "<inline>") -> list[YaraRule]:
    """Parse one or more YARA-style rules from text."""
    cleaned = _strip_comments(text)
    rules: list[YaraRule] = []
    pos = 0
    while True:
        m = _RULE_HEADER_RE.search(cleaned, pos)
        if not m:
            break
        name = m.group(1)
        tags_raw = (m.group(2) or "").strip()
        tags = [t for t in tags_raw.split() if t]
        open_brace = m.end() - 1
        close_brace = _find_matching_brace(cleaned, open_brace)
        body = cleaned[open_brace + 1 : close_brace]
        pos = close_brace + 1

        sections = _split_sections(body)
        meta: dict[str, str] = {}
        if "meta" in sections:
            for line in sections["meta"].splitlines():
                line = line.strip()
                if not line or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                meta[k.strip()] = v.strip().strip('"')

        strings: dict[str, StringPattern] = {}
        if "strings" in sections:
            for line in sections["strings"].splitlines():
                line = line.strip()
                if not line or "=" not in line or not line.startswith("$"):
                    continue
                ident, rhs = line.split("=", 1)
                ident = ident.strip()
                strings[ident] = _compile_string_def(ident, rhs)

        condition = sections.get("condition", "any of them").strip()
        rules.append(
            YaraRule(
                name=name,
                tags=tags,
                meta=meta,
                strings=strings,
                condition=condition,
                source=source,
            )
        )
    return rules


def _eval_condition(
    condition: str,
    hits: dict[str, list[tuple[int, bytes]]],
    all_string_ids: list[str],
    file_size: int,
) -> bool:
    """Safely evaluate a YARA boolean/quantifier condition expression without arbitrary eval."""
    expr = condition.strip()
    if not expr:
        return bool(hits)

    # Normalize `$var at <offset>`
    def _repl_at(m: re.Match[str]) -> str:
        ident = m.group(1)
        target_off = int(m.group(2), 0)
        matched = any(off == target_off for off, _ in hits.get(ident, []))
        return "True" if matched else "False"

    expr = re.sub(r'(\$[A-Za-z0-9_]+)\s+at\s+(0x[0-9a-fA-F]+|\d+)', _repl_at, expr)

    # Normalize quantifiers: `any of them`, `all of them`, `2 of them`, `any of ($a*)`
    def _repl_quant(m: re.Match[str]) -> str:
        quant = m.group(1).lower()
        target = m.group(2).strip()
        if target == "them":
            subset = all_string_ids
        else:
            inner = target.strip("()")
            pats = [p.strip() for p in inner.split(",")]
            subset = [sid for sid in all_string_ids if any(fnmatch.fnmatch(sid, p) for p in pats)]

        matched_count = sum(1 for sid in subset if hits.get(sid))
        if quant == "any":
            return "True" if matched_count >= 1 else "False"
        if quant == "all":
            return "True" if (len(subset) > 0 and matched_count == len(subset)) else "False"
        return "True" if matched_count >= int(quant) else "False"

    expr = re.sub(
        r'\b(any|all|\d+)\s+of\s+(them|\([^)]+\))',
        _repl_quant,
        expr,
        flags=re.IGNORECASE,
    )

    # Normalize `filesize` and size literals like `1MB`, `512KB`
    expr = re.sub(
        r'\b(\d+)\s*(KB|MB|GB)\b',
        lambda m: str(int(m.group(1)) * _SIZE_UNIT_MULT[m.group(2).upper()]),
        expr,
        flags=re.IGNORECASE,
    )
    expr = re.sub(r'\bfilesize\b', str(file_size), expr, flags=re.IGNORECASE)

    # Normalize `#var` match counts
    expr = re.sub(
        r'#([A-Za-z0-9_]+)',
        lambda m: str(len(hits.get(f"${m.group(1)}", []))),
        expr,
    )

    # Normalize `$var` boolean presence
    expr = re.sub(
        r'\$([A-Za-z0-9_]+)',
        lambda m: "True" if hits.get(f"${m.group(1)}") else "False",
        expr,
    )

    # Tokenize and evaluate safely via recursive-descent boolean/comparison parser
    return _safe_bool_eval(expr)


_TOKEN_RE = re.compile(
    r'\s*(<=|>=|==|!=|<|>|\(|\)|\band\b|\bor\b|\bnot\b|\bTrue\b|\bFalse\b|\btrue\b|\bfalse\b|\d+)',
    re.IGNORECASE,
)


def _safe_bool_eval(expr: str) -> bool:
    tokens: list[str] = []
    pos = 0
    while pos < len(expr):
        if expr[pos].isspace():
            pos += 1
            continue
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"Unsupported token in rule condition near: {expr[pos:pos+24]!r}")
        tokens.append(m.group(1))
        pos = m.end()

    idx = 0

    def peek() -> str | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> str:
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def parse_or() -> Any:
        val = parse_and()
        while (p := peek()) is not None and p.lower() == "or":
            consume()
            rhs = parse_and()
            val = bool(val) or bool(rhs)
        return val

    def parse_and() -> Any:
        val = parse_not()
        while (p := peek()) is not None and p.lower() == "and":
            consume()
            rhs = parse_not()
            val = bool(val) and bool(rhs)
        return val

    def parse_not() -> Any:
        if (p := peek()) is not None and p.lower() == "not":
            consume()
            return not bool(parse_not())
        return parse_cmp()

    def parse_cmp() -> Any:
        left = parse_atom()
        op = peek()
        if op in ("<", "<=", ">", ">=", "==", "!="):
            consume()
            right = parse_atom()
            if op == "<":
                return left < right
            if op == "<=":
                return left <= right
            if op == ">":
                return left > right
            if op == ">=":
                return left >= right
            if op == "==":
                return left == right
            return left != right
        return left

    def parse_atom() -> Any:
        t = peek()
        if t is None:
            raise ValueError("Unexpected end of condition")
        if t == "(":
            consume()
            val = parse_or()
            if peek() != ")":
                raise ValueError("Missing closing ')' in condition")
            consume()
            return val
        consume()
        low = t.lower()
        if low == "true":
            return True
        if low == "false":
            return False
        return int(t)

    result = bool(parse_or())
    if idx != len(tokens):
        raise ValueError(f"Unexpected trailing token in condition: {tokens[idx]!r}")
    return result


class RuleEngine:
    """Compiled collection of YARA-style forensic rules."""

    def __init__(self, rules: list[YaraRule] | None = None) -> None:
        self.rules: list[YaraRule] = rules if rules is not None else []

    @classmethod
    def with_builtin(cls, extra_rule_paths: list[Path | str] | None = None) -> RuleEngine:
        """Create a RuleEngine preloaded with built-in IOC rules plus optional .yar/.yara files or dirs."""
        rules = parse_yara_rules(BUILTIN_YARA_RULES, source="<builtin>")
        if extra_rule_paths:
            for item in extra_rule_paths:
                rules.extend(load_rules_from_path(Path(item)))
        return cls(rules)

    def scan_bytes(self, data: bytes, max_hits_per_string: int = 10) -> list[RuleMatchResult]:
        """Evaluate all loaded rules against raw file bytes."""
        matches: list[RuleMatchResult] = []
        file_size = len(data)
        for rule in self.rules:
            hits: dict[str, list[tuple[int, bytes]]] = {}
            for sid, sp in rule.strings.items():
                found: list[tuple[int, bytes]] = []
                for m in sp.compiled.finditer(data):
                    found.append((m.start(), m.group(0)[:64]))
                    if len(found) >= max_hits_per_string:
                        break
                if found:
                    hits[sid] = found

            if _eval_condition(rule.condition, hits, list(rule.strings.keys()), file_size):
                matched_details = []
                for sid, occs in hits.items():
                    matched_details.append(
                        {
                            "identifier": sid,
                            "count": len(occs),
                            "offsets": [off for off, _ in occs],
                            "preview": occs[0][1].decode("utf-8", errors="replace"),
                        }
                    )
                matches.append(
                    RuleMatchResult(
                        rule_name=rule.name,
                        tags=rule.tags,
                        severity=rule.severity,
                        meta=rule.meta,
                        source=rule.source,
                        matched_strings=matched_details,
                    )
                )
        return matches

    def scan_file(self, file_path: Path, max_bytes: int = 16 * 1024 * 1024) -> list[RuleMatchResult]:
        """Scan up to max_bytes of a file against loaded rules."""
        with file_path.open("rb") as fh:
            data = fh.read(max_bytes)
        return self.scan_bytes(data)


def load_rules_from_path(path: Path) -> list[YaraRule]:
    """Load YARA rules from a single .yar/.yara file or recursively from a directory."""
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Rule path not found: {resolved}")

    if resolved.is_file():
        return parse_yara_rules(resolved.read_text(encoding="utf-8"), source=str(resolved))

    loaded: list[YaraRule] = []
    for ext in ("*.yar", "*.yara"):
        for rfile in sorted(resolved.rglob(ext)):
            loaded.extend(parse_yara_rules(rfile.read_text(encoding="utf-8"), source=str(rfile)))
    return loaded
