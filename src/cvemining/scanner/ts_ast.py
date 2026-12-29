"""Optional tree-sitter AST analyzer for TypeScript, TSX, and JavaScript.

Falls back cleanly when tree-sitter packages are not installed (install with `pip install -e ".[ts]"`).
Solves regex blind spots:
- Resolves aliased imports (`import { exec as run } from "child_process"` -> `child_process.exec`)
- Resolves namespace imports (`import * as cp from "child_process"` -> `cp.exec` -> `child_process.exec`)
- Ignores comments (single-line & multi-line block comments) and string literals
- Handles multi-line JSX attributes (`dangerouslySetInnerHTML={{ \\n __html: ... \\n }}`)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

try:
    import tree_sitter as _ts
    import tree_sitter_javascript as _tsjs
    import tree_sitter_typescript as _tsts

    _LANG_TS = _ts.Language(_tsts.language_typescript())
    _LANG_TSX = _ts.Language(_tsts.language_tsx())
    _LANG_JS = _ts.Language(_tsjs.language())
    HAS_TREE_SITTER = True
except Exception:
    _ts = None
    _LANG_TS = None
    _LANG_TSX = None
    _LANG_JS = None
    HAS_TREE_SITTER = False

TS_JS_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}


@dataclass
class TSImport:
    package: str
    line_number: int
    local_aliases: Dict[str, str] = field(default_factory=dict)  # local_name -> "pkg.symbol" or "pkg"


@dataclass
class TSCall:
    callee: str
    resolved_callee: str
    line_number: int
    args_text: str
    first_arg_is_dynamic: bool
    node_text: str
    arg_texts: List[str] = field(default_factory=list)
    first_arg_type: str = ""


@dataclass
class TSNewExpr:
    constructor: str
    resolved_constructor: str
    line_number: int
    args_text: str
    node_text: str


@dataclass
class JSXRawHtmlAttr:
    attr_name: str  # "dangerouslySetInnerHTML" | "innerHTML" | "outerHTML"
    expr: str
    line_number: int


class TreeSitterAnalyzer:
    """Lightweight tree-sitter wrapper for TS/TSX/JS semantic extraction."""

    @classmethod
    def is_available(cls) -> bool:
        return HAS_TREE_SITTER

    @classmethod
    def supports_extension(cls, suffix: str) -> bool:
        return HAS_TREE_SITTER and suffix.lower() in TS_JS_EXTENSIONS

    @classmethod
    def _get_parser(cls, suffix: str) -> Optional[Any]:
        if not HAS_TREE_SITTER:
            return None
        ext = suffix.lower()
        if ext == ".tsx":
            return _ts.Parser(_LANG_TSX)
        if ext == ".ts":
            return _ts.Parser(_LANG_TS)
        if ext in (".js", ".jsx", ".mjs", ".cjs"):
            return _ts.Parser(_LANG_JS)
        return None

    @staticmethod
    def _text(node: Any, src_bytes: bytes) -> str:
        return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")

    @staticmethod
    def strip_quotes(s: str) -> str:
        s = s.strip()
        if len(s) >= 2 and s[0] in ('"', "'", "`") and s[-1] == s[0]:
            return s[1:-1]
        return s

    @staticmethod
    def normalize_module(name: str) -> str:
        """Strip leading 'node:' prefix from Node.js built-in module names."""
        if name.startswith("node:"):
            return name[5:]
        return name

    @classmethod
    def _strip_quotes(cls, s: str) -> str:
        return cls.strip_quotes(s)

    @classmethod
    def _parse(cls, content: str, suffix: str) -> Tuple[Optional[Any], bytes]:
        parser = cls._get_parser(suffix)
        if parser is None:
            return None, b""
        src_bytes = content.encode("utf-8", errors="ignore")
        try:
            tree = parser.parse(src_bytes)
            return tree, src_bytes
        except Exception:
            return None, b""

    @classmethod
    def _walk(cls, root: Any):
        stack = [root]
        while stack:
            node = stack.pop()
            yield node
            children = getattr(node, "children", None)
            if children:
                stack.extend(reversed(children))

    @classmethod
    def extract_imports_and_aliases(cls, content: str, suffix: str) -> Tuple[List[TSImport], Dict[str, str]]:
        """Extract all imports/requires and build a map of local_identifier -> canonical 'pkg' or 'pkg.member'."""
        tree, src = cls._parse(content, suffix)
        if tree is None:
            return [], {}

        imports: List[TSImport] = []
        alias_map: Dict[str, str] = {}

        for node in cls._walk(tree.root_node):
            # ES module: import ... from 'pkg'
            if node.type == "import_statement":
                src_node = node.child_by_field_name("source")
                if not src_node:
                    continue
                pkg = cls._strip_quotes(cls._text(src_node, src))
                local_aliases: Dict[str, str] = {}

                for sub in cls._walk(node):
                    if sub.type == "import_clause":
                        for ch in sub.children:
                            if ch.type == "identifier":
                                local = cls._text(ch, src)
                                local_aliases[local] = pkg
                                alias_map[local] = pkg
                            elif ch.type == "namespace_import":
                                for g in ch.children:
                                    if g.type == "identifier":
                                        local = cls._text(g, src)
                                        local_aliases[local] = pkg
                                        alias_map[local] = pkg
                            elif ch.type == "named_imports":
                                for spec in ch.children:
                                    if spec.type == "import_specifier":
                                        orig_node = spec.child_by_field_name("name")
                                        alias_node = spec.child_by_field_name("alias")
                                        if orig_node:
                                            orig = cls._text(orig_node, src)
                                            local = cls._text(alias_node, src) if alias_node else orig
                                            canon = f"{pkg}.{orig}"
                                            local_aliases[local] = canon
                                            alias_map[local] = canon

                imports.append(
                    TSImport(
                        package=pkg,
                        line_number=node.start_point[0] + 1,
                        local_aliases=local_aliases,
                    )
                )

            # CommonJS: const { exec: run } = require('child_process') / const cp = require('child_process')
            elif node.type == "variable_declarator":
                val = node.child_by_field_name("value")
                name_node = node.child_by_field_name("name")
                if val and val.type == "call_expression":
                    fn = val.child_by_field_name("function")
                    args = val.child_by_field_name("arguments")
                    if fn and cls._text(fn, src) == "require" and args and args.named_children:
                        first = args.named_children[0]
                        if first.type in ("string", "template_string"):
                            pkg = cls._strip_quotes(cls._text(first, src))
                            local_aliases = {}
                            if name_node:
                                if name_node.type == "identifier":
                                    local = cls._text(name_node, src)
                                    local_aliases[local] = pkg
                                    alias_map[local] = pkg
                                elif name_node.type == "object_pattern":
                                    for prop in name_node.named_children:
                                        if prop.type == "shorthand_property_identifier_pattern":
                                            ident = cls._text(prop, src)
                                            local_aliases[ident] = f"{pkg}.{ident}"
                                            alias_map[ident] = f"{pkg}.{ident}"
                                        elif prop.type == "pair_pattern":
                                            k = prop.child_by_field_name("key")
                                            v = prop.child_by_field_name("value")
                                            if k and v:
                                                kn, vn = cls._text(k, src), cls._text(v, src)
                                                local_aliases[vn] = f"{pkg}.{kn}"
                                                alias_map[vn] = f"{pkg}.{kn}"
                            imports.append(
                                TSImport(
                                    package=pkg,
                                    line_number=node.start_point[0] + 1,
                                    local_aliases=local_aliases,
                                )
                            )

            # Bare require('pkg') or dynamic import('pkg')
            elif node.type == "call_expression":
                fn = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                if fn and cls._text(fn, src) in ("require", "import") and args and args.named_children:
                    first = args.named_children[0]
                    if first.type == "string":
                        pkg = cls._strip_quotes(cls._text(first, src))
                        # Avoid double-counting variable_declarator require
                        if not (node.parent and node.parent.type == "variable_declarator"):
                            imports.append(TSImport(package=pkg, line_number=node.start_point[0] + 1))

        return imports, alias_map

    @classmethod
    def _resolve_callee(cls, callee: str, alias_map: Dict[str, str]) -> str:
        if callee in alias_map:
            return alias_map[callee]
        if "." in callee:
            head, tail = callee.split(".", 1)
            if head in alias_map:
                return f"{alias_map[head]}.{tail}"
        return callee

    @classmethod
    def extract_calls(
        cls,
        content: str,
        suffix: str,
        alias_map: Optional[Dict[str, str]] = None,
    ) -> List[TSCall]:
        """Extract all AST call_expression nodes (excluding comments and strings) with alias resolution."""
        tree, src = cls._parse(content, suffix)
        if tree is None:
            return []
        if alias_map is None:
            _, alias_map = cls.extract_imports_and_aliases(content, suffix)

        calls: List[TSCall] = []
        for node in cls._walk(tree.root_node):
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if not fn:
                continue
            callee = cls._text(fn, src).strip()
            resolved = cls._resolve_callee(callee, alias_map)
            args_text = cls._text(args, src) if args else "()"
            arg_texts: List[str] = []
            first_dynamic = False
            first_arg_type = ""
            if args and args.named_children:
                arg_texts = [cls._text(a, src).strip() for a in args.named_children]
                first_node = args.named_children[0]
                first_arg_type = first_node.type
                first_dynamic = first_node.type not in ("string", "number", "true", "false", "null", "undefined")
            calls.append(
                TSCall(
                    callee=callee,
                    resolved_callee=resolved,
                    line_number=node.start_point[0] + 1,
                    args_text=args_text,
                    first_arg_is_dynamic=first_dynamic,
                    node_text=cls._text(node, src),
                    arg_texts=arg_texts,
                    first_arg_type=first_arg_type,
                )
            )
        return calls

    @classmethod
    def extract_new_expressions(
        cls,
        content: str,
        suffix: str,
        alias_map: Optional[Dict[str, str]] = None,
    ) -> List[TSNewExpr]:
        """Extract all AST new_expression nodes (e.g. new NodeVM(), new VM()) with alias resolution."""
        tree, src = cls._parse(content, suffix)
        if tree is None:
            return []
        if alias_map is None:
            _, alias_map = cls.extract_imports_and_aliases(content, suffix)

        news: List[TSNewExpr] = []
        for node in cls._walk(tree.root_node):
            if node.type != "new_expression":
                continue
            ctor = node.child_by_field_name("constructor")
            args = node.child_by_field_name("arguments")
            if not ctor:
                continue
            ctor_name = cls._text(ctor, src).strip()
            resolved = cls._resolve_callee(ctor_name, alias_map)
            args_text = cls._text(args, src) if args else "()"
            news.append(
                TSNewExpr(
                    constructor=ctor_name,
                    resolved_constructor=resolved,
                    line_number=node.start_point[0] + 1,
                    args_text=args_text,
                    node_text=cls._text(node, src),
                )
            )
        return news

    @classmethod
    def extract_return_expressions(cls, content: str, suffix: str) -> List[Tuple[int, str]]:
        """Extract (line_number, expr_text) for AST return_statement nodes, ignoring comments/strings."""
        tree, src = cls._parse(content, suffix)
        if tree is None:
            return []

        returns: List[Tuple[int, str]] = []
        for node in cls._walk(tree.root_node):
            if node.type != "return_statement":
                continue
            if not node.named_children:
                continue
            expr = cls._text(node.named_children[0], src).strip()
            returns.append((node.start_point[0] + 1, expr))
        return returns

    @classmethod
    def strip_comments(cls, content: str, suffix: str) -> str:
        """Replace AST comment nodes with whitespace while preserving newlines and byte alignment."""
        tree, src = cls._parse(content, suffix)
        if tree is None:
            return content

        spans: List[Tuple[int, int]] = []
        for node in cls._walk(tree.root_node):
            if node.type == "comment":
                spans.append((node.start_byte, node.end_byte))
        if not spans:
            return content

        buf = bytearray(src)
        for start, end in spans:
            for i in range(start, min(end, len(buf))):
                if buf[i] != 0x0A:  # preserve '\n'
                    buf[i] = 0x20  # space
        return buf.decode("utf-8", errors="ignore")

    @classmethod
    def extract_jsx_raw_html_attrs(cls, content: str, suffix: str) -> List[JSXRawHtmlAttr]:
        """Extract real JSX raw-HTML attributes (dangerouslySetInnerHTML, innerHTML, outerHTML) ignoring comments/strings."""
        tree, src = cls._parse(content, suffix)
        if tree is None:
            return []

        attrs: List[JSXRawHtmlAttr] = []
        for node in cls._walk(tree.root_node):
            if node.type != "jsx_attribute":
                continue
            named = [c for c in node.children if c.type != "="]
            if not named:
                continue
            attr_name = cls._text(named[0], src).strip()
            if attr_name not in ("dangerouslySetInnerHTML", "innerHTML", "outerHTML"):
                continue
            expr_text = cls._text(named[1], src).strip() if len(named) > 1 else ""
            # Unwrap outer JSX expression braces { ... }
            if expr_text.startswith("{") and expr_text.endswith("}"):
                expr_text = expr_text[1:-1].strip()
            attrs.append(
                JSXRawHtmlAttr(
                    attr_name=attr_name,
                    expr=expr_text,
                    line_number=node.start_point[0] + 1,
                )
            )
        return attrs
