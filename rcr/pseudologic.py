"""Logic-only pseudocode extraction and matching.

Strips Ghidra/Legends pseudocode to pure logic tokens:
- Removes variable names, register names, addresses
- Keeps control flow structure (if/else/while/for/switch)
- Keeps arithmetic/logic operators
- Keeps function calls (but normalizes them)
- Keeps constants
- Keeps memory access patterns

This enables matching 0.12 Ghidra pseudocode against Legends pseudocode
even when variable names/registers differ.
"""
import re
import json
import hashlib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

# Token types for logic-only representation
TOKEN_PATTERNS = [
    # Control flow - highest priority
    ('kw_if', r'\bif\b'),
    ('kw_else', r'\belse\b'),
    ('kw_while', r'\bwhile\b'),
    ('kw_for', r'\bfor\b'),
    ('kw_switch', r'\bswitch\b'),
    ('kw_case', r'\bcase\b'),
    ('kw_default', r'\bdefault\b'),
    ('kw_return', r'\breturn\b'),
    ('kw_break', r'\bbreak\b'),
    ('kw_continue', r'\bcontinue\b'),
    ('kw_do', r'\bdo\b'),
    ('kw_goto', r'\bgoto\b'),
    
    # Operators
    ('op_assign', r'='),
    ('op_eq', r'=='),
    ('op_ne', r'!='),
    ('op_lt', r'<'),
    ('op_gt', r'>'),
    ('op_le', r'<='),
    ('op_ge', r'>='),
    ('op_add', r'\+'),
    ('op_sub', r'-'),
    ('op_mul', r'\*'),
    ('op_div', r'/'),
    ('op_mod', r'%'),
    ('op_and', r'&&'),
    ('op_or', r'\|\|'),
    ('op_bit_and', r'&'),
    ('op_bit_or', r'\|'),
    ('op_bit_xor', r'\^'),
    ('op_shift_l', r'<<'),
    ('op_shift_r', r'>>'),
    ('op_inc', r'\+\+'),
    ('op_dec', r'--'),
    ('op_not', r'!'),
    ('op_bit_not', r'~'),
    ('op_arrow', r'->'),
    ('op_dot', r'\.'),
    
    # Parentheses and braces
    ('lparen', r'\('),
    ('rparen', r'\)'),
    ('lbrace', r'\{'),
    ('rbrace', r'\}'),
    ('lbracket', r'\['),
    ('rbracket', r'\]'),
    ('semicolon', r';'),
    ('comma', r','),
    ('colon', r':'),
    
    # Literals
    ('const_hex', r'0x[0-9a-fA-F]+'),
    ('const_dec', r'\b\d+\b'),
    ('const_char', r"'[^']'"),
    ('const_str', r'"[^"]*"'),
    
    # Function calls - keep the pattern but normalize
    ('call', r'\b[A-Za-z_][A-Za-z0-9_]*\s*\('),
    
    # Types (keep as structure)
    ('type_void', r'\bvoid\b'),
    ('type_int', r'\bint\b'),
    ('type_char', r'\bchar\b'),
    ('type_short', r'\bshort\b'),
    ('type_long', r'\blong\b'),
    ('type_float', r'\bfloat\b'),
    ('type_double', r'\bdouble\b'),
    ('type_struct', r'\bstruct\b'),
    ('type_union', r'\bunion\b'),
    ('type_enum', r'\benum\b'),
    ('type_typedef', r'\btypedef\b'),
    ('type_unsigned', r'\bunsigned\b'),
    ('type_signed', r'\bsigned\b'),
    ('type_const', r'\bconst\b'),
    ('type_static', r'\bstatic\b'),
    ('type_inline', r'\binline\b'),
    ('type_extern', r'\bextern\b'),
    ('type_register', r'\bregister\b'),
    ('type_volatile', r'\bvolatile\b'),
    
    # Pointer/reference
    ('star', r'\*'),
    ('amp', r'&'),
    
    # Identifiers (variable names, function names) - last, catch-all
    ('ident', r'[A-Za-z_][A-Za-z0-9_]*'),
]

# Compile combined regex
TOKEN_REGEX = '|'.join(f'(?P<{name}>{pattern})' for name, pattern in TOKEN_PATTERNS)
TOKEN_RE = re.compile(TOKEN_REGEX)

# Tokens to keep in logic-only form
LOGIC_TOKENS = {
    'kw_if', 'kw_else', 'kw_while', 'kw_for', 'kw_switch',
    'kw_case', 'kw_default', 'kw_return', 'kw_break', 'kw_continue',
    'kw_do', 'kw_goto',
    'op_assign', 'op_eq', 'op_ne', 'op_lt', 'op_gt', 'op_le', 'op_ge',
    'op_add', 'op_sub', 'op_mul', 'op_div', 'op_mod',
    'op_and', 'op_or', 'op_bit_and', 'op_bit_or', 'op_bit_xor',
    'op_shift_l', 'op_shift_r', 'op_inc', 'op_dec', 'op_not', 'op_bit_not',
    'op_arrow', 'op_dot',
    'lparen', 'rparen', 'lbrace', 'rbrace', 'lbracket', 'rbracket',
    'semicolon', 'comma', 'colon',
    'const_hex', 'const_dec', 'const_char', 'const_str',
    'call',
    'type_void', 'type_int', 'type_char', 'type_short', 'type_long',
    'type_float', 'type_double', 'type_struct', 'type_union', 'type_enum',
    'type_typedef', 'type_unsigned', 'type_signed', 'type_const',
    'type_static', 'type_inline', 'type_extern', 'type_register', 'type_volatile',
    'star', 'amp',
}

@dataclass
class LogicFunction:
    addr: str
    tokens: list[str]
    token_hash: str
    size: int
    original_name: str
    source: str  # 'ghidra_012' or 'legends'

def strip_to_logic(text: str) -> list[str]:
    """Strip pseudocode to logic-only tokens."""
    tokens = []
    for match in TOKEN_RE.finditer(text):
        # Find which group matched
        for name in match.groupdict():
            if match.group(name) is not None:
                if name in LOGIC_TOKENS:
                    tokens.append(name)
                break
    return tokens

def normalize_call_tokens(tokens: list[str]) -> list[str]:
    """Normalize call tokens to generic CALL."""
    out = []
    i = 0
    while i < len(tokens):
        if tokens[i] == 'ident' and i + 1 < len(tokens) and tokens[i + 1] == 'lparen':
            # This is a function call
            out.append('CALL')
            i += 2  # skip ident and lparen
            # skip to matching rparen
            depth = 1
            while i < len(tokens) and depth > 0:
                if tokens[i] == 'lparen':
                    depth += 1
                elif tokens[i] == 'rparen':
                    depth -= 1
                i += 1
        else:
            out.append(tokens[i])
            i += 1
    return out

def logic_fingerprint(text: str) -> str:
    """Generate a hash of the logic-only representation."""
    tokens = strip_to_logic(text)
    tokens = normalize_call_tokens(tokens)
    return hashlib.sha256(' '.join(tokens).encode()).hexdigest()[:16]

def load_pseudocode(path: Path, source: str) -> dict[str, LogicFunction]:
    """Load pseudocode from JSONL and convert to logic functions."""
    functions = {}
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                rec = json.loads(line)
                if not rec.get('ok'):
                    continue
                addr = rec['addr']
                # Normalize address
                if isinstance(addr, str):
                    full_va = int(addr, 16) if addr.startswith('0x') or all(c in '0123456789abcdefABCDEF' for c in addr) else int(addr)
                else:
                    full_va = addr
                rcr_addr = f"{full_va & 0xffffffff:08x}"
                
                code = rec.get('c', '')
                if not code:
                    continue
                
                logic_tokens = strip_to_logic(code)
                logic_tokens = normalize_call_tokens(logic_tokens)
                
                functions[rcr_addr] = LogicFunction(
                    addr=rcr_addr,
                    tokens=logic_tokens,
                    token_hash=hashlib.sha256(' '.join(logic_tokens).encode()).hexdigest()[:16],
                    size=rec.get('size', 0),
                    original_name=rec.get('name', ''),
                    source=source
                )
            except Exception:
                continue
    return functions

def match_logic(
    target: dict[str, LogicFunction],
    reference: dict[str, LogicFunction],
    min_tokens: int = 10
) -> list[tuple[str, str, float]]:
    """Match target functions to reference by logic similarity.
    
    Returns list of (target_addr, reference_addr, similarity_score).
    """
    # Build hash -> reference addrs map
    ref_by_hash = defaultdict(list)
    for addr, func in reference.items():
        if len(func.tokens) >= min_tokens:
            ref_by_hash[func.token_hash].append(addr)
    
    matches = []
    for t_addr, t_func in target.items():
        if len(t_func.tokens) < min_tokens:
            continue
        if t_func.token_hash in ref_by_hash:
            for r_addr in ref_by_hash[t_func.token_hash]:
                matches.append((t_addr, r_addr, 1.0))  # exact logic match
    
    return matches

def find_similar(
    target: dict[str, LogicFunction],
    reference: dict[str, LogicFunction],
    min_overlap: float = 0.7,
    max_results: int = 10
) -> dict[str, list[tuple[str, float]]]:
    """Find similar functions using token overlap."""
    # Build inverted index: token -> reference addrs
    token_to_refs = defaultdict(set)
    for addr, func in reference.items():
        for token in set(func.tokens):
            token_to_refs[token].add(addr)
    
    results = {}
    for t_addr, t_func in target.items():
        if len(t_func.tokens) < 5:
            continue
        t_set = set(t_func.tokens)
        candidates = defaultdict(int)
        for token in t_set:
            for r_addr in token_to_refs.get(token, ()):
                candidates[r_addr] += 1
        
        best = []
        for r_addr, count in candidates.items():
            r_func = reference[r_addr]
            r_set = set(r_func.tokens)
            overlap = len(t_set & r_set) / len(t_set | r_set)
            if overlap >= min_overlap:
                best.append((r_addr, overlap))
        
        best.sort(key=lambda x: -x[1])
        if best:
            results[t_addr] = best[:max_results]
    
    return results


if __name__ == '__main__':
    # Quick test - use UWP 0.6.1 as reference (has PDB names)
    ghidra_path = Path(r'C:\Users\Intel\AppData\Local\Temp\opencode\mcpe012_pseudo.jsonl')
    uwp_path = Path(r'C:\Users\Intel\AppData\Local\Temp\opencode\uwp_pseudo.jsonl')
    
    print('Loading 0.12 Ghidra...')
    ghidra = load_pseudocode(ghidra_path, 'ghidra_012')
    print(f'  {len(ghidra)} functions')
    
    print('Loading UWP 0.6.1...')
    uwp = load_pseudocode(uwp_path, 'uwp_061')
    print(f'  {len(uwp)} functions')
    
    print('Exact logic matches...')
    exact = match_logic(ghidra, uwp)
    print(f'  {len(exact)} exact logic matches')
    
    print('Similar logic matches...')
    similar = find_similar(ghidra, uwp, min_overlap=0.7)
    print(f'  {len(similar)} functions with similar logic')
    
    # Show some examples
    for t_addr, matches in list(similar.items())[:10]:
        t_name = ghidra[t_addr].original_name
        print(f'  {t_addr} ({t_name}) -> {matches[:3]}')