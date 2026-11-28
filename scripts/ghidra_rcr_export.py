# Ghidra headless post-script: export decompiled functions in rcr-compatible format.
# @category RCR
# @args output_dir

import os
import re

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor


def sanitize(name, max_len=120):
    # Keep names file-system safe.
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', name)
    name = name.strip().strip('.')
    if not name:
        name = 'func'
    return name[:max_len]


def demangle_name(func):
    name = func.getName()
    try:
        sym = func.getSymbol()
        if sym is not None:
            # getName(True) returns demangled in many Ghidra versions
            dn = sym.getName(True)
            if dn:
                name = dn
    except Exception:
        pass
    return name


def export_function(func, decomp, out_dir):
    addr = func.getEntryPoint()
    addr_str = addr.toString()
    # normalize to hex without 0x, lower
    try:
        addr_hex = '%08x' % (int(addr_str, 16) & 0xFFFFFFFF)
    except Exception:
        addr_hex = addr_str.replace('0x', '').lower()

    raw_name = func.getName()
    demangled = demangle_name(func)

    res = decomp.decompileFunction(func, 60, ConsoleTaskMonitor())
    c_text = ''
    if res and res.decompileCompleted():
        decomp_func = res.getDecompiledFunction()
        if decomp_func is not None:
            c_text = decomp_func.getC()
    if not c_text:
        sig = func.getPrototypeString(True, True)
        c_text = '/* decompilation failed */\n%s;\n' % sig

    class_name = ''
    try:
        parent = func.getParentNamespace()
        if parent and not parent.isGlobal():
            class_name = parent.getName(True)
    except Exception:
        pass

    # Folder layout: functions/<bucket>/<name>_<addr>.cpp  (flat bucket optional)
    safe_name = sanitize(raw_name)
    subdir = os.path.join(out_dir, 'functions')
    if class_name:
        subdir = os.path.join(subdir, sanitize(class_name))
    if not os.path.exists(subdir):
        os.makedirs(subdir)

    file_name = '%s_%s.cpp' % (safe_name, addr_hex)
    path = os.path.join(subdir, file_name)

    header = []
    header.append('/*')
    header.append(' * Ghidra Decompiled Function')
    header.append(' * ============================================================')
    header.append(' * Address     : %s' % addr_hex)
    header.append(' * Raw Name    : %s' % raw_name)
    header.append(' * Demangled   : %s' % demangled)
    if class_name:
        header.append(' * Class       : %s' % class_name)
    try:
        header.append(' * Prototype   : %s' % func.getPrototypeString(True, True))
    except Exception:
        pass
    header.append(' */')
    header.append('')
    header.append(c_text)
    header.append('')

    with open(path, 'w') as f:
        f.write('\n'.join(header))


def main():
    args = getScriptArgs()
    if not args:
        raise Exception('usage: -postScript ghidra_rcr_export.py <output_dir>')
    out_dir = args[0]
    if not os.path.exists(out_dir):
        os.makedirs(out_dir)

    decomp = DecompInterface()
    decomp.openProgram(currentProgram)

    fm = currentProgram.getFunctionManager()
    funcs = fm.getFunctions(True)
    count = 0
    errors = 0
    for func in funcs:
        try:
            export_function(func, decomp, out_dir)
            count += 1
        except Exception as e:
            errors += 1
            try:
                print('export error %s: %s' % (func.getEntryPoint(), e))
            except Exception:
                pass
        if count % 500 == 0 and count > 0:
            print('exported %d...' % count)

    # Minimal metadata files rcr may look for
    try:
        with open(os.path.join(out_dir, '_index.txt'), 'w') as f:
            f.write('exported_functions=%d\nerrors=%d\n' % (count, errors))
    except Exception:
        pass

    print('RCR_EXPORT_DONE count=%d errors=%d out=%s' % (count, errors, out_dir))


main()
