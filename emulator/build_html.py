#!/usr/bin/env python3
"""Bundle emulator source and original XpLoiD native EXE into a single offline HTML."""
from pathlib import Path
import base64
here=Path(__file__).resolve().parent
repo=here.parent
binary=repo/'dist'/'XpLoiD_AVN.exe'
out=repo/'dist'/'XpLoiD_AVN_Emulator.html'
template=(here/'template.html').read_text(encoding='utf-8')
engine=(here/'mips.js').read_text(encoding='utf-8')
result=template.replace('/*__MIPS_ENGINE__*/',engine).replace('__EXE_BASE64__',base64.b64encode(binary.read_bytes()).decode('ascii'))
out.write_text(result,encoding='utf-8');print(out, out.stat().st_size)
