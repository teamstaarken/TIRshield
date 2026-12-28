# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

# Bundle quantized ONNX reranker weights if present under models/reranker/
extra_datas = [('frontend', 'frontend')]
onnx_dir = Path('models/reranker')
if onnx_dir.is_dir() and list(onnx_dir.glob('*.onnx')):
    extra_datas.append(('models/reranker', 'models/reranker'))

# Exclude heavy PyTorch stack automatically when ONNX reranker weights are bundled
use_onnx_only = len(extra_datas) > 1
excludes = ['torch', 'sentence_transformers', 'transformers'] if use_onnx_only else []

a = Analysis(
    ['launcher.py'],
    pathex=[],
    binaries=[],
    datas=extra_datas,
    hiddenimports=[
        'uvicorn.logging',
        'uvicorn.loops.auto',
        'uvicorn.protocols.http.auto',
        'uvicorn.protocols.websockets.auto',
        'uvicorn.lifespan.on',
        'onnxruntime',
        'tokenizers',
        'psutil',
        'pymupdf4llm',
        'py7zr',
        'yaml',
        'dotenv',
        *(['sentence_transformers'] if not use_onnx_only else []),
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='StaarkenAI',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='StaarkenAI',
)
