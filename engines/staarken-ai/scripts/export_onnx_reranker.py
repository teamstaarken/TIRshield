"""
One-time online helper to export cross-encoder/ms-marco-MiniLM-L-6-v2 to INT8 ONNX
under models/reranker/ so StaarkenAI.exe can run reranking via onnxruntime without PyTorch.

Usage (requires internet once and optional 'optimum[onnxruntime]'):
    pip install optimum[onnxruntime]
    python scripts/export_onnx_reranker.py
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.core.config import settings


def main():
    out_dir = Path(settings.ONNX_RERANKER_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        from optimum.onnxruntime import ORTModelForSequenceClassification, ORTQuantizer
        from optimum.onnxruntime.configuration import AutoQuantizationConfig
        from transformers import AutoTokenizer
    except ImportError:
        print("[!] Install 'optimum[onnxruntime]' to run ONNX export:")
        print("    pip install optimum[onnxruntime]")
        sys.exit(1)

    model_id = settings.RERANKER_MODEL
    print(f"[*] Exporting {model_id} -> {out_dir}")
    ort_model = ORTModelForSequenceClassification.from_pretrained(model_id, export=True)
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    ort_model.save_pretrained(out_dir)
    tokenizer.save_pretrained(out_dir)

    print("[*] Applying dynamic INT8 quantization...")
    quantizer = ORTQuantizer.from_pretrained(out_dir)
    qconfig = AutoQuantizationConfig.avx2(is_static=False, per_channel=False)
    quantizer.quantize(save_dir=out_dir, quantization_config=qconfig)
    print(f"[✓] Quantized ONNX reranker ready at: {out_dir}")
    print("[i] Staarken AI will auto-detect and prefer the ONNX backend on next launch.")


if __name__ == "__main__":
    main()
