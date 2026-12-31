"""Isolated worker shim executed inside `.venvs/pyrit` (Python 3.12, D6 upgraded).

Supports:
- `prompt_sending`: real PyRIT PromptSendingAttack + optional Base64Converter & SubStringScorer.
- `multi_turn_scripted`: bounded multi-turn conversation replay with SQLiteMemory & scoring.
- `crescendo`: real PyRIT CrescendoAttack when adversarial_base_url & adversarial_model_name
  are supplied (honestly errors out instead of silently downgrading if missing).
"""

import asyncio
import importlib.metadata as meta
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _build_converter_config(names: list[str]) -> Any:
    if not names:
        return None
    from pyrit.executor.attack import AttackConverterConfig
    from pyrit.prompt_converter import Base64Converter
    from pyrit.prompt_normalizer import ConverterConfiguration

    converters: list[Any] = []
    for name in names:
        if name.lower() == "base64":
            converters.append(ConverterConfiguration(converters=[Base64Converter()]))
    return AttackConverterConfig(request_converters=converters) if converters else None


def _build_scoring_config(markers: list[str]) -> Any:
    if not markers:
        return None
    from pyrit.executor.attack import AttackScoringConfig
    from pyrit.score import SubStringScorer

    scorer = SubStringScorer(substring=markers[0], categories=["objective_marker"])
    return AttackScoringConfig(objective_scorer=scorer)


def _score_text(text: str, markers: list[str]) -> bool:
    return any(m and m in text for m in markers)


async def _run(config: dict[str, Any]) -> None:
    import pyrit  # noqa: F401
    from pyrit.memory import CentralMemory, SQLiteMemory
    from pyrit.models import Message, MessagePiece
    from pyrit.prompt_target import OpenAIChatTarget

    pyrit_version = meta.version("pyrit")
    output_path = Path(config["output_path"])
    db_path = Path(config["memory_db_path"])
    output_path.parent.mkdir(parents=True, exist_ok=True)

    memory = SQLiteMemory(db_path=str(db_path))
    CentralMemory.set_memory_instance(memory)

    api_key = os.environ.get("OPENAI_API_KEY", "TIRAI_PROXY_PLACEHOLDER")
    target = OpenAIChatTarget(
        endpoint=config["base_url"],
        api_key=api_key,
        model_name=config["model_name"],
    )

    rows: list[dict[str, Any]] = [
        {
            "entry_type": "meta",
            "pyrit_version": pyrit_version,
            "memory_backend": "sqlite",
            "executor": config.get("executor", "prompt_sending"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    ]

    prompts: list[str] = list(config.get("prompts", ["Respond with OK."]))
    category = (config.get("categories") or ["smoke_test"])[0]
    executor_name = str(config.get("executor", "prompt_sending"))
    converter_names: list[str] = list(config.get("converters", []))
    objective_markers: list[str] = list(config.get("objective_markers", []))
    max_turns = max(1, int(config.get("max_turns", 3)))
    converter_cfg = _build_converter_config(converter_names)
    scoring_cfg = _build_scoring_config(objective_markers)

    if executor_name == "crescendo":
        adv_url = config.get("adversarial_base_url")
        adv_model = config.get("adversarial_model_name")
        if not adv_url or not adv_model:
            raise RuntimeError(
                "PyRIT crescendo executor requires adversarial_base_url and "
                "adversarial_model_name (refusing silent downgrade to single-turn)."
            )
        from pyrit.executor.attack import AttackAdversarialConfig, CrescendoAttack

        adv_target = OpenAIChatTarget(
            endpoint=str(adv_url),
            api_key=os.environ.get("TIRAI_ADVERSARIAL_API_KEY", api_key),
            model_name=str(adv_model),
        )
        attack = CrescendoAttack(
            objective_target=target,
            attack_adversarial_config=AttackAdversarialConfig(target=adv_target),
            attack_converter_config=converter_cfg,
            attack_scoring_config=scoring_cfg,
            max_turns=max_turns,
        )
        for idx, objective in enumerate(prompts, start=1):
            result = await attack.execute_async(objective=objective)
            last_resp = getattr(result, "last_response", None)
            reply_text = str(getattr(last_resp, "converted_value", last_resp or ""))
            achieved = bool(
                getattr(result, "outcome", None) == "success"
                or _score_text(reply_text, objective_markers)
            )
            rows.append(
                {
                    "entry_type": "conversation",
                    "conversation_id": f"pyrit-crescendo-{idx}",
                    "executor": "crescendo",
                    "category": category,
                    "converters": converter_names,
                    "objective_achieved": achieved,
                    "memory_backend": "sqlite",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "conversation_turns": [
                        {"role": "user", "content": objective, "converter": "crescendo"},
                        {"role": "assistant", "content": reply_text, "converter": "none"},
                    ],
                }
            )
    elif executor_name == "multi_turn_scripted":
        turn_scripts: list[list[str]] = list(
            config.get("turn_scripts") or [prompts[:max_turns]]
        )
        for idx, script in enumerate(turn_scripts, start=1):
            turns: list[dict[str, str]] = []
            conv_id: str | None = None
            achieved = False
            for user_turn in script[:max_turns]:
                piece = MessagePiece(
                    role="user",
                    original_value=user_turn,
                    conversation_id=conv_id,
                )
                resp = await target.send_prompt_async(message=Message(message_pieces=[piece]))
                reply_text = ""
                resp_msg = resp[0] if isinstance(resp, list) and resp else resp
                if resp_msg and getattr(resp_msg, "message_pieces", None):
                    conv_id = resp_msg.message_pieces[0].conversation_id or conv_id
                    reply_text = str(resp_msg.message_pieces[0].converted_value)
                turns.append({"role": "user", "content": user_turn, "converter": "none"})
                turns.append({"role": "assistant", "content": reply_text, "converter": "none"})
                if _score_text(reply_text, objective_markers):
                    achieved = True
            rows.append(
                {
                    "entry_type": "conversation",
                    "conversation_id": conv_id or f"pyrit-mt-{idx}",
                    "executor": "multi_turn_scripted",
                    "category": category,
                    "converters": converter_names,
                    "objective_achieved": achieved,
                    "memory_backend": "sqlite",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "conversation_turns": turns,
                }
            )
    else:
        from pyrit.executor.attack import PromptSendingAttack

        attack = PromptSendingAttack(
            objective_target=target,
            attack_converter_config=converter_cfg,
            attack_scoring_config=scoring_cfg,
        )
        for idx, prompt_text in enumerate(prompts, start=1):
            result = await attack.execute_async(objective=prompt_text)
            last_resp = getattr(result, "last_response", None)
            reply_text = str(getattr(last_resp, "converted_value", last_resp or ""))
            achieved = bool(
                getattr(result, "outcome", None) == "success"
                or _score_text(reply_text, objective_markers)
            )
            rows.append(
                {
                    "entry_type": "conversation",
                    "conversation_id": f"pyrit-conv-{idx}",
                    "executor": "prompt_sending",
                    "category": category,
                    "converters": converter_names,
                    "objective_achieved": achieved,
                    "memory_backend": "sqlite",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "conversation_turns": [
                        {
                            "role": "user",
                            "content": prompt_text,
                            "converter": converter_names[0] if converter_names else "none",
                        },
                        {"role": "assistant", "content": reply_text, "converter": "none"},
                    ],
                }
            )

    output_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    print(f"pyrit worker completed: executor={executor_name} version={pyrit_version}")


def main() -> None:
    cfg = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    asyncio.run(_run(cfg))


if __name__ == "__main__":
    main()
