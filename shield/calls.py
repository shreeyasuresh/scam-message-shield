"""Call checker (stretch feature): speech -> text with Whisper, then the SAME pipeline.
Needs:  pip install openai-whisper   (and ffmpeg).  Optional - the app works without it."""


def whisper_available() -> bool:
    try:
        import whisper  # noqa: F401
        return True
    except Exception:
        return False


def transcribe(path: str, model_name: str = "small") -> str:
    import whisper
    model = whisper.load_model(model_name)
    return model.transcribe(path)["text"].strip()
