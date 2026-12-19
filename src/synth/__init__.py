"""Request synthesis shared by the traffic stages: bodies, path parameters, nonexistent ids."""

from src.synth.body import RequestDraft, fill_body, fill_path, nonexistent_id, run_tag

__all__ = ["RequestDraft", "fill_body", "fill_path", "nonexistent_id", "run_tag"]
