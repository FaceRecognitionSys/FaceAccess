"""Isolated SFace payload validation and tenant-scoped similarity matching."""

from dataclasses import dataclass, field
from enum import Enum
from math import isclose

import numpy as np

_DIMENSION = 128
_PAYLOAD_BYTES = _DIMENSION * 4
_FLOAT32_LE = np.dtype("<f4")
_MAX_TEMPLATES = 1000
_THRESHOLD = 0.363
_AMBIGUITY_MARGIN = 0.05


def encode_embedding(feature: np.ndarray) -> bytes:
    """Normalize the SFace output into the existing 512-byte plaintext format."""
    if (not isinstance(feature, np.ndarray) or feature.dtype != np.float32
            or feature.shape not in ((_DIMENSION,), (1, _DIMENSION)) or not np.isfinite(feature).all()):
        raise ValueError("Invalid SFace feature")
    vector = feature.reshape(_DIMENSION).astype(np.float64)
    norm = float(np.linalg.norm(vector))
    if norm == 0.0:
        raise ValueError("Invalid SFace feature")
    return (vector / norm).astype(_FLOAT32_LE).tobytes()


def _decode_embedding(payload: bytes) -> np.ndarray:
    if not isinstance(payload, bytes) or len(payload) != _PAYLOAD_BYTES:
        raise ValueError("Invalid embedding payload")
    vector = np.frombuffer(payload, dtype=_FLOAT32_LE).astype(np.float64)
    if not np.isfinite(vector).all():
        raise ValueError("Invalid embedding payload")
    norm = float(np.linalg.norm(vector))
    if not isclose(norm, 1.0, rel_tol=0.0, abs_tol=1e-6):
        raise ValueError("Invalid embedding norm")
    return vector / norm


@dataclass(frozen=True, repr=False)
class TemplateCandidate:
    """An already eligible synthetic template supplied by the trusted local harness."""

    tenant_id: int
    subject_id: int
    payload: bytes
    model_name: str = "SFace"
    model_version: str = "2021dec"
    dimension: int = _DIMENSION
    template_id: int | None = None


class MatchOutcome(str, Enum):
    MATCH = "MATCH"
    UNKNOWN = "UNKNOWN"
    AMBIGUOUS = "AMBIGUOUS"
    INVALID_INPUT = "INVALID_INPUT"


@dataclass(frozen=True)
class MatchResult:
    outcome: MatchOutcome
    subject_id: int | None = field(default=None, repr=False)
    template_id: int | None = field(default=None, repr=False)


def _positive_id(value: int) -> bool:
    return type(value) is int and 0 < value < 2**63


def _rank(subject_scores: dict[int, tuple[float, int | None]]) -> MatchResult:
    if not subject_scores:
        return MatchResult(MatchOutcome.UNKNOWN)
    ranked = sorted(subject_scores.items(), key=lambda subject_score: subject_score[1][0], reverse=True)
    best_subject, (best, template) = ranked[0]
    if best < _THRESHOLD:
        return MatchResult(MatchOutcome.UNKNOWN)
    if len(ranked) > 1 and best < ranked[1][1][0] + _AMBIGUITY_MARGIN:
        return MatchResult(MatchOutcome.AMBIGUOUS)
    return MatchResult(MatchOutcome.MATCH, best_subject, template)


def match_templates(tenant_id: int, query_payload: bytes,
                    candidates: tuple[TemplateCandidate, ...] | list[TemplateCandidate]) -> MatchResult:
    if not _positive_id(tenant_id) or not isinstance(candidates, (tuple, list)):
        return MatchResult(MatchOutcome.INVALID_INPUT)
    snapshot = candidates[:_MAX_TEMPLATES + 1]
    if len(snapshot) > _MAX_TEMPLATES:
        return MatchResult(MatchOutcome.INVALID_INPUT)
    try:
        query = _decode_embedding(query_payload)
        subject_scores: dict[int, tuple[float, int | None]] = {}
        for candidate in snapshot:
            if (not isinstance(candidate, TemplateCandidate) or not _positive_id(candidate.tenant_id)
                    or candidate.tenant_id != tenant_id or not _positive_id(candidate.subject_id)
                    or type(candidate.model_name) is not str or candidate.model_name != "SFace"
                    or type(candidate.model_version) is not str or candidate.model_version != "2021dec"
                    or type(candidate.dimension) is not int or candidate.dimension != _DIMENSION
                    or candidate.template_id is not None and not _positive_id(candidate.template_id)):
                return MatchResult(MatchOutcome.INVALID_INPUT)
            score = float(np.dot(query, _decode_embedding(candidate.payload)))
            prior = subject_scores.get(candidate.subject_id)
            # Database candidates are ordered by template ID. Ties keep the first template.
            if prior is None or score > prior[0]:
                subject_scores[candidate.subject_id] = (score, candidate.template_id)
        return _rank(subject_scores)
    except ValueError:
        return MatchResult(MatchOutcome.INVALID_INPUT)
