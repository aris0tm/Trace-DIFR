"""Static analysis, correlation, and behavioral feature extraction."""

from trace.analysis.correlator import CorrelationEngine
from trace.analysis.static_analyzer import analyze_executable, compute_hashes, shannon_entropy

__all__ = ["CorrelationEngine", "analyze_executable", "compute_hashes", "shannon_entropy"]
