package dev.rootdetector.scan

import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.CheckState
import dev.rootdetector.model.Confidence
import dev.rootdetector.model.Evidence

abstract class Detector(val id: CheckId) {
    abstract suspend fun detect(ctx: ScanContext): CheckResult

    protected fun result(
        state: CheckState,
        confidence: Confidence,
        summary: String,
        evidence: List<Evidence> = emptyList(),
        limitations: List<String> = emptyList(),
    ) = CheckResult(id, state, confidence, summary, evidence, limitations)

    protected fun detected(
        confidence: Confidence,
        summary: String,
        evidence: List<Evidence> = emptyList(),
        limitations: List<String> = emptyList(),
    ) = result(CheckState.DETECTED, confidence, summary, evidence, limitations)

    protected fun noFinding(
        confidence: Confidence,
        summary: String,
        evidence: List<Evidence> = emptyList(),
        limitations: List<String> = emptyList(),
    ) = result(CheckState.NO_FINDING, confidence, summary, evidence, limitations)

    protected fun inconclusive(
        confidence: Confidence,
        summary: String,
        evidence: List<Evidence> = emptyList(),
        limitations: List<String> = emptyList(),
    ) = result(CheckState.INCONCLUSIVE, confidence, summary, evidence, limitations)

    protected fun unavailable(
        summary: String,
        limitations: List<String> = emptyList(),
        evidence: List<Evidence> = emptyList(),
    ) = result(CheckState.UNAVAILABLE, Confidence.CONTEXT_ONLY, summary, evidence, limitations)
}
