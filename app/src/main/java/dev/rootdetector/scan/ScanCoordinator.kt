package dev.rootdetector.scan

import android.content.Context
import android.os.SystemClock
import dev.rootdetector.detectors.DetectorRegistry
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.CheckState
import dev.rootdetector.model.Confidence
import dev.rootdetector.util.MountInfo
import dev.rootdetector.util.ProcFs
import dev.rootdetector.util.ReadResult
import dev.rootdetector.verdict.Verdict
import dev.rootdetector.verdict.VerdictEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeout

sealed interface ScanEvent {
    data object Started : ScanEvent
    data class Result(val result: CheckResult) : ScanEvent
    data class Finished(val verdict: Verdict) : ScanEvent
}

class ScanCoordinator(private val app: Context) {
    fun scan(allowRootProbe: Boolean): Flow<ScanEvent> = flow {
        emit(ScanEvent.Started)

        // One property and mount snapshot per scan; detectors stay read-only.
        val properties = MountInfo.readBootProperties()
        val mounts = when (val result = ProcFs.read("/proc/self/mountinfo", 2 * 1024 * 1024)) {
            is ReadResult.Ok -> MountInfo.parse(result.text)
            else -> emptyList()
        }
        val ctx = ScanContext(app, allowRootProbe, properties, mounts)

        val results = ArrayList<CheckResult>(DetectorRegistry.detectors.size)
        coroutineScope {
            val gate = Semaphore(4)
            DetectorRegistry.detectors
                .map { detector ->
                    async(Dispatchers.IO) { gate.withPermit { execute(detector, ctx) } }
                }
                .forEach { deferred ->
                    val result = deferred.await()
                    results += result
                    emit(ScanEvent.Result(result))
                }
        }

        emit(ScanEvent.Finished(VerdictEngine.evaluate(results)))
    }

    private suspend fun execute(detector: Detector, ctx: ScanContext): CheckResult {
        val startedAt = SystemClock.elapsedRealtime()
        val result = try {
            withTimeout(6_000) { detector.detect(ctx) }
        } catch (e: TimeoutCancellationException) {
            CheckResult(
                id = detector.id,
                state = CheckState.ERROR,
                confidence = Confidence.CONTEXT_ONLY,
                summary = "Timed out after 6 s.",
                limitations = listOf("The check did not finish; treat the result as unknown."),
            )
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            CheckResult(
                id = detector.id,
                state = CheckState.ERROR,
                confidence = Confidence.CONTEXT_ONLY,
                summary = "${t.javaClass.simpleName}: ${t.message ?: "unexpected failure"}",
                limitations = listOf("The check failed; treat the result as unknown."),
            )
        }
        return result.copy(
            durationMs = SystemClock.elapsedRealtime() - startedAt,
            checkedAtMillis = System.currentTimeMillis(),
        )
    }
}
