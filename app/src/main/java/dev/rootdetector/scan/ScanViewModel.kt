package dev.rootdetector.scan

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import dev.rootdetector.detectors.DetectorRegistry
import dev.rootdetector.model.CheckId
import dev.rootdetector.model.CheckResult
import dev.rootdetector.model.CheckState
import dev.rootdetector.verdict.Verdict
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class ChecklistRow(
    val id: CheckId,
    val state: CheckState = CheckState.QUEUED,
    val result: CheckResult? = null,
)

data class ScanUiState(
    val rows: List<ChecklistRow> = DetectorRegistry.ids.map { ChecklistRow(it) },
    val scanning: Boolean = false,
    val allowRootProbe: Boolean = false,
    val verdict: Verdict? = null,
)

class ScanViewModel(application: Application) : AndroidViewModel(application) {
    private val coordinator = ScanCoordinator(application.applicationContext)
    private val _state = MutableStateFlow(ScanUiState())
    val state: StateFlow<ScanUiState> = _state.asStateFlow()
    private var scanJob: Job? = null

    init {
        rescan()
    }

    fun setRootProbe(enabled: Boolean) {
        if (_state.value.allowRootProbe == enabled) return
        _state.update { it.copy(allowRootProbe = enabled) }
        rescan()
    }

    fun rescan() {
        scanJob?.cancel()
        val allowRootProbe = _state.value.allowRootProbe
        _state.update {
            it.copy(
                scanning = true,
                verdict = null,
                rows = DetectorRegistry.ids.map { id -> ChecklistRow(id) },
            )
        }
        scanJob = viewModelScope.launch {
            coordinator.scan(allowRootProbe).collect { event ->
                when (event) {
                    ScanEvent.Started -> _state.update { s ->
                        s.copy(rows = s.rows.map { it.copy(state = CheckState.SCANNING) })
                    }

                    is ScanEvent.Result -> _state.update { s ->
                        s.copy(
                            rows = s.rows.map { row ->
                                if (row.id == event.result.id) {
                                    row.copy(state = event.result.state, result = event.result)
                                } else {
                                    row
                                }
                            },
                        )
                    }

                    is ScanEvent.Finished -> _state.update {
                        it.copy(scanning = false, verdict = event.verdict)
                    }
                }
            }
        }
    }

    companion object {
        fun factory(application: Application): ViewModelProvider.Factory = viewModelFactory {
            initializer { ScanViewModel(application) }
        }
    }
}
