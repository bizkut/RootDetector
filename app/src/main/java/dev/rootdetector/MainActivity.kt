package dev.rootdetector

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.rootdetector.scan.ScanViewModel
import dev.rootdetector.ui.ChecklistScreen
import dev.rootdetector.ui.RootCheckTheme

class MainActivity : ComponentActivity() {
    private val viewModel: ScanViewModel by viewModels { ScanViewModel.factory(application) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            RootCheckTheme {
                val state by viewModel.state.collectAsStateWithLifecycle()
                ChecklistScreen(
                    state = state,
                    onRescan = viewModel::rescan,
                    onRootProbeChange = viewModel::setRootProbe,
                )
            }
        }
    }
}
