package dev.rootdetector.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.rootdetector.catalog.RootCatalog
import dev.rootdetector.model.Category
import dev.rootdetector.model.CheckState
import dev.rootdetector.model.Confidence
import dev.rootdetector.scan.ChecklistRow
import dev.rootdetector.scan.ScanUiState
import dev.rootdetector.verdict.Verdict
import dev.rootdetector.verdict.VerdictLevel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChecklistScreen(
    state: ScanUiState,
    onRescan: () -> Unit,
    onRootProbeChange: (Boolean) -> Unit,
) {
    val completed = state.rows.count {
        it.state != CheckState.QUEUED && it.state != CheckState.SCANNING
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Root Check", style = MaterialTheme.typography.titleLarge)
                        Text(
                            "local detectors · rules ${RootCatalog.RULES_VERSION}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onRescan, enabled = !state.scanning) {
                        Icon(Icons.Filled.Refresh, contentDescription = "Scan again")
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item("verdict") {
                VerdictCard(state.verdict, state.scanning, completed, state.rows.size)
            }
            item("disclaimer") { DisclaimerCard() }
            item("root-probe") { RootProbeCard(state.allowRootProbe, onRootProbeChange) }

            Category.entries.forEach { category ->
                val rows = state.rows.filter { it.id.category == category }
                if (rows.isNotEmpty()) {
                    item("header-${category.name}") { SectionHeader(category, rows) }
                    items(rows, key = { it.id.key }) { row -> CheckRowCard(row) }
                }
            }

            item("footer") { FooterCard() }
        }
    }
}

@Composable
private fun VerdictCard(verdict: Verdict?, scanning: Boolean, completed: Int, total: Int) {
    val accent = when {
        scanning -> MaterialTheme.colorScheme.onSurfaceVariant
        verdict == null -> MaterialTheme.colorScheme.onSurfaceVariant
        else -> verdictColor(verdict.level)
    }

    Surface(
        shape = RoundedCornerShape(18.dp),
        color = accent.copy(alpha = 0.10f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = when {
                    scanning -> "Scanning device…"
                    verdict != null -> verdict.headline
                    else -> "Ready"
                },
                style = MaterialTheme.typography.headlineSmall,
                color = accent,
            )
            Text(
                text = when {
                    scanning -> "Checks run locally; each row updates as it completes."
                    verdict != null -> verdict.detail
                    else -> "Start a scan to inspect the checklist."
                },
                style = MaterialTheme.typography.bodyMedium,
            )
            if (scanning) {
                LinearProgressIndicator(
                    progress = { if (total == 0) 0f else completed.toFloat() / total },
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 4.dp),
                )
                Text(
                    "$completed of $total checks complete",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else if (verdict != null) {
                Text(
                    "${verdict.detected} detected · ${verdict.inconclusive} inconclusive · " +
                        "${verdict.unavailable} unavailable · ${verdict.errors} failed",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun DisclaimerCard() {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            "\"No indicators found\" means every check that ran saw nothing. A rooted kernel can hide " +
                "evidence, so this app never certifies a device as safe or unrooted.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(12.dp),
        )
    }
}

@Composable
private fun RootProbeCard(allowRootProbe: Boolean, onRootProbeChange: (Boolean) -> Unit) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Request root test", style = MaterialTheme.typography.titleSmall)
                Text(
                    "Runs su -c id once. Your root manager may ask for permission. Off by default.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(12.dp))
            Switch(checked = allowRootProbe, onCheckedChange = onRootProbeChange)
        }
    }
}

@Composable
private fun SectionHeader(category: Category, rows: List<ChecklistRow>) {
    val done = rows.count { it.state != CheckState.QUEUED && it.state != CheckState.SCANNING }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            category.label.uppercase(),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Text(
            "$done/${rows.size}",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun CheckRowCard(row: ChecklistRow) {
    var expanded by rememberSaveable(row.id.key) { mutableStateOf(false) }
    val result = row.result

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.30f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { expanded = !expanded }
                .padding(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                StatusGlyph(row.state)
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(row.id.title, style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = result?.summary ?: row.id.whatWeCheck,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = if (expanded) 12 else 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Surface(
                    shape = RoundedCornerShape(50),
                    color = statusColor(row.state).copy(alpha = 0.14f),
                ) {
                    Text(
                        row.state.label,
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor(row.state),
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                    )
                }
            }

            if (result != null) {
                Row(
                    modifier = Modifier.padding(top = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.7f),
                    ) {
                        Text(
                            result.confidence.label,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        )
                    }
                    Text(
                        "${result.durationMs} ms",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.weight(1f))
                    Text(
                        if (expanded) "Hide details" else "Details",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }

            if (expanded) {
                Spacer(Modifier.size(8.dp))
                DetailBlock(row)
            }
        }
    }
}

@Composable
private fun DetailBlock(row: ChecklistRow) {
    Text(
        "What it checks",
        style = MaterialTheme.typography.labelMedium,
        modifier = Modifier.padding(top = 4.dp),
    )
    Text(
        row.id.whatWeCheck,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    val result = row.result
    if (result != null && result.evidence.isNotEmpty()) {
        Text(
            "Evidence",
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(top = 8.dp),
        )
        result.evidence.forEach { entry ->
            Text(
                "${entry.source}: ${entry.observed}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }

    if (result != null && result.limitations.isNotEmpty()) {
        Text(
            "Limitations",
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(top = 8.dp),
        )
        result.limitations.forEach { limitation ->
            Text(
                "• $limitation",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}

@Composable
private fun FooterCard() {
    Text(
        "Local checks only. Play Integrity and hardware key attestation stay Unavailable until a " +
            "verification backend is configured.",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(top = 8.dp),
    )
}

@Composable
private fun StatusGlyph(state: CheckState) {
    val color = statusColor(state)
    when (state) {
        CheckState.SCANNING -> CircularProgressIndicator(
            modifier = Modifier.size(18.dp),
            strokeWidth = 2.dp,
            color = color,
        )

        CheckState.QUEUED -> Surface(
            shape = CircleShape,
            color = color.copy(alpha = 0.25f),
            modifier = Modifier.size(16.dp),
            content = {},
        )

        else -> {
            val icon = when (state) {
                CheckState.DETECTED -> Icons.Filled.Warning
                CheckState.NO_FINDING -> Icons.Filled.Check
                CheckState.ERROR -> Icons.Filled.Close
                else -> Icons.Filled.Info
            }
            Icon(icon, contentDescription = state.label, tint = color, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun statusColor(state: CheckState): Color = when (state) {
    CheckState.DETECTED, CheckState.ERROR -> MaterialTheme.colorScheme.error
    CheckState.NO_FINDING -> Color(0xFF1B7F4B)
    CheckState.INCONCLUSIVE -> if (isSystemInDarkTheme()) Color(0xFFFFB74D) else Color(0xFF9A5B00)
    CheckState.UNAVAILABLE, CheckState.QUEUED -> MaterialTheme.colorScheme.onSurfaceVariant
    CheckState.SCANNING -> MaterialTheme.colorScheme.tertiary
}

@Composable
private fun verdictColor(level: VerdictLevel): Color = when (level) {
    VerdictLevel.ROOT_CONFIRMED,
    VerdictLevel.ROOT_IMPLEMENTATION,
    VerdictLevel.INTEGRITY_COMPROMISED,
    -> MaterialTheme.colorScheme.error

    VerdictLevel.SUSPICIOUS_CONFIG ->
        if (isSystemInDarkTheme()) Color(0xFFFFB74D) else Color(0xFF9A5B00)

    VerdictLevel.NO_INDICATORS -> Color(0xFF1B7F4B)

    VerdictLevel.INCOMPLETE -> MaterialTheme.colorScheme.onSurfaceVariant
}
