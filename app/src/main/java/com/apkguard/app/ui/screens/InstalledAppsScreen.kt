package com.apkguard.app.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.apkguard.app.R
import com.apkguard.app.data.installed.InstalledAppProvider
import com.apkguard.app.domain.model.Verdict
import com.apkguard.app.domain.scanner.InstallerCatalog
import com.apkguard.app.ui.ScanController
import com.apkguard.app.ui.ScanViewModel
import com.apkguard.app.ui.localized
import com.apkguard.app.ui.theme.color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun InstalledAppsScreen(
    vm: ScanViewModel,
    onBack: () -> Unit,
    onScanStarted: () -> Unit,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var includeSystem by rememberSaveable { mutableStateOf(false) }
    var onlySideloaded by rememberSaveable { mutableStateOf(false) }
    var sortByRecent by rememberSaveable { mutableStateOf(false) }
    var rows by remember { mutableStateOf<List<InstalledAppProvider.InstalledAppRow>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    val auditState by vm.batchAuditState.collectAsStateWithLifecycle()

    LaunchedEffect(includeSystem) {
        loading = true
        vm.loadInstalledApps(includeSystem).collect { list ->
            rows = list
            loading = false
        }
    }

    val auditResults = when (val a = auditState) {
        is ScanController.BatchAuditState.Running -> a.results
        is ScanController.BatchAuditState.Done -> a.results
        ScanController.BatchAuditState.Idle -> emptyList()
    }
    val auditMap = remember(auditResults) { auditResults.associateBy { it.packageName } }
    val sideloadedRows = remember(rows) {
        rows.filter { !it.isSystem && InstallerCatalog.isSideloaded(it.installerPackage) }
    }

    Scaffold(contentWindowInsets = WindowInsets.safeDrawing) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            ) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.cd_back))
                }
                Text(
                    stringResource(R.string.installed_title),
                    style = MaterialTheme.typography.titleLarge,
                )
            }

            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text(stringResource(R.string.installed_search_hint)) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp),
            )

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            ) {
                FilterChip(
                    selected = onlySideloaded,
                    onClick = { onlySideloaded = !onlySideloaded },
                    label = { Text(stringResource(R.string.installed_filter_sideloaded)) },
                )
                FilterChip(
                    selected = sortByRecent,
                    onClick = { sortByRecent = !sortByRecent },
                    label = {
                        Text(
                            stringResource(
                                if (sortByRecent) R.string.installed_sort_recent
                                else R.string.installed_sort_name,
                            ),
                        )
                    },
                )
                FilterChip(
                    selected = includeSystem,
                    onClick = { includeSystem = !includeSystem },
                    label = { Text(stringResource(R.string.installed_include_system)) },
                )
            }

            QuickAuditBar(
                auditState = auditState,
                sideloadCount = sideloadedRows.size,
                onStartAudit = {
                    onlySideloaded = true
                    vm.startSideloadQuickAudit(sideloadedRows)
                },
                onCancelAudit = { vm.cancelQuickAudit() },
                onClearAudit = { vm.clearQuickAudit() },
            )

            val filtered = rows
                .asSequence()
                .filter { !onlySideloaded || InstallerCatalog.isSideloaded(it.installerPackage) }
                .filter {
                    it.label.contains(query, ignoreCase = true) ||
                        it.packageName.contains(query, ignoreCase = true)
                }
                .let { seq ->
                    if (sortByRecent) {
                        seq.sortedByDescending { it.firstInstallTimeMs }
                    } else if (auditMap.isNotEmpty()) {
                        seq.sortedWith(
                            compareByDescending<InstalledAppProvider.InstalledAppRow> {
                                auditMap[it.packageName]?.score ?: -1
                            }.thenBy { it.label.lowercase() },
                        )
                    } else {
                        seq.sortedBy { it.label.lowercase() }
                    }
                }
                .toList()

            when {
                loading -> Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    contentAlignment = Alignment.Center,
                ) { CircularProgressIndicator() }

                filtered.isEmpty() -> Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    contentAlignment = Alignment.Center,
                ) { Text(stringResource(R.string.installed_empty)) }

                else -> LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start = 16.dp, end = 16.dp, bottom = 24.dp,
                    ),
                ) {
                    items(filtered, key = { it.packageName }) { row ->
                        InstalledAppRow(
                            row = row,
                            auditItem = auditMap[row.packageName],
                            onClick = {
                                vm.scanInstalledApp(row.packageName)
                                onScanStarted()
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun QuickAuditBar(
    auditState: ScanController.BatchAuditState,
    sideloadCount: Int,
    onStartAudit: () -> Unit,
    onCancelAudit: () -> Unit,
    onClearAudit: () -> Unit,
) {
    when (auditState) {
        ScanController.BatchAuditState.Idle -> {
            if (sideloadCount > 0) {
                OutlinedButton(
                    onClick = onStartAudit,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                ) {
                    Text(stringResource(R.string.installed_quick_audit, sideloadCount))
                }
            }
        }

        is ScanController.BatchAuditState.Running -> {
            OutlinedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp),
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            stringResource(R.string.installed_audit_running, auditState.completed, auditState.total),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = onCancelAudit) {
                            Text(stringResource(R.string.installed_audit_cancel))
                        }
                    }
                    val progress = if (auditState.total > 0) {
                        auditState.completed.toFloat() / auditState.total.toFloat()
                    } else 0f
                    LinearProgressIndicator(
                        progress = { progress },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }

        is ScanController.BatchAuditState.Done -> {
            val dangerous = auditState.results.count { it.verdict == Verdict.DANGEROUS }
            val suspicious = auditState.results.count { it.verdict == Verdict.SUSPICIOUS }
            val safe = auditState.results.count { it.verdict == Verdict.SAFE }
            OutlinedCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text(
                        stringResource(R.string.installed_audit_summary, dangerous, suspicious, safe),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = onClearAudit) {
                        Text(stringResource(R.string.installed_audit_clear))
                    }
                }
            }
        }
    }
}

@Composable
private fun InstalledAppRow(
    row: InstalledAppProvider.InstalledAppRow,
    auditItem: ScanController.QuickAuditItem?,
    onClick: () -> Unit,
) {
    val storeInfo = InstallerCatalog.lookup(row.installerPackage)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp, horizontal = 4.dp),
    ) {
        AppIcon(packageName = row.packageName)
        Spacer(Modifier.size(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(row.label, style = MaterialTheme.typography.bodyLarge)
            Text(
                row.packageName,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                storeInfo.name.localized(),
                style = MaterialTheme.typography.labelSmall,
                color = if (storeInfo.isSideloaded) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
            )
        }
        if (auditItem != null) {
            Surface(
                color = auditItem.verdict.color,
                shape = MaterialTheme.shapes.small,
            ) {
                Text(
                    text = "${auditItem.score}",
                    color = Color.White,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                )
            }
        }
    }
}

@Composable
private fun AppIcon(packageName: String) {
    val context = LocalContext.current
    val bitmap by produceState<ImageBitmap?>(initialValue = null, key1 = packageName) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                context.packageManager.getApplicationIcon(packageName)
                    .toBitmap(144, 144)
                    .asImageBitmap()
            }.getOrNull()
        }
    }
    // Delegated properties cannot be smart-cast, so bind to a local first.
    val currentBitmap = bitmap
    if (currentBitmap != null) {
        Image(
            bitmap = currentBitmap,
            contentDescription = null,
            modifier = Modifier.size(44.dp),
        )
    } else {
        Box(modifier = Modifier.size(44.dp))
    }
}
