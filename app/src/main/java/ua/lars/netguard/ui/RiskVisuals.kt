package ua.lars.netguard.ui

import androidx.compose.foundation.background
import androidx.compose.ui.Modifier
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeviceHub
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Print
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.Tv
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import ua.lars.netguard.data.DeviceType
import ua.lars.netguard.data.RiskLevel

/** Короткий аліас для фону з кольором (використовується в картках). */
fun Modifier.bg(color: Color): Modifier = this.background(color)

fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.NONE -> Color(0xFF64748B)
    RiskLevel.LOW -> Color(0xFF22C55E)
    RiskLevel.MEDIUM -> Color(0xFFEAB308)
    RiskLevel.HIGH -> Color(0xFFF97316)
    RiskLevel.CRITICAL -> Color(0xFFEF4444)
}

fun riskLabel(level: RiskLevel): String = when (level) {
    RiskLevel.NONE -> "Чисто"
    RiskLevel.LOW -> "Низький"
    RiskLevel.MEDIUM -> "Середній"
    RiskLevel.HIGH -> "Високий"
    RiskLevel.CRITICAL -> "Критичний"
}

fun deviceIcon(type: DeviceType): ImageVector = when (type) {
    DeviceType.ROUTER -> Icons.Filled.Router
    DeviceType.SWITCH -> Icons.Filled.Hub
    DeviceType.CAMERA -> Icons.Filled.Videocam
    DeviceType.PRINTER -> Icons.Filled.Print
    DeviceType.TV -> Icons.Filled.Tv
    DeviceType.NAS -> Icons.Filled.Storage
    DeviceType.SERVER -> Icons.Filled.Dns
    DeviceType.IOT -> Icons.Filled.DeviceHub
    DeviceType.PHONE -> Icons.Filled.Smartphone
    DeviceType.UNKNOWN -> Icons.Filled.Memory
}

fun severityColor(severity: String): Color = when (severity.uppercase()) {
    "CRITICAL" -> Color(0xFFEF4444)
    "HIGH" -> Color(0xFFF97316)
    "MEDIUM" -> Color(0xFFEAB308)
    "LOW" -> Color(0xFF22C55E)
    else -> Color(0xFF64748B)
}
