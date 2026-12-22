package io.github.awgproxy

object ConfigValidator {
    private val sectionPattern = Regex("""(?m)^\s*\[([^\]]+)]\s*$""")

    fun validate(text: String): String? {
        val sections = sectionPattern.findAll(text)
            .map { it.groupValues[1].trim().lowercase() }
            .toList()
        if (sections.count { it == "interface" } != 1) {
            return "Профиль должен содержать одну секцию [Interface]"
        }
        if (sections.none { it == "peer" }) {
            return "Добавьте хотя бы одну секцию [Peer]"
        }
        val activeLines = text.lineSequence().map {
            it.substringBefore('#').substringBefore(';').trim()
        }.filter { it.isNotEmpty() }.toList()
        if (activeLines.none { it.startsWith("PrivateKey", ignoreCase = true) }) {
            return "В [Interface] отсутствует PrivateKey"
        }
        if (activeLines.none { it.startsWith("Address", ignoreCase = true) }) {
            return "В [Interface] отсутствует Address"
        }
        if (activeLines.none { it.startsWith("PublicKey", ignoreCase = true) }) {
            return "В [Peer] отсутствует PublicKey"
        }
        if (activeLines.none { it.startsWith("Endpoint", ignoreCase = true) }) {
            return "В [Peer] отсутствует Endpoint"
        }
        if (activeLines.none { it.startsWith("AllowedIPs", ignoreCase = true) }) {
            return "В [Peer] отсутствует AllowedIPs"
        }
        val jc = activeLines.firstOrNull { it.startsWith("Jc", ignoreCase = true) }
            ?.substringAfter('=')?.trim()?.toIntOrNull()
        val jmin = activeLines.firstOrNull { it.startsWith("Jmin", ignoreCase = true) }
            ?.substringAfter('=')?.trim()?.toIntOrNull()
        val jmax = activeLines.firstOrNull { it.startsWith("Jmax", ignoreCase = true) }
            ?.substringAfter('=')?.trim()?.toIntOrNull()
        if ((jc != null && jc !in 0..65535) ||
            (jmin != null && jmin !in 0..65535) ||
            (jmax != null && jmax !in 0..65535) ||
            (jmin != null && jmax != null && jmin > jmax)
        ) {
            return "Проверьте значения Jc/Jmin/Jmax"
        }
        return null
    }
}
