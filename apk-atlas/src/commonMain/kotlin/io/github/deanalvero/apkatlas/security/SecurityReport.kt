package io.github.deanalvero.apkatlas

import kotlinx.serialization.Serializable

@Serializable
enum class SecurityEvidence {
    METHOD_INVOCATION, CONSTRUCTOR, CLASS_REFERENCE, FIELD_REFERENCE,
    INTERFACE_IMPLEMENTATION, CLASS_INHERITANCE, METHOD_OVERRIDE, ANNOTATION,
    NATIVE_DECLARATION, STRING_LITERAL, CONSTANT, MANIFEST_ATTRIBUTE, XML_ATTRIBUTE,
    XML_ELEMENT, RESOURCE_REFERENCE, NATIVE_LIBRARY, NATIVE_SYMBOL, NATIVE_DEPENDENCY, JNI_METADATA,
}

@Serializable
data class SecurityFinding(
    val ruleId: String,
    val evidence: SecurityEvidence,
    val api: String,
    val path: String,
    val description: String,
    val references: List<String>,
    val owner: String? = null,
    val caller: DexTarget? = null,
    val target: DexTarget? = null,
    val detail: String? = null,
    val originalOwner: String? = null,
    val originalSignature: String? = null,
    val offsets: List<Int> = emptyList(),
    val occurrences: Int = 1,
)

@Serializable
data class SecurityCoverage(
    val dexFilesFound: Int,
    val dexFilesAnalyzed: Int,
    val methodsAnalyzed: Int,
    val xmlFilesFound: Int,
    val xmlFilesAnalyzed: Int,
    val resourceValuesAnalyzed: Int,
    val nativeLibrariesFound: Int,
    val skippedFiles: Int,
    val complete: Boolean,
    val unsupported: List<SecurityEvidence>,
)

@Serializable
data class SecurityReport(
    val registryVersion: String,
    val registrySchemaVersion: Int,
    val enabledRules: Int,
    val findings: List<SecurityFinding>,
    val coverage: SecurityCoverage,
    val warnings: List<AnalysisWarning>,
    val truncated: Boolean,
) {
    fun withNames(classes: List<DexClass>): SecurityReport {
        val mapped = classes.groupBy { it.dex }.mapValues { (_, owners) -> owners.associateBy { it.name } }
        val signatures = mutableMapOf<DexTarget, String>()
        for (cls in classes) {
            for (member in cls.methods) {
                val name = member.originalSignature ?: continue
                signatures[DexTarget(cls.dex, cls.name, member.signature)] = name
            }
        }
        return copy(findings = findings.map { row ->
            val name = row.owner?.let { mapped[row.path]?.get(it)?.originalName }
            val signature = row.caller?.let { signatures[it] }
            if (name == row.originalOwner && signature == row.originalSignature) row
            else row.copy(originalOwner = name, originalSignature = signature)
        })
    }
}

data class SecurityProgress(val path: String, val completed: Int, val total: Int)

class SecurityOptions(
    val maxOccurrences: Int = 25_000,
    val includeBroadReferences: Boolean = false,
    val onProgress: (SecurityProgress) -> Unit = {},
) {
    init {
        require(maxOccurrences in 1..100_000)
    }
}
