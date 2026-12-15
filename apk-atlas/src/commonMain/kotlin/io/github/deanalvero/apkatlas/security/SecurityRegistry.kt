package io.github.deanalvero.apkatlas

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

internal const val MAX_REVIEW_LITERAL = 128

@Serializable
internal data class RegistryHeader(val schemaVersion: Int, val contentVersion: String)

@Serializable
internal data class SecurityRule(
    val id: String,
    val description: String,
    val references: List<String>,
    val selector: Selector,
    val enabled: Boolean = true,
    val broad: Boolean = false,
    val introducedIn: String = "1.0.0",
    val deprecated: Boolean = false,
    val minSdk: Int? = null,
    val maxSdk: Int? = null,
)

@Serializable
internal sealed interface Selector {
    @Serializable
    @SerialName("code")
    data class Code(
        val kind: SecurityEvidence,
        val owner: String,
        val members: List<String> = emptyList(),
        val signatures: List<String> = emptyList(),
        val mangled: Boolean = false,
    ) : Selector

    @Serializable
    @SerialName("flag")
    data class Flag(
        val owner: String,
        val members: List<String>,
        val argument: Int,
        val mask: Int,
        val name: String,
    ) : Selector

    @Serializable
    @SerialName("literal")
    data class Literal(val values: List<String>, val prefix: Boolean = false) : Selector

    @Serializable
    @SerialName("xml")
    data class Xml(
        val kind: SecurityEvidence,
        val names: List<String>,
        val elements: List<String> = emptyList(),
        val android: Boolean = true,
    ) : Selector

    @Serializable
    @SerialName("native")
    data class Native(val kind: SecurityEvidence, val name: String) : Selector
}

internal val pendingEvidence = listOf(
    SecurityEvidence.NATIVE_LIBRARY, SecurityEvidence.NATIVE_SYMBOL,
    SecurityEvidence.NATIVE_DEPENDENCY, SecurityEvidence.JNI_METADATA,
)

internal class SecurityRegistry(val header: RegistryHeader, val rules: List<SecurityRule>) {
    init {
        require(header.schemaVersion == 1 && header.contentVersion.isNotBlank())
        require(rules.isNotEmpty() && rules.map { it.id }.toSet().size == rules.size)
        for (rule in rules) {
            require(rule.id.isNotBlank() && rule.description.isNotBlank() && rule.references.isNotEmpty())
            require((rule.minSdk ?: 1) <= (rule.maxSdk ?: Int.MAX_VALUE))
            when (val target = rule.selector) {
                is Selector.Code -> {
                    require(target.owner.isNotBlank() && target.kind in codeKinds)
                    require(target.members.isNotEmpty() == (target.kind in memberKinds))
                    require(target.signatures.all { it.substringBefore('(') in target.members })
                    if (target.kind == SecurityEvidence.METHOD_OVERRIDE) {
                        require(target.members.all { name -> target.signatures.any { it.startsWith("$name(") } })
                    }
                }
                is Selector.Literal -> require(target.values.isNotEmpty() &&
                    target.values.all { it.isNotBlank() && it.length <= MAX_REVIEW_LITERAL })
                is Selector.Xml -> require(target.names.isNotEmpty() && target.kind in xmlKinds)
                is Selector.Flag -> require(target.mask != 0 && target.argument >= 0 && target.members.isNotEmpty())
                is Selector.Native -> require(target.kind in pendingEvidence && target.name.isNotBlank())
            }
        }
    }

    companion object {
        private val memberKinds = setOf(SecurityEvidence.METHOD_INVOCATION, SecurityEvidence.METHOD_OVERRIDE,
            SecurityEvidence.FIELD_REFERENCE, SecurityEvidence.CONSTRUCTOR)
        private val codeKinds = memberKinds + setOf(SecurityEvidence.CLASS_REFERENCE, SecurityEvidence.CLASS_INHERITANCE,
            SecurityEvidence.INTERFACE_IMPLEMENTATION, SecurityEvidence.ANNOTATION, SecurityEvidence.NATIVE_DECLARATION)
        private val xmlKinds = setOf(SecurityEvidence.XML_ELEMENT, SecurityEvidence.XML_ATTRIBUTE,
            SecurityEvidence.MANIFEST_ATTRIBUTE, SecurityEvidence.RESOURCE_REFERENCE)

        val bundled by lazy {
            val header = Json.decodeFromString<RegistryHeader>(bundledSecurityModules.getValue("registry"))
            val rules = bundledSecurityModules.filterKeys { it != "registry" }.values
                .flatMap { Json.decodeFromString<List<SecurityRule>>(it) }
            SecurityRegistry(header, rules)
        }
    }
}
