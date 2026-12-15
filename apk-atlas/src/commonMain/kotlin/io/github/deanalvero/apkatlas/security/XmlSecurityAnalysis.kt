package io.github.deanalvero.apkatlas

import io.github.deanalvero.apkatlas.SecurityEvidence.*

private val visibleValues = setOf("true", "false", "yes", "no", "auto", "system", "user", "normal",
    "signature", "dangerous", "http", "https", ".", "/", "file", "content", "sharedpref", "database", "root")

internal suspend fun SecurityCollector.inspectXml(
    path: String,
    data: ByteArray,
    resources: Map<String, ResourceValue>,
) {
    var element = 0
    val xml = BinaryManifest(data) { tag, attributes ->
        element++
        val attributeName = attributes.firstOrNull { it.android && it.name == "name" }?.value
        val location = buildString {
            append("<$tag> · element $element")
            if (path == MANIFEST && attributeName != null && attributeName.length <= 256) append(" · $attributeName")
        }
        if (path != MANIFEST) {
            for (rule in index.xml[tag].orEmpty()) {
                val selector = rule.selector as Selector.Xml
                if (selector.kind == XML_ELEMENT && !(tag == "include" && path.startsWith("res/layout"))) {
                    add(rule, XML_ELEMENT, "<$tag>", path, detail = location)
                }
            }
        }
        for (attribute in attributes) {
            val value = attribute.value
            index.literal(value)?.let { (rule, label) -> add(rule, STRING_LITERAL, label, path, detail = location) }
            for (rule in index.xml[attribute.name].orEmpty()) {
                val spec = rule.selector as Selector.Xml
                if (spec.kind == XML_ELEMENT || attribute.android != spec.android) continue
                if (spec.elements.isNotEmpty() && tag !in spec.elements) continue
                if ((path == MANIFEST) != (spec.kind == MANIFEST_ATTRIBUTE || spec.kind == RESOURCE_REFERENCE)) continue
                val key = (if (attribute.android) "android:" else "") + attribute.name
                if (spec.kind == RESOURCE_REFERENCE) {
                    if (!value.startsWith("@0x")) continue
                    if (tag == "meta-data" && attributeName != "android.support.FILE_PROVIDER_PATHS") continue
                    val id = value.drop(1)
                    val resource = resources[id]
                    val resolved = resource?.let { "@${it.type}/${it.name}" } ?: value
                    add(rule, RESOURCE_REFERENCE, key, path, detail = "$location · $resolved")
                } else {
                    val visible = value.takeIf { it in visibleValues || it.startsWith("@0x") }
                    add(rule, spec.kind, key, path, detail = if (visible == null) location else "$location · $visible")
                }
            }
        }
    }
    if (path == MANIFEST) xml.read() else xml.readXml()
}
