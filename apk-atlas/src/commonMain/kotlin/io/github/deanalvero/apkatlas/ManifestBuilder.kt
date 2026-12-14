package io.github.deanalvero.apkatlas

private val componentTags = setOf("activity", "activity-alias", "service", "receiver", "provider")

internal class ManifestBuilder {
    private var manifest = emptyMap<String, String>()
    private var sdk = emptyMap<String, String>()
    private var app = emptyMap<String, String>()
    private val requested = linkedSetOf<String>()
    private val declared = linkedSetOf<String>()
    private val features = linkedSetOf<String>()
    private val components = mutableListOf<ComponentInfo>()
    private var current: ComponentInfo? = null
    private var main = false
    private var launcher = false

    fun open(tag: String, parent: String?, attributes: Map<String, String>) {
        val name = attributes["name"]
        when (parent) {
            null -> manifest = attributes
            "manifest" -> when (tag) {
                "uses-sdk" -> sdk = attributes
                "application" -> app = attributes
                "uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m" ->
                    if (name != null) requested += name
                "permission" -> if (name != null) declared += name
                "uses-feature" -> (name ?: attributes["glEsVersion"]?.let { "OpenGL ES $it" })
                    ?.let(features::add)
            }
            "application" -> if (tag in componentTags && name != null) {
                current = ComponentInfo(tag, name, attributes["exported"]?.toBooleanStrictOrNull(), false)
            }
            "intent-filter" -> when (tag) {
                "action" -> if (name == "android.intent.action.MAIN") main = true
                "category" -> if (name == "android.intent.category.LAUNCHER") launcher = true
            }
        }
    }

    fun close(tag: String) {
        if (tag == "intent-filter") {
            if (main && launcher && current?.kind in setOf("activity", "activity-alias")) {
                current = current?.copy(launcher = true)
            }
            main = false
            launcher = false
        }
        if (tag == current?.kind) {
            current?.let(components::add)
            current = null
        }
    }

    fun build(xml: String): ManifestInfo {
        fun version(key: String) = manifest[key]?.let {
            if (it.startsWith("0x")) it.drop(2).toLongOrNull(16) else it.toLongOrNull()
        }
        val code = version("versionCode")?.let {
            (it and 0xffff_ffffL) or ((version("versionCodeMajor") ?: 0L) shl 32)
        }
        return ManifestInfo(
            packageName = manifest["package"] ?: throw InvalidApkException("Missing manifest package name."),
            versionCode = code,
            versionName = manifest["versionName"],
            minSdk = sdk["minSdkVersion"],
            targetSdk = sdk["targetSdkVersion"],
            compileSdk = manifest["compileSdkVersion"],
            label = app["label"],
            debuggable = app["debuggable"]?.toBooleanStrictOrNull(),
            allowBackup = app["allowBackup"]?.toBooleanStrictOrNull(),
            usesCleartextTraffic = app["usesCleartextTraffic"]?.toBooleanStrictOrNull(),
            requestedPermissions = requested.toList(),
            declaredPermissions = declared.toList(),
            features = features.toList(),
            components = components.toList(),
            xml = xml,
        )
    }
}
