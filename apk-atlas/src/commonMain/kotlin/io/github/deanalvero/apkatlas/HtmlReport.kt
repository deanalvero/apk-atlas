package io.github.deanalvero.apkatlas

fun ApkReport.toHtml(): String = buildString {
    append(
        """
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
        <title>APK Atlas · ${fileName.escapedXml()}</title>
        <style>
        *{box-sizing:border-box}body{background:#f6f7fc;color:#20213b;margin:0 auto;padding:4vw;
        max-width:1140px;font:15px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
        h1{line-height:1.2}h2{margin:1.6em 0 .5em}strong,summary{color:#5836c8;font-weight:700}
        div,details{border-radius:14px;border:1px solid #e0e2ef;background:white;overflow:auto;margin:12px 0}
        details{padding:16px}summary{cursor:pointer}pre{font-size:13px;white-space:pre-wrap}
        table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px 14px;
        border-bottom:1px solid #eeeff5;min-width:95px;font-variant-numeric:tabular-nums}
        th{background:#ece9ff;color:#402389}td:first-child{min-width:148px}
        progress{width:100%;accent-color:#6743dd}p{color:#515570}
        @media print{body{padding:0}div{overflow:visible}tr{break-inside:avoid}table{font-size:10px}td,th{min-width:0}}
        </style></head><body><strong>APK ATLAS &nbsp; / &nbsp; ANALYSIS REPORT</strong>
        <h1>${fileName.escapedXml()}</h1>
        """.trimIndent(),
    )

    fun row(vararg cells: Any?) {
        append("<tr>")
        cells.forEach { append("<td>").append(it?.toString()?.escapedXml() ?: "—").append("</td>") }
        append("</tr>")
    }

    fun table(vararg headers: String, body: () -> Unit) {
        append("<div><table><thead><tr>")
        headers.forEach { append("<th>").append(it.escapedXml()).append("</th>") }
        append("</tr></thead><tbody>")
        body()
        append("</tbody></table></div>")
    }

    table("APK bytes", "Download estimate", "Packed bytes", "Original bytes", "Files") {
        row(apkSizeBytes, downloadSizeEstimateBytes, compressedBytes, uncompressedBytes, fileCount)
    }
    append("<p>All sizes are in bytes. Download size uses gzip on the whole APK. Web estimates use the browser default and other platforms use level 9. Store delivery can vary.</p>")
    if (warnings.isNotEmpty()) {
        append("<h2>Incomplete analysis</h2>")
        table("Section", "Reason") { warnings.forEach { row(it.path, it.message) } }
    }
    security?.let { review ->
        val coverage = review.coverage
        append("<h2>Security review</h2>")
        append("<p>Static references for manual review. These do not establish execution or a security issue. ")
        append("Native declarations only. Native implementations were not analyzed.</p>")
        table("Registry", "Rules", "DEX files", "Methods", "XML files", "Resource values", "Coverage") {
            row(review.registryVersion, review.enabledRules,
                "${coverage.dexFilesAnalyzed} / ${coverage.dexFilesFound}", coverage.methodsAnalyzed,
                "${coverage.xmlFilesAnalyzed} / ${coverage.xmlFilesFound}", coverage.resourceValuesAnalyzed,
                if (coverage.complete) "Configured review complete" else "Partial · ${coverage.skippedFiles} files incomplete")
        }
        if (review.truncated) append("<p>Results truncated.</p>")
        if (review.warnings.isNotEmpty()) {
            table("Section", "Review warning") { review.warnings.forEach { row(it.path, it.message) } }
        }
        if (review.findings.isEmpty()) append("<p>No matching references found in the analyzed files.</p>")
        else table("API or setting", "Evidence", "File", "Class or method", "Original name", "Occurrences",
            "DEX offsets", "Details", "Rule", "References") {
            for (finding in review.findings) {
                val raw = listOfNotNull(finding.owner, finding.caller?.signature).joinToString(".")
                val original = listOfNotNull(finding.originalOwner, finding.originalSignature).joinToString(".")
                val detail = listOfNotNull(finding.detail, finding.target?.signature, finding.description)
                row(finding.api, finding.evidence, finding.path, raw, original, finding.occurrences,
                    finding.offsets.joinToString { it.address() }, detail.joinToString(" · "), finding.ruleId,
                    finding.references.joinToString())
            }
        }
    }
    comparison?.let { diff ->
        append("<h2>Comparison with ").append(diff.candidate.escapedXml()).append("</h2>")
        append("<p>Changes are relative to ").append(diff.baseline.escapedXml()).append(". File sizes are packed bytes.</p>")
        table("Metric", "Before", "After", "Change") {
            diff.metrics.forEach { row(it.name, it.before, it.after, it.delta) }
        }
        if (diff.warnings.isNotEmpty()) {
            table("Candidate section", "Warning") { diff.warnings.forEach { row(it.path, it.message) } }
        }
        if (diff.permissionsAvailable) {
            table("Permission", "Change") {
                diff.permissionsAdded.forEach { row(it, "Added") }
                diff.permissionsRemoved.forEach { row(it, "Removed") }
            }
        } else append("<p>Permission comparison unavailable.</p>")
        table("File", "Change", "Before", "After", "Delta") {
            diff.files.forEach { row(it.path, it.change, it.beforeBytes, it.afterBytes, it.packedDelta) }
        }
    }
    append("<h2>Packed size by category</h2>")
    table("Category", "Files", "Packed", "Original", "Share") {
        for (group in sizeBreakdown) {
            append("<tr><td>${group.name.escapedXml()}</td><td>${group.fileCount}</td>")
            append("<td>${group.compressedBytes}</td><td>${group.uncompressedBytes}</td>")
            append("<td><progress value=\"${group.compressedBytes}\" max=\"${compressedBytes.coerceAtLeast(1)}\"></progress></td></tr>")
        }
    }
    manifest?.let { info ->
        append("<h2>Android manifest</h2>")
        table("Application", "Value") {
            row("Package", info.packageName)
            row("Label", info.label)
            row("Version name", info.versionName)
            row("Version code", info.versionCode)
            row("Minimum SDK", info.minSdk)
            row("Target SDK", info.targetSdk)
            row("Compile SDK", info.compileSdk)
            row("Debuggable", info.debuggable)
            row("Allow backup", info.allowBackup)
            row("Cleartext traffic", info.usesCleartextTraffic)
        }
        append("<h2>Permissions and features</h2>")
        table("Type", "Name") {
            info.requestedPermissions.forEach { row("Requested", it) }
            info.declaredPermissions.forEach { row("Declared", it) }
            info.features.forEach { row("Feature", it) }
        }
        table("Component", "Name", "Exported", "Launcher") {
            info.components.forEach { row(it.kind, it.name, it.exported, it.launcher) }
        }
        append("<details><summary>AndroidManifest.xml</summary><pre>")
        append(info.xml.escapedXml()).append("</pre></details>")
    }
    signing?.let { info ->
        append("<h2>Signing metadata</h2><p>Signature markers only. Cryptographic validity and trust were not checked.</p>")
        table("JAR signature files", "APK signing block bytes") {
            row(info.jarSignatureFiles.joinToString().ifEmpty { "None detected" }, info.blockBytes)
        }
        if (info.signers.isNotEmpty()) {
            table("Scheme", "Min SDK", "Max SDK", "Leaf certificate SHA-256") {
                info.signers.forEach { row(it.scheme, it.minimumSdk, it.maximumSdk, it.certificateSha256) }
            }
        }
    }
    mapping?.let { info ->
        append("<h2>R8 / ProGuard mapping</h2>")
        table("File", "Matched classes", "Matched members", "Skipped lines") {
            row(info.fileName, info.matchedClasses, info.matchedMembers, info.skippedLines)
        }
    }
    usages?.let { result ->
        append("<h2>DEX usages</h2>")
        append("<p>").append(result.target.owner.escapedXml()).append(".")
            .append(result.target.signature.escapedXml()).append("</p>")
        append("<p>${result.sites.size} exact instruction matches · ${result.unindexedFiles} unindexed DEX files.")
        if (result.truncated) append(" Results truncated.")
        append("</p>")
        table("DEX", "Caller", "Code offset", "Instruction") {
            result.sites.forEach { site ->
                row(site.caller.dex, "${site.caller.owner}.${site.caller.signature}", site.offset.address(), site.opcode)
            }
        }
    }
    bytecode?.let { code ->
        append("<h2>Method bytecode</h2>")
        append("<p>").append(code.target.dex.escapedXml()).append(" · ")
            .append(code.target.owner.escapedXml()).append(".").append(code.target.signature.escapedXml()).append("</p>")
        append("<p>${code.registers} registers · ${code.inputWords} incoming words · ${code.outputWords} outgoing words</p>")
        table("Offset (code units)", "Instruction", "Operands") {
            code.instructions.forEach { row(it.offset.address(), it.mnemonic, it.operands) }
        }
    }
    append("<h2>DEX statistics</h2>")
    with(dexTotals) {
        append("<p>$filesAnalyzed of $filesFound analyzed · $classes classes · $definedMethods defined methods · ")
        append("$referencedMethods references summed across files. The 65,536 reference limit applies per file.</p>")
    }
    for (dex in dexFiles) {
        append("<strong>${dex.name.escapedXml()} · DEX ${dex.version.escapedXml()} · ${dex.sizeBytes} bytes</strong>")
        table("Classes", "Defined methods", "Method references", "Strings", "Types", "Prototypes", "Fields") {
            row(dex.classes, dex.definedMethods, dex.referencedMethods, dex.strings, dex.types, dex.prototypes, dex.fields)
        }
    }
    if (dexPackages.isNotEmpty()) {
        append("<details><summary>DEX packages</summary>")
        table("Package", "Classes", "Defined methods", "Method IDs", "Field IDs", "Instruction bytes") {
            dexPackages.forEach {
                row(it.name.ifEmpty { "(default)" }, it.classes, it.definedMethods, it.referencedMethods, it.fields, it.instructionBytes)
            }
        }
        append("</details><details><summary>DEX classes and members</summary>")
        append("<p>Referenced members have no definition in that DEX. Sizes count instruction bytes only.</p>")
        for (cls in dexClasses) {
            append("<details><summary>").append(cls.displayName.escapedXml())
            if (cls.displayName != cls.name) append(" (").append(cls.name.escapedXml()).append(")")
            append(" · ").append(cls.dex.escapedXml())
            append(if (cls.accessFlags == null) " · referenced" else " · defined")
            append("</summary>")
            cls.superClass?.let { append("<p>Extends ").append(it.escapedXml()).append("</p>") }
            table("Kind", "DEX signature", "Original signature", "Status", "Instruction bytes") {
                cls.fields.forEach { row("Field", it.signature, it.originalSignature, if (it.accessFlags == null) "Referenced" else "Defined", null) }
                cls.methods.forEach { row("Method", it.signature, it.originalSignature, it.dispatch ?: "Referenced", it.instructionBytes) }
            }
            append("</details>")
        }
        append("</details>")
    }
    if (resources.isNotEmpty()) {
        append("<details><summary>Compiled resources</summary>")
        table("ID", "Package", "Type", "Name", "Configuration", "Value") {
            resources.forEach { row(it.id, it.packageName, it.type, it.name, it.configuration, it.value) }
        }
        append("</details>")
    }
    append("<h2>Native libraries</h2>")
    if (nativeLibraries.isEmpty()) append("<p>No packaged native libraries.</p>")
    for ((abi, libraries) in nativeLibraries.groupBy { it.abi }) {
        table(abi, "Packed", "Original", "ELF", "LOAD segments", "Min alignment", "16 KiB ELF", "16 KiB ZIP") {
            libraries.forEach { library ->
                val elf = library.elf
                val machine = elf?.let { "${it.machine}, ${it.bits}-bit" } ?: library.analysisError
                val zip = elf?.zipAlignedFor16KiB?.toString() ?: if (elf != null) "Compressed" else null
                row(library.name, library.compressedBytes, library.uncompressedBytes, machine,
                    elf?.loadSegments, elf?.minimumAlignment, elf?.alignedFor16KiB, zip)
            }
            row("Total", libraries.sumOf { it.compressedBytes }, libraries.sumOf { it.uncompressedBytes },
                null, null, null, null, null)
        }
    }
    append("<h2>Archive files</h2>")
    append("<p>Optional per-file estimates use independent DEFLATE streams. They do not add up to the APK download estimate.</p>")
    table("Path", "Packed", "Original", "Est. download", "ZIP method") {
        for (entry in entries) {
            if (!entry.isDirectory) row(entry.path, entry.compressedBytes, entry.uncompressedBytes, entry.downloadSizeEstimateBytes, entry.compressionMethod)
        }
    }
    append("</body></html>")
}
