package io.github.deanalvero.apkatlas.demoapp

interface Platform {
    val name: String
}

expect fun getPlatform(): Platform
