package io.github.awgproxy

object NativeBridge {
    init {
        System.loadLibrary("awgproxy")
    }

    external fun startNative(config: String): String
    external fun stopNative()
}
