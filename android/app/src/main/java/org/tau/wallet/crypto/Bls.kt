package org.tau.wallet.crypto

object Bls {
    private val nativeLoaded: Boolean

    init {
        try {
            System.loadLibrary("blst_jni")
            nativeLoaded = true
        } catch (t: Throwable) {
            throw IllegalStateException(
                "Failed to load blst_jni native library. " +
                    "Ensure libblst_jni.so is packaged with the app.",
                t
            )
        }
    }

    fun isAvailable(): Boolean = nativeLoaded

    private fun requireAvailable() {
        if (!nativeLoaded) {
            throw IllegalStateException("Native BLST bindings are not available.")
        }
    }

    fun skToPk(privateKey32: ByteArray): ByteArray {
        requireAvailable()
        return nativeSkToPk(privateKey32)
    }

    fun sign(privateKey32: ByteArray, messageHash32: ByteArray): ByteArray {
        requireAvailable()
        return nativeSign(privateKey32, messageHash32)
    }

    private external fun nativeSkToPk(privateKey32: ByteArray): ByteArray
    private external fun nativeSign(privateKey32: ByteArray, messageHash32: ByteArray): ByteArray
}
