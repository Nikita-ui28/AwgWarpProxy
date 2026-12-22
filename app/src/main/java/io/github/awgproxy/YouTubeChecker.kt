package io.github.awgproxy

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import javax.net.ssl.HttpsURLConnection

object YouTubeChecker {
    suspend fun check(): Result<Long> = withContext(Dispatchers.IO) {
        runCatching {
            val proxy = Proxy(
                Proxy.Type.SOCKS,
                InetSocketAddress("127.0.0.1", 1080)
            )
            val startedAt = System.nanoTime()
            val connection = (URL("https://www.youtube.com/generate_204")
                .openConnection(proxy) as HttpsURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 8_000
                readTimeout = 8_000
                instanceFollowRedirects = false
            }
            try {
                val status = connection.responseCode
                check(status == 204) { "YouTube вернул HTTP $status" }
                (System.nanoTime() - startedAt) / 1_000_000
            } finally {
                connection.disconnect()
            }
        }
    }
}
