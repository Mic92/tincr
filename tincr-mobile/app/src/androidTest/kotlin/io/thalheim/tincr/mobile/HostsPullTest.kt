package io.thalheim.tincr.mobile

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.zip.GZIPOutputStream
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager
import javax.security.auth.x500.X500Principal
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

// HostsPull against made-up host files and a local HTTPS server.
@RunWith(AndroidJUnit4::class)
class HostsPullTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext
    private val dir = File(ctx.cacheDir, "hostspull")
    private val hosts = File(dir, "hosts")

    @Before
    fun setUp() {
        dir.deleteRecursively()
        hosts.mkdirs()
        File(dir, "tinc.conf").writeText("Name = alpha\n")
        File(dir, "vpn.conf").writeText("address 10.99.0.1/16\n")
        // Only its presence matters.
        File(dir, "ed25519_key.priv").writeText("dummy\n")
        File(hosts, "alpha").writeText("own\n")
        File(hosts, "bravo").writeText("bravo v1\n")
        File(hosts, "charlie").writeText("charlie\n")
        File(hosts, "delta").writeText("delta\n")
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    // GNU tar layout as `tar czf - .` writes it: a `./` entry, then `./<name>`.
    private fun tgz(vararg files: Pair<String, String>, dirs: List<String> = listOf("./")): ByteArray {
        val tar = ByteArrayOutputStream()
        fun header(name: String, size: Int, type: Char) {
            val h = ByteArray(512)
            name.toByteArray().copyInto(h, 0)
            "%011o".format(size).toByteArray().copyInto(h, 124)
            h[156] = type.code.toByte()
            "ustar  ".toByteArray().copyInto(h, 257)
            tar.write(h)
        }
        dirs.forEach { header(it, 0, '5') }
        for ((name, text) in files) {
            val data = text.toByteArray()
            header(name, data.size, '0')
            tar.write(data)
            tar.write(ByteArray((512 - data.size % 512) % 512))
        }
        tar.write(ByteArray(1024))
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(tar.toByteArray()) }
        return out.toByteArray()
    }

    private fun install(bytes: ByteArray) = HostsPull.install(dir, ByteArrayInputStream(bytes))

    private fun snapshot() = hosts.listFiles().orEmpty().associate { it.name to it.readText() }

    private fun assertRejected(bytes: ByteArray, why: String) {
        val before = snapshot()
        try {
            install(bytes)
            fail("accepted: $why")
        } catch (e: IOException) {
            assertTrue("$why: ${e.message}", e.message.orEmpty().contains(why))
        }
        assertEquals(before, snapshot())
    }

    @Test
    fun installKeepsOwnHostAndDropsMissingOnes() {
        val old = System.currentTimeMillis() - 86_400_000L
        File(hosts, "delta").setLastModified(old)
        val count = install(
            tgz("./alpha" to "from bundle\n", "./bravo" to "bravo v2\n", "./delta" to "delta\n", "./echo" to "echo\n")
        )
        assertEquals(4, count)
        assertEquals(
            mapOf("alpha" to "own\n", "bravo" to "bravo v2\n", "delta" to "delta\n", "echo" to "echo\n"),
            snapshot(),
        )
        // An unchanged file keeps its mtime, so tincd's reload keeps the connection.
        assertEquals(old / 1000, File(hosts, "delta").lastModified() / 1000)
        assertEquals("Name = alpha\n", File(dir, "tinc.conf").readText())
        assertEquals("address 10.99.0.1/16\n", File(dir, "vpn.conf").readText())
        assertEquals("dummy\n", File(dir, "ed25519_key.priv").readText())
        assertFalse(File(dir, "hosts.new").exists())
        assertFalse(File(dir, "hosts.old").exists())
        // The same bundle again changes nothing.
        assertNull(install(tgz("./alpha" to "x", "./bravo" to "bravo v2\n", "./delta" to "delta\n", "./echo" to "echo\n")))
    }

    @Test
    fun rejectsEmptyBundle() = assertRejected(tgz(), "empty")

    @Test
    fun rejectsBundleWithoutOwnNode() = assertRejected(tgz("./bravo" to "b\n"), "lacks this node")

    @Test
    fun rejectsUnsafeNames() {
        for (bad in listOf("../alpha", "./../evil", "./sub/bravo", "./.hidden", "/etc/passwd", "./a-b")) {
            assertRejected(tgz("./alpha" to "a\n", bad to "x\n"), "unsafe name")
        }
        assertRejected(tgz("./alpha" to "a\n", dirs = listOf("./", "./sub/")), "subdirectory")
    }

    @Test
    fun rejectsNonHttps() {
        for (url in listOf("http://127.0.0.1:1/hosts.tar.gz", "ftp://127.0.0.1/hosts.tar.gz", "file:///sdcard/x")) {
            try {
                HostsPull.pull(dir, url)
                fail("accepted $url")
            } catch (e: IOException) {
                assertTrue(e.message, e.message.orEmpty().contains("https://"))
            }
        }
    }

    // As a release download: the URL answers 302 to the file, which honours
    // If-None-Match / If-Modified-Since. Both headers must survive the redirect.
    @Test
    fun conditionalRequestThroughRedirect() {
        val alias = "hostspull-test"
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                    .setCertificateSubject(X500Principal("CN=127.0.0.1"))
                    .build()
            )
            generateKeyPair()
        }
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val cert = keys.getCertificate(alias) as X509Certificate
        val key = keys.getKey(alias, null) as PrivateKey
        val serverKeys = object : X509ExtendedKeyManager() {
            override fun chooseServerAlias(t: String?, i: Array<out Principal>?, s: Socket?) = alias
            override fun getCertificateChain(a: String?) = arrayOf(cert)
            override fun getPrivateKey(a: String?) = key
            override fun getServerAliases(t: String?, i: Array<out Principal>?) = arrayOf(alias)
            override fun getClientAliases(t: String?, i: Array<out Principal>?) = null
            override fun chooseClientAlias(t: Array<out String>?, i: Array<out Principal>?, s: Socket?) = null
        }
        val server = SSLContext.getInstance("TLS").apply { init(arrayOf<KeyManager>(serverKeys), null, null) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null)
                setCertificateEntry("test", cert)
            })
        }
        val client = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }

        val etag = "\"v1\""
        val modified = "Wed, 01 Jan 2025 00:00:00 GMT"
        val body = tgz("./alpha" to "a\n", "./bravo" to "bravo v2\n")
        // Request headers (lowercase names) the file URL received, in order.
        val seen = Collections.synchronizedList(mutableListOf<Map<String, String>>())
        val listener = server.serverSocketFactory.createServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"))
            as SSLServerSocket
        val port = listener.localPort
        val acceptor = thread {
            while (true) {
                val s = try {
                    listener.accept()
                } catch (_: IOException) {
                    break
                }
                s.use {
                    val reader = it.inputStream.bufferedReader(Charsets.ISO_8859_1)
                    val path = reader.readLine().orEmpty().split(' ').getOrElse(1) { "" }.substringBefore('?')
                    val headers = generateSequence { reader.readLine()?.takeIf { l -> l.isNotEmpty() } }
                        .associate { l -> l.substringBefore(':').lowercase() to l.substringAfter(':').trim() }
                    val out = it.outputStream
                    val head = when (path) {
                        "/bundle" -> "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:$port/file\r\nContent-Length: 0\r\n"
                        "/file" -> {
                            seen.add(headers)
                            if (headers["if-none-match"] == etag) {
                                "HTTP/1.1 304 Not Modified\r\nETag: $etag\r\n"
                            } else {
                                "HTTP/1.1 200 OK\r\nETag: $etag\r\nLast-Modified: $modified\r\n" +
                                    "Content-Length: ${body.size}\r\n"
                            }
                        }
                        else -> "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                    }
                    out.write("${head}Connection: close\r\n\r\n".toByteArray())
                    if (head.startsWith("HTTP/1.1 200")) out.write(body)
                    out.flush()
                }
            }
        }

        val oldFactory = HttpsURLConnection.getDefaultSSLSocketFactory()
        val oldVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        HttpsURLConnection.setDefaultSSLSocketFactory(client.socketFactory)
        // The keystore's self-signed certificate has no IP SAN.
        HttpsURLConnection.setDefaultHostnameVerifier { host, _ -> host == "127.0.0.1" }
        try {
            val url = "https://127.0.0.1:$port/bundle"
            assertEquals(2, HostsPull.pull(dir, url))
            assertEquals(mapOf("alpha" to "own\n", "bravo" to "bravo v2\n"), snapshot())
            assertNull(HostsPull.pull(dir, url))
            assertEquals(2, seen.size)
            assertNull(seen[0]["if-none-match"])
            assertEquals(etag, seen[1]["if-none-match"])
            assertEquals(modified, seen[1]["if-modified-since"])
            // Another URL starts over without validators.
            assertNull(HostsPull.pull(dir, "https://127.0.0.1:$port/bundle?other"))
            assertNull(seen[2]["if-none-match"])
        } finally {
            HttpsURLConnection.setDefaultSSLSocketFactory(oldFactory)
            HttpsURLConnection.setDefaultHostnameVerifier(oldVerifier)
            listener.close()
            acceptor.join()
            keys.deleteEntry(alias)
        }
    }
}
