package io.thalheim.tincr.mobile

import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.GZIPInputStream

// Replaces hosts/ with a gzipped tar of every host file of the network
// (flat entries `./<name>`), fetched over HTTPS with conditional requests.
object HostsPull {
    private const val MAX_BYTES = 8L shl 20

    // tinc's check_id; also rules out dotfiles, subdirectories and `..`.
    private val NAME = Regex("[A-Za-z0-9_]+")

    // Pulls and, after a change, has tincd reload: it re-reads a host file
    // on each use, but the DNS stub's names (Alias, Subnet) only on reload.
    // Returns the number of host files, null if hosts/ did not change.
    fun update(dir: File, url: String): Int? {
        val count = pull(dir, url) ?: return null
        TincCtl(dir).use { it.request(TincCtl.REQ_RELOAD) }
        return count
    }

    // Number of host files after a change, null if hosts/ did not change.
    // ETag and Last-Modified of the last applied bundle sit in hosts.validators.
    @Synchronized
    fun pull(dir: File, url: String): Int? {
        if (!url.startsWith("https://", ignoreCase = true)) throw IOException("hosts URL must start with https://")
        recover(dir)
        val state = File(dir, "hosts.validators")
        val saved = state.takeIf { it.isFile }?.readLines().orEmpty().takeIf { it.firstOrNull() == url }.orEmpty()
        // Redirects are followed only to https, so the bundle never arrives in clear text.
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            saved.getOrNull(1)?.takeIf { it.isNotEmpty() }?.let { conn.setRequestProperty("If-None-Match", it) }
            saved.getOrNull(2)?.takeIf { it.isNotEmpty() }?.let { conn.setRequestProperty("If-Modified-Since", it) }
            when (val code = conn.responseCode) {
                HttpURLConnection.HTTP_NOT_MODIFIED -> return null
                HttpURLConnection.HTTP_OK -> {}
                else -> throw IOException("HTTP $code from hosts URL")
            }
            val count = conn.inputStream.use { install(dir, it) }
            val etag = conn.getHeaderField("ETag").orEmpty()
            val modified = conn.getHeaderField("Last-Modified").orEmpty()
            state.writeText("$url\n$etag\n$modified\n")
            return count
        } finally {
            conn.disconnect()
        }
    }

    // Puts hosts/ back when a swap was cut between its two renames.
    @Synchronized
    fun recover(dir: File) {
        val prev = File(dir, "hosts.old")
        if (!File(dir, "hosts").exists() && prev.isDirectory) prev.renameTo(File(dir, "hosts"))
    }

    // Swaps hosts/ for the bundle, keeping our own host file. Returns the
    // number of host files, null if hosts/ already matches.
    internal fun install(dir: File, tgz: InputStream): Int? {
        val name = TincConf.name(dir) ?: throw IOException("no Name in tinc.conf")
        val bundle = untar(GZIPInputStream(tgz))
        if (bundle.isEmpty()) throw IOException("hosts bundle is empty")
        if (name !in bundle) throw IOException("hosts bundle lacks this node ($name)")
        val hosts = File(dir, "hosts")
        val old = hosts.listFiles().orEmpty().associateBy { it.name }
        val wanted = bundle.toMutableMap()
        val own = old[name]
        if (own != null) wanted[name] = own.readBytes() else wanted.remove(name)
        val unchanged = wanted.filter { (n, b) -> old[n]?.isFile == true && old.getValue(n).readBytes().contentEquals(b) }.keys
        if (unchanged.size == wanted.size && old.keys == wanted.keys) return null

        val tmp = File(dir, "hosts.new").apply {
            deleteRecursively()
            mkdirs()
        }
        for ((n, bytes) in wanted) {
            val f = File(tmp, n)
            FileOutputStream(f).use {
                it.write(bytes)
                it.fd.sync()
            }
            // tincd's reload drops the connection to a node whose host file got newer.
            if (n in unchanged) f.setLastModified(old.getValue(n).lastModified())
        }
        val prev = File(dir, "hosts.old")
        prev.deleteRecursively()
        if (hosts.exists() && !hosts.renameTo(prev)) throw IOException("cannot move hosts/ aside")
        if (!tmp.renameTo(hosts)) {
            prev.renameTo(hosts)
            throw IOException("cannot move the new hosts/ into place")
        }
        prev.deleteRecursively()
        return wanted.size
    }

    // Regular files of a ustar or GNU tar by name; only the root directory
    // entry is allowed besides them.
    private fun untar(input: InputStream): Map<String, ByteArray> {
        val data = DataInputStream(input)
        val files = LinkedHashMap<String, ByteArray>()
        val header = ByteArray(512)
        var total = 0L
        while (true) {
            try {
                data.readFully(header)
            } catch (_: EOFException) {
                throw IOException("hosts bundle is truncated")
            }
            if (header.all { it == 0.toByte() }) return files
            val prefix = field(header, 345, 155)
            val path = if (prefix.isEmpty()) field(header, 0, 100) else "$prefix/${field(header, 0, 100)}"
            val name = path.removePrefix("./")
            val size = field(header, 124, 12).trim().toLongOrNull(8) ?: throw IOException("bad tar header for $path")
            when (header[156].toInt().toChar()) {
                '5' -> if (name.isNotEmpty() && name != ".") throw IOException("subdirectory in hosts bundle: $path")
                '0', '\u0000' -> {
                    if (!NAME.matches(name)) throw IOException("unsafe name in hosts bundle: $path")
                    total += size
                    if (total > MAX_BYTES) throw IOException("hosts bundle is too large")
                    files[name] = ByteArray(size.toInt()).also { data.readFully(it) }
                    data.readFully(header, 0, ((512 - size % 512) % 512).toInt())
                }
                else -> throw IOException("unsupported entry in hosts bundle: $path")
            }
        }
    }

    private fun field(header: ByteArray, at: Int, len: Int): String {
        var end = at
        while (end < at + len && header[end] != 0.toByte()) end++
        return String(header, at, end - at, Charsets.ISO_8859_1)
    }
}
