package io.thalheim.tincr.mobile

import android.net.LocalSocket
import android.net.LocalSocketAddress
import java.io.BufferedReader
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStreamReader

// Control-socket client: greeting `0 ^COOKIE 0` (two reply lines), then
// `18 <req> [args]` acked with `18 <req> <result>`. One session serves many
// requests, so a status poll costs tincd one read and one write instead
// of an accept, a greeting and a close.
class TincCtl(private val dir: File) : Closeable {
    companion object {
        const val REQ_STOP = 0
        const val REQ_RELOAD = 1
        const val REQ_DUMP_CONNECTIONS = 6
        const val REQ_RETRY = 10
        const val REQ_DNS_FORWARD = 17
        // Acked 0 if tincd's doorbell stayed up since the previous call.
        const val REQ_KEEPALIVE = 18
        private const val STATUS_ACTIVE = 1 shl 1
        private const val STATUS_CONTROL = 1 shl 9
        private const val STATUS_DORMANT = 1 shl 20
    }

    private var sock: LocalSocket? = null
    private var reader: BufferedReader? = null

    private fun cookie(): String? =
        File(dir, "tincd.pid").takeIf { it.isFile }
            ?.readText()?.split(Regex("\\s+"))?.getOrNull(1)

    fun request(req: Int, vararg args: String): Boolean =
        converse(req, args)?.lastOrNull()?.startsWith("18 $req 0") ?: false

    // Peer name -> active, null when the daemon does not answer. Rows are
    // `18 6 NAME HOST port PORT OPTIONS FD STATUS`; control conns and the
    // doorbell a sleeping tincd keeps are skipped.
    fun connections(): Map<String, Boolean>? = converse(REQ_DUMP_CONNECTIONS)
        ?.map { it.split(' ') }
        ?.filter { it.size >= 9 }
        ?.mapNotNull { row ->
            val status = row[8].toIntOrNull(16) ?: return@mapNotNull null
            if (status and (STATUS_CONTROL or STATUS_DORMANT) != 0) {
                null
            } else {
                row[2] to (status and STATUS_ACTIVE != 0)
            }
        }
        ?.toMap()

    @Synchronized
    override fun close() {
        try {
            sock?.close()
        } catch (_: IOException) {
        }
        sock = null
        reader = null
    }

    @Synchronized
    private fun open(): BufferedReader? {
        reader?.let { return it }
        val cookie = cookie() ?: return null
        val s = LocalSocket()
        s.connect(LocalSocketAddress(File(dir, "tincd.socket").absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
        s.soTimeout = 5_000
        val r = BufferedReader(InputStreamReader(s.inputStream))
        s.outputStream.write("0 ^$cookie 0\n".toByteArray())
        if (r.readLine() == null || r.readLine() == null) {
            s.close()
            return null
        }
        sock = s
        reader = r
        return r
    }

    // Lines up to and including the `18 <req> ...` terminator. A broken
    // session (daemon restarted) is dropped; the next call reconnects.
    @Synchronized
    private fun converse(req: Int, args: Array<out String> = emptyArray()): List<String>? = try {
        val r = open()
        if (r == null) {
            null
        } else {
            sock!!.outputStream.write((listOf("18", "$req") + args).joinToString(" ", postfix = "\n").toByteArray())
            val out = mutableListOf<String>()
            while (true) {
                val line = r.readLine() ?: throw IOException("eof")
                out.add(line)
                if (line.split(' ').size <= 3) break
            }
            out
        }
    } catch (_: IOException) {
        close()
        null
    }
}
