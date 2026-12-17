package io.thalheim.tincr.mobile

import java.io.File

data class CidrAddr(val address: String, val prefix: Int)

// App-side settings from vpn.conf next to the tinc config tree
// (same format as the main tincr app).
data class NetworkConfig(
    val addresses: List<CidrAddr>,
    val routes: List<CidrAddr>,
    val dnsServers: List<String>,
    val searchDomains: List<String>,
    val mtu: Int,
    // HTTPS tarball of the network's host files (`hosts-url`).
    val hostsUrl: String?,
) {
    companion object {
        fun load(dir: File): NetworkConfig {
            val addresses = mutableListOf<CidrAddr>()
            val routes = mutableListOf<CidrAddr>()
            val dns = mutableListOf<String>()
            val domains = mutableListOf<String>()
            var mtu = 1400
            var hostsUrl: String? = null

            val f = File(dir, "vpn.conf")
            if (f.isFile) {
                f.forEachLine { line ->
                    val t = line.trim()
                    if (t.isEmpty() || t.startsWith("#")) return@forEachLine
                    val (key, value) = t.split(Regex("\\s+"), limit = 2)
                        .takeIf { it.size == 2 } ?: return@forEachLine
                    when (key.lowercase()) {
                        "address" -> cidr(value)?.let { addresses.add(it) }
                        "route" -> cidr(value)?.let { routes.add(it) }
                        "dns" -> dns.add(value)
                        "domain" -> domains.add(value)
                        "mtu" -> value.toIntOrNull()?.let { mtu = it }
                        "hosts-url" -> hostsUrl = value
                    }
                }
            }
            return NetworkConfig(addresses, routes, dns, domains, mtu, hostsUrl)
        }

        private fun cidr(s: String): CidrAddr? {
            val parts = s.split("/")
            if (parts.size != 2) return null
            val prefix = parts[1].toIntOrNull() ?: return null
            return CidrAddr(parts[0], prefix)
        }
    }
}
