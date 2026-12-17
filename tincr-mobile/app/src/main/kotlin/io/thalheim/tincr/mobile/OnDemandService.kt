package io.thalheim.tincr.mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.util.Log
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.Executors
import kotlin.concurrent.thread

// Starts tincd once when switched on; tincd itself sleeps while idle.
// Start and stop run in order on one worker thread.
class OnDemandService : VpnService() {
    companion object {
        private const val ACTION_STOP = "io.thalheim.tincr.mobile.STOP"
        private const val TAG = "tincr-mobile"
        private const val CHANNEL = "vpn"
        private val worker = Executors.newSingleThreadExecutor()
        // DNSForward updates for tincd, applied in order.
        private val dnsPusher = Executors.newSingleThreadExecutor()

        @Volatile
        var running = false
            private set

        @Volatile
        var stopping = false
            private set

        // Last reason the VPN went off by itself, for the UI.
        @Volatile
        var error: String? = null
            private set

        // Something the app adjusted on start, for the UI.
        @Volatile
        var notice: String? = null
            private set

        @Volatile
        private var instance: OnDemandService? = null

        // Always-on with "Block connections without VPN": traffic outside the
        // VPN's routes is dropped. Only a live service can ask.
        val lockdown: Boolean
            get() = instance?.isLockdownEnabled == true

        fun start(context: Context) {
            Log.i(TAG, "switching on")
            context.startForegroundService(Intent(context, OnDemandService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, OnDemandService::class.java).setAction(ACTION_STOP))
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private var daemon: Tincd? = null

    @Volatile
    private var fdServer: TunFdServer? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var keepalive: Keepalive? = null
    private val wakeLock by lazy {
        getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "tincr:wake")
            .apply { setReferenceCounted(false) }
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            turnOff(startId, null)
            return START_NOT_STICKY
        }
        if (intent?.action == Keepalive.ACTION) {
            val k = keepalive
            if (k != null) {
                thread(name = "tincr-keepalive") { k.fire() }
                return START_STICKY
            }
            // Switching off cancels the alarm, so it only fires without a
            // keepalive when Android killed the process while on (low memory)
            // and did not restart the service: start the VPN again.
            Log.i(TAG, "keepalive alarm found the VPN gone, starting it again")
        }
        Log.i(TAG, "start command")
        // Refused e.g. while the VPN grant is not visible to the FGS check yet:
        // report it instead of crashing the app with the switch stuck on Off.
        try {
            startForeground(1, notification())
        } catch (e: RuntimeException) {
            Log.w(TAG, "startForeground refused", e)
            error = "Could not start: ${e.message}"
            stopSelf(startId)
            return START_NOT_STICKY
        }
        running = true
        error = null
        worker.execute { startVpn(startId) }
        return START_STICKY
    }

    override fun onRevoke() = turnOff(null, "VPN permission revoked")

    override fun onDestroy() {
        instance = null
        worker.execute {
            if (daemon != null) {
                stopVpn()
                running = false
            }
        }
        super.onDestroy()
    }

    private fun startVpn(startId: Int) {
        if (daemon != null) return
        running = true
        try {
            // A stop queued before this start removed the notification.
            startForeground(1, notification())
            launch(startId)
        } catch (e: IOException) {
            fail(startId, "start failed: ${e.message}")
        } catch (e: RuntimeException) {
            Log.w(TAG, "start failed", e)
            fail(startId, "start failed: ${e.message}")
        }
    }

    private fun launch(startId: Int) {
        val settings = Settings(this)
        val dir = settings.dir
        if (!File(dir, "tinc.conf").isFile) return fail(startId, "No config imported")
        val peers = settings.peers.ifEmpty { TincConf.connectTo(dir) }
        if (peers.isEmpty()) return fail(startId, "No peers to dial")
        HostsPull.recover(dir)
        TincConf.enforce(dir, peers, settings.idleSeconds)

        val config = NetworkConfig.load(dir)
        val tun = establish(config) ?: return fail(startId, "VPN permission missing")
        this.tun = tun
        val server = TunFdServer(TincConf.TUN_SOCKET, tun.fileDescriptor).also { fdServer = it }
        val runner = Tincd(this, dir).also { daemon = it }
        val port = TincConf.port(dir)
        val options = if (TincConf.needsUnprivilegedPort(port)) {
            notice = "Port ${port ?: "unset (655)"} is not allowed for apps; using a random port."
            Log.i(TAG, notice!!)
            listOf("Port=0")
        } else {
            notice = null
            emptyList()
        }
        // A wake (by our own traffic or the relay's doorbell) holds the CPU
        // for the few seconds the meta connection takes to come up.
        runner.start(options, onWake = { wakeLock.acquire(10_000) }) { code ->
            worker.execute { if (daemon === runner) fail(null, "tincd exited ($code)") }
        }
        val served = server.serveOnce(30_000) { runner.alive }
        fdServer = null
        // A user stop closed the server; its queued job cleans up.
        if (stopping) return
        if (!served) return fail(startId, "tincd did not take the tun device")
        watchNetwork(dir, config.dnsServers)
        keepalive = Keepalive(this, dir).also { it.schedule() }
        // In the background: a slow or failed pull must not hold up the tunnel.
        settings.hostsUrl.takeIf { it.isNotEmpty() }?.let { url ->
            thread(name = "tincr-hosts") {
                try {
                    val count = HostsPull.update(dir, url)
                    Log.i(TAG, if (count == null) "hosts unchanged" else "hosts updated: $count host files")
                } catch (e: Exception) {
                    Log.w(TAG, "hosts update failed: ${e.message}")
                }
            }
        }
    }

    private fun establish(config: NetworkConfig): ParcelFileDescriptor? =
        Builder()
            .setSession("tincr-mobile")
            .setMtu(config.mtu)
            // tincd runs under our UID. Its own sockets must not loop into the tun.
            .addDisallowedApplication(packageName)
            // Only the mesh routes go through the tun, so apps may still bind
            // to a network below it. Wireless Android Auto must: it talks to
            // the car's hotspot, which has no internet, and fails with
            // "Communication error 21" when the VPN forbids that.
            .allowBypass()
            .apply {
                config.addresses.forEach { addAddress(it.address, it.prefix) }
                config.routes.forEach { addRoute(it.address, it.prefix) }
                config.dnsServers.forEach { addDnsServer(it) }
                config.searchDomains.forEach { addSearchDomain(it) }
            }
            .establish()

    // Follows the network below the VPN, which carries tincd's own traffic:
    // when it changes, tincd redials past its backoff (asleep, it moves its
    // doorbell to the closest relay) and forwards DNS to that network's
    // resolvers. Every non-VPN INTERNET network is tracked and the one Android
    // would make the default is picked (validated first, then Ethernet over
    // Wi-Fi over cellular): as the always-on VPN, this app's default-network
    // callback reports the VPN itself.
    private fun watchNetwork(dir: File, vpnDns: List<String>) {
        // Never forward to the VPN's own DNS (that is tincd itself).
        val own = vpnDns.mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }.toSet()
        val cb = object : ConnectivityManager.NetworkCallback() {
            private val caps = HashMap<Network, NetworkCapabilities>()
            private val props = HashMap<Network, LinkProperties>()
            private var chosen: Network? = null
            private var pushed: List<String>? = null

            override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) {
                caps[network] = nc
                update()
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                props[network] = lp
                update()
            }

            override fun onLost(network: Network) {
                caps.remove(network)
                props.remove(network)
                update()
            }

            // Callbacks run on one thread; capability updates are frequent
            // (signal strength), so only a change is passed on.
            private fun update() {
                val best = caps.filterKeys { it in props }.maxByOrNull { (_, nc) -> rank(nc) }?.key
                if (best != chosen) {
                    chosen = best
                    if (best != null) {
                        thread(name = "tincr-retry") { TincCtl(dir).use { it.request(TincCtl.REQ_RETRY) } }
                    }
                }
                // Link-local servers are skipped: tincd takes no scope id.
                val servers = best?.let { props[it] }?.dnsServers.orEmpty()
                    .filterNot { it.isLinkLocalAddress || it in own }
                    .mapNotNull { it.hostAddress }
                if (servers != pushed) {
                    pushed = servers
                    pushDns(dir, best?.let { "network $it" } ?: "no network", servers)
                }
            }
        }
        getSystemService(ConnectivityManager::class.java).registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            cb,
        )
        netCallback = cb
    }

    // Android's default-network order, for networks below the VPN.
    private fun rank(nc: NetworkCapabilities): Int {
        val transport = when {
            nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
            nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 2
            nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 0
            else -> 1
        }
        val validated = nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        return (if (validated) 10 else 0) + transport
    }

    // The VPN gets every lookup of the phone (no split DNS); tincd answers its
    // DNSSuffix and forwards the rest to the resolvers of the network below.
    // A no-op without DNSAddress.
    private fun pushDns(dir: File, why: String, servers: List<String>) {
        dnsPusher.execute {
            Log.i(TAG, "DNS resolvers for tincd ($why): ${servers.ifEmpty { listOf("none") }.joinToString(" ")}")
            val ok = TincCtl(dir).use { it.request(TincCtl.REQ_DNS_FORWARD, *servers.toTypedArray()) }
            if (!ok) Log.w(TAG, "tincd did not take the DNS resolvers (no DNSAddress, or not reachable)")
        }
    }

    // The one way off: UI, notification action, revoke and tincd death.
    private fun turnOff(startId: Int?, reason: String?) {
        stopping = running
        fdServer?.close() // unblocks a start still waiting for tincd
        worker.execute { fail(startId, reason) }
    }

    private fun fail(startId: Int?, reason: String?) {
        reason?.let { Log.w(TAG, it) }
        error = reason
        stopVpn()
        running = false
        stopping = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        // A later start keeps the service alive.
        if (startId != null) stopSelf(startId) else stopSelf()
    }

    private fun stopVpn() {
        keepalive?.cancel()
        keepalive = null
        netCallback?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        netCallback = null
        fdServer?.close()
        fdServer = null
        // Without a child this still reaps orphans of a killed app process.
        val d = daemon ?: Tincd(this, Settings(this).dir)
        daemon = null
        d.stop()
        tun?.close()
        tun = null
    }

    private fun notification(): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW)
        )
        val off = PendingIntent.getService(
            this, 0,
            Intent(this, OnDemandService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("tincr-mobile is on")
            .setContentText("tinc connects when traffic needs it")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                    "Turn off", off,
                ).build()
            )
            .build()
    }
}
