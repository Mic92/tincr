package io.thalheim.tincr.mobile

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.SystemClock
import android.telephony.TelephonyManager
import java.io.File

// Keepalive for tincd's doorbell, the one connection it keeps while asleep
// (docs/design/ondemand.md §4). Asleep, tincd arms no timers, and in Doze
// only an allow-while-idle alarm runs (at most every ~9 minutes), so each alarm
// asks tincd to ping the doorbell. The interval is kept per network: it starts
// at 25 minutes, halves (floor 9) when tincd reports the doorbell lost since
// the previous alarm, and grows by a quarter (ceiling 50, inside the relay's
// two-hour window) after three good rounds. Wi-Fi networks are not told apart:
// their SSID needs the location permission.
class Keepalive(private val context: Context, private val dir: File) {
    companion object {
        const val ACTION = "io.thalheim.tincr.mobile.KEEPALIVE"
        private const val START_MIN = 25L
        private const val FLOOR_MIN = 9L
        private const val CEILING_MIN = 50L
        private const val GOOD_ROUNDS = 3
    }

    private val minutes = HashMap<String, Long>()
    private var good = 0
    private val alarms = context.getSystemService(AlarmManager::class.java)
    private val pending = PendingIntent.getService(
        context, 1,
        Intent(context, OnDemandService::class.java).setAction(ACTION),
        PendingIntent.FLAG_IMMUTABLE,
    )

    fun schedule() {
        val at = SystemClock.elapsedRealtime() + interval(network()) * 60_000
        alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, pending)
    }

    fun cancel() = alarms.cancel(pending)

    // One keepalive round, then the next alarm. Blocks on the control socket.
    @Synchronized
    fun fire() {
        val net = network()
        val current = interval(net)
        val kept = TincCtl(dir).use { it.request(TincCtl.REQ_KEEPALIVE) }
        minutes[net] = when {
            !kept -> {
                good = 0
                maxOf(FLOOR_MIN, current / 2)
            }
            ++good >= GOOD_ROUNDS -> {
                good = 0
                minOf(CEILING_MIN, current + current / 4)
            }
            else -> current
        }
        schedule()
    }

    private fun interval(net: String) = minutes[net] ?: START_MIN

    private fun network(): String {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return "none"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ->
                "cell:" + context.getSystemService(TelephonyManager::class.java).networkOperator
            else -> "other"
        }
    }
}
