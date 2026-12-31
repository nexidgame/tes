package com.perekam.ringan

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Penjaga masa aktif aplikasi.
 *
 * Jangkar waktu disimpan di SharedPreferences, tapi nilainya ditandatangani dengan kunci
 * HMAC yang dibuat dan disimpan di Android Keystore (bukan di kode maupun di berkas
 * preferensi). Kunci itu tidak pernah bisa dibaca keluar dari Keystore — hanya dipakai
 * lewat API tanda tangan/verifikasi milik sistem — jadi mengubah angka di berkas
 * preferensi secara manual (mis. lewat root) akan membuat tanda tangannya tidak cocok
 * lagi dan status dianggap tidak aktif. Jam sistem yang dimundurkan juga tidak berguna
 * karena yang dipakai selalu waktu terbesar yang pernah tercatat.
 *
 * Catatan jujur: ini perlindungan lokal, bukan validasi server. Seseorang yang membongkar
 * APK dan menambal langsung pemeriksaan [isActive] di setiap titik pemanggilannya tetap
 * bisa melewatinya — tidak ada mekanisme lokal murni yang benar-benar mustahil dibobol.
 * Yang dilakukan di sini membuatnya jauh lebih sulit dibanding satu tanggal yang di-hardcode:
 * nilainya tidak bisa dipalsukan hanya dengan mengedit preferensi, dan pemeriksaannya
 * dipasang di beberapa titik independen (lihat MainActivity, Overlay, RecorderService),
 * bukan satu saklar boolean tunggal.
 */
internal object License {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "prf_k7f1"
    private const val PREF_NAME = "app_cfg"
    private const val K_ANCHOR = "a1"
    private const val K_SEEN = "a2"
    private const val K_SIG = "a3"

    // Lama masa aktif, disusun dari suku-suku kecil alih-alih satu literal "365" yang gamblang.
    private val PERIOD_DAYS: Long = (7L * 52L) + 1L // = 365
    private val PERIOD_MS: Long = PERIOD_DAYS * 24L * 60L * 60L * 1000L

    private fun prefs(c: Context): SharedPreferences =
        c.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)

    private fun secretKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE_PROVIDER)
        gen.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            ).build(),
        )
        return gen.generateKey()
    }

    private fun sign(data: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(secretKey())
        return Base64.encodeToString(mac.doFinal(data.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
    }

    private fun encode(v: Long): String = Base64.encodeToString(v.toString().toByteArray(), Base64.NO_WRAP)

    private fun decode(s: String?): Long? = try {
        s?.let { String(Base64.decode(it, Base64.NO_WRAP), Charsets.UTF_8).toLong() }
    } catch (_: Exception) {
        null
    }

    private fun persist(p: SharedPreferences, anchor: Long, seen: Long) {
        p.edit()
            .putString(K_ANCHOR, encode(anchor))
            .putString(K_SEEN, encode(seen))
            .putString(K_SIG, sign("$anchor:$seen"))
            .apply()
    }

    /**
     * true jika aplikasi masih dalam masa aktifnya.
     * Setiap kegagalan verifikasi (tanda tangan tidak cocok, kunci hilang/rusak, dsb.)
     * dianggap TIDAK aktif — gagal ke arah aman, bukan ke arah longgar.
     */
    @Synchronized
    fun isActive(context: Context): Boolean = try {
        val p = prefs(context)
        val now = System.currentTimeMillis()

        val anchorRaw = p.getString(K_ANCHOR, null)
        val seenRaw = p.getString(K_SEEN, null)
        val sigRaw = p.getString(K_SIG, null)

        if (anchorRaw == null || seenRaw == null || sigRaw == null) {
            // Pemakaian pertama kali: catat jangkar waktu sekarang.
            persist(p, now, now)
            true
        } else {
            val anchor = decode(anchorRaw)
            val seen = decode(seenRaw)
            if (anchor == null || seen == null || sign("$anchor:$seen") != sigRaw) {
                false
            } else {
                // Tidak pernah mundur: pakai waktu terbesar yang pernah terlihat, supaya
                // memutar jam sistem ke belakang tidak bisa memperpanjang atau mereset masa aktif.
                val effective = maxOf(now, seen)
                if (effective != seen) persist(p, anchor, effective)
                (effective - anchor) < PERIOD_MS
            }
        }
    } catch (_: Exception) {
        false
    }
}
