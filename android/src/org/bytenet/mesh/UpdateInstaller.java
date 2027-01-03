package org.bytenet.mesh;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInstaller;
import android.os.Build;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import org.json.JSONObject;

/**
 * Own update channel (no app store). The node on the phone has already checked the signed release manifest and the
 * APK; here everything is checked once more where possible: manifest signature (Ed25519, release key below, if the
 * system offers it), SHA-256 and size of the APK, version. Android itself adds the last lock: an update is only
 * installed if it carries the same app signature. Any failure = nothing is installed.
 */
final class UpdateInstaller {
    /** Public half of the release key (same as mesh/update.py RELEASE_PUB). */
    static final String RELEASE_PUB = "f6c6ab12a8b3080f2518f91f22cfcfd6e810aafbf0c0b8dc937ef63e32e1992a";
    static final String ACTION = "org.bytenet.mesh.UPDATE_DONE";
    private static final String API = "http://127.0.0.1:8480";

    interface Result { void done(String message); }

    /** Signed request; only a reply the node proved (NodeAuth) counts, an impostor on the port gets an exception. */
    private static byte[] get(String path, String token, int max) throws Exception {
        NodeAuth.Reply r = NodeAuth.call(token, "GET", path, null, 5000, 60000, max);
        if (r == null || r.code >= 400) throw new Exception("node not reachable or not verified");
        return r.body;
    }

    private static byte[] hex(String s) {
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++) r[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return r;
    }

    private static String hexOf(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x));
        return s.toString();
    }

    /** true = signature valid, false = invalid, null = this Android has no Ed25519 (then only the node check counts). */
    static Boolean signatureValid(String body, String sigHex) {
        try {
            byte[] spki = new byte[12 + 32];
            System.arraycopy(hex("302a300506032b6570032100"), 0, spki, 0, 12);
            System.arraycopy(hex(RELEASE_PUB), 0, spki, 12, 32);
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki)));
            s.update(("BYTE-update|" + body).getBytes("UTF-8"));
            return s.verify(hex(sigHex));
        } catch (java.security.NoSuchAlgorithmException e) {
            return null;
        } catch (Exception e) {
            return false;
        }
    }

    /** Runs in a thread: loads the checked APK from the node, checks it again and hands it to the package installer. */
    static void install(final Context ctx, final String token, final int currentVersion, final Result r) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    JSONObject st = new JSONObject(new String(get("/api/update", token, 16384), "UTF-8"));
                    if (!st.optBoolean("downloaded")) { r.done("No update downloaded yet"); return; }
                    JSONObject m = st.getJSONObject("manifest");
                    String body = m.getString("body");
                    Boolean ok = signatureValid(body, m.getString("sig"));
                    if (ok != null && !ok) { r.done("Update rejected: signature invalid"); return; }
                    JSONObject b = new JSONObject(body);
                    if (b.getInt("latest_app") <= currentVersion) { r.done("Already up to date"); return; }
                    byte[] apk = get("/api/update/apk", token, b.getInt("apk_size") + 1);
                    if (apk.length != b.getInt("apk_size")
                            || !hexOf(MessageDigest.getInstance("SHA-256").digest(apk)).equals(b.getString("apk_sha256"))) {
                        r.done("Update rejected: file does not match the signed manifest");
                        return;
                    }
                    commit(ctx, apk, r);
                } catch (Exception e) {
                    r.done("Update failed: " + e.getMessage());
                }
            }
        }).start();
    }

    private static void commit(final Context ctx, byte[] apk, final Result r) throws Exception {
        PackageInstaller pi = ctx.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams p = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        if (Build.VERSION.SDK_INT >= 31) p.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED);
        int id = pi.createSession(p);
        PackageInstaller.Session s = pi.openSession(id);
        try (OutputStream o = s.openWrite("byte-mesh", 0, apk.length)) {
            o.write(apk);
            s.fsync(o);
        }
        ctx.getApplicationContext().registerReceiver(new BroadcastReceiver() {
            public void onReceive(Context c, Intent i) {
                int status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, -1);
                if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {   // first time: the system asks once
                    Intent ask = (Intent) i.getParcelableExtra(Intent.EXTRA_INTENT);
                    if (ask != null) { ask.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); c.startActivity(ask); }
                    return;
                }
                c.getApplicationContext().unregisterReceiver(this);
                r.done(status == PackageInstaller.STATUS_SUCCESS ? "Updated"
                        : "Install failed: " + i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE));
            }
        }, new IntentFilter(ACTION), Context.RECEIVER_NOT_EXPORTED);
        Intent cb = new Intent(ACTION).setPackage(ctx.getPackageName());
        s.commit(PendingIntent.getBroadcast(ctx, id, cb, PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_UPDATE_CURRENT).getIntentSender());
    }
}
