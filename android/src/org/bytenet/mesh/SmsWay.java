package org.bytenet.mesh;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.telephony.SmsManager;
import android.telephony.SmsMessage;
import android.util.Base64;

/**
 * Way "SMS": BYTE frames (see mesh/sms.py) as binary SMS to port 9477, 133 bytes per segment. Only used when the owner
 * switched the way on and confirmed the cost; the Python guard counts segments per day. The number never leaves the phone.
 * Google Play restricts the SMS permissions to default SMS apps: this build is a side-loaded test build, not for the Play Store.
 * The node (Termux, 127.0.0.1:8480, token as for the page) owns everything except the radio: pump() fetches frames to send from
 * GET /api/sms/out, the receiver hands received frames to POST /api/sms/in.
 * Safety (finding 11.12.): another app can listen on 127.0.0.1:8480 while the node is not running. Every call is therefore
 * signed and every reply must carry the node's proof (NodeAuth, mesh/appauth.py); without it nothing is sent. On top, this
 * side sends only to full E.164 numbers outside the satellite and global ranges (the node already allows only ordinary numbers
 * of the home country the user picked, mesh/numberplan.py) and never more than DAY_MAX segments per day or PUMP_MAX per round,
 * whatever the node says.
 */
public class SmsWay {
    public static final int PORT = 9477;
    static final int DAY_MAX = 40;        // hard daily ceiling of this phone (the node's own guard defaults to 20)
    static final int PUMP_MAX = 13;       // one message = up to 12 segments + parity
    static final int QUEUE_MAX = 200;     // received frames kept while the node is not up
    private static final java.util.regex.Pattern E164 = java.util.regex.Pattern.compile(
            "[+](?!800|808|87[0-48]|88[1238]|979|991)[1-9]\\d{6,14}");

    static String token(Context c) { return c.getSharedPreferences("byte", Context.MODE_PRIVATE).getString("token", ""); }

    /** Counts against the daily ceiling; false when today's budget is used up. */
    static synchronized boolean budget(Context c) {
        SharedPreferences p = c.getSharedPreferences("byte-sms-budget", Context.MODE_PRIVATE);
        String today = new java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.ROOT).format(new java.util.Date());
        int used = today.equals(p.getString("day", "")) ? p.getInt("used", 0) : 0;
        if (used >= DAY_MAX) return false;
        p.edit().putString("day", today).putInt("used", used + 1).commit();
        return true;
    }

    /** One frame (up to 133 bytes) as data SMS. Returns false when no SIM or not allowed. */
    public static boolean send(Context c, String number, byte[] frame) {
        try {
            SmsManager m = c.getSystemService(SmsManager.class);
            if (m == null || frame.length > 133 || number == null || !E164.matcher(number).matches()) return false;
            if (!budget(c)) return false;
            m.sendDataMessage(number, null, (short) PORT, frame, null, null);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Signed call to the node; the reply text only when the node proved itself (NodeAuth), else an exception. */
    private static String call(Context c, String method, String path, String body) throws java.io.IOException {
        NodeAuth.Reply r = NodeAuth.call(token(c), method, path, body == null ? null : body.getBytes("UTF-8"), 3000, 5000, 1 << 20);
        if (r == null || r.code >= 400) throw new java.io.IOException("node not reachable or not verified");
        return r.text();
    }

    /** Polls the node for frames to send (the node sealed, split and counted them) and sends each as data SMS. Call every few seconds while the app runs. */
    public static void pump(Context c) {
        try {
            org.json.JSONArray a = new org.json.JSONObject(call(c, "GET", "/api/sms/out", null)).getJSONArray("frames");
            for (int i = 0; i < a.length() && i < PUMP_MAX; i++) {
                org.json.JSONObject f = a.getJSONObject(i);
                send(c, f.getString("number"), Base64.decode(f.getString("frame"), Base64.NO_WRAP));
            }
        } catch (Exception e) {
            // node not running or no token yet: try again next round
        }
    }

    public static class Receiver extends BroadcastReceiver {
        @Override
        public void onReceive(final Context c, Intent i) {
            Object[] pdus = (Object[]) i.getExtras().get("pdus");
            if (pdus == null) return;
            final String fmt = i.getStringExtra("format");
            final java.util.ArrayList<String> frames = new java.util.ArrayList<String>();
            for (Object p : pdus) {
                SmsMessage m = SmsMessage.createFromPdu((byte[]) p, fmt);
                byte[] d = m == null ? null : m.getUserData();
                if (d != null) frames.add(Base64.encodeToString(d, Base64.NO_WRAP));
            }
            final PendingResult r = goAsync();
            new Thread(new Runnable() {
                public void run() {
                    SharedPreferences sp = c.getSharedPreferences("byte-sms", Context.MODE_PRIVATE);
                    for (String f : frames) {
                        try {
                            call(c, "POST", "/api/sms/in", "{\"frame\":\"" + f + "\"}");   // the node checks the tag, reassembles, opens
                        } catch (Exception e) {
                            if (sp.getAll().size() < QUEUE_MAX) sp.edit().putString("in-" + System.nanoTime(), f).apply();   // node not up: keep (bounded)
                        }
                    }
                    r.finish();
                }
            }).start();
        }
    }
}
