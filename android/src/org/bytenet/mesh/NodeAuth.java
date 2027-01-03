package org.bytenet.mesh;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Talks to the BYTE node on 127.0.0.1:8480 so that an impostor on that port gets nothing and can order nothing
 * (mesh/appauth.py, same strings): the request is signed with the token (the token itself never crosses the port), and a
 * reply only counts with a valid X-Byte-Proof. Any other app can open 127.0.0.1:8480 while the node is not running;
 * without the token it cannot sign, so the reply is dropped (null) and nothing happens (no SMS, no update, no data).
 * Copy of byte-app/platforms/android/src/org/bytenet/app/NodeAuth.java (only the package differs).
 */
final class NodeAuth {
    static final String NODE = "http://127.0.0.1:8480";
    private static final SecureRandom RNG = new SecureRandom();

    static final class Reply {
        final int code;
        final byte[] body;
        Reply(int code, byte[] body) { this.code = code; this.body = body; }
        String text() { try { return new String(body, "UTF-8"); } catch (Exception e) { return ""; } }
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    static String sha256(byte[] b) throws Exception { return hex(MessageDigest.getInstance("SHA-256").digest(b)); }

    static String mac(String token, String text) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(token.getBytes("UTF-8"), "HmacSHA256"));
        return hex(m.doFinal(text.getBytes("UTF-8")));
    }

    /** Constant-time comparison. */
    static boolean same(String a, String b) {
        if (a == null || b == null) return false;
        try { return MessageDigest.isEqual(a.getBytes("UTF-8"), b.getBytes("UTF-8")); } catch (Exception e) { return false; }
    }

    static String nonce() {
        byte[] r = new byte[16];
        RNG.nextBytes(r);
        return (System.currentTimeMillis() / 1000) + "." + hex(r);
    }

    /**
     * Signed request to the node; null when there is no token, the node is not reachable, or the reply has no valid proof
     * (= not our node). The status code is returned as is (4xx too), the body only when the proof holds.
     */
    static Reply call(String token, String method, String path, byte[] body, int connectMs, int readMs, int max) {
        if (token == null || token.isEmpty()) return null;
        try {
            byte[] b = body == null ? new byte[0] : body;
            URL u = new URL(NODE + path);
            String n = nonce();
            HttpURLConnection c = (HttpURLConnection) u.openConnection();
            c.setConnectTimeout(connectMs);
            c.setReadTimeout(readMs);
            c.setRequestMethod(method);
            c.setUseCaches(false);
            c.setRequestProperty("X-Byte-Nonce", n);
            c.setRequestProperty("X-Byte-Auth", mac(token, "BYTE-app-req\n" + method + "\n" + u.getFile() + "\n" + n + "\n" + sha256(b)));
            if ("POST".equals(method)) {
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/json");
                OutputStream o = c.getOutputStream();
                try { o.write(b); } finally { o.close(); }
            }
            int code = c.getResponseCode();
            InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
            ByteArrayOutputStream a = new ByteArrayOutputStream();
            if (in != null) {
                try {
                    byte[] p = new byte[65536];
                    for (int k; (k = in.read(p)) > 0; ) {
                        a.write(p, 0, k);
                        if (a.size() > max) return null;
                    }
                } finally { in.close(); }
            }
            byte[] r = a.toByteArray();
            String proof = c.getHeaderField("X-Byte-Proof");
            if (!same(proof, mac(token, "BYTE-node-resp\n" + n + "\n" + code + "\n" + sha256(r)))) return null;   // not our node
            return new Reply(code, r);
        } catch (Exception e) {
            return null;
        }
    }

    /** JSON text of a 2xx reply with valid proof, else null. */
    static String json(String token, String path, String body, int connectMs, int readMs, int max) {
        try {
            Reply r = call(token, body == null ? "GET" : "POST", path, body == null ? null : body.getBytes("UTF-8"), connectMs, readMs, max);
            return r == null || r.code >= 400 ? null : r.text();
        } catch (Exception e) {
            return null;
        }
    }
}
