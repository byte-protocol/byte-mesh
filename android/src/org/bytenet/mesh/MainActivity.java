package org.bytenet.mesh;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** Test app: shows the interface of the BYTE mesh node that runs on the phone in Termux (127.0.0.1 only). */
public class MainActivity extends Activity {
    private WebView w;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        w = new WebView(this);
        w.setBackgroundColor(Color.rgb(11, 30, 45));
        WebSettings s = w.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setCacheMode(WebSettings.LOAD_NO_CACHE);
        w.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                // Only the own interface; pages from the mesh arrive exclusively over BYTE (srcdoc)
                return !"127.0.0.1".equals(r.getUrl().getHost());
            }
        });
        // Only the own page (127.0.0.1, see above) can reach this bridge: the "Update noetig" button
        w.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public void install() {
                final String token = getSharedPreferences("byte", MODE_PRIVATE).getString("token", "");
                UpdateInstaller.install(MainActivity.this, token, BuildVersion.code(MainActivity.this), new UpdateInstaller.Result() {
                    public void done(final String msg) {
                        runOnUiThread(new Runnable() {
                            public void run() { w.evaluateJavascript("window.updateResult&&updateResult(" + org.json.JSONObject.quote(msg) + ")", null); }
                        });
                    }
                });
            }
        }, "ByteUpdate");
        setContentView(w);
        if (checkSelfPermission(android.Manifest.permission.SEND_SMS) != android.content.pm.PackageManager.PERMISSION_GRANTED
                || checkSelfPermission(android.Manifest.permission.RECEIVE_SMS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.SEND_SMS, android.Manifest.permission.RECEIVE_SMS}, 1);
        }
        // SMS way: while the app is open, carry the node's frames to the radio (the node sends nothing when the way is off)
        new Thread(new Runnable() {
            public void run() {
                while (!isFinishing()) {
                    SmsWay.pump(MainActivity.this);
                    try { Thread.sleep(5000); } catch (InterruptedException e) { return; }
                }
            }
        }).start();
        openPage(getIntent());
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        openPage(i);
    }

    private void openPage(Intent i) {
        final SharedPreferences p = getSharedPreferences("byte", MODE_PRIVATE);
        final String t = i.getStringExtra("token");
        String had = p.getString("token", "");
        if (t != null && !t.isEmpty() && !t.equals(had)) {
            if (had.isEmpty()) p.edit().putString("token", t).apply();          // first token: taken over
            else {                                                              // any app can start us with a token: ask
                new android.app.AlertDialog.Builder(this).setTitle("BYTE Mesh")
                        .setMessage("Ein anderes Programm will einen neuen Knoten-Schluessel setzen. Nur annehmen, wenn du gerade selbst den Knoten neu eingerichtet hast.")
                        .setPositiveButton("Annehmen", new android.content.DialogInterface.OnClickListener() {
                            public void onClick(android.content.DialogInterface d, int x) { p.edit().putString("token", t).apply(); verifyThenLoad(); }
                        })
                        .setNegativeButton("Ablehnen", null).show();
            }
        }
        verifyThenLoad();
    }

    /** The page gets the token (#t=), so it is loaded only after the node on 127.0.0.1:8480 proved it knows the token
     *  (NodeAuth): another app on that port while the node is down gets neither the token nor the bridge. */
    private int round;   // only the newest check retries (a new intent or an accepted token starts a fresh one)

    private void verifyThenLoad() {
        final int mine = ++round;
        final String tok = getSharedPreferences("byte", MODE_PRIVATE).getString("token", "");
        new Thread(new Runnable() {
            public void run() {
                final boolean ok = NodeAuth.json(tok, "/api/info", null, 1500, 3000, 65536) != null;
                runOnUiThread(new Runnable() {
                    public void run() {
                        if (isFinishing() || mine != round) return;
                        if (ok) {
                            w.loadUrl("http://127.0.0.1:8480/?v=" + System.currentTimeMillis() + "#t=" + tok);
                        } else {
                            w.loadDataWithBaseURL(null, "<body style='background:#0b1e2d;color:#cde;font:18px sans-serif;padding:24px'>"
                                    + "<h3>BYTE node not reachable</h3><p>" + (tok.isEmpty() ? "No node key yet." : "The node is not running or does not answer with the right key.")
                                    + "</p><p>Trying again in 3 seconds.</p></body>", "text/html", "UTF-8", null);
                            w.postDelayed(new Runnable() { public void run() { verifyThenLoad(); } }, 3000);
                        }
                    }
                });
            }
        }).start();
    }

    @Override
    public void onWindowFocusChanged(boolean f) {
        super.onWindowFocusChanged(f);
        if (f) getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                | View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LAYOUT_STABLE);
    }

    @Override
    public void onBackPressed() {
        if (w.canGoBack()) w.goBack(); else super.onBackPressed();
    }
}
