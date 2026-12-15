package example;

import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.io.Serializable;

public final class ReviewSample extends WebViewClient implements Serializable {
    public native void nativeAction();

    @JavascriptInterface
    public String label() {
        return "Demo";
    }

    @Override
    public boolean shouldOverrideUrlLoading(WebView view, String url) {
        return super.shouldOverrideUrlLoading(view, url);
    }

    public void save(SharedPreferences preferences, Window window) {
        SharedPreferences.Editor editor = preferences.edit();
        editor.putString("theme", "blue");
        editor.putString("locale", "en");
        editor.apply();
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    }

    public byte[] checksum(byte[] data) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public Class<?> type() {
        return MessageDigest.class;
    }

    public int sample() {
        return new SecureRandom().nextInt() + Build.VERSION.SDK_INT;
    }

    public Uri content() {
        return Uri.parse("content://example.invalid/demo-private-path");
    }
}
