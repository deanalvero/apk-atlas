package io.github.deanalvero.apkatlas.fixture;

public final class MainActivity extends android.app.Activity {
    private int gain;

    @Override
    protected void onCreate(android.os.Bundle state) {
        super.onCreate(state);
        gain = Trail.ascent(840, 1200);
        setTitle(gain > 0 ? "Summit" : "Valley");
    }
}
