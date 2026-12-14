package io.github.deanalvero.apkatlas.fixture;

public final class Trail {
    public static int ascent(int start, int end) {
        return Math.max(end - start, 0);
    }
}
