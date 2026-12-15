package org.splify2.steerui;

/** Also used by the Linux JNI smoke test. All text is UTF-8. */
public final class Core {
    static { System.loadLibrary("steerui"); }
    private Core() {}
    public static native void init(byte[] stateDir);
    public static native byte[] subscription(byte[] body);
    public static synchronized native byte[] readSrs(byte[] path);
    public static native byte[][] inspect(byte[] url);
    public static native long probe(byte[] url, byte[] ipv4);
    public static native int run(Object vpn, int fd, byte[] url, byte[] policy, byte[] dns);
    public static native boolean change(byte[] url);
    public static native long[] stats();
}
