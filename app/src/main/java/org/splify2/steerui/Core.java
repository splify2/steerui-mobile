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

    // All profile buffers contain secrets. Never use them as a node URL or IPC payload.
    public static native byte[] xsImport(byte[] input, byte[] pin, boolean resume);
    /** IPv4 (host order), MTU, version, certificate end, default route, has catalogue. */
    public static native long[] xsInfo(byte[] profile);
    /** UTF-8 TSV rows: name, display, country, kbps, RTT in us, modes, load, selected. */
    public static native byte[][] xsNodes(byte[] profile);
    public static native byte[] xsConfigure(byte[] profile, byte[] transport, byte[] choice);
    public static native long[] xsProbe(byte[] configured, byte[] choice);
    public static native int xsRun(Object vpn, int fd, byte[] configured, byte[] policy, byte[] dns);
    public static native boolean xsSelect(byte[] choice);
    public static native boolean xsNetworkChanged();
    public static native boolean xsRefresh();
    public static native void xsStop();
    /** Returns exit and entry. Fills up, QUIC, kbps, RTT, expiry, MTU, delivery target, serial. */
    public static native String[] xsStats(long[] values);
}
