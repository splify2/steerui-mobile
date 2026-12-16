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
    public static native void networkChanged();
    public static native void traceContext(boolean enabled, int network, boolean screen);
    public static native byte[] traceRead();
    /** Running, uploaded, downloaded, blocked, then rule, down, queue, size, other. */
    public static native long[] stats();

    // All profile buffers contain secrets. Never use them as a node URL or IPC payload.
    /** Alternating UTF-8 scheme (awg/vless/ss) and private profile, or a safe core error. */
    public static native byte[][] amneziaImport(byte[] input) throws IllegalArgumentException;
    /** MTU, protocol label, peer count, then the numeric interface addresses. */
    public static native String[] awgInfo(byte[] profile);
    public static native int awgRun(Object vpn, int fd, byte[] profile, byte[] policy, byte[] dns);
    public static native boolean awgNetworkChanged();
    public static native void awgStop();
    /** Inner IP bytes sent/received, failed TUN writes, peer outage, missing DNS route. */
    public static native long[] awgStats();

    public static native byte[] xsImport(byte[] input, byte[] pin, boolean resume);
    /** IPv4 (host order), MTU, version, certificate end, default route, has catalogue. */
    public static native long[] xsInfo(byte[] profile);
    /** UTF-8 TSV rows: name, display, country, kbps, RTT in us, modes, load, selected. */
    public static native byte[][] xsNodes(byte[] profile);
    public static native byte[] xsConfigure(byte[] profile, byte[] transport, byte[] choice);
    public static native long[] xsProbe(byte[] configured, byte[] choice);
    public static native int xsRun(Object vpn, int fd, byte[] configured, byte[] policy, byte[] dns);
    public static native boolean xsSelect(byte[] choice);
    public static native boolean xsReconfigure(byte[] mode, byte[] choice);
    public static native void xsFallback(boolean enabled);
    public static native byte[] xsExport(byte[] profile);
    public static native boolean xsNetworkChanged();
    public static native boolean xsRefresh();
    public static native void xsStop();
    /** Returns exit, entry and last disconnect reason. Fills up, QUIC, kbps, RTT, expiry,
     * MTU, delivery target, serial, drops, resets, queue us, recovered, datagrams, TX, RX,
     * error, outage, direct, eight drop counters, disconnect code, connection ID, channel expiry. */
    public static native String[] xsStats(long[] values);
}
