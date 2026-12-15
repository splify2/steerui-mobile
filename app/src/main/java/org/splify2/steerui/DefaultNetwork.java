package org.splify2.steerui;

/** Main-thread state for the default-network callback. A loss alone does
 * not trigger a dial. Wait until a non-VPN replacement has capabilities. */
public final class DefaultNetwork {
    private long handle;
    private boolean seen;
    private int kind;

    public boolean available(long next, int transport, boolean vpn) {
        if (vpn) return false;
        boolean changed = seen && (next != handle || kind != transport);
        handle = next;
        kind = transport;
        seen = true;
        return changed;
    }

    public void lost(long previous) {
        if (seen && previous == handle) kind = 5;
    }

    public int kind() { return kind; }
}
