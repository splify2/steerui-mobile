package org.splify2.steerui;

/** Transport and exit changes keep the profile ID. A different packet
 * profile can require a different TUN address, MTU and socket stack. */
public enum TunnelSwitch {
    LIVE, RESTART, MANUAL;

    public static TunnelSwitch plan(String active, boolean activePacket, String selected,
                                    boolean selectedPacket, boolean terminal, boolean sameRules) {
        if (!terminal && activePacket == selectedPacket && (!activePacket || active.equals(selected))) return LIVE;
        // Never apply unrelated pending rule or app changes as a side effect of a tap.
        return sameRules ? RESTART : MANUAL;
    }
}
