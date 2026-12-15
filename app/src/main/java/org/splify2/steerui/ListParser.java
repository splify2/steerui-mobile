package org.splify2.steerui;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.net.IDN;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.regex.Pattern;

/** Pure JVM parser, shared by manual input, the catalog and text downloads. */
public final class ListParser {
    public static final int MAX_ITEMS = 50000;
    public static final int MAX_POLICY = 3 * 1024 * 1024;
    private static final Pattern NUMERIC = Pattern.compile("[0-9.]+");
    private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F:.]+");
    private static final Pattern DIGITS = Pattern.compile("[0-9]{1,5}");
    public final String lines;
    public final int skipped;

    private ListParser(String lines, int skipped) {
        this.lines = lines;
        this.skipped = skipped;
    }

    private static int number(String value, int lo, int hi) {
        if (!DIGITS.matcher(value).matches()) throw new IllegalArgumentException();
        int n = Integer.parseInt(value);
        if (n < lo || n > hi) throw new IllegalArgumentException();
        return n;
    }

    /** Steer's l4_from_text format. Reject overlaps before publishing. */
    public static String filter(String proto, String ports) {
        if (proto.equals("both")) proto = "any";
        if (!proto.equals("any") && !proto.equals("tcp") && !proto.equals("udp")) return null;
        if (ports.trim().isEmpty()) return proto;
        String[] parts = ports.split(",", -1);
        if (parts.length > 16) return null;
        int[] lo = new int[16], hi = new int[16];
        StringBuilder s = new StringBuilder(proto);
        try {
            for (int i = 0; i < parts.length; i++) {
                String[] pair = parts[i].trim().split("-", -1);
                if (pair.length > 2) return null;
                lo[i] = number(pair[0], 1, 65535);
                hi[i] = pair.length == 1 ? lo[i] : number(pair[1], lo[i], 65535);
                for (int j = 0; j < i; j++)
                    if (lo[i] <= hi[j] && lo[j] <= hi[i]) return null;
                s.append(i == 0 ? '/' : '+').append(lo[i]);
                if (hi[i] != lo[i]) s.append('-').append(hi[i]);
            }
        } catch (IllegalArgumentException ex) { return null; }
        return s.toString();
    }

    private static String network(String line) throws UnknownHostException {
        String[] fields = line.split("/", -1);
        if (fields.length > 2) throw new IllegalArgumentException();
        String ip = fields[0];
        boolean v6 = ip.indexOf(':') >= 0;
        if (v6) {
            // Validate numeric syntax before calling getByName. Never resolve a hostname.
            if (ip.contains(".")) {
                String tail = ip.substring(ip.lastIndexOf(':') + 1);
                network(tail); // enforce strict decimal octets for embedded IPv4 too
            }
            if (!IPV6.matcher(ip).matches() || !(InetAddress.getByName(ip) instanceof Inet6Address))
                throw new IllegalArgumentException();
        } else {
            String[] octets = ip.split("\\.", -1);
            if (octets.length != 4) throw new IllegalArgumentException();
            for (String part : octets)
                if (!Integer.toString(number(part, 0, 255)).equals(part)) throw new IllegalArgumentException();
        }
        int width = v6 ? 128 : 32;
        return ip + "/" + (fields.length == 1 ? width : number(fields[1], 0, width));
    }

    private static String item(String line) throws UnknownHostException {
        if (line.length() > 1024) throw new IllegalArgumentException();
        if (line.contains("/") || line.contains(":") || NUMERIC.matcher(line).matches())
            return "cidr " + network(line);
        String kind = "suffix";
        if (line.startsWith("=")) { kind = "domain"; line = line.substring(1); }
        else if (line.startsWith("*.")) { kind = "child"; line = line.substring(2); }
        else if (line.startsWith(".")) line = line.substring(1);
        if (line.endsWith(".")) line = line.substring(0, line.length()-1);
        String name = IDN.toASCII(line, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        if (name.isEmpty() || name.length() > 253 || name.endsWith(".") ||
            NUMERIC.matcher(name).matches()) throw new IllegalArgumentException();
        return kind + " " + name;
    }

    public static ListParser parse(String text) throws IOException {
        if (text.indexOf(0) >= 0) throw new IOException("Двоичный файл");
        BufferedReader reader = new BufferedReader(new StringReader(text));
        StringBuilder out = new StringBuilder();
        int count = 0, skipped = 0;
        String line;
        while ((line = reader.readLine()) != null) {
            if (line.startsWith("\ufeff")) line = line.substring(1);
            int hash = line.indexOf('#');
            line = (hash < 0 ? line : line.substring(0, hash)).trim();
            if (line.isEmpty() || line.startsWith("//") || line.startsWith("!")) continue;
            try {
                String entry = item(line);
                out.append("+ ").append(entry).append(" -\n");
                if (++count > MAX_ITEMS || out.length() > MAX_POLICY)
                    throw new IOException("Список слишком велик");
            } catch (IllegalArgumentException | UnknownHostException bad) { skipped++; }
        }
        if (count == 0) throw new IOException("Нет подходящих записей");
        return new ListParser(out.toString(), skipped);
    }
}
