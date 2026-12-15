import static java.nio.charset.StandardCharsets.UTF_8;
import org.splify2.steerui.Core;
import org.splify2.steerui.ListParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

public class Lists {
    static native void order(byte[] lines);
    public static void main(String[] args) throws Exception {
        Core.init(args[0].getBytes(UTF_8));
        ListParser text = ListParser.parse("\ufeff# header\r\nA.Test. # suffix\n=b.test\n*.c.test\n" +
            "192.0.2.128\n2001:db8::/32\nпример.рф\n010.0.0.1\n300.1.1.1\n10.0.0.0/33\n1...2\n::/129\n1.2.3.4/\n");
        assert text.skipped == 6 : text.skipped;
        assert text.lines.equals("+ suffix a.test -\n+ domain b.test -\n+ child c.test -\n" +
            "+ cidr 192.0.2.128/32 -\n+ cidr 2001:db8::/32 -\n+ suffix xn--e1afmkfd.xn--p1ai -\n") : text.lines;
        for (String bad : new String[]{"", "<html>", "bad\0file", "x.test\n".repeat(50001)}) {
            try { ListParser.parse(bad); throw new AssertionError(); } catch (IOException expected) {}
        }
        String huge = "bulk.example\n".repeat(50000);
        assert ListParser.parse(huge).lines.lines().count() == 50000;
        assert "udp/443+50000-65535".equals(ListParser.filter("udp","443, 50000-65535"));
        for (String ports : new String[]{"0","1,","65536","33-22","22-33,33","1,".repeat(16)+"17"})
            assert ListParser.filter("both", ports) == null;
        // Steer 2.5.1 tests/srs, fixtures generated with mksrs.py.
        Path path = Files.createTempFile(Path.of(args[0]), "list", ".srs");
        byte[] file = path.toString().getBytes(UTF_8);
        try {
            Files.write(path, Base64.getDecoder().decode("U1JTA3jaY2FgYmBkAAMHCENq1apVfKk5BbmJFal6KakVmblc/xkYGBmZS1MKuBi5TQ2AwMrM1NTYlA2qkYGJ5ZhxCgOI+M9ymqGQAUTUI2sytARpMgJphWtiZDkAtBtE/AcqRRIGGtMANus/AwCQ+iBw"));
            String mixed = new String(Core.readSrs(file), UTF_8);
            assert mixed.contains("+ suffix mixed.example -\n") : mixed;
            assert mixed.contains("+ cidr 198.51.100.0/24 udp/50000-65535\n") : mixed;
            order(("proxy\nblock list any/51000+443\n" + mixed + "direct list tcp/443\n" +
                text.lines + "block domain a.test\nproxy cidr 192.0.2.0/24\n").getBytes(UTF_8));
            Files.write(path, Base64.getDecoder().decode("U1JTA3jaY2RgY2SAAGaWY8YpDCDiv4ACI+8OBiQAFviPBEACO5EUMGII/GcAALi/FJw="));
            assert new String(Core.readSrs(file), UTF_8).contains("+ cidr 2001:db8::/32 -");
            Files.write(path, Base64.getDecoder().decode("U1JTA3jaY2FgYmBkAAMHCENq1apVfKk5BbmJFal6qcmZ+WVcjIzMpSkFXIzcpgZAYGVmamps+p8Bv868zMScAq7/QBkmhEIFCIMNqJAXpjAnuSKVC9m0BggjC6iIH1mRXn7ef6AMNsewQbUyMLKcZihkABH//zMAABpgLtg="));
            assert Core.readSrs(file) == null; // exclusion must not disappear
            Files.writeString(path, "SRS");
            assert Core.readSrs(file) == null;
        } finally { Files.delete(path); }
        System.out.println("Text / SRS / ports / ordered lists + DNS + IPv4 + IPv6 OK");
    }
}
