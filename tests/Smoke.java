import static java.nio.charset.StandardCharsets.UTF_8;
import org.splify2.steerui.Core;
import java.util.Base64;

public class Smoke {
    static native int fixture();
    static native void packets();
    static native void dns();
    static native void tcp();
    static native void https();
    static final java.util.concurrent.atomic.AtomicInteger protectedCount = new java.util.concurrent.atomic.AtomicInteger();
    public boolean protect(int fd) { protectedCount.incrementAndGet(); return fd >= 0; }
    static byte[] bytes(String s) { return s.getBytes(UTF_8); }
    public static void main(String[] args) throws Exception {
        Core.init(bytes(args[0]));
        String vm = "{\"v\":\"2\",\"ps\":\"n\",\"add\":\"h.example\",\"port\":\"443\",\"id\":\"00000000-0000-0000-0000-000000000001\",\"aid\":\"0\",\"net\":\"tcp\"}";
        String[] links = {
            "vless://00000000-0000-0000-0000-000000000001@h.example:443#Москва🚀",
            "hy2://password@h.example:443",
            "trojan://pass@h.example:443?security=tls&sni=h.example",
            "ss://aes-256-gcm:secret@h.example:8388",
            "vmess://" + Base64.getEncoder().encodeToString(bytes(vm)),
            "socks://h.example:1080"
        };
        byte[] raw = bytes(String.join("\n", links));
        assert java.util.Arrays.equals(raw, Core.subscription(Base64.getEncoder().encode(raw)));
        for (String url : links) {
            byte[][] node = Core.inspect(bytes(url));
            assert node != null : url.split(":")[0];
            assert new String(node[2], UTF_8).equals("h.example");
            System.out.println(new String(node[0], UTF_8)+" "+new String(node[1], UTF_8)+" OK");
        }
        assert new String(Core.inspect(bytes(links[0]))[1], UTF_8).equals("Москва🚀");
        assert Core.inspect(bytes("vless://broken")) == null;
        assert Core.inspect(bytes("ss://rc4-md5:p@h.example:1")) == null;
        assert Core.subscription(new byte[]{1,0,2}) == null;
        System.out.println("JNI UTF-8 / Base64 / malformed input OK");
        int fd = fixture();
        System.out.println("CIDR / DNS rules / 204 validation OK");
        boolean hy = args.length>1;
        if (!hy) {
            https();
            System.out.println("SOCKS5 CONNECT / TLS 1.3 / HTTPS 204 accepted, 302 rejected OK");
        }
        Thread t = new Thread(() -> {
            int rc = Core.run(new Smoke(), fd, bytes(hy ? "hy2://pass@192.0.2.1:443?sni=h.example&lazy=1" : links[5]),
                bytes("block\ndirect domain a.test\nproxy cidr 203.0.113.1/32"), bytes("1.1.1.1"));
            throw new AssertionError("stack returned " + rc);
        });
        t.setDaemon(true);
        t.start();
        for(int i=0; i<100 && Core.stats()[0]==0; ++i) Thread.sleep(20);
        assert Core.stats()[0]==1;
        packets();
        assert Core.stats()[3]==2;
        if (hy) {
            assert !Core.change(bytes(links[0]));
            System.out.println("Hysteria2 DC_INLOOP lazy startup / blocked TCP+UDP / restart required OK");
            Runtime.getRuntime().halt(0);
        }
        dns();
        assert protectedCount.get() == 3;
        for(int i=0; i<100 && Core.stats()[2]!=44; ++i) Thread.sleep(10);
        assert Core.stats()[1]==28 && Core.stats()[2]==44;
        System.out.println("SOCKS5 DNS / A record -> direct UDP / protect callbacks / counters OK");
        tcp();
        assert protectedCount.get()==4;
        System.out.println("TCP SYN-ACK / SACK / reordered payload / SOCKS5 CONNECT round trip OK");
        assert Core.change(bytes(links[0]));
        assert !Core.change(bytes(links[1]));
        System.out.println("stack_run_fd / IPv4 TCP RST / IPv6 UDP ICMP / change OK");
        Runtime.getRuntime().halt(0);
    }
}
