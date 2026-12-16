import static java.nio.charset.StandardCharsets.UTF_8;
import org.splify2.steerui.Core;
import org.splify2.steerui.DefaultNetwork;
import static org.splify2.steerui.TunnelSwitch.*;
import java.util.Base64;

public class Smoke {
    static native int fixture();
    static native void packets();
    static native void dns();
    static native void tcp();
    static native void https();
    static native void expectNetworkReset();
    static void network() {
        assert plan("a",true,"a",true,false,true)==LIVE;
        assert plan("a",true,"b",true,false,true)==RESTART;
        assert plan("a",true,"v",false,false,true)==RESTART;
        assert plan("v",false,"b",true,false,true)==RESTART;
        assert plan("v",false,"w",false,false,true)==LIVE;
        assert plan("a",true,"a",true,true,true)==RESTART;
        assert plan("a",true,"b",true,false,false)==MANUAL;
        System.out.println("Switch plan / live exit / multiple profiles / regular nodes / pending rules OK");
        DefaultNetwork n = new DefaultNetwork();
        assert !n.available(100, 1, false);
        assert !n.available(200, 3, true) && n.kind()==1;
        assert !n.available(100, 1, false);
        assert n.available(101, 2, false);
        n.lost(100);
        assert n.kind()==2 && !n.available(101, 2, false);
        n.lost(101);
        assert n.kind()==5 && n.available(101, 2, false);
        assert n.available(102, 1, false);
        System.out.println("Default network / duplicate / VPN ignored / Wi-Fi -> cellular -> Wi-Fi OK");
    }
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
        network();
        assert Core.traceRead()==null;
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
        Core.traceContext(true,1,true);
        packets();
        long[] counters=Core.stats();
        assert counters.length==9 && counters[3]==2 && counters[4]==2;
        if (hy) {
            Core.networkChanged();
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
        Core.traceContext(true,2,false);
        Core.networkChanged();
        expectNetworkReset();
        String trace = new String(Core.traceRead(),UTF_8);
        for (String expected : new String[]{"TUN DNS","Ответ DNS","TUN SYN","Прокси","Напрямую","Блок",
                "Установщик","Транспорт","Запрос DNS передан","Первый ответ","RST","t=","u=","экран выкл","Wi-Fi","LTE"})
            assert trace.contains(expected) : expected+" in "+trace;
        for (String secret : new String[]{"h.example","a.test","192.0.","203.0.","8.8.","port=45001","port=47001",
                "00000000","Москва","ping","pong","vless://"})
            assert !trace.contains(secret) : secret;
        assert Core.traceRead()==null;
        Core.traceContext(false,2,true);
        packets();
        assert Core.traceRead()==null;
        System.out.println("Network change resets old TCP / anonymous TUN -> DNS, transport, response, RST / opt out OK");
        assert Core.change(bytes(links[0]));
        assert !Core.change(bytes(links[1]));
        System.out.println("stack_run_fd / IPv4 TCP RST / IPv6 UDP ICMP / change OK");
        Runtime.getRuntime().halt(0);
    }
}
