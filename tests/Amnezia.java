import org.splify2.steerui.Core;
import org.splify2.steerui.ProfileStore;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.DeflaterOutputStream;
import javax.crypto.KeyGenerator;
import static java.nio.charset.StandardCharsets.UTF_8;

public class Amnezia {
    // Synthetic X25519 pairs with private keys consisting of 32 repeated bytes.
    static final String clientKey = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    static final String clientPub = "Xf7dO2vUf2+ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI=";
    static final String peerKey = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=";
    static final String peerPub = "UKYUCbHd0DJemxa3AOcZ6XcsBwALG9d4bpB8ZT0gSV0=";
    static final String wireguard = """
        [Interface]
        Address = 10.77.0.9/24, fd00::9/64
        PrivateKey = %s
        DNS = 9.9.9.9
        PostUp = echo PRIVATE_MARKER
        [Peer]
        PublicKey = %s
        AllowedIPs = 192.0.2.0/24, 1.1.1.1/32, 2001:db8::/32
        Endpoint = 192.0.2.1:51820
        """.formatted(clientKey,peerPub);
    static final String awg = wireguard.replace("[Peer]", """
        MTU = 1330
        Jc = 2
        Jmin = 15
        Jmax = 40
        H1 = 101-110
        H2 = 120
        H3 = 130
        H4 = 140
        S1 = 7
        S2 = 9
        S4 = 11
        I1 = <b 0xaaff><r 8>
        [Peer]""");

    static byte[] bytes(String s) { return s.getBytes(UTF_8); }
    static String text(byte[] b) { return new String(b,UTF_8); }
    static byte[] link(String json) throws Exception {
        byte[] raw=bytes(json);
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        new DataOutputStream(out).writeInt(raw.length);
        try (DeflaterOutputStream stream=new DeflaterOutputStream(out)) { stream.write(raw); }
        return bytes("vpn://"+Base64.getUrlEncoder().withoutPadding().encodeToString(out.toByteArray()));
    }
    static void denied(byte[] input,String reason) {
        try {
            Core.amneziaImport(input);
            throw new AssertionError("Unexpected import");
        } catch (IllegalArgumentException ex) {
            String message=ex.getMessage();
            assert message.contains(reason) && !message.contains("PRIVATE_MARKER") &&
                !message.contains(clientKey) && !message.contains("vpn://");
        }
    }

    static void imports(Path dir) throws Exception {
        String combo="""
            {"description":"Тест","containers":[
              {"container":"amnezia-awg2","awg":{"last_config":{"config":"%s"}}},
              {"container":"amnezia-wireguard","wireguard":{"last_config":{"client_priv_key":"%s",
                "server_pub_key":"%s","hostName":"vpn.test","port":51820,"client_ip":"10.8.0.2"}}},
              {"container":"amnezia-xray","xray":{"last_config":{"outbounds":[
                {"protocol":"vless","settings":{"vnext":[{"address":"vless.test","port":443,
                  "users":[{"id":"d139d01a-1075-4e9e-97e6-40ea94fabbaa","flow":"xtls-rprx-vision","encryption":"none"}]}]},
                  "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                    "serverName":"cdn.test","shortId":"0421","fingerprint":"chrome","publicKey":"%s"}}},
                {"protocol":"shadowsocks","settings":{"servers":[{"address":"ss.test","port":9443,
                    "method":"aes-256-gcm","password":"PRIVATE_MARKER"}]}},{"protocol":"freedom"}]}}}]}
            """.formatted(awg.replace("\n","\\n"),clientKey,peerPub,peerPub.substring(0,43));
        byte[][] data=Core.amneziaImport(link(combo));
        assert data.length==8 && text(data[0]).equals("awg") && text(data[2]).equals("awg");
        assert !text(data[1]).contains("PRIVATE_MARKER") && text(data[1]).contains("H1 = 101-110");
        assert Arrays.equals(Core.awgInfo(data[1]),new String[]{"1330","AmneziaWG","1","10.77.0.9","fd00::9"});
        assert Arrays.equals(Core.awgInfo(data[3]),new String[]{"1420","WireGuard","1","10.8.0.2"});
        byte[][] vl=Core.inspect(data[5]), ss=Core.inspect(data[7]);
        assert text(data[4]).equals("vless") && text(vl[0]).equals("vless") && text(vl[2]).equals("vless.test");
        assert text(data[5]).contains("realitySettings") && text(data[5]).contains("0421");
        assert text(data[6]).equals("ss") && text(ss[0]).equals("shadowsocks") && text(ss[3]).equals("9443");
        assert !text(data[7]).contains("\n");
        denied(link("{\"auth_data\":{\"api_key\":\"PRIVATE_MARKER\"}}"),"ключ подписки Amnezia");
        denied(link("{\"api_config\":{}}"),"экспортируйте");
        denied(link(combo.replace("amnezia-xray","amnezia-openvpn")),"OpenVPN");
        denied(link(combo.replace("amnezia-xray","PRIVATE_MARKER")),"неизвестный");
        denied(bytes("vpn://!!!!"),"повреждена ссылка");
        denied(bytes(wireguard.replace(clientKey,"PRIVATE_MARKER")),"неверная конфигурация");
        denied(bytes(wireguard.replace("Endpoint =","#Endpoint =")),"Endpoint");
        denied(new byte[1048577],"размер");
        denied(bytes("vpn://a\0b"),"нулевой байт");
        String id="c".repeat(64);
        KeyGenerator kg=KeyGenerator.getInstance("AES");
        kg.init(256);
        ProfileStore vault=ProfileStore.amnezia(dir.toFile(),id,kg.generateKey());
        for (int i=1;i<data.length;i+=2) {
            vault.save(data[i]);
            assert Arrays.equals(vault.read(),data[i]);
            String stored=text(Files.readAllBytes(dir.resolve("amnezia-"+id)));
            assert !stored.contains(clientKey) && !stored.contains("ss://") && !stored.contains("realitySettings");
        }
        byte[] large=new byte[256*1024];
        vault.save(large);
        assert Arrays.equals(vault.read(),large);
        vault.delete();
        System.out.println("Amnezia vpn:// · AWG 2 / WireGuard / VLESS Reality JSON / SS / encrypted store / safe refusals OK");
    }

    static native int startPeer(byte[] profile);
    static native void stopPeer(int expectedBinds);
    static native void afterNetwork();
    static native void protectedSocket(int fd);
    static native void packets(boolean dns6);
    final AtomicInteger protects=new AtomicInteger(), changes=new AtomicInteger(), messages=new AtomicInteger();
    volatile boolean refuse;
    public boolean protect(int fd) {
        protects.incrementAndGet();
        if (refuse) return false;
        protectedSocket(fd);
        return true;
    }
    public void pathChanged() { changes.incrementAndGet(); }
    private void record(String s) {
        if (s.startsWith("AWG") && !s.contains(clientKey)) messages.incrementAndGet();
    }
    public static void main(String[] args) throws Exception {
        Path dir=Files.createTempDirectory(Path.of(args[0]),"amnezia-");
        Core.init(bytes(dir.toString()));
        boolean wg=args[1].equals("wireguard");
        if (args[1].equals("awg")) imports(dir);
        String config=wg?wireguard:awg;
        byte[] profile=Core.amneziaImport(bytes("\uFEFF# comment\r\n"+config))[1];
        assert Core.awgInfo(profile)[1].equals(wg?"WireGuard":"AmneziaWG");
        assert !Core.awgNetworkChanged();
        Amnezia owner=new Amnezia();
        owner.refuse=args[1].equals("refuse");
        int fd=startPeer(bytes(config.replace(clientKey,peerKey).replace(peerPub,clientPub)
            .replace("192.0.2.0/24, 1.1.1.1/32, 2001:db8::/32","10.77.0.9/32, fd00::9/128")
            .replace("192.0.2.1:51820","192.0.2.2:51820")));
        AtomicInteger rc=new AtomicInteger(-1);
        Thread t=new Thread(() -> rc.set(Core.awgRun(owner,fd,profile,bytes("""
            proxy
            direct list udp/1234
            + cidr 192.0.2.0/24 -
            block list udp/1235
            + cidr 192.0.2.0/24 -
            block suffix test
            """),bytes(wg?"2001:db8::53":owner.refuse?"9.9.9.9":"1.1.1.1"))));
        t.setDaemon(true);
        t.start();
        if (owner.refuse) {
            t.join(3000);
            assert rc.get()==4 && owner.protects.get()==1 && Core.stats()[0]==0;
            assert Core.awgStats()[4]==1 && owner.messages.get()==1;
            stopPeer(0);
            System.out.println("AWG refused protect before bind OK");
        } else {
            XSteer.waitFor(() -> owner.changes.get()>0);
            assert Core.stats()[0]==1 && owner.messages.get()==1 && owner.protects.get()==2;
            XSteer.directSocket();
            packets(wg);
            XSteer.waitFor(() -> Core.stats()[3]==3);
            assert Arrays.equals(Arrays.copyOfRange(Core.stats(),4,9),new long[]{3,0,0,0,0});
            long[] stats=Core.awgStats();
            assert stats[0]==(wg?156:136) && stats[1]==stats[0]+16 && stats[2]==0 && stats[3]==0 && stats[4]==0;
            assert Core.stats()[3]==3 && Core.stats()[1]>0 && Core.stats()[2]>0;
            int prev=owner.protects.get();
            Core.networkChanged();
            assert Core.awgNetworkChanged();
            XSteer.waitFor(() -> owner.protects.get()>=prev+2);
            afterNetwork();
            XSteer.waitFor(() -> Core.awgStats()[1]>stats[1]);
            stats[0]+=32;
            stats[1]+=32;
            assert !Core.xsNetworkChanged() && !Core.xsReconfigure(bytes("tcp"),null);
            if (wg) Core.awgStop();
            else {
                owner.refuse=true;
                assert Core.awgNetworkChanged();
            }
            t.join(3000);
            assert rc.get()==(wg?0:4) && !Core.awgNetworkChanged() && Core.stats()[0]==0;
            assert Arrays.equals(stats,Core.awgStats());
            stopPeer(4);
            System.out.println(args[1]+" · awg_run_fd encrypted pair / IPv4 + IPv6 / DNS NAT / lists / direct / block / AllowedIPs / rebind / "+(wg?"stop":"protect failure")+" OK");
        }
        Files.delete(dir);
    }
}
