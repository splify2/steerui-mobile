import org.splify2.steerui.Core;
import org.splify2.steerui.ProfileStore;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.security.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import javax.crypto.*;
import javax.crypto.spec.*;
import static java.nio.charset.StandardCharsets.UTF_8;

public class XSteer {
    static native boolean vector(byte[] link, byte[] pin);
    static native void reply(int kind, byte[] packet);
    static native byte[] publicKey();
    static native byte[] exportDevice(byte[] profile);
    static native void routes();
    static native void breakdown();
    static native int tun();
    static native int legacySocket();
    static native void legacyHandshake(int mtu);
    static native void legacyPacket();
    static native void closeLegacy();
    static native int quicAttempts();
    static byte[] legacy;
    static native int directSocket();
    static native int dnsSocket();
    static native void fallbackDns();
    static native int ipv6Socket();
    static native void ipv6Packet();
    static native void directPacket();
    static volatile int allowed;
    static final long now = Instant.now().getEpochSecond();
    static final byte[] ca = {48, 0};
    static KeyPair root, issuer;
    static byte[] catalog, pub;
    static ProfileStore store;
    static final AtomicInteger protects = new AtomicInteger(), saves = new AtomicInteger();
    static final AtomicInteger events = new AtomicInteger();
    static final AtomicInteger messages = new AtomicInteger();
    private void record(String line) {
        if (line.startsWith("xsteer ")) messages.incrementAndGet();
    }
    public void pathChanged() { events.incrementAndGet(); }
    public boolean protect(int fd) { protects.incrementAndGet(); return fd==allowed; }
    public boolean saveProfile(byte[] data) {
        if (!store.saveProfile(data)) return false;
        saves.incrementAndGet();
        return true;
    }

    static byte[] bytes(String s) { return s.getBytes(UTF_8); }
    static String text(byte[] b) { return new String(b, UTF_8); }
    static byte[] pack(ByteBuffer b) { return Arrays.copyOf(b.array(), b.position()); }
    static byte[] raw(KeyPair k) {
        byte[] der = k.getPublic().getEncoded();
        return Arrays.copyOfRange(der, der.length-32, der.length);
    }
    static byte[] sign(ByteBuffer b, KeyPair pair) throws Exception {
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(pair.getPrivate());
        signature.update(pack(b));
        return pack(b.put(signature.sign()));
    }
    static byte[] cert(byte[] key, int role, String label, long end) throws Exception {
        return sign(ByteBuffer.allocate(512).put(bytes(label.isEmpty() ? "XSC2" : "XSC3"))
            .put((byte)role).put((byte)label.length()).putShort((short)3)
            .putLong(now-3600).putLong(end).putLong(1).put(key).put(bytes(label)), root);
    }
    static byte[] key(int index) {
        byte[] data = new byte[32];
        Arrays.fill(data, (byte)index);
        return data;
    }
    static void node(ByteBuffer b, int index, String name, String label, String country, int modes, int load) {
        b.put(key(index)).putInt(0xc0000200+index).putShort((short)443).put((byte)modes)
            .put((byte)load).putInt(30000).putInt(12000).put((byte)name.length()).put(bytes(name))
            .put(new byte[20]).putInt(0x0a4d0000+index)
            .put((byte)bytes(label).length).put(bytes(label)).put(bytes(country));
    }
    static byte[] directory() throws Exception {
        ByteBuffer b = ByteBuffer.allocate(2048).put(bytes("XSN5")).putLong(now-3600).putLong(now+90000)
            .put(MessageDigest.getInstance("SHA-256").digest(ca)).putInt(0x0a4d0000)
            .put((byte)24).put((byte)1).put((byte)9).put(bytes("peer.test"))
            .putLong(1).put(key(1)).put((byte)3).put(bytes("lab"));
        node(b, 1, "a", "Берлин", "DE", 1, 80);
        node(b, 2, "b", "Париж", "FR", 3, 10);
        return sign(b, root);
    }
    static byte[] update(boolean revoke) throws Exception {
        byte[] renewal = cert(pub, 1, "", now+70000);
        byte[] authority = cert(raw(issuer), 4, "lab", now+80000);
        ByteBuffer crl = ByteBuffer.allocate(512).put(bytes("XSR2")).putLong(now)
            .putLong(revoke ? 2 : 1).putShort((short)authority.length).put(authority);
        if (revoke) crl.put(pub).putLong(now+40000);
        return pack(ByteBuffer.allocate(4096).put(bytes("XSU2")).putShort((short)0)
            .putShort((short)renewal.length).put(renewal).putShort((short)catalog.length)
            .put(catalog).put(sign(crl, issuer)));
    }
    static byte[] bootstrap() throws Exception {
        byte[] prefix = bytes("xs2://2/"), seed = key(77), salt = Arrays.copyOf(key(88), 16);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        mac.init(new SecretKeySpec(mac.doFinal(seed), "HmacSHA256"));
        mac.update(prefix);
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(mac.doFinal(new byte[]{1}), "AES"),
            new GCMParameterSpec(128, salt, 0, 12));
        aes.updateAAD(prefix);
        byte[] padded = ByteBuffer.allocate(160).put((byte)1).putShort((short)102)
            .putInt(0xc0000201).putShort((short)443).put(key(55)).put(key(66)).put(raw(root)).array();
        byte[] payload = ByteBuffer.allocate(224).put(seed).put(salt).put(aes.doFinal(padded)).array();
        return bytes("xs2://2/" + Base64.getUrlEncoder().withoutPadding().encodeToString(payload));
    }

    static void vectors() throws Exception {
        for (String code : List.of("", "74825916")) {
            byte[] link = bytes(Files.readString(Path.of("tests/xsinvite/v2"+code+".txt")).trim());
            assert vector(link, bytes(code));
            assert !vector(link, bytes("неверно"));
            if (!code.isEmpty()) assert !vector(link, null);
            link[120] ^= 1;
            assert !vector(link, bytes(code));
        }
        legacy = Core.xsImport(bytes("xs://6Gtidge6FqhO_0LhrAWpRiyYaKdLZF_gib_HePLC9GU@203.0.113.7:443"
            + "?pk=Xf7dO2vUf2-ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI&ip=10.77.0.2/24#Узел"), null, false);
        assert legacy != null && Core.xsInfo(legacy)[2]==1 && Core.xsInfo(legacy)[4]==0;
        assert Core.xsConfigure(legacy, bytes("tcp"), null)!=null;
        byte[] link = Core.xsExport(legacy);
        assert text(link).startsWith("xs://") && Arrays.equals(Core.xsExport(Core.xsImport(link,null,false)),link);
        assert Core.xsInfo(bytes(text(legacy).replace("10.77.0.2/24","fd00::2/128")))==null;
        assert Core.xsInfo(bytes(text(legacy).replaceAll("AllowedIPs = .*","AllowedIPs = ::/0")))==null;
        assert Core.xsConfigure(legacy, bytes("quic"), null)==null;
        assert Core.xsImport(bytes("xs://bad"), null, false)==null;
        System.out.println("xs2 Go vectors / PIN / wrong PIN / tampering / xs:// OK");
    }

    static void vault(Path dir) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey secret = kg.generateKey();
        String id = "a".repeat(64);
        store = new ProfileStore(dir.toFile(), id, secret);
        byte[] marker = bytes("PrivateKey = TEST_PRIVATE_VALUE");
        store.save(marker);
        Path file = dir.resolve("xs-"+id);
        byte[] first = Files.readAllBytes(file);
        assert !text(first).contains("TEST_PRIVATE_VALUE") && Arrays.equals(store.read(),marker);
        store.save(marker);
        assert !Arrays.equals(first,Files.readAllBytes(file));
        first[14] ^= 1;
        Files.write(file,first);
        try { store.read(); throw new AssertionError(); } catch (GeneralSecurityException expected) {}
        store.save(marker);
        assert !store.saveProfile(new byte[131073]) && Arrays.equals(store.read(),marker);
        ProfileStore second = new ProfileStore(dir.toFile(), "b".repeat(64), kg.generateKey());
        second.save(legacy);
        assert Arrays.equals(second.read(),legacy) && Arrays.equals(store.read(),marker);
        store.revoke();
        assert Arrays.equals(second.read(),legacy);
        second.delete();
        assert store.read().length==0;
        store.delete();
        assert !Files.exists(file) && !Files.exists(dir.resolve("xs-"+id+".new"));
        System.out.println("AES-GCM / atomic replacement / tamper rejection / revocation tombstone OK");
    }

    static byte[] provision() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("Ed25519");
        root=gen.generateKeyPair();
        issuer=gen.generateKeyPair();
        catalog=directory();
        reply(0, pack(ByteBuffer.allocate(2048).put(bytes("XSB3")).put(raw(root))
            .put((byte)0x70).put(new byte[3]).putShort((short)ca.length).put(ca).put(catalog)));
        byte[] pending = Core.xsImport(bootstrap(), null, false);
        assert pending!=null && Core.xsInfo(pending)[3]==0;
        assert Core.xsExport(pending)==null;
        store.save(pending);
        assert Arrays.equals(pending, Core.xsImport(store.read(),null,true));
        pub=publicKey();
        byte[] cert=cert(pub,1,"",now+50000);
        reply(1, pack(ByteBuffer.allocate(512).putShort((short)cert.length).put(cert).put(bytes("10.77.0.9/24"))));
        byte[] approved=Core.xsImport(store.read(),null,true);
        assert approved!=null && Core.xsInfo(approved)[0]==0x0a4d0009L && Core.xsInfo(approved)[3]==now+50000;
        byte[] device=exportDevice(approved);
        byte[] exported=Core.xsExport(approved);
        assert text(exported).startsWith("xs2://2/") && Arrays.equals(Core.xsImport(exported,null,false),approved);
        assert !Arrays.equals(exported,device);
        System.out.println("Separate profile keys / explicit export v1 + v2 / pending denial / IPv4-only core OK");
        assert Core.xsImport(device,bytes("wrong"),false)==null;
        byte[] data=Core.xsImport(device,null,false);
        assert Arrays.equals(data,approved);
        device[120]^=1;
        assert Core.xsImport(device,null,false)==null;
        System.out.println("Bootstrap POST / pending / same-key approval / Device / signed certificate OK");
        byte[] broken=data.clone();
        int at=text(data).indexOf("# XNodes64 ")+30;
        broken[at]=broken[at]=='A' ? (byte)'B' : (byte)'A';
        assert Core.xsNodes(broken)==null;
        assert Core.xsInfo(broken)==null;
        byte[][] nodes = Core.xsNodes(data);
        assert nodes.length==2 && text(nodes[0]).equals("a.lab.xst\tБерлин\tDE\t30000\t12000\t1\t80\t1");
        assert Core.xsConfigure(data,bytes("quic"),bytes("DE"))==null;
        assert Core.xsConfigure(data,bytes("auto"),bytes("missing"))==null;
        assert text(Core.xsConfigure(data,bytes("auto"),null)).contains("Endpoint = b.lab.xst");
        assert text(Core.xsConfigure(data,bytes("tcp"),bytes("FR"))).contains("Endpoint = b.lab.xst");
        byte[] quic=Core.xsConfigure(data,bytes("quic"),bytes("b.lab.xst"));
        assert text(quic).contains("Transport = quic");
        assert Arrays.equals(Core.xsProbe(quic,bytes("FR")),new long[]{42000,7300});
        System.out.println("Signed XSN5 / UTF-8 / node / country / auto / transport / probe API OK");
        return Core.xsConfigure(data,bytes("tcp"),bytes("DE"));
    }

    static void waitFor(BooleanSupplier condition) throws Exception {
        for (int i=0;i<500;i++) {
            if (condition.getAsBoolean()) return;
            Thread.sleep(10);
        }
        throw new AssertionError("event timeout");
    }

    public static void main(String[] args) throws Exception {
        Path dir=Files.createTempDirectory(Path.of(args[0]),"xs-");
        Core.init(bytes(dir.toString()));
        vectors();
        vault(dir);
        routes();
        long[] counters = Core.stats();
        assert Arrays.equals(Arrays.copyOfRange(counters,3,counters.length),new long[]{11,6,1,1,2,1})
            : Arrays.toString(counters);
        System.out.println("Block reasons / MTU updates / ICMP checksums + DNS quote / EAGAIN retry + timeout + stop OK");
        System.out.println("Packet split / list ports / RST / DNS NAT + learning / IPv6 direct + block OK");
        System.out.println("ICMP + quoted errors / GRE / ESP / split TCP / fragmented DNS NAT / overlap rejection / drop + direct + recovery OK");
        byte[] profile=provision();
        assert !Core.xsRefresh() && !Core.xsNetworkChanged() && !Core.xsSelect(bytes("FR"));
        int fd=tun();
        if (args.length>1 && args[1].equals("legacy-refuse")) {
            // In 2.7.1 a failed v1 dial ends the session. No live fallback remains.
            allowed=-1;
            assert Core.xsRun(new XSteer(),fd,legacy,bytes("proxy"),bytes("1.1.1.1"))==1;
            long[] v=new long[18];
            Core.xsStats(v);
            assert protects.get()>0 && v[15]==2 && v[16]==0 && v[17]==0;
            assert !Core.xsNetworkChanged() && Core.stats()[0]==0;
            System.out.println("Legacy xsteer protect refusal / terminal state OK");
            store.delete();
            Files.delete(dir);
            return;
        }
        if (args.length>1 && args[1].equals("legacy")) {
            allowed=legacySocket();
            AtomicInteger status=new AtomicInteger(-1);
            Thread t=new Thread(() -> status.set(Core.xsRun(new XSteer(),fd,legacy,bytes("proxy"),bytes("1.1.1.1"))));
            t.setDaemon(true);
            t.start();
            long[] v=new long[18];
            legacyHandshake(1280);
            waitFor(() -> { Core.xsStats(v); return v[0]==1 && v[5]==1280; });
            assert v[16]==0 && v[17]==0;
            assert !Core.xsReconfigure(bytes("quic"),null);
            int attempts=protects.get();
            allowed=legacySocket();
            Core.networkChanged();
            assert Core.xsNetworkChanged();
            legacyHandshake(1200);
            waitFor(() -> { Core.xsStats(v); return v[0]==1 && v[5]==1200; });
            assert protects.get()>attempts;
            legacyPacket();
            assert Core.stats()[7]==counters[7]+1;
            Core.xsStop();
            t.join(5000);
            assert status.get()==0;
            closeLegacy();
            System.out.println("Legacy xsteer path rebuild on same TUN OK");
            store.delete();
            Files.delete(dir);
            return;
        }
        allowed=dnsSocket();
        AtomicInteger rc=new AtomicInteger(-1);
        Thread t=new Thread(() -> rc.set(Core.xsRun(new XSteer(),fd,profile,
            bytes("proxy\ndirect list udp/1234\n+ cidr 192.0.2.0/24 -\nblock cidr 192.0.2.0/24\ndirect cidr 2001:db8::/32"),
            bytes("1.1.1.1"))));
        t.setDaemon(true);
        t.start();
        long[] stats = new long[8];
        waitFor(() -> Core.xsStats(stats)[0].equals("a.lab.xst"));
        assert stats[4]==now+50000 && protects.get()>0;
        long[] extended=new long[29];
        assert Core.xsStats(extended).length==3 && messages.get()>0;
        assert extended[15]==2 && extended[16]==1 && extended[17]==0;
        waitFor(() -> events.get()>0);
        Core.xsFallback(true);
        Core.xsStats(extended);
        assert extended[17]==1;
        Core.traceContext(true,1,true);
        fallbackDns();
        allowed=ipv6Socket();
        ipv6Packet();
        String trace=text(Core.traceRead());
        assert trace.contains("Ответ DNS") && trace.contains("Напрямую") && trace.contains("Блок") : trace;
        assert !trace.contains("9.9.9.9") && !trace.contains("db8") && !trace.contains("ping");
        Core.traceContext(false,1,true);
        Core.xsFallback(false);
        Core.xsStats(extended);
        assert extended[17]==0;
        allowed=directSocket();
        directPacket();
        allowed=-1;
        System.out.println("Active xsteer + stack_run_fd / protected DNS + reverse NAT / IPv4 + IPv6 UDP / block / trace OK");
        assert Core.xsNetworkChanged() && !Core.xsSelect(bytes("ZZ")) && Core.xsSelect(bytes("FR"));
        waitFor(() -> saves.get()>0);
        assert text(store.read()).contains("Endpoint = b.lab.xst");
        int before=saves.get();
        reply(2, update(false));
        assert Core.xsRefresh();
        waitFor(() -> saves.get()>before);
        assert Core.xsInfo(store.read())[3]==now+70000;
        waitFor(() -> Core.xsStats(stats)[0].equals("b.lab.xst") && stats[4]==now+70000);
        assert !Core.xsReconfigure(bytes("quic"),bytes("DE"));
        assert !Core.xsReconfigure(bytes("bad"),null);
        assert Core.xsReconfigure(bytes("quic"),bytes("FR"));
        waitFor(() -> quicAttempts()>0);
        int q=quicAttempts();
        assert Core.xsReconfigure(bytes("auto"),null);
        waitFor(() -> quicAttempts()>q);
        assert Core.xsReconfigure(bytes("tcp"),bytes("DE"));
        waitFor(() -> Core.xsStats(stats)[0].equals("a.lab.xst") && stats[4]==now+70000);
        assert t.isAlive();
        assert Core.xsSelect(bytes("FR"));
        waitFor(() -> Core.xsStats(stats)[0].equals("b.lab.xst"));
        System.out.println("Live TCP -> QUIC -> auto -> TCP / latest renewed profile / same TUN / outage state OK");
        if (args.length>1) Core.xsStop();
        else {
            byte[] bad=update(true);
            bad[bad.length-1]^=1;
            reply(2,bad);
            assert Core.xsRefresh();
            Thread.sleep(300);
            assert t.isAlive();
            reply(2,update(true));
            assert Core.xsRefresh();
        }
        t.join(5000);
        assert rc.get()==(args.length>1?0:3) : rc.get();
        assert !Core.xsRefresh();
        breakdown();
        String[] names=Core.xsStats(extended);
        assert extended[0]==1 && extended[8]==1746 && extended[9]==8;
        assert Arrays.equals(Arrays.copyOfRange(extended,18,29),
            new long[]{1,2,3,4,5,6,9,1716,3,3,2000000000});
        assert names[2].equals("Истекло время ожидания");
        System.out.println("xsteer event log / last disconnect / eight drop counters including TUN OK");
        store.delete();
        Files.delete(dir);
        System.out.println("xs_run_fd_ex / protect refusal / selection / network / XSU2 renewal / " +
            (args.length>1 ? "stop 0" : "signed XSR2 revocation 3") + " OK");
    }
}
