import org.splify2.steerui.Core;
import static java.nio.charset.StandardCharsets.UTF_8;

public class Idle {
    static native int tun();
    static native void request(int sequence, int gap, boolean lost, int dials, int pings);
    public boolean protect(int fd) { return fd>=0; }

    public static void main(String[] args) throws Exception {
        Core.init(args[0].getBytes(UTF_8));
        Core.traceContext(true,1,true);
        int fd=tun();
        String link="vless://00112233-4455-6677-8899-aabbccddeeff@idle.invalid:443"
            +"?security=none&type=xhttp&mode=stream-one&path=%2Fxh&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A8%7D%7D";
        assert Core.inspect(link.getBytes(UTF_8))!=null;
        Thread worker=new Thread(() -> {
            int rc=Core.run(new Idle(),fd,link.getBytes(UTF_8),"proxy".getBytes(UTF_8),"1.1.1.1".getBytes(UTF_8));
            throw new AssertionError("stack returned "+rc);
        });
        worker.setDaemon(true);
        worker.start();
        for (int i=0;i<200 && Core.stats()[0]==0;i++) Thread.sleep(10);
        assert Core.stats()[0]==1;
        request(1,0,false,1,0);
        request(2,2,false,1,0);
        request(3,35,false,1,1);
        request(4,35,true,2,2);
        Core.traceContext(true,2,false);
        Core.networkChanged();
        request(5,0,false,3,2);
        String trace=new String(Core.traceRead(),UTF_8);
        for (String stage : new String[]{"TUN SYN","xmux · новое","xmux · повторное","PING, простой",
                "возраст","PING ACK","путь не ответил","Данные переданы","Первый ответ","экран выкл"})
            assert trace.contains(stage) : stage+" in "+trace;
        assert !trace.contains("idle.invalid") && !trace.contains("00112233") && !trace.contains("/xh");
        System.out.println("VLESS XHTTP / warm 2s / suspend 35s PING+ACK / lost PING redial / network flush + trace OK");
        Runtime.getRuntime().halt(0);
    }
}
