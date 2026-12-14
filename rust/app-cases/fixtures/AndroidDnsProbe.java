import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.concurrent.atomic.AtomicInteger;

import org.mahoro.android.Mahoro;

/** Controlled by android-dns-probe.go in a loopback-only AVD network. */
public final class AndroidDnsProbe implements Mahoro.Host {
    private final AtomicInteger sockets = new AtomicInteger();

    private static void require(boolean success, String action) {
        if (!success) throw new AssertionError(action);
    }

    @Override
    public boolean protect(int fd) {
        sockets.incrementAndGet();
        return fd >= 0;
    }

    @Override
    public int connectionOwnerUid(int protocol, String source, int sourcePort,
                                  String destination, int destinationPort) {
        return -1;
    }

    @Override
    public String packageName(int uid) {
        return "";
    }

    private static void ready() {
        System.out.println("ok");
        System.out.flush();
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        String home = args[1];
        byte[] config = Files.readAllBytes(Paths.get(args[2]));
        String[] first = {args[3]};
        String[] second = {args[4]};
        AndroidDnsProbe host = new AndroidDnsProbe();
        require(Mahoro.updateSystemDNS(null) == -OsConstants.EINVAL, "null list");
        require(Mahoro.flushDNS() == 0, "initial flush");
        require(Mahoro.updateSystemDNS(first) == 0, "initial list");
        try (ParcelFileDescriptor tun = ParcelFileDescriptor.adoptFd(3)) {
            require(Mahoro.start(home, config, tun.getFd(), host) == 0, "start");
        }
        ready();
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in));
        while (true) {
            String action = input.readLine();
            switch (action) {
                case "replace":
                    require(Mahoro.updateSystemDNS(second) == 0, "replace");
                    require(Mahoro.updateSystemDNS(new String[] {args[3], "invalid"}) ==
                            -OsConstants.EINVAL, "invalid list");
                    require(Mahoro.updateSystemDNS(new String[] {null}) ==
                            -OsConstants.EINVAL, "null entry");
                    break;
                case "flush":
                    require(Mahoro.flushDNS() == 0, "flush");
                    break;
                case "clear":
                    require(Mahoro.updateSystemDNS(new String[0]) == 0, "clear");
                    break;
                case "stop":
                    require(Mahoro.stop() == 0, "stop");
                    require(host.sockets.get() >= 7, "protected resolver sockets");
                    ready();
                    return;
                default:
                    throw new AssertionError(action);
            }
            ready();
        }
    }
}
